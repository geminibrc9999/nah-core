#!/usr/bin/env python3
"""
nah_back_network.py (v8.0 — Coin Verifiers, 4-Hop Bond Proofs, Beacons & Peer HTTP)
High-level timechain verification and peer-transport layer (StationNodeClient,
inheriting StationSyncBase) for the nah Micro-Bank Station:
  1. 3-confirmation user nah and Runestone-burn-guarded plain-BTC fee-coin
     verifiers plus 0-conf/confirmed deposit input prevout resolution.
  2. Vault L1 reconciliation scanner for 3-conf nah packets, plain-BTC fee
     coins, revived evicted tombstones, and spent blacklist pruning.
  3. 4-hop DAG-memoized peer Vault bond verifier supporting active mempool/1-2
     conf packet splits and zero-BTC withdrawals without RBF bond-inflation risk.
  4. L1 NAH1 directory beacon scanner on BEACON_ADDRESS.
  5. DNS-pinned, redirect-free, SSRF-safe HTTP/HTTPS client for peer Station
     gossip, directory probes, and HTTPS beacon self-verification.
Requires Files 1, 2, 5, and 7 (keys, rules, pockets, sync).
"""

import http.client
import json
import socket
import ssl
import time
import urllib.parse

from nah_back_keys import (
    BEACON_ADDRESS, BEACON_SPK, INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS,
    MAX_CIRCULATING_NAHS, MAX_USER_SAT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_MEMPOOL_DEPTH, MIN_L1_CONFIRMATIONS, MIN_USER_SAT_UTXO,
    RUNE_BLOCK, STATION_VERSION, allocate_runestone_nah_outputs,
    confirmed_depth, decode_p2tr_address, is_hex64, normalize_p2tr_address,
    p2tr_spk, parse_raw_segwit_tx,
)
from nah_back_rules import (
    allocate_capped_runestone_outputs, extract_json_block_height,
    extract_l1_beacon_station_url, extract_utxo_txid_vout,
    is_restricted_ip_address, match_vout_entry, normalize_bond_utxo_hints,
    normalize_peer_station_url, parse_strict_json, parse_user_outpoint_list,
    safe_nonneg_int, sanitize_log_str,
)
from nah_back_pockets import (
    ABANDONED_BLACKLIST_PRUNE_SECONDS, BLACKLIST_CHECK_BATCH_LIMIT,
    BLACKLIST_RECHECK_INTERVAL_SECONDS,
)
from nah_back_sync import StationSyncBase, SyncBackendError

# ==============================================================================
# IMMUTABLE PEER TRANSPORT & BOND VERIFICATION LIMITS
# ==============================================================================
PEER_HTTP_TIMEOUT_SEC = 6.0
MAX_PEER_HTTP_BYTES = 262_144
MAX_PEER_BOND_TX_FETCHES = 24
MAX_FUNDING_INPUTS = 12


class PeerHttpError(RuntimeError):
    """Raised when a peer Station HTTP request fails validation, TLS, or SSRF checks."""


# === 1. DNS-PINNED, REDIRECT-FREE, SSRF-SAFE PEER STATION HTTP CLIENT ===
class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects directly to a pre-validated socket address while preserving the Host header."""

    def __init__(self, host, port, pinned_sockaddr, sock_family, timeout):
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_sockaddr = pinned_sockaddr
        self._sock_family = sock_family

    def connect(self):
        sock = socket.socket(self._sock_family, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._pinned_sockaddr)
            self.sock = sock
        except BaseException:
            sock.close()
            raise


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects directly to a pre-validated IP while verifying TLS SNI & cert against host."""

    def __init__(self, host, port, pinned_sockaddr, sock_family, timeout, ssl_context):
        super().__init__(host, port=port, timeout=timeout, context=ssl_context)
        self._pinned_sockaddr = pinned_sockaddr
        self._sock_family = sock_family

    def connect(self):
        raw_sock = socket.socket(self._sock_family, socket.SOCK_STREAM)
        raw_sock.settimeout(self.timeout)
        try:
            raw_sock.connect(self._pinned_sockaddr)
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except BaseException:
            raw_sock.close()
            raise


def _resolve_validated_peer_targets(host, port, allow_loopback):
    try:
        infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PeerHttpError(f"Could not resolve peer Station host ({sanitize_log_str(host, 64)})") from exc
    if not infos:
        raise PeerHttpError(f"Peer Station host returned no IP addresses ({sanitize_log_str(host, 64)})")

    targets = []
    seen = set()
    for af, _, _, _, sockaddr in infos:
        if af not in (socket.AF_INET, socket.AF_INET6) or not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if is_restricted_ip_address(ip_str, allow_private=False, allow_loopback=allow_loopback):
            raise PeerHttpError("Peer Station hostname resolved to a restricted non-public IP address")
        key = (af, ip_str, int(sockaddr[1]))
        if key not in seen:
            seen.add(key)
            targets.append((af, sockaddr))

    if not targets:
        raise PeerHttpError("Peer Station host resolved to no usable IPv4/IPv6 addresses")
    return targets


def _peer_http_request_json(
    station_url, path, *, method="GET", payload_dict=None,
    timeout=PEER_HTTP_TIMEOUT_SEC, max_bytes=MAX_PEER_HTTP_BYTES,
    allow_loopback_http=False,
):
    norm_base = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    rel = str(path or "").strip()
    if not rel.startswith("/"):
        rel = "/" + rel
    if ".." in rel or "\r" in rel or "\n" in rel:
        raise PeerHttpError("Invalid peer Station request path")

    parts = urllib.parse.urlsplit(norm_base)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    full_path = (parts.path.rstrip("/") + rel) if parts.path else rel

    targets = _resolve_validated_peer_targets(host, port, allow_loopback=allow_loopback_http)
    eff_to = max(1.0, float(timeout))
    cap = max(1_024, int(max_bytes))

    body_bytes = None
    headers = {
        "User-Agent": f"nah-station/{STATION_VERSION}",
        "Accept": "application/json",
        "Connection": "close",
    }
    if payload_dict is not None:
        body_bytes = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(body_bytes))

    ssl_ctx = None
    if scheme == "https":
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    last_err = None
    for af, sockaddr in targets[:3]:
        t0 = time.monotonic()
        conn = (
            _PinnedHTTPSConnection(host, port, sockaddr, af, eff_to, ssl_ctx)
            if scheme == "https"
            else _PinnedHTTPConnection(host, port, sockaddr, af, eff_to)
        )
        try:
            conn.request(method, full_path, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(cap + 1)
            latency_ms = round(max(0.5, (time.monotonic() - t0) * 1000.0), 2)
            if len(raw) > cap:
                raise PeerHttpError("Peer Station response exceeded maximum allowed size")
            code = int(resp.status)
            if 300 <= code < 400:
                raise PeerHttpError("Peer Station redirects are not permitted")
            try:
                parsed = parse_strict_json(raw)
            except ValueError as exc:
                if code >= 400:
                    raise PeerHttpError(f"Peer Station HTTP {code}") from exc
                raise PeerHttpError(f"Peer Station returned invalid JSON: {sanitize_log_str(exc, 80)}") from exc
            if code >= 400:
                err_msg = sanitize_log_str(parsed.get("error") or f"HTTP {code}", 120)
                raise PeerHttpError(err_msg)
            return parsed, latency_ms
        except PeerHttpError:
            raise
        except (http.client.HTTPException, ssl.SSLError, OSError, TimeoutError) as exc:
            last_err = exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

    raise PeerHttpError(
        f"Peer Station unreachable ({sanitize_log_str(norm_base, 64)}): {sanitize_log_str(last_err, 96)}"
    )


def peer_http_get_json(
    station_url, path, *, timeout=PEER_HTTP_TIMEOUT_SEC,
    max_bytes=MAX_PEER_HTTP_BYTES, allow_loopback_http=False,
):
    return _peer_http_request_json(
        station_url, path, method="GET", timeout=timeout,
        max_bytes=max_bytes, allow_loopback_http=allow_loopback_http,
    )


def peer_http_post_json(
    station_url, path, payload_dict, *, timeout=PEER_HTTP_TIMEOUT_SEC,
    max_bytes=MAX_PEER_HTTP_BYTES, allow_loopback_http=False,
):
    if not isinstance(payload_dict, dict):
        raise ValueError("Peer POST payload must be a JSON object")
    return _peer_http_request_json(
        station_url, path, method="POST", payload_dict=payload_dict,
        timeout=timeout, max_bytes=max_bytes, allow_loopback_http=allow_loopback_http,
    )


# === 2. STATION NODE CLIENT: VERIFIERS, VAULT SCANNER, 4-HOP BONDS & BEACONS ===
class StationNodeClient(StationSyncBase):
    """Timechain verifier, 4-hop peer bond auditor, beacon scanner & peer HTTP client."""

    def _allow_loopback_peers(self):
        with self._cfg_lock:
            c = self.cfg
        return bool(getattr(c, "allow_loopback_peers", False)) if c is not None else False

    def fetch_peer_json(self, station_url, path, timeout=PEER_HTTP_TIMEOUT_SEC):
        return peer_http_get_json(
            station_url, path, timeout=timeout,
            allow_loopback_http=self._allow_loopback_peers(),
        )

    def post_peer_json(self, station_url, path, payload_dict, timeout=PEER_HTTP_TIMEOUT_SEC):
        return peer_http_post_json(
            station_url, path, payload_dict, timeout=timeout,
            allow_loopback_http=self._allow_loopback_peers(),
        )

    # --- A. Authoritative nah Lookup & Runestone Burn-Guard ---
    def resolve_confirmed_outpoint_nah(self, txid, vout, block_height=0, parsed_tx=None):
        """Returns (nah_amount, nah_known, non_nah_tainted) for a confirmed output."""
        tx_l = str(txid or "").strip().lower()
        vo_i = int(vout)
        bh = int(block_height or 0)

        # Pre-etching outputs (blocks < 946,855) can never hold NAH•SOVEREIGN•DIAMOND
        if 0 < bh < RUNE_BLOCK:
            nah_amt, nah_known = 0, True
        else:
            rec = self.lookup_nah_outpoint_raw(tx_l, vo_i)
            if rec is not None:
                nah_amt = int(rec["nah_amount"])
                nah_known = True
            else:
                nah_amt, nah_known = 0, False

        parsed = parsed_tx
        if parsed is None and (not nah_known or nah_amt == 0):
            raw_h = self.get_raw_tx_hex(tx_l, height_hint=bh)
            if raw_h:
                try:
                    parsed = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
                except ValueError:
                    parsed = None

        non_nah_tainted = False
        if parsed is not None:
            rs_open = allocate_runestone_nah_outputs(parsed["outputs"], input_nah=None)
            non_nah_tainted = (vo_i in rs_open["non_nah_vouts"])
            if not nah_known:
                if rs_open["status"] == "CENOTAPH":
                    nah_amt, nah_known = 0, True
                elif vo_i not in rs_open["open_vouts"] and int(rs_open["alloc"].get(vo_i, 0)) == 0:
                    nah_amt, nah_known = 0, True

        return nah_amt, nah_known, non_nah_tainted

    def list_verified_wallet_coins(self, address, sat_hints=()):
        """Lists 3-conf nah coins, burn-guarded plain-BTC fee coins & confirming coins for a wallet."""
        clean_a = normalize_p2tr_address(address, "Wallet address")
        eff_tip = self.require_synced_tip()
        pk32 = decode_p2tr_address(clean_a)
        exp_spk_hex = p2tr_spk(pk32).hex()

        raw_list = self.list_address_utxos_raw(clean_a, sat_hints=sat_hints, allow_chainstate_scan=True)
        if raw_list is None:
            raise ValueError("Bitcoin node or explorer is temporarily unreachable — try again in a few seconds")

        nah_coins = []
        btc_fee_coins = []
        confirming_coins = []
        parsed_cache = {}

        for u in raw_list:
            tx_l = str(u["txid"]).lower()
            vo_i = int(u["vout"])
            sats = int(u["sats_value"])
            spk_h = str(u.get("spk_hex") or exp_spk_hex).lower()
            if spk_h and spk_h != exp_spk_hex:
                continue

            bh = int(u.get("block_height") or 0)
            confs = confirmed_depth(bh, eff_tip) if (u.get("confirmed") and bh > 0) else int(u.get("confirmations") or 0)
            n_amt = int(u.get("nah_amount") or 0)
            n_known = bool(u.get("nah_known"))

            if confs < MIN_L1_CONFIRMATIONS:
                confirming_coins.append({
                    "outpoint": f"{tx_l}:{vo_i}",
                    "txid": tx_l,
                    "vout": vo_i,
                    "sats_value": sats,
                    "nah_amount": n_amt,
                    "confirmations": confs,
                })
                continue

            non_nah_tainted = False
            if not n_known or n_amt == 0:
                if tx_l not in parsed_cache:
                    raw_h = self.get_raw_tx_hex(tx_l, height_hint=bh)
                    try:
                        parsed_cache[tx_l] = parse_raw_segwit_tx(raw_h, consensus_permissive=True) if raw_h else None
                    except ValueError:
                        parsed_cache[tx_l] = None
                r_amt, r_known, non_nah_tainted = self.resolve_confirmed_outpoint_nah(
                    tx_l, vo_i, block_height=bh, parsed_tx=parsed_cache[tx_l]
                )
                if r_known:
                    n_amt, n_known = r_amt, True

            entry = {
                "outpoint": f"{tx_l}:{vo_i}",
                "txid": tx_l,
                "vout": vo_i,
                "sats_value": sats,
                "nah_amount": n_amt,
                "block_height": bh,
                "confirmations": confs,
            }
            if n_amt > 0 and sats >= INTERNAL_CARRIER_SATS:
                nah_coins.append(entry)
            elif n_known and n_amt == 0 and not non_nah_tainted and sats >= MIN_USER_SAT_UTXO:
                btc_fee_coins.append(entry)

        nah_coins.sort(key=lambda c: (-int(c["nah_amount"]), -int(c["sats_value"]), c["outpoint"]))
        btc_fee_coins.sort(key=lambda c: (-int(c["sats_value"]), c["outpoint"]))
        confirming_coins.sort(key=lambda c: (-int(c["confirmations"]), -int(c["nah_amount"]), c["outpoint"]))
        return {
            "address": clean_a,
            "synced_tip": eff_tip,
            "nah_coins": nah_coins,
            "btc_fee_coins": btc_fee_coins,
            "confirming_coins": confirming_coins,
        }

    def _verify_user_outpoint_single(self, exp_spk_hex, tx_low, vo_i, eff_tip):
        op = f"{tx_low}:{vo_i}"
        live = self.get_live_outpoint(tx_low, vo_i, include_mempool=True)
        if live is None:
            raise ValueError("Bitcoin node or explorer is temporarily unreachable — try again in a few seconds")
        if not live.get("unspent"):
            raise ValueError(f"Selected wallet coin {op} is already spent or missing on Bitcoin")
        if str(live.get("spk_hex") or "").lower() != exp_spk_hex:
            raise ValueError(f"Selected wallet coin {op} does not belong to your wallet address")

        bh = int(live.get("block_height") or 0)
        confs = confirmed_depth(bh, eff_tip) if (live.get("confirmed") and bh > 0) else int(live.get("confirmations") or 0)
        if not live.get("confirmed") or confs < MIN_L1_CONFIRMATIONS:
            raise ValueError(
                f"Selected wallet coin {op} needs {MIN_L1_CONFIRMATIONS} Bitcoin confirmations "
                f"(currently {confs}/{MIN_L1_CONFIRMATIONS})"
            )

        n_amt, n_known, non_nah_tainted = self.resolve_confirmed_outpoint_nah(
            tx_low, vo_i, block_height=bh
        )
        if not n_known:
            raise ValueError(
                f"Station is still verifying nah token state for coin {op} — retry in a few seconds"
            )
        return {
            "outpoint": op,
            "txid": tx_low,
            "vout": vo_i,
            "sats_value": int(live["sats_value"]),
            "nah_amount": int(n_amt),
            "non_nah_tainted": bool(non_nah_tainted),
            "block_height": bh,
            "confirmations": confs,
        }

    def verify_user_funding_inputs(self, user_address, raw_outpoints, allow_plain_btc=True):
        """Verifies 1..12 3-conf user coins for shared 2-of-2 opens (blocking non-nah Rune burns)."""
        clean_u = normalize_p2tr_address(user_address, "Wallet address")
        eff_tip = self.require_synced_tip()
        exp_spk_hex = p2tr_spk(decode_p2tr_address(clean_u)).hex()
        pairs = parse_user_outpoint_list(
            raw_outpoints, max_inputs=MAX_FUNDING_INPUTS, item_label="funding coin"
        )

        out = []
        for tx_low, vo_i in pairs:
            coin = self._verify_user_outpoint_single(exp_spk_hex, tx_low, vo_i, eff_tip)
            if coin["nah_amount"] == 0:
                if not allow_plain_btc:
                    raise ValueError(f"Funding coin {coin['outpoint']} carries 0 nah")
                if coin["non_nah_tainted"]:
                    raise ValueError(
                        f"Wallet coin {coin['outpoint']} carries another Rune output and cannot be used as BTC gas"
                    )
            elif coin["non_nah_tainted"]:
                raise ValueError(
                    f"Wallet coin {coin['outpoint']} mixes nah with another Rune and cannot be safely spent here"
                )
            coin.pop("non_nah_tainted", None)
            out.append(coin)
        return out

    def verify_user_pure_btc_inputs(self, user_address, raw_outpoints, min_sats=MIN_USER_SAT_UTXO):
        """Verifies 1..4 3-conf 0-nah burn-guarded plain-BTC fee coins for Pocket withdrawals."""
        clean_u = normalize_p2tr_address(user_address, "Wallet address")
        eff_tip = self.require_synced_tip()
        exp_spk_hex = p2tr_spk(decode_p2tr_address(clean_u)).hex()
        pairs = parse_user_outpoint_list(
            raw_outpoints, max_inputs=MAX_USER_SAT_INPUTS_PER_WITHDRAW,
            item_label="BTC fee coin",
        )

        floor_s = max(INTERNAL_CARRIER_SATS, int(min_sats))
        out = []
        for tx_low, vo_i in pairs:
            coin = self._verify_user_outpoint_single(exp_spk_hex, tx_low, vo_i, eff_tip)
            if coin["nah_amount"] > 0:
                raise ValueError(
                    f"BTC fee coin {coin['outpoint']} carries {coin['nah_amount']:,} nah — "
                    f"select a plain-BTC fee coin so your nah is never burned"
                )
            if coin["non_nah_tainted"]:
                raise ValueError(
                    f"BTC fee coin {coin['outpoint']} is targeted by another Rune instruction — "
                    f"select a plain-BTC fee coin"
                )
            if int(coin["sats_value"]) < floor_s:
                raise ValueError(
                    f"BTC fee coin {coin['outpoint']} ({coin['sats_value']} sats) must be at least {floor_s} sats"
                )
            coin.pop("non_nah_tainted", None)
            out.append(coin)
        return out

    def resolve_tx_input_prevouts(self, parsed_tx):
        """Resolves [(sats_value, spk_bytes), ...] for all inputs of a 0-conf or confirmed deposit tx."""
        ins = parsed_tx.get("inputs") if isinstance(parsed_tx, dict) else None
        if not ins:
            raise ValueError("Deposit transaction has no inputs")

        prevouts = []
        raw_parent_cache = {}
        for in_tx, in_vo, _ in ins:
            tx_l = str(in_tx).strip().lower()
            vo_i = int(in_vo)

            # Fast O(1) chainstate hit on pruned Bitcoin Core when deposit tx is 0-conf in mempool
            utx = self.get_live_outpoint(tx_l, vo_i, include_mempool=False)
            if isinstance(utx, dict) and utx.get("unspent"):
                prevouts.append((int(utx["sats_value"]), bytes.fromhex(utx["spk_hex"])))
                continue

            # Fallback for already-confirmed deposits whose parent inputs are spent in chainstate
            if tx_l not in raw_parent_cache:
                nrec = self.lookup_nah_outpoint_raw(tx_l, vo_i)
                bh_hint = int(nrec["block_height"]) if nrec is not None else 0
                raw_h = self.get_raw_tx_hex(tx_l, height_hint=bh_hint)
                raw_parent_cache[tx_l] = (
                    parse_raw_segwit_tx(raw_h, consensus_permissive=True) if raw_h else None
                )
            p_parent = raw_parent_cache[tx_l]
            if p_parent is not None and 0 <= vo_i < len(p_parent["outputs"]):
                s_val, spk_b = p_parent["outputs"][vo_i]
                prevouts.append((int(s_val), bytes(spk_b)))
                continue

            # Final Explorer JSON fallback if raw hex endpoint was unavailable
            found_exp = False
            for hc in self._btc_http_clients():
                try:
                    tx_obj = hc.get_json(f"/tx/{tx_l}")
                except SyncBackendError:
                    continue
                if not isinstance(tx_obj, dict):
                    continue
                vouts = tx_obj.get("vout") if isinstance(tx_obj.get("vout"), list) else tx_obj.get("outputs")
                vo_obj = match_vout_entry(vouts, vo_i)
                if isinstance(vo_obj, dict):
                    sats = safe_nonneg_int(vo_obj.get("value"))
                    spk_h = str(vo_obj.get("scriptpubkey") or "").strip().lower()
                    if sats is not None and spk_h:
                        prevouts.append((int(sats), bytes.fromhex(spk_h)))
                        found_exp = True
                        break
            if not found_exp:
                raise ValueError(
                    f"Could not verify deposit input coin {tx_l}:{vo_i} on Bitcoin — "
                    f"register your deposit before or immediately after broadcasting"
                )
        return prevouts

    def inspect_funding_outpoint(self, txid, vout, expected_spk, expected_sats, expected_nah):
        """Inspects a 2-of-2 funding or Pocket deposit outpoint for 3-conf activation or refund."""
        tx_l = str(txid or "").strip().lower()
        vo_i = int(vout)
        exp_spk_hex = bytes(expected_spk).hex()
        exp_sats = int(expected_sats)
        exp_nah = int(expected_nah)

        st_sync = self.get_sync_state()
        if not st_sync["synced"] or int(st_sync["effective_tip"]) < RUNE_BLOCK:
            return {"state": "UNAVAILABLE"}
        eff_tip = int(st_sync["effective_tip"])

        live = self.get_live_outpoint(tx_l, vo_i, include_mempool=True)
        if live is None:
            return {"state": "UNAVAILABLE"}

        if not live.get("unspent"):
            sp = self.get_outpoint_spend(tx_l, vo_i)
            if sp is None:
                return {"state": "UNAVAILABLE"}
            if sp.get("spent") or sp.get("parent_seen"):
                sp_bh = int(sp.get("block_height") or 0)
                sp_confs = confirmed_depth(sp_bh, eff_tip) if (sp.get("confirmed") and sp_bh > 0) else 0
                return {
                    "state": "SPENT",
                    "spending_txid": str(sp.get("spending_txid") or ""),
                    "spend_confirmed": bool(sp.get("confirmed")),
                    "spend_confirmations": sp_confs,
                }
            return {"state": "MISSING"}

        bh = int(live.get("block_height") or 0)
        confs = confirmed_depth(bh, eff_tip) if (live.get("confirmed") and bh > 0) else int(live.get("confirmations") or 0)
        sats_v = int(live["sats_value"])
        spk_ok = (str(live.get("spk_hex") or "").lower() == exp_spk_hex)

        if not live.get("confirmed") or confs < MIN_L1_CONFIRMATIONS:
            return {
                "state": "CONFIRMING",
                "sats_value": sats_v,
                "spk_matches": spk_ok,
                "confirmations": confs,
                "block_height": bh,
            }

        n_amt, n_known, _ = self.resolve_confirmed_outpoint_nah(tx_l, vo_i, block_height=bh)
        if not n_known:
            return {"state": "UNAVAILABLE"}

        matches = bool(spk_ok and sats_v == exp_sats and int(n_amt) == exp_nah)
        return {
            "state": ("CONFIRMED_MATCH" if matches else "CONFIRMED_MISMATCH"),
            "sats_value": sats_v,
            "nah_amount": int(n_amt),
            "spk_matches": spk_ok,
            "confirmations": confs,
            "block_height": bh,
        }

    # --- B. Vault L1 Reconciliation & Blacklist Pruner ---
    def scan_vault_l1_state(
        self, vault_address, known_vault_rows=(), known_sat_rows=(),
        blacklist_rows=(), inflight_spent_ops=(), now_ts=0,
    ):
        """Reconciles 3-conf Vault nah & BTC coins on L1 for db.prune_and_reconcile_l1()."""
        clean_v = normalize_p2tr_address(vault_address, "Vault address")
        st_sync = self.get_sync_state()
        if not st_sync["synced"] or int(st_sync["effective_tip"]) < RUNE_BLOCK:
            return None
        eff_tip = int(st_sync["effective_tip"])
        v_spk_hex = p2tr_spk(decode_p2tr_address(clean_v)).hex()
        ts = int(now_ts or time.time())
        inflight_set = {str(op).strip().lower() for op in (inflight_spent_ops or ())}

        sat_hints = [str(r["outpoint"]).lower() for r in (known_sat_rows or ()) if r.get("outpoint")]
        raw_utxos = self.list_address_utxos_raw(clean_v, sat_hints=sat_hints, allow_chainstate_scan=True)
        if raw_utxos is None:
            return None

        live_by_op = {}
        confirmed_nah = []
        confirmed_sats = []
        revived_vault_ops = []

        for u in raw_utxos:
            tx_l = str(u["txid"]).lower()
            vo_i = int(u["vout"])
            op = f"{tx_l}:{vo_i}"
            spk_h = str(u.get("spk_hex") or v_spk_hex).lower()
            if spk_h and spk_h != v_spk_hex:
                continue
            live_by_op[op] = u

            bh = int(u.get("block_height") or 0)
            confs = confirmed_depth(bh, eff_tip) if (u.get("confirmed") and bh > 0) else int(u.get("confirmations") or 0)
            if not u.get("confirmed") or confs < MIN_L1_CONFIRMATIONS:
                continue

            sats = int(u["sats_value"])
            if sats < INTERNAL_CARRIER_SATS:
                continue

            n_amt = int(u.get("nah_amount") or 0)
            n_known = bool(u.get("nah_known"))
            non_nah_tainted = False
            if not n_known or n_amt == 0:
                r_amt, r_known, non_nah_tainted = self.resolve_confirmed_outpoint_nah(
                    tx_l, vo_i, block_height=bh
                )
                if r_known:
                    n_amt, n_known = r_amt, True

            if n_amt > 0:
                confirmed_nah.append((op, tx_l, vo_i, n_amt, sats))
                if op not in inflight_set:
                    revived_vault_ops.append(op)
            elif n_known and n_amt == 0 and not non_nah_tainted:
                confirmed_sats.append((op, tx_l, vo_i, sats))
                if op not in inflight_set:
                    revived_vault_ops.append(op)

        def _check_known_spent(rows):
            spent_ops = []
            for r in (rows or ()):
                op = str(r["outpoint"]).lower()
                if op in live_by_op or op in inflight_set:
                    continue
                tx_l, vo_i = str(r["txid"]).lower(), int(r["vout"])
                live = self.get_live_outpoint(tx_l, vo_i, include_mempool=True)
                if live is None or live.get("unspent"):
                    continue
                sp = self.get_outpoint_spend(tx_l, vo_i)
                if sp is None:
                    continue
                if sp.get("spent") and sp.get("confirmed"):
                    sp_bh = int(sp.get("block_height") or 0)
                    if sp_bh == 0 or confirmed_depth(sp_bh, eff_tip) >= MIN_L1_CONFIRMATIONS:
                        spent_ops.append(op)
                elif int(r.get("confirmed_l1", 0)) == 1:
                    # Confirmed chainstate double-check when spend height is older than recent block window
                    conf_utx = self.get_live_outpoint(tx_l, vo_i, include_mempool=False)
                    if isinstance(conf_utx, dict) and not conf_utx.get("unspent") and sp.get("confirmed"):
                        spent_ops.append(op)
            return spent_ops

        spent_nah_ops = _check_known_spent(known_vault_rows)
        spent_sat_ops = _check_known_spent(known_sat_rows)

        confirmed_spent_bl = []
        checked_unspent_bl = []
        missing_abandoned_bl = []
        checked_cnt = 0
        for bl in (blacklist_rows or ()):
            if checked_cnt >= BLACKLIST_CHECK_BATCH_LIMIT:
                break
            last_chk = int(bl["last_checked_at"] or 0)
            if last_chk > 0 and (ts - last_chk) < BLACKLIST_RECHECK_INTERVAL_SECONDS:
                continue
            tx_l, vo_i = extract_utxo_txid_vout(bl["outpoint"])
            if not tx_l or vo_i < 0:
                missing_abandoned_bl.append(str(bl["outpoint"]).lower())
                continue
            checked_cnt += 1
            op = f"{tx_l}:{vo_i}"
            live = self.get_live_outpoint(tx_l, vo_i, include_mempool=True)
            if live is None:
                continue
            if live.get("unspent"):
                checked_unspent_bl.append(op)
                continue
            sp = self.get_outpoint_spend(tx_l, vo_i)
            if sp is None:
                continue
            if sp.get("spent") and sp.get("confirmed"):
                sp_bh = int(sp.get("block_height") or 0)
                if sp_bh == 0 or confirmed_depth(sp_bh, eff_tip) >= MIN_L1_CONFIRMATIONS:
                    confirmed_spent_bl.append(op)
            elif not sp.get("parent_seen") and (ts - int(bl["created_at"] or 0)) >= ABANDONED_BLACKLIST_PRUNE_SECONDS:
                missing_abandoned_bl.append(op)

        return {
            "confirmed_nah": confirmed_nah,
            "confirmed_sats": confirmed_sats,
            "spent_nah_ops": spent_nah_ops,
            "spent_sat_ops": spent_sat_ops,
            "revived_vault_ops": revived_vault_ops,
            "confirmed_spent_blacklists": confirmed_spent_bl,
            "checked_unspent_blacklists": checked_unspent_bl,
            "missing_abandoned_blacklists": missing_abandoned_bl,
        }

    # --- C. 4-Hop DAG-Memoized Peer Vault Bond Verifier ---
    def verify_peer_vault_bond(self, vault_address, bond_utxo_hints=()):
        """Audits a peer Station's 3-conf Vault bond across <=4 trusted internal mempool/1-2 conf hops."""
        clean_v = normalize_p2tr_address(vault_address, "Peer Vault address")
        st_sync = self.get_sync_state()
        if not st_sync["synced"] or int(st_sync["effective_tip"]) < RUNE_BLOCK:
            raise ValueError("Station is catching up with Bitcoin — cannot verify peer bond yet")
        eff_tip = int(st_sync["effective_tip"])
        v_spk_bytes = p2tr_spk(decode_p2tr_address(clean_v))
        v_spk_hex = v_spk_bytes.hex()

        hints = normalize_bond_utxo_hints(bond_utxo_hints, max_hints=MAX_BOND_UTXO_HINTS)
        raw_utxos = self.list_address_utxos_raw(
            clean_v, sat_hints=hints, allow_chainstate_scan=False
        ) or []

        candidates = {}
        for u in raw_utxos:
            op = f"{str(u['txid']).lower()}:{int(u['vout'])}"
            candidates[op] = dict(u)

        for op in hints:
            if op in candidates:
                continue
            tl, vi = extract_utxo_txid_vout(op)
            live = self.get_live_outpoint(tl, vi, include_mempool=True)
            if isinstance(live, dict) and live.get("unspent"):
                candidates[op] = {
                    "outpoint": op,
                    "txid": tl,
                    "vout": vi,
                    "sats_value": int(live["sats_value"]),
                    "spk_hex": str(live.get("spk_hex") or "").lower(),
                    "confirmed": bool(live.get("confirmed")),
                    "block_height": int(live.get("block_height") or 0),
                    "confirmations": int(live.get("confirmations") or 0),
                }

        tx_memo = {}
        parsed_tx_cache = {}
        fetch_budget = [MAX_PEER_BOND_TX_FETCHES]

        def _get_parsed_tx(tx_low, bh_hint=0):
            if tx_low in parsed_tx_cache:
                return parsed_tx_cache[tx_low]
            if fetch_budget[0] <= 0:
                parsed_tx_cache[tx_low] = None
                return None
            fetch_budget[0] -= 1
            raw_h = self.get_raw_tx_hex(tx_low, height_hint=bh_hint)
            if not raw_h:
                parsed_tx_cache[tx_low] = None
                return None
            try:
                parsed_tx_cache[tx_low] = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            except ValueError:
                parsed_tx_cache[tx_low] = None
            return parsed_tx_cache[tx_low]

        def _trace_tx_3conf_backing(tx_low, depth_left):
            """Returns {'alloc': {vout: 3conf_nah}, 'vault_roots': {op: 3conf_sats}} for tx_low."""
            if tx_low in tx_memo:
                return tx_memo[tx_low]
            empty = {"alloc": {}, "vault_roots": {}}
            if depth_left <= 0:
                return empty

            parsed = _get_parsed_tx(tx_low)
            if parsed is None:
                tx_memo[tx_low] = empty
                return empty

            known_in_nah = 0
            exact_inputs = True
            vault_roots = {}

            for in_tx, in_vo, _ in parsed["inputs"]:
                p_tx = str(in_tx).lower()
                p_vo = int(in_vo)
                p_op = f"{p_tx}:{p_vo}"

                p_st = self.get_tx_status(p_tx)
                p_bh = int(p_st["block_height"]) if (p_st and p_st.get("confirmed")) else 0
                nrec = self.lookup_nah_outpoint_raw(p_tx, p_vo)
                if p_bh == 0 and nrec is not None and int(nrec["block_height"]) >= RUNE_BLOCK:
                    p_bh = int(nrec["block_height"])
                p_confs = confirmed_depth(p_bh, eff_tip) if p_bh > 0 else 0

                if p_confs >= MIN_L1_CONFIRMATIONS:
                    if nrec is not None:
                        known_in_nah += int(nrec["nah_amount"])
                    elif p_bh >= RUNE_BLOCK:
                        exact_inputs = False

                    # Check if this 3-conf input belonged to the peer's Vault address
                    utx_c = self.get_live_outpoint(p_tx, p_vo, include_mempool=False)
                    if isinstance(utx_c, dict) and utx_c.get("unspent"):
                        if str(utx_c.get("spk_hex") or "").lower() == v_spk_hex:
                            vault_roots[p_op] = int(utx_c["sats_value"])
                    else:
                        p_parsed = _get_parsed_tx(p_tx, bh_hint=p_bh)
                        if p_parsed is not None and 0 <= p_vo < len(p_parsed["outputs"]):
                            p_sats, p_spk = p_parsed["outputs"][p_vo]
                            if bytes(p_spk) == v_spk_bytes:
                                vault_roots[p_op] = int(p_sats)
                elif depth_left > 1:
                    anc = _trace_tx_3conf_backing(p_tx, depth_left - 1)
                    known_in_nah += int(anc["alloc"].get(p_vo, 0))
                    if not anc["alloc"] and nrec is None:
                        exact_inputs = False
                    p_parsed = parsed_tx_cache.get(p_tx)
                    if (
                        p_parsed is not None
                        and 0 <= p_vo < len(p_parsed["outputs"])
                        and bytes(p_parsed["outputs"][p_vo][1]) == v_spk_bytes
                    ):
                        vault_roots.update(anc["vault_roots"])
                else:
                    exact_inputs = False

            rs = allocate_capped_runestone_outputs(
                parsed["outputs"], known_in_nah,
                exact_input_nah=exact_inputs, taint_open_when_zero=False,
            )
            res = {"alloc": rs["alloc"], "vault_roots": vault_roots}
            tx_memo[tx_low] = res
            return res

        direct_3conf_nahs = 0
        direct_3conf_sats = 0
        unconf_3conf_nahs = 0
        unconf_leaf_sats = 0
        distinct_spent_root_sats = {}
        verified_cnt = 0

        for op, u in candidates.items():
            tx_l = str(u["txid"]).lower()
            vo_i = int(u["vout"])
            live = self.get_live_outpoint(tx_l, vo_i, include_mempool=True)
            if not isinstance(live, dict) or not live.get("unspent"):
                continue
            if str(live.get("spk_hex") or "").lower() != v_spk_hex:
                continue
            sats = int(live["sats_value"])
            if sats < INTERNAL_CARRIER_SATS:
                continue

            bh = int(live.get("block_height") or u.get("block_height") or 0)
            confs = (
                confirmed_depth(bh, eff_tip)
                if (live.get("confirmed") and bh > 0)
                else int(live.get("confirmations") or 0)
            )

            if confs >= MIN_L1_CONFIRMATIONS:
                n_amt, n_known, _ = self.resolve_confirmed_outpoint_nah(tx_l, vo_i, block_height=bh)
                direct_3conf_sats += sats
                if n_known and n_amt > 0:
                    direct_3conf_nahs += int(n_amt)
                verified_cnt += 1
            else:
                traced = _trace_tx_3conf_backing(tx_l, MAX_VAULT_MEMPOOL_DEPTH)
                traced_nah = int(traced["alloc"].get(vo_i, 0))
                has_vault_root = bool(traced["vault_roots"])
                if traced_nah > 0 or has_vault_root:
                    unconf_3conf_nahs += traced_nah
                    if has_vault_root:
                        unconf_leaf_sats += sats
                        distinct_spent_root_sats.update(traced["vault_roots"])
                    verified_cnt += 1

        capped_unconf_sats = min(unconf_leaf_sats, sum(distinct_spent_root_sats.values()))
        return {
            "vault_address": clean_v,
            "confirmed_bond_nahs": min(MAX_CIRCULATING_NAHS, direct_3conf_nahs + unconf_3conf_nahs),
            "confirmed_bond_sats": direct_3conf_sats + capped_unconf_sats,
            "verified_utxo_count": verified_cnt,
        }

    # --- D. L1 NAH1 Directory Beacon Scanner ---
    def scan_l1_directory_beacons(self, max_txs=64):
        """Scans BEACON_ADDRESS transactions for NAH1<station_url> directory announcements."""
        allow_loop = self._allow_loopback_peers()
        raw_txs = self.fetch_address_txs_raw(BEACON_ADDRESS)
        if not raw_txs:
            return {"urls": [], "complete": bool(self.is_indexer_synced())}

        urls = []
        seen = set()
        cap = max(1, int(max_txs))

        for item in raw_txs[:cap]:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("raw_hex"), str) and item["raw_hex"]:
                try:
                    parsed = parse_raw_segwit_tx(item["raw_hex"], consensus_permissive=True)
                except ValueError:
                    continue
                has_beacon_out = any(bytes(spk) == BEACON_SPK for _, spk in parsed["outputs"])
                if not has_beacon_out:
                    continue
                for _, spk_b in parsed["outputs"]:
                    u = extract_l1_beacon_station_url(spk_b, allow_loopback_http=allow_loop)
                    if u and u not in seen:
                        seen.add(u)
                        urls.append(u)
                continue

            vouts = item.get("vout") if isinstance(item.get("vout"), list) else item.get("outputs")
            if not isinstance(vouts, list):
                continue
            spk_list = []
            for vo in vouts:
                if not isinstance(vo, dict):
                    continue
                sh = str(
                    vo.get("scriptpubkey")
                    or (vo.get("scriptPubKey", {}).get("hex") if isinstance(vo.get("scriptPubKey"), dict) else "")
                    or ""
                ).strip()
                if sh and len(sh) <= 200 and (len(sh) % 2) == 0:
                    try:
                        spk_list.append(bytes.fromhex(sh))
                    except ValueError:
                        continue
            if not any(s == BEACON_SPK for s in spk_list):
                continue
            for spk_b in spk_list:
                u = extract_l1_beacon_station_url(spk_b, allow_loopback_http=allow_loop)
                if u and u not in seen:
                    seen.add(u)
                    urls.append(u)

        return {"urls": urls, "complete": True}


__all__ = [
    "MAX_FUNDING_INPUTS", "MAX_PEER_BOND_TX_FETCHES", "MAX_PEER_HTTP_BYTES",
    "PEER_HTTP_TIMEOUT_SEC", "PeerHttpError", "StationNodeClient",
    "peer_http_get_json", "peer_http_post_json",
]


if __name__ == "__main__":
    print(f"nah_back_network.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
