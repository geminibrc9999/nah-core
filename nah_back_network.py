#!/usr/bin/env python3
"""
nah_back_network.py (v8.0 — Peer Transport, 4-Hop Bonds, Mesh Gossip & Quotes)
Peer transport, 4-hop Vault bond verification, decentralized mesh discovery,
connector routing, and zero-probe quote layer for the nah Micro-Bank Station:
  1. DNS-pinned, redirect-free, SSRF-safe HTTP/HTTPS peer client, 4-hop DAG-
     memoized peer Vault bond verifier, and L1 NAH1 directory beacon scanner
     (StationNodeClient, inheriting StationSyncBase).
  2. Capital-weighted peer directory (/peers), dual-key Schnorr announcements
     (/peers/announce), 1-pass insolvency/bond-drain delisting, starvation-proof
     paginated mesh crawler, and HTTPS beacon self-verification.
  3. Anti-Sybil cross-Station connector registry (/bridges, /bridges/quote) and
     destination lock-receipt acceptance (/bridges/accept).
  4. Deadlock-free outbound HTLC target & CLTV planner plus zero-probe /quote
     engine for nah: QR URIs, off-chain rails, and Bitcoin L1 ceremonies.
Requires Files 1..7 (keys, rules, vault, pockets, storage, sync, accounts).
"""

import collections
import http.client
import json
import math
import socket
import ssl
import time
import urllib.parse

from nah_back_keys import (
    BEACON_ADDRESS, BEACON_SPK, BRIDGE_DEST_MIN_FORWARD_BLOCKS,
    BRIDGE_MIN_CLTV_GAP, BRIDGE_OUTBOUND_HTLC_CLTV_DELTA,
    DEFAULT_PEER_GOSSIP_INTERVAL_SEC, INBOUND_HTLC_CLTV_DELTA,
    INTERNAL_CARRIER_SATS, LOCK_ACK_MIN_CLTV_LEAD_BLOCKS, MAX_BOND_UTXO_HINTS,
    MAX_CIRCULATING_NAHS, MAX_OUTBOUND_CLTV_DELTA,
    MAX_VAULT_INPUTS_PER_WITHDRAW, MAX_VAULT_MEMPOOL_DEPTH,
    MIN_L1_CONFIRMATIONS, OUTBOUND_HTLC_CLTV_DELTA, PROTOCOL_TAG_V,
    RUNE_BLOCK, STATION_VERSION, confirmed_depth, decode_p2tr_address,
    encode_bech32m_p2tr, is_hex64, normalize_p2tr_address, p2tr_spk,
    parse_strict_hex, parse_strict_int,
)
from nah_back_rules import (
    PEER_MAX_CONSEC_FAILS, allocate_capped_runestone_outputs, cfg_val,
    check_rate_limit, compute_fee_summary, compute_operator_fee_nah,
    compute_outbound_channel_htlc_min_delta, compute_pocket_send_fee_nah,
    compute_sponsored_exit_quote, decode_nah_payment_uri,
    effective_channel_close_fee_sats, effective_channel_fee_ppm,
    effective_min_channel_htlc_nah, effective_pocket_exit_fee_sats,
    enforce_channel_nah_cap, evaluate_bridge_quote_window,
    extract_l1_beacon_station_url, extract_utxo_txid_vout,
    is_restricted_ip_address, lru_put_bounded, normalize_bond_utxo_hints,
    normalize_optional_peer_url, normalize_peer_station_url,
    normalize_rate_limit_ip, parse_opt_bool_flag,
    parse_peers_filter_amount_nah, parse_peers_page_params, parse_strict_json,
    resolve_pocket_send_fees, resolve_utxo_confs, safe_nonneg_int,
    sanitize_log_str, sign_peer_announcement, validate_lock_ack_cltv_lead,
    validate_outbound_htlc_cltv, validate_peer_info_payload,
    verify_bridge_quote, verify_htlc_lock_ack, verify_htlc_target_auth,
    verify_peer_announcement, verify_recipient_htlc_invoice_payload,
)
from nah_back_vault import (
    estimate_exact_sponsored_withdraw_fee_sats,
    estimate_l1_ceremony_fee_quote, select_sponsored_sat_inputs,
    will_ceremony_peel_sats,
)
from nah_back_pockets import route_upstream_cltv_gap, sql_int_ro
from nah_back_sync import (
    MAX_FUNDING_INPUTS, StationSyncBase, extract_tx_vout_list,
    extract_vout_spk_hex, is_3conf_spend, parse_tx_hex_or_none,
)
from nah_back_accounts import MAX_DUAL_OPEN_VAULT_INPUTS

# ==============================================================================
# IMMUTABLE PEER TRANSPORT, BOND VERIFICATION & GOSSIP CONSTANTS
# ==============================================================================
PEER_HTTP_TIMEOUT_SEC = 6.0
MAX_PEER_HTTP_BYTES = 262_144
MAX_PEER_BOND_TX_FETCHES = 24
PEER_ANNOUNCE_RATE_LIMIT_PER_MIN = 12
MAX_GOSSIP_PROBES_PER_CYCLE = 8

_MAX_ADAPTIVE_SOVEREIGN_PROBES = 24
_PEER_REFRESH_TARGET_WINDOW_SEC = 2 * 86_400
_GOSSIP_DISCOVERY_RESERVE_SLOTS = 4
_CRAWL_PAGE_LIMIT = 100
_FAILED_DISCOVERY_COOLDOWN_SEC = 1_800
_MAX_COOLDOWN_RETRIES_PER_CYCLE = 2
_MAX_FAILED_DISCOVERY_CACHE = 4_096
_MAX_CRAWL_OFFSET_PEERS = 256
_SOVEREIGN_SYNC_MODES = ("SOVEREIGN_NODE", "HYBRID_NODE")
_HEALTHY_PEER_WHERE_SQL = "por_solvent = 1 AND fail_count < ?"


class PeerHttpError(RuntimeError):
    """Raised when a peer Station HTTP request fails validation, TLS, or SSRF checks."""


def _public_url(cfg):
    return cfg_val(cfg, "public_url", "").strip()


def peer_gossip_interval_sec(cfg):
    return max(
        15.0,
        cfg_val(cfg, "peer_gossip_interval_sec", float(DEFAULT_PEER_GOSSIP_INTERVAL_SEC)),
    )


def init_peer_gossip_state(target):
    """Initializes rotating peer-gossip & crawler cursors on StationWorker."""
    target._beacon_cursor = 0
    target._crawl_peer_cursor = 0
    target._announce_cursor = 0
    target._sticky_announce_cursor = 0
    target._crawl_offsets = collections.OrderedDict()
    target._failed_discovery_until = collections.OrderedDict()


def clear_peer_gossip_state(target):
    target._crawl_offsets.clear()
    target._failed_discovery_until.clear()


def _rotate_gossip_list(gstate, items, cursor_attr, step):
    if not items:
        return []
    n = len(items)
    off = int(getattr(gstate, cursor_attr, 0)) % n
    setattr(gstate, cursor_attr, (off + int(step)) % n)
    return items[off:] + items[:off]


def _is_peer_tracked_ro(rcur, station_url):
    return rcur.execute(
        "SELECT 1 FROM peer_stations WHERE station_url = ? LIMIT 1",
        (station_url,),
    ).fetchone() is not None


def _peer_urls_ro(rcur, sql, params, pub_u=""):
    return [u for (u,) in rcur.execute(sql, params).fetchall() if u and u != pub_u]


def _append_unique_urls(dest, candidates, *, exclude_url="", max_total=None, predicate=None):
    for u in (candidates or ()):
        if max_total is not None and len(dest) >= int(max_total):
            break
        if u and u != exclude_url and u not in dest and (predicate is None or predicate(u)):
            dest.append(u)
    return dest


def _extract_beacon_tx_spks(item):
    if isinstance(item.get("raw_hex"), str) and item["raw_hex"]:
        parsed = parse_tx_hex_or_none(item["raw_hex"])
        return [bytes(spk) for _, spk in parsed["outputs"]] if parsed is not None else ()

    vouts = extract_tx_vout_list(item)
    if not vouts:
        return ()
    spk_list = []
    for vo in vouts:
        sh = extract_vout_spk_hex(vo)
        if sh and len(sh) <= 200 and (len(sh) % 2) == 0:
            try:
                spk_list.append(bytes.fromhex(sh))
            except ValueError:
                continue
    return spk_list


# === 1. DNS-PINNED, REDIRECT-FREE, SSRF-SAFE PEER STATION HTTP CLIENT ===
class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects directly to a pre-validated IP while preserving Host & TLS SNI verification."""

    def __init__(self, host, port, pinned_sockaddr, sock_family, timeout, ssl_context=None):
        if ssl_context is not None:
            self.default_port = http.client.HTTPS_PORT
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_sockaddr = pinned_sockaddr
        self._sock_family = sock_family
        self._ssl_context = ssl_context

    def connect(self):
        sock = socket.socket(self._sock_family, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._pinned_sockaddr)
            self.sock = (
                self._ssl_context.wrap_socket(sock, server_hostname=self.host)
                if self._ssl_context is not None else sock
            )
        except BaseException:
            sock.close()
            raise


def _resolve_validated_peer_targets(host, port, allow_loopback):
    try:
        infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PeerHttpError(f"Could not resolve peer Station host ({sanitize_log_str(host, 64)})") from exc
    if not infos:
        raise PeerHttpError(f"Peer Station host returned no IP addresses ({sanitize_log_str(host, 64)})")

    targets, seen = [], set()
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
    eff_to, cap = max(1.0, float(timeout)), max(1_024, int(max_bytes))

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
        conn = _PinnedHTTPConnection(host, port, sockaddr, af, eff_to, ssl_context=ssl_ctx)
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
                raise PeerHttpError(sanitize_log_str(parsed.get("error") or f"HTTP {code}", 120))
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


# === 2. STATION NODE CLIENT: PEER HTTP, 4-HOP BONDS & L1 BEACONS ===
class StationNodeClient(StationSyncBase):
    """Timechain verifier, 4-hop peer bond auditor, beacon scanner & peer HTTP client."""

    def _allow_loopback_peers(self):
        with self._cfg_lock:
            return cfg_val(self.cfg, "allow_loopback_peers", False)

    def fetch_peer_json(self, station_url, path, timeout=PEER_HTTP_TIMEOUT_SEC):
        return _peer_http_request_json(
            station_url, path, method="GET", timeout=timeout,
            allow_loopback_http=self._allow_loopback_peers(),
        )

    def post_peer_json(self, station_url, path, payload_dict, timeout=PEER_HTTP_TIMEOUT_SEC):
        if not isinstance(payload_dict, dict):
            raise ValueError("Peer POST payload must be a JSON object")
        return _peer_http_request_json(
            station_url, path, method="POST", payload_dict=payload_dict,
            timeout=timeout, allow_loopback_http=self._allow_loopback_peers(),
        )

    def verify_peer_vault_bond(self, vault_address, bond_utxo_hints=()):
        """Audits a peer Station's 3-conf Vault bond across <=4 trusted internal mempool/1-2 conf hops."""
        clean_v = normalize_p2tr_address(vault_address, "Peer Vault address")
        eff_tip = self.get_consensus_tip()
        if eff_tip < RUNE_BLOCK:
            raise ValueError("Station is catching up with Bitcoin — cannot verify peer bond yet")
        v_spk_bytes = p2tr_spk(decode_p2tr_address(clean_v))
        v_spk_hex = v_spk_bytes.hex()

        hints = normalize_bond_utxo_hints(bond_utxo_hints, max_hints=MAX_BOND_UTXO_HINTS)
        raw_utxos = self.list_address_utxos_raw(
            clean_v, sat_hints=hints, allow_chainstate_scan=False
        ) or ()

        candidates = {
            f"{str(u['txid']).lower()}:{int(u['vout'])}": dict(u)
            for u in raw_utxos
        }
        for op in hints:
            if op not in candidates:
                tl, vi = extract_utxo_txid_vout(op)
                if tl and vi >= 0:
                    candidates[op] = {"txid": tl, "vout": vi, "block_height": 0}

        tx_memo, parsed_tx_cache = {}, {}
        fetch_budget = [MAX_PEER_BOND_TX_FETCHES]

        def _get_parsed_tx(tx_low, bh_hint=0):
            if tx_low in parsed_tx_cache:
                return parsed_tx_cache[tx_low]
            if fetch_budget[0] <= 0:
                parsed_tx_cache[tx_low] = None
                return None
            fetch_budget[0] -= 1
            parsed_tx_cache[tx_low] = parse_tx_hex_or_none(
                self.get_raw_tx_hex(tx_low, height_hint=bh_hint)
            )
            return parsed_tx_cache[tx_low]

        def _trace_tx_3conf_backing(tx_low, depth_left):
            if tx_low in tx_memo:
                return tx_memo[tx_low]
            empty = {"alloc": {}, "vault_roots": {}}
            if depth_left <= 0:
                return empty

            parsed = _get_parsed_tx(tx_low)
            if parsed is None:
                tx_memo[tx_low] = empty
                return empty

            known_in_nah, exact_inputs, vault_roots = 0, True, {}
            for in_tx, in_vo, _ in parsed["inputs"]:
                p_tx, p_vo = str(in_tx).lower(), int(in_vo)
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

                    p_out = self.resolve_parent_output_sats_and_spk(
                        p_tx, p_vo, height_hint=p_bh, parsed_tx_loader=_get_parsed_tx
                    )
                    if p_out is not None and p_out[1] == v_spk_bytes:
                        vault_roots[p_op] = int(p_out[0])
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

        direct_3conf_nahs, direct_3conf_sats = 0, 0
        unconf_3conf_nahs, unconf_leaf_sats, verified_cnt = 0, 0, 0
        distinct_spent_root_sats = {}

        for u in candidates.values():
            tx_l, vo_i = str(u["txid"]).lower(), int(u["vout"])
            live = self.get_live_outpoint(tx_l, vo_i, include_mempool=True)
            if not isinstance(live, dict) or not live.get("unspent"):
                continue
            if str(live.get("spk_hex") or "").lower() != v_spk_hex:
                continue
            sats = int(live["sats_value"])
            if sats < INTERNAL_CARRIER_SATS:
                continue

            bh, confs = resolve_utxo_confs(live, eff_tip, fallback_bh=u.get("block_height"))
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

    def scan_l1_directory_beacons(self, max_txs=64):
        """Scans BEACON_ADDRESS transactions for NAH1<station_url> directory announcements."""
        allow_loop = self._allow_loopback_peers()
        raw_txs = self.fetch_address_txs_raw(BEACON_ADDRESS)
        if not raw_txs:
            return {"urls": [], "complete": bool(self.is_indexer_synced())}

        urls = []
        for item in raw_txs[: max(1, int(max_txs))]:
            if not isinstance(item, dict):
                continue
            spk_list = _extract_beacon_tx_spks(item)
            if any(s == BEACON_SPK for s in spk_list):
                _append_unique_urls(
                    urls,
                    (extract_l1_beacon_station_url(s, allow_loopback_http=allow_loop) for s in spk_list),
                )
        return {"urls": urls, "complete": True}


# === 3. PEER DIRECTORY, MESH CRAWLER, CONNECTORS, ROUTING & /QUOTE MIXIN ===
def _norm_opt_peer_url(raw_val, cfg, default=""):
    return (
        normalize_optional_peer_url(raw_val, allow_loopback_http=cfg.allow_loopback_peers)
        or str(default or "")
    )


def _resolve_remote_dest_url(params, cfg):
    dest_url = _norm_opt_peer_url(
        params.get("dest_station_url") or params.get("station_url"), cfg
    )
    pub_u = _public_url(cfg)
    return "" if (pub_u and dest_url == pub_u) else dest_url


def _parse_opt_hex16(val, field_name):
    if val is None or (isinstance(val, str) and not val.strip()):
        return ""
    return parse_strict_hex(val, 16, field_name).hex()


def _parse_opt_p2tr(val, field_name):
    if val is None or (isinstance(val, str) and not val.strip()):
        return ""
    return normalize_p2tr_address(val, field_name)


def _is_channel_ready_no_htlc(ch_row):
    return (
        ch_row is not None
        and ch_row["status"] == "ACTIVE"
        and int(ch_row["htlc_amount_nah"]) == 0
    )


def _apply_full_sweep_quote_fee(amt, tot_fee, p_row, bounds):
    if p_row is not None and int(amt) == int(bounds["full_sweep_send_nah"]):
        return int(bounds["full_sweep_fee_nah"])
    return int(tot_fee)


def _pack_htlc_route_plan(
    *, dest_url="", target_ch_id="", target_addr, final_recip_addr,
    final_recip_cid="", deliver_nah, loc_fee, br_fee=0, br_ppm=0,
    bridge_id="", up_cltv, up_gap, btc_tip, min_delta,
    fwd_env=None, emit_ack=False, max_dest_cltv=None,
):
    route_amt = int(deliver_nah) + int(br_fee)
    plan = {
        "dest_station_url": str(dest_url or ""),
        "target_channel_id": str(target_ch_id or ""),
        "target_address": target_addr,
        "final_recipient_address": final_recip_addr,
        "final_recipient_channel_id": str(final_recip_cid or ""),
        "route_amount_nah": route_amt,
        "local_fee_nah": int(loc_fee),
        "bridge_fee_nah": int(br_fee),
        "bridge_fee_ppm": int(br_ppm),
        "bridge_id": str(bridge_id or ""),
        "total_debit_nah": route_amt + int(loc_fee),
        "upstream_cltv": int(up_cltv),
        "downstream_cltv": int(up_cltv) - int(up_gap),
        "recommended_min_cltv": int(btc_tip) + int(min_delta),
        "forward_envelope_json": (
            json.dumps(fwd_env, separators=(",", ":")) if fwd_env is not None else ""
        ),
        "emit_lock_ack": bool(emit_ack),
    }
    if max_dest_cltv is not None:
        plan["max_downstream_cltv"] = int(max_dest_cltv)
    return plan


def _estimate_peeled_ceremony_quote(
    rail, half_rate, relay_fl, peel_min, *,
    v_list=(), target_nah=0, st_fee=0, u_ins=1, has_station_nah=True,
):
    peels = will_ceremony_peel_sats(
        rail, v_list, target_nah=target_nah,
        station_fee_sats=st_fee, peel_threshold_sats=peel_min,
    )
    return estimate_l1_ceremony_fee_quote(
        rail, half_rate,
        vault_input_count=max(1, len(v_list)),
        user_input_count=u_ins,
        has_station_nah=has_station_nah,
        station_fee_sats=st_fee,
        min_relay_feerate=relay_fl,
        peel_sat_output=peels,
    )


def _with_l1_ceremony_fee_summary(est, amount_nah, st_fee, rail_name):
    return {
        **est,
        "station_fee_sats": int(st_fee),
        "fee_summary": compute_fee_summary(
            amount_nah, 0, est["recommended_fee_sats"], st_fee, rail_name
        ),
    }


def _format_offchain_quote(rail_label, amt, op_fee=0, br_fee=0, *, include_total_fee=False, **extra):
    tot_f = int(op_fee) + int(br_fee)
    out = {
        "recommended_rail": rail_label,
        **extra,
        "amount_nah": int(amt),
        "operator_fee_nah": int(op_fee),
        "bridge_fee_nah": int(br_fee),
        "total_debit_nah": int(amt) + tot_f,
        "fee_summary": compute_fee_summary(amt, tot_f, 0, 0, rail_label),
    }
    if include_total_fee:
        out["total_fee_nah"] = tot_f
    return out


def _format_htlc_quote_response(src_mode, dest_url, bridge_id, amt, op_fee, br_fee, **extra):
    r_label = f"BRIDGE_{src_mode}_HTLC" if dest_url else f"{src_mode}_HTLC"
    return _format_offchain_quote(
        r_label, amt, op_fee, br_fee,
        include_total_fee=True,
        dest_station_url=dest_url,
        bridge_id=bridge_id,
        **extra,
    )


class StationPeersMixin:
    """Peer directory, mesh crawler, cross-Station connectors, HTLC planner & /quote engine."""

    # --- A. Self-Candidate, Live Peer Verification, Directory & Mesh Gossip ---
    def _peer_rate_buckets(self):
        return getattr(self, "_peer_buckets", self._addr_buckets)

    def _channel_inbound_room_if_ready_ro(self, rcur, ch_row):
        return (
            self.db.available_channel_inbound_nah_ro(rcur, ch_row)
            if _is_channel_ready_no_htlc(ch_row) else 0
        )

    def _require_verified_dest_peer_ro(self, cur, dest_url, cfg, now_ts):
        peer = self.db.get_verified_peer_ro(cur, dest_url, cfg, now_ts)
        if peer is None:
            raise ValueError(
                "Destination Station is not a verified healthy peer in this Station's directory"
            )
        return peer

    def _guard_and_workers_healthy(self):
        guard = getattr(self, "guard", None)
        worker = getattr(self, "worker", None)
        guard_ok = bool(guard.is_healthy()) if (guard is not None and hasattr(guard, "is_healthy")) else True
        workers_ok = bool(worker.is_healthy()) if (worker is not None and hasattr(worker, "is_healthy")) else True
        return guard_ok, workers_ok

    def _query_self_bond_metrics_ro(self, rcur, now_ts, cfg):
        eff_v = self.db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds)
        tot_l = self.db.total_pocket_liabilities(rcur)
        trusted_n = self.db.trusted_vault_nah_ro(rcur)
        bond_s = self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=True)
        return eff_v, tot_l, trusted_n, bond_s, max(0, min(eff_v, trusted_n) - tot_l)

    def scan_and_sync_l1_beacons(self, pub_u="", max_txs=64):
        """Scans L1 BEACON_ADDRESS and persists announced_beacon_url if pub_u is already on L1."""
        b_scan = self.node.scan_l1_directory_beacons(max_txs=max_txs)
        self_seen = bool(pub_u and pub_u in (b_scan.get("urls") or ()))
        if self_seen:
            with self.db.read_cursor() as rcur:
                already_set = (self.db.get_announced_beacon_url_ro(rcur) == pub_u)
            if not already_set:
                with self.db.write_tx() as cur:
                    self.db.set_announced_beacon_url_db(cur, pub_u)
        return b_scan, self_seen

    def build_self_peer_candidate_ro(self, rcur, now_ts):
        """Builds this Station's capital-weighted directory entry when STATION_PUBLIC_URL is set."""
        cfg = self.cfg
        pub_u = _public_url(cfg)
        if not pub_u:
            return None

        eff_v, tot_l, trusted_n, bond_s, free_n = self._query_self_bond_metrics_ro(rcur, now_ts, cfg)
        guard_ok, workers_ok = self._guard_and_workers_healthy()
        ch_addr = getattr(self, "channel_station_address", "") or encode_bech32m_p2tr(self.channel_pubkey32)

        return {
            "station_url": pub_u,
            "channel_pubkey_hex": self.channel_pubkey32.hex(),
            "channel_station_address": ch_addr,
            "vault_address": self.vault_address,
            "send_fee_ppm": int(cfg.send_fee_ppm),
            "dual_open_fee_sats": int(cfg.effective_dual_open_fee_sats()),
            "l1_exit_fee_sats": int(effective_pocket_exit_fee_sats(cfg)),
            "free_unallocated_nahs": free_n,
            "confirmed_bond_nahs": trusted_n,
            "confirmed_bond_sats": bond_s,
            "proof_of_reserves_solvent": bool(eff_v >= tot_l),
            "indexer_synced": bool(self.node.is_indexer_synced()),
            "safety_guard_healthy": guard_ok,
            "workers_healthy": workers_ok,
            "latency_ms": 1.0,
            "fail_count": 0,
            "verified_at": int(now_ts),
        }

    def build_signed_self_announcement(self, now_ts=None):
        """Signs a dual-key peer gossip announcement when public, synced, solvent & bonded."""
        cfg = self.cfg
        pub_u = _public_url(cfg)
        if not pub_u or not self.node.is_indexer_synced():
            return None
        guard_ok, workers_ok = self._guard_and_workers_healthy()
        if not (guard_ok and workers_ok):
            return None

        ts = int(time.time()) if now_ts is None else int(now_ts)
        with self.db.read_cursor() as rcur:
            eff_v, tot_l, trusted_n, bond_s, free_n = self._query_self_bond_metrics_ro(rcur, ts, cfg)
            if (
                eff_v < tot_l
                or trusted_n < max(int(cfg.min_peer_bond_nahs), tot_l)
                or bond_s < int(cfg.min_peer_bond_sats)
            ):
                return None
            u_sats = self.db.usable_vault_sats(rcur, ts)
            hints = self.db.query_bond_utxo_hints(rcur)

        return sign_peer_announcement(
            pub_u, self._channel_priv32, self._vault_priv32,
            int(cfg.send_fee_ppm), int(effective_pocket_exit_fee_sats(cfg)),
            free_n, usable_sats=u_sats,
            dual_open_fee_sats=int(cfg.effective_dual_open_fee_sats()),
            timestamp=ts, bond_utxo_hints=hints,
            allow_loopback_http=cfg.allow_loopback_peers,
        )

    def verify_self_public_info_reachable(self):
        """Self-verifies STATION_PUBLIC_URL/station/v1/info over HTTPS before broadcasting an L1 NAH1 beacon."""
        cfg = self.cfg
        pub_u = _public_url(cfg)
        if not pub_u:
            return False, "STATION_PUBLIC_URL is empty"
        try:
            norm_u = normalize_peer_station_url(pub_u, allow_loopback_http=cfg.allow_loopback_peers)
            info, _ = self.node.fetch_peer_json(norm_u, "/station/v1/info")
        except (ValueError, PeerHttpError) as exc:
            return False, sanitize_log_str(exc, 120)

        if not isinstance(info, dict):
            return False, "Public /station/v1/info did not return a JSON object"
        if str(info.get("channel_station_pubkey") or "").strip().lower() != self.channel_pubkey32.hex():
            return False, "Public URL /station/v1/info account key does not match this Station"
        if str(info.get("vault_address") or "").strip().lower() != self.vault_address:
            return False, "Public URL /station/v1/info Vault address does not match this Station"
        if not bool(info.get("proof_of_reserves_solvent", False)):
            return False, "Public URL reports Vault reserve deficit"
        return True, ""

    def probe_and_verify_peer_url(
        self, station_url, *, bond_utxo_hints=(), is_signed_announce=False,
        announce_fields=None, raise_on_error=False,
    ):
        """Probes a peer Station's /info, audits its 4-hop L1 Vault bond & updates peer_stations."""
        cfg = self.cfg
        norm_u = normalize_peer_station_url(
            station_url, allow_loopback_http=cfg.allow_loopback_peers
        )
        pub_u = _public_url(cfg)
        if pub_u and norm_u == pub_u:
            if raise_on_error:
                raise ValueError("Station cannot register itself as a remote peer")
            return {"verified": False, "station_url": norm_u, "error": "self"}

        now_ts = int(time.time())
        obs_bond_n, obs_bond_s, mark_insolvent = None, None, False

        try:
            info, latency_ms = self.node.fetch_peer_json(norm_u, "/station/v1/info")
            if not isinstance(info, dict):
                raise ValueError("Peer Station /info returned invalid payload")
            if info.get("proof_of_reserves_solvent") is False:
                mark_insolvent = True

            v_addr = normalize_p2tr_address(str(info.get("vault_address") or "").strip(), "Peer Vault address")
            merged_hints = normalize_bond_utxo_hints(
                list(info.get("bond_utxo_hints") or ()) + list(bond_utxo_hints or ()),
                max_hints=MAX_BOND_UTXO_HINTS,
            )

            bond = self.node.verify_peer_vault_bond(v_addr, merged_hints)
            obs_bond_n = int(bond["confirmed_bond_nahs"])
            obs_bond_s = int(bond["confirmed_bond_sats"])

            por_obj = info.get("por_root") if isinstance(info.get("por_root"), dict) else {}
            rep_liab = safe_nonneg_int(por_obj.get("por_total_liabilities_nah"))
            if rep_liab is not None and obs_bond_n < int(rep_liab):
                mark_insolvent = True

            validated = validate_peer_info_payload(
                info, obs_bond_n, obs_bond_s,
                min_bond_nahs=cfg.min_peer_bond_nahs,
                min_bond_sats=cfg.min_peer_bond_sats,
                forbidden_addrs=self.forbidden_user_addresses(),
                now_ts=now_ts, expected_station_url=norm_u,
                allow_loopback_http=cfg.allow_loopback_peers,
            )
            if isinstance(announce_fields, dict) and (
                validated["vault_address"] != announce_fields["vault_address"]
                or validated["channel_pubkey_hex"] != announce_fields["channel_pubkey_hex"]
            ):
                raise ValueError("Peer Station /info keys do not match signed announcement")

            peer_rec = {
                **validated,
                "station_url": norm_u,
                "timestamp": int(announce_fields["timestamp"]) if isinstance(announce_fields, dict) else now_ts,
            }
            with self.db.write_tx() as cur:
                stored = self.db.upsert_verified_peer_db(
                    cur, peer_rec, obs_bond_n, True, latency_ms, now_ts,
                    confirmed_bond_sats=obs_bond_s,
                    is_signed_announce=bool(is_signed_announce), cfg=cfg,
                )
            if not stored:
                raise ValueError("Another active peer URL already claims this Station Vault or account key")

            return {
                "verified": True,
                "station_url": norm_u,
                "vault_address": validated["vault_address"],
                "channel_pubkey_hex": validated["channel_pubkey_hex"],
                "confirmed_bond_nahs": obs_bond_n,
                "confirmed_bond_sats": obs_bond_s,
                "free_unallocated_nahs": int(validated["free_unallocated_nahs"]),
                "latency_ms": latency_ms,
            }
        except (PeerHttpError, ValueError) as exc:
            with self.db.write_tx() as cur:
                self.db.record_peer_probe_failure_db(
                    cur, norm_u, int(time.time()),
                    mark_insolvent=mark_insolvent,
                    confirmed_bond_nahs=obs_bond_n,
                    confirmed_bond_sats=obs_bond_s,
                )
            if raise_on_error:
                raise ValueError(sanitize_log_str(exc, 140)) from exc
            return {
                "verified": False,
                "station_url": norm_u,
                "error": sanitize_log_str(exc, 140),
            }

    def list_peers(self, query_params=None):
        cfg = self.cfg
        lim, off = parse_peers_page_params(query_params)
        req_amt = parse_peers_filter_amount_nah(query_params)
        now_ts = int(time.time())

        with self.db.read_cursor() as rcur:
            self_cand = self.build_self_peer_candidate_ro(rcur, now_ts)
            peers, total = self.db.query_peers_page_ro(
                rcur, cfg, now_ts,
                self_candidate=self_cand,
                limit=lim, offset=off, required_amount_nah=req_amt,
            )

        return {
            "peers": peers,
            "total": total,
            "limit": lim,
            "offset": off,
            "min_peer_bond_nahs": int(cfg.min_peer_bond_nahs),
            "min_peer_bond_sats": int(cfg.min_peer_bond_sats),
        }

    def announce_peer(self, body, client_ip=""):
        cfg = self._require_req_cfg(body)
        now_ts = int(time.time())
        buckets = self._peer_rate_buckets()
        if client_ip:
            check_rate_limit(
                buckets,
                f"peer_ip|{normalize_rate_limit_ip(client_ip)}",
                PEER_ANNOUNCE_RATE_LIMIT_PER_MIN,
            )

        ann = verify_peer_announcement(
            body, now_ts=now_ts, allow_loopback_http=cfg.allow_loopback_peers
        )
        pub_u = _public_url(cfg)
        if pub_u and ann["station_url"] == pub_u:
            raise ValueError("Station cannot announce to itself")
        if (
            ann["vault_address"] in self.forbidden_user_addresses()
            or ann["channel_station_address"] in self.forbidden_user_addresses()
        ):
            raise ValueError("Peer announcement keys conflict with this Station's own keys")

        check_rate_limit(buckets, f"peer_v|{ann['vault_address']}", PEER_ANNOUNCE_RATE_LIMIT_PER_MIN)
        with self.db.read_cursor() as rcur:
            self.db.can_accept_peer_announce_ro(rcur, ann, now_ts)

        return self.probe_and_verify_peer_url(
            ann["station_url"],
            bond_utxo_hints=ann["bond_utxo_hints"],
            is_signed_announce=True,
            announce_fields=ann,
            raise_on_error=True,
        )

    def _crawl_one_peer_directory_page(self, gstate, cfg, pub_u, stop_evt):
        """Crawls one paginated /station/v1/peers page and locally pre-filters unbonded/clone URLs."""
        if stop_evt is not None and stop_evt.is_set():
            return []
        with self.db.read_cursor() as rcur:
            sources = _peer_urls_ro(
                rcur,
                f"SELECT station_url FROM peer_stations "
                f"WHERE {_HEALTHY_PEER_WHERE_SQL} AND verified_at > 0 "
                f"ORDER BY is_sticky DESC, confirmed_bond_nahs DESC, verified_at DESC, station_url ASC LIMIT 32",
                (PEER_MAX_CONSEC_FAILS,),
                pub_u,
            )
        _append_unique_urls(sources, cfg_val(cfg, "seed_peers", ()), exclude_url=pub_u)
        if not sources:
            return []

        src_u = sources[int(gstate._crawl_peer_cursor) % len(sources)]
        gstate._crawl_peer_cursor = (int(gstate._crawl_peer_cursor) + 1) % 1_000_000
        off = int(gstate._crawl_offsets.get(src_u, 0))

        try:
            payload, _ = self.node.fetch_peer_json(
                src_u, f"/station/v1/peers?limit={_CRAWL_PAGE_LIMIT}&offset={off}"
            )
        except Exception:
            return []
        if not isinstance(payload, dict) or not isinstance(payload.get("peers"), list):
            return []

        raw_peers = payload["peers"]
        total = safe_nonneg_int(payload.get("total"))
        if (
            len(raw_peers) < _CRAWL_PAGE_LIMIT
            or (total is not None and (off + len(raw_peers)) >= int(total))
        ):
            next_off = 0
        else:
            next_off = off + _CRAWL_PAGE_LIMIT
            if next_off > 1_000_000:
                next_off = 0
        lru_put_bounded(gstate._crawl_offsets, src_u, next_off, _MAX_CRAWL_OFFSET_PEERS)

        allow_loop = cfg_val(cfg, "allow_loopback_peers", False)
        forbidden = set(self.forbidden_user_addresses())
        min_bn = cfg_val(cfg, "min_peer_bond_nahs", 0)
        min_bs = cfg_val(cfg, "min_peer_bond_sats", 0)
        node = self.node
        use_local_nah = (
            getattr(node, "_local_nah", None) is not None
            and getattr(node, "sync_mode", "") in _SOVEREIGN_SYNC_MODES
            and type(node).verify_peer_vault_bond is StationNodeClient.verify_peer_vault_bond
            and "verify_peer_vault_bond" not in getattr(node, "__dict__", {})
        )
        local_nah = node._local_nah if use_local_nah else None

        parsed_cands, seen_urls = [], set()
        for item in raw_peers[:_CRAWL_PAGE_LIMIT]:
            if not isinstance(item, dict) or item.get("proof_of_reserves_solvent") is False:
                continue
            rep_bn = safe_nonneg_int(item.get("confirmed_bond_nahs"))
            if rep_bn is not None and int(rep_bn) < min_bn:
                continue
            rep_bs = safe_nonneg_int(item.get("confirmed_bond_sats"))
            if rep_bs is not None and int(rep_bs) < min_bs:
                continue
            try:
                cand_u = normalize_peer_station_url(
                    item.get("station_url"), allow_loopback_http=allow_loop
                )
            except ValueError:
                continue
            if not cand_u or cand_u == pub_u or cand_u in seen_urls:
                continue
            raw_v = str(item.get("vault_address") or "").strip().lower()
            raw_pk = str(item.get("channel_pubkey_hex") or "").strip().lower()
            if decode_p2tr_address(raw_v) is None or raw_v in forbidden or not is_hex64(raw_pk):
                continue
            seen_urls.add(cand_u)
            parsed_cands.append((cand_u, raw_v, raw_pk))

        if not parsed_cands:
            return []

        with self.db.read_cursor() as rcur:
            db_filtered = [
                (cand_u, raw_v)
                for cand_u, raw_v, raw_pk in parsed_cands
                if not _is_peer_tracked_ro(rcur, cand_u)
                and not rcur.execute(
                    f"SELECT 1 FROM peer_stations "
                    f"WHERE (vault_address = ? OR channel_pubkey_hex = ?) "
                    f"AND {_HEALTHY_PEER_WHERE_SQL} LIMIT 1",
                    (raw_v, raw_pk, PEER_MAX_CONSEC_FAILS),
                ).fetchone()
            ]

        out = []
        for cand_u, raw_v in db_filtered:
            if local_nah is not None and min_bn > 0:
                try:
                    unspent_nah = sum(
                        int(r["nah_amount"]) for r in local_nah.get_unspent_address_nah(raw_v)
                    )
                    if unspent_nah < min_bn:
                        continue
                except Exception:
                    pass
            out.append(cand_u)
        return out

    def _build_gossip_probe_queue(self, gstate, cfg, pub_u, beacon_urls, crawled_urls, now_ts):
        """Builds a starvation-proof probe queue balancing active peer refreshes and new discovery."""
        ts = int(now_ts)
        max_future = ts + _FAILED_DISCOVERY_COOLDOWN_SEC + 60
        for u in [
            k for k, until_ts in gstate._failed_discovery_until.items()
            if int(until_ts) <= ts or int(until_ts) > max_future
        ]:
            gstate._failed_discovery_until.pop(u, None)

        rot_beacons = _rotate_gossip_list(
            gstate, beacon_urls, "_beacon_cursor", _GOSSIP_DISCOVERY_RESERVE_SLOTS
        )
        interval_sec = peer_gossip_interval_sec(cfg)
        is_sovereign = getattr(self.node, "sync_mode", "") in _SOVEREIGN_SYNC_MODES

        with self.db.read_cursor() as rcur:
            tracked_cnt = sql_int_ro(rcur, "SELECT COUNT(*) FROM peer_stations")
            if is_sovereign and tracked_cnt > 0:
                cycles_per_window = max(1.0, _PEER_REFRESH_TARGET_WINDOW_SEC / interval_sec)
                req_refresh = int(math.ceil(tracked_cnt / cycles_per_window))
                cycle_limit = min(
                    _MAX_ADAPTIVE_SOVEREIGN_PROBES,
                    max(MAX_GOSSIP_PROBES_PER_CYCLE, req_refresh + _GOSSIP_DISCOVERY_RESERVE_SLOTS),
                )
            else:
                cycle_limit = MAX_GOSSIP_PROBES_PER_CYCLE

            refresh_db_urls = _peer_urls_ro(
                rcur,
                "SELECT station_url FROM peer_stations "
                "ORDER BY last_seen_at ASC, verified_at ASC, station_url ASC LIMIT ?",
                (cycle_limit * 2,),
                pub_u,
            )

            def _untracked(candidates, exclude=()):
                excl = set(exclude)
                return _append_unique_urls(
                    [], candidates, exclude_url=pub_u,
                    predicate=lambda u: u not in excl and not _is_peer_tracked_ro(rcur, u),
                )

            unbootstrapped_seeds = _untracked(cfg_val(cfg, "seed_peers", ()))
            unseen_discovery = _untracked((*rot_beacons, *crawled_urls), exclude=unbootstrapped_seeds)

        fresh_seeds = [u for u in unbootstrapped_seeds if u not in gstate._failed_discovery_until]
        fresh_discovery = [u for u in unseen_discovery if u not in gstate._failed_discovery_until]
        untracked_set = set(unbootstrapped_seeds) | set(unseen_discovery)
        cooldown_retries = [
            u for u in gstate._failed_discovery_until
            if u in untracked_set and u != pub_u
        ]

        probe_queue = []
        _append_unique_urls(probe_queue, fresh_seeds, exclude_url=pub_u, max_total=min(cycle_limit, 2))
        refresh_cap = (
            max(min(cycle_limit, MAX_GOSSIP_PROBES_PER_CYCLE // 2), cycle_limit - _GOSSIP_DISCOVERY_RESERVE_SLOTS)
            if fresh_discovery else cycle_limit
        )
        _append_unique_urls(probe_queue, refresh_db_urls, exclude_url=pub_u, max_total=refresh_cap)
        for batch in (fresh_discovery, refresh_db_urls, fresh_seeds):
            _append_unique_urls(probe_queue, batch, exclude_url=pub_u, max_total=cycle_limit)
        if len(probe_queue) < cycle_limit and cooldown_retries:
            retry_cap = (
                cycle_limit
                if tracked_cnt == 0
                else min(cycle_limit, len(probe_queue) + _MAX_COOLDOWN_RETRIES_PER_CYCLE)
            )
            _append_unique_urls(probe_queue, cooldown_retries, exclude_url=pub_u, max_total=retry_cap)
        return probe_queue

    def _select_announce_targets(self, gstate, cfg, pub_u):
        """Selects seed/sticky peers plus rotating capital-bonded peers for outbound gossip pushes."""
        with self.db.read_cursor() as rcur:
            seed_sticky = self.db.list_seed_and_sticky_peer_urls_ro(rcur, cfg)
            total_healthy = sql_int_ro(
                rcur,
                f"SELECT COUNT(*) FROM peer_stations WHERE {_HEALTHY_PEER_WHERE_SQL}",
                (PEER_MAX_CONSEC_FAILS,),
            )
            rot_extra = []
            if total_healthy > 0:
                off = int(gstate._announce_cursor) % total_healthy
                gstate._announce_cursor = (off + 4) % total_healthy
                rot_extra = _peer_urls_ro(
                    rcur,
                    f"SELECT station_url FROM peer_stations "
                    f"WHERE {_HEALTHY_PEER_WHERE_SQL} "
                    f"ORDER BY confirmed_bond_nahs DESC, station_url ASC LIMIT ? OFFSET ?",
                    (PEER_MAX_CONSEC_FAILS, MAX_GOSSIP_PROBES_PER_CYCLE, off),
                    pub_u,
                )

        sticky_pick = (
            seed_sticky
            if len(seed_sticky) <= 4
            else _rotate_gossip_list(gstate, seed_sticky, "_sticky_announce_cursor", 4)[:4]
        )
        return _append_unique_urls(
            [], (*sticky_pick, *rot_extra, *seed_sticky),
            exclude_url=pub_u, max_total=MAX_GOSSIP_PROBES_PER_CYCLE,
        )

    def execute_peer_gossip_pass(self, gstate, *, now_ts=None, stop_evt=None):
        """Runs one full L1 beacon scan, paginated directory crawl, 4-hop probe & dual-key gossip pass."""
        ts = int(time.time()) if now_ts is None else int(now_ts)
        cfg = self.cfg
        pub_u = _public_url(cfg)

        b_scan, _ = self.scan_and_sync_l1_beacons(pub_u, max_txs=64)
        beacon_urls = [u for u in (b_scan.get("urls") or ()) if u and u != pub_u]

        crawled_urls = self._crawl_one_peer_directory_page(gstate, cfg, pub_u, stop_evt)
        probe_queue = self._build_gossip_probe_queue(
            gstate, cfg, pub_u, beacon_urls, crawled_urls, ts
        )

        verified_cnt = 0
        for u in probe_queue:
            if stop_evt is not None and stop_evt.is_set():
                break
            res = self.probe_and_verify_peer_url(u, raise_on_error=False)
            if res.get("verified"):
                verified_cnt += 1
                gstate._failed_discovery_until.pop(u, None)
            elif u:
                lru_put_bounded(
                    gstate._failed_discovery_until, u,
                    ts + _FAILED_DISCOVERY_COOLDOWN_SEC,
                    _MAX_FAILED_DISCOVERY_CACHE,
                )

        pushed_cnt = 0
        if pub_u and not (stop_evt is not None and stop_evt.is_set()):
            ann = self.build_signed_self_announcement(now_ts=int(time.time()))
            if ann is not None:
                for tgt_u in self._select_announce_targets(gstate, cfg, pub_u):
                    if stop_evt is not None and stop_evt.is_set():
                        break
                    try:
                        self.node.post_peer_json(tgt_u, "/station/v1/peers/announce", ann)
                        pushed_cnt += 1
                    except (PeerHttpError, ValueError):
                        continue

        return {
            "skipped": False,
            "probed": len(probe_queue),
            "verified": verified_cnt,
            "announced": pushed_cnt,
        }

    # --- B. Cross-Station Connector Registry & Lock-Receipt Acceptance ---
    def list_bridges(self, query_params=None):
        cfg = self.cfg
        q = query_params if isinstance(query_params, dict) else {}
        lim, _ = parse_peers_page_params(q)
        req_amt = parse_peers_filter_amount_nah(q)
        dst_u = _norm_opt_peer_url(q.get("dest_station_url") or q.get("dest_url"), cfg)
        src_u = _norm_opt_peer_url(
            q.get("source_station_url") or q.get("source_url"), cfg, default=_public_url(cfg)
        )
        b_addr = _parse_opt_p2tr(q.get("bridge_address"), "Connector address")

        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            items = self.db.list_active_bridges_ro(
                rcur, now_ts,
                source_url=src_u, dest_url=dst_u,
                amount_nah=req_amt, cfg=cfg,
                bridge_address=b_addr, limit=lim,
            )
        return {"bridges": items, "count": len(items)}

    def register_bridge_quote(self, body):
        """Registers a connector's Schnorr-signed cross-Station liquidity quote."""
        cfg = self._require_req_cfg(body)
        pub_u = _public_url(cfg)
        if not pub_u:
            raise ValueError("This Station does not have a public URL configured for cross-Station connectors")

        now_ts = int(time.time())
        q_info = verify_bridge_quote(
            body, now_ts=now_ts, allow_loopback_http=cfg.allow_loopback_peers
        )
        if q_info["source_station_url"] != pub_u:
            raise ValueError("Connector quote source_station_url does not match this Station's public URL")
        b_addr = self._validate_user_recipient_address(q_info["bridge_address"])
        self._check_wallet_rate_limits(b_addr, cfg)

        min_ch_fl = effective_min_channel_htlc_nah(cfg)
        with self.db.write_tx() as cur:
            self.db.reject_vault_2of2_destination(cur, b_addr)
            self._require_verified_dest_peer_ro(cur, q_info["dest_station_url"], cfg, now_ts)

            rm = self.db.compute_bridge_account_room_ro(cur, b_addr, cfg, now_ts)
            if not rm["has_skin_in_game"]:
                raise ValueError(
                    "Connector wallet must hold an active Pocket balance or 2-of-2 account on this Station before publishing quotes"
                )
            win = evaluate_bridge_quote_window(
                q_info["min_amount_nah"], q_info["max_amount_nah"],
                cfg.max_payment_nahs, q_info["fee_ppm"], rm,
                min_channel_htlc_nah=min_ch_fl,
            )
            if not win["eligible"]:
                raise ValueError(
                    "Connector account does not currently have enough receiving room to cover quote minimum amount"
                )

            bid = self.db.upsert_bridge_quote_db(
                cur, q_info, int(win["max_deliver_nah"]), now_ts,
                max_per_address=cfg.max_bridges_per_address,
                max_per_dest=cfg.max_bridges_per_dest,
                max_tracked=cfg.max_tracked_bridges,
            )

        return {
            "bridge_id": bid,
            "bridge_address": b_addr,
            "source_station_url": pub_u,
            "dest_station_url": q_info["dest_station_url"],
            "fee_ppm": int(q_info["fee_ppm"]),
            "available_nah": int(win["max_deliver_nah"]),
            "expires_at": int(q_info["expires_at"]),
        }

    def accept_bridge_htlc(self, body):
        """Records a destination Station's signed lock_ack submitted by the assigned connector."""
        cfg = self._require_req_cfg(body)
        btc_tip = self.node.require_synced_tip()

        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        raw_down = body.get("downstream_cltv")
        down_req = (
            parse_strict_int(raw_down, "Connector timeout block", 0, 10_000_000)
            if raw_down not in (None, "") else 0
        )
        clean_b, _, now_ts = self._verify_role_auth(
            body,
            lambda addr, ts: f"nah_bridge_accept_{PROTOCOL_TAG_V}|{addr}|{ph_hex}|{down_req}|{ts}",
            role_key="bridge_address", field_name="Connector address", rate_cfg=cfg,
        )

        ack_raw = body.get("lock_ack")
        if not isinstance(ack_raw, dict):
            raise ValueError("Destination lock_ack object is required")
        validate_lock_ack_cltv_lead(ack_raw.get("cltv_expiry"), btc_tip)

        with self.db.read_cursor() as rcur:
            rt_ro = self.db.get_htlc_route_ro(rcur, ph_hex)
            if rt_ro is None or not rt_ro["dest_station_url"]:
                raise ValueError("No matching cross-Station locked payment found for this payment lock ID")
            peer = self.db.get_verified_peer_ro(
                rcur, rt_ro["dest_station_url"], cfg, now_ts, allow_solvent_fallback=True
            )
            if peer is None:
                raise ValueError("Destination Station is not verified or is currently insolvent")
            dest_pk32 = bytes.fromhex(peer["channel_pubkey_hex"])

        ack_info = verify_htlc_lock_ack(
            ack_raw, dest_pk32, now_ts=now_ts,
            allow_loopback_http=cfg.allow_loopback_peers,
        )

        with self.db.write_tx() as cur:
            updated_rt, idempotent = self.db.accept_bridge_htlc_db(
                cur, ph_hex, clean_b, ack_info, down_req, now_ts
            )

        return {
            "route_id": updated_rt["route_id"],
            "payment_hash_hex": ph_hex,
            "bridge_address": clean_b,
            "dest_station_url": updated_rt["dest_station_url"],
            "downstream_cltv": int(updated_rt["downstream_cltv"]),
            "route_status": updated_rt["route_status"],
            "already_accepted": bool(idempotent),
        }

    # --- C. Deadlock-Free Outbound HTLC Route, Offer Coordinator & CLTV Planner ---
    def _prepare_outbound_htlc_offer(
        self, body, sender_addr, pk_sender32, btc_tip, cfg, *,
        source_type, base_fee_ppm, msg_fn, min_nah=None, exclude_cid="",
        pocket_balance_nah=None, signed_fee_nah=None, check_micro_rate=False,
    ):
        deliver_nah = self._parse_capped_payment_nah(
            body, cfg, min_nah=min_nah,
            field_label="Locked-payment amount", cap_label="Locked payment",
        )
        ph32 = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID")
        ph_hex = ph32.hex()
        plan = self.resolve_outbound_htlc_target(
            body, sender_addr, deliver_nah, btc_tip, int(time.time()),
            source_type=source_type, base_fee_ppm=base_fee_ppm,
            exclude_cid=exclude_cid, pocket_balance_nah=pocket_balance_nah,
            signed_fee_nah=signed_fee_nah,
        )
        tot_locked = int(plan["total_debit_nah"])
        tot_fee = tot_locked - deliver_nah
        up_cltv = int(plan["upstream_cltv"])
        now_ts = verify_htlc_target_auth(
            pk_sender32, body,
            plan["final_recipient_channel_id"], plan["final_recipient_address"],
            plan["dest_station_url"],
            lambda tgt, ts: msg_fn(tgt, deliver_nah, tot_fee, ph_hex, up_cltv, ts),
            self.channel_pubkey32,
        )
        self._check_wallet_rate_limits(
            sender_addr, cfg, amount_nah=(deliver_nah if check_micro_rate else None)
        )
        return deliver_nah, ph32, ph_hex, plan, tot_locked, tot_fee, up_cltv, now_ts

    def _commit_outbound_htlc_route_db(
        self, cur, route_id, source_type, sender_addr, upstream_cid,
        ph_hex, deliver_nah, plan, now_ts, cfg, *, loc_fee=None, br_fee=None,
    ):
        src_u = str(source_type).upper()
        eff_loc = int(plan["local_fee_nah"] if loc_fee is None else loc_fee)
        eff_br = int(plan["bridge_fee_nah"] if br_fee is None else br_fee)
        route_amt = int(deliver_nah) + eff_br
        up_cltv = int(plan["upstream_cltv"])
        lock_ack, init_st = self.db.insert_outbound_htlc_route_db(
            cur, route_id, src_u, sender_addr, upstream_cid,
            ph_hex, plan["target_channel_id"], plan["target_address"],
            plan["final_recipient_address"], plan["dest_station_url"],
            deliver_nah, route_amt, eff_loc, eff_br,
            up_cltv, plan["downstream_cltv"],
            plan["forward_envelope_json"], plan["emit_lock_ack"],
            self._channel_priv32, cfg, now_ts,
        )
        out = {
            "route_id": route_id,
            "payment_hash_hex": ph_hex,
            "route_status": init_st,
            "deliver_nah": int(deliver_nah),
            "total_locked_nah": route_amt + eff_loc,
            "cltv_expiry": up_cltv,
        }
        if src_u == "POCKET":
            out["operator_fee_nah"] = eff_loc
            out["bridge_fee_nah"] = eff_br
        if lock_ack is not None:
            out["lock_ack"] = lock_ack
        return out

    def resolve_outbound_htlc_target(
        self, body, sender_address, deliver_nah, btc_tip, now_ts,
        *, source_type="POCKET", base_fee_ppm=None, exclude_cid="",
        pocket_balance_nah=None, signed_fee_nah=None, require_cltv=True,
    ):
        """Resolves local Pocket, local 2-of-2, or cross-Station connector HTLC target, fees & CLTV windows."""
        if not isinstance(body, dict):
            raise ValueError("Payment details must be a JSON object")
        cfg = self.cfg
        pub_u = _public_url(cfg)
        src_u = str(source_type or "POCKET").strip().upper()
        clean_s = _parse_opt_p2tr(sender_address, "Sender address")
        final_recip_addr = self._validate_user_recipient_address(body.get("recipient_address"))
        final_recip_cid = _parse_opt_hex16(body.get("recipient_channel_id"), "Recipient 2-of-2 account ID")
        dest_url = _resolve_remote_dest_url(body, cfg)
        emit_ack = parse_opt_bool_flag(body.get("emit_lock_ack", False), "emit_lock_ack")
        eff_ppm = int(cfg.send_fee_ppm) if base_fee_ppm is None else int(base_fee_ppm)
        min_ch_fl = effective_min_channel_htlc_nah(cfg)

        def _htlc_fees(br_ppm=0):
            if src_u == "POCKET" and pocket_balance_nah is not None and signed_fee_nah is not None:
                lf, bf, _ = resolve_pocket_send_fees(
                    deliver_nah, signed_fee_nah, pocket_balance_nah, eff_ppm, br_ppm
                )
            else:
                lf, bf, _ = compute_pocket_send_fee_nah(deliver_nah, eff_ppm, br_ppm)
            return int(lf), int(bf)

        def _pick_up_cltv(min_d, emit_ack_flag=False):
            if require_cltv or body.get("cltv_expiry") not in (None, "", 0):
                return validate_outbound_htlc_cltv(
                    body.get("cltv_expiry"), btc_tip,
                    min_delta_blocks=min_d,
                    max_delta_blocks=MAX_OUTBOUND_CLTV_DELTA,
                    emit_lock_ack=emit_ack_flag,
                )
            return int(btc_tip) + int(min_d)

        has_inv_fields = bool(body.get("invoice_sig_hex") or body.get("invoice_expiry"))
        need_inv = has_inv_fields or bool(
            require_cltv and final_recip_cid and not dest_url and clean_s != final_recip_addr
        )
        if need_inv:
            ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
            verify_recipient_htlc_invoice_payload(
                body, final_recip_cid, deliver_nah, ph_hex,
                decode_p2tr_address(final_recip_addr).hex(),
                now_ts=now_ts, station_url=dest_url,
                local_station_url=pub_u,
                allow_loopback_http=cfg.allow_loopback_peers,
            )

        if not dest_url:
            loc_fee, _ = _htlc_fees(0)
            route_amt = int(deliver_nah)
            up_gap = route_upstream_cltv_gap(src_u)
            if src_u == "CHANNEL":
                min_delta = compute_outbound_channel_htlc_min_delta(up_gap, emit_lock_ack=emit_ack)
            else:
                min_delta = max(OUTBOUND_HTLC_CLTV_DELTA, up_gap + INBOUND_HTLC_CLTV_DELTA)
                if emit_ack:
                    min_delta = max(min_delta, up_gap + LOCK_ACK_MIN_CLTV_LEAD_BLOCKS)

            up_cltv = _pick_up_cltv(min_delta, emit_ack_flag=emit_ack)

            with self.db.read_cursor() as rcur:
                if final_recip_cid:
                    if exclude_cid and final_recip_cid == exclude_cid:
                        raise ValueError("Cannot route a locked payment back into the same 2-of-2 account")
                    rch = self.db.get_channel_ro(rcur, final_recip_cid)
                    if rch is None or rch["status"] != "ACTIVE":
                        raise ValueError("Recipient 2-of-2 account is not active")
                    if rch["user_address"] != final_recip_addr:
                        raise ValueError("Recipient 2-of-2 account does not belong to recipient address")
                    if int(rch["htlc_amount_nah"]) > 0:
                        raise ValueError("Recipient 2-of-2 account already has an active locked payment in progress")
                    if route_amt < min_ch_fl:
                        raise ValueError(f"2-of-2 locked payment must be at least {min_ch_fl:,} nah")
                    if self.db.available_channel_inbound_nah_ro(rcur, rch) < route_amt:
                        raise ValueError("Recipient 2-of-2 account does not have enough free receiving room")
                    target_ch_id = final_recip_cid
                else:
                    self.db.assert_recipient_pocket_can_receive_ro(rcur, final_recip_addr, route_amt, cfg)
                    if src_u == "CHANNEL" and self.db.free_vault_nah_ro(rcur, now_ts, cfg) < route_amt:
                        raise ValueError(
                            "Station Vault does not have enough free liquid nah to lock a Pocket payout right now"
                        )
                    target_ch_id = ""

            return _pack_htlc_route_plan(
                target_ch_id=target_ch_id,
                target_addr=final_recip_addr,
                final_recip_addr=final_recip_addr,
                final_recip_cid=final_recip_cid,
                deliver_nah=deliver_nah,
                loc_fee=loc_fee,
                up_cltv=up_cltv,
                up_gap=up_gap,
                btc_tip=btc_tip,
                min_delta=min_delta,
                emit_ack=emit_ack,
            )

        if not pub_u:
            raise ValueError("Cross-Station routing requires STATION_PUBLIC_URL to be configured on this Station")

        req_bid = _parse_opt_hex16(body.get("bridge_id"), "Connector quote ID")
        req_baddr = _parse_opt_p2tr(body.get("bridge_address"), "Connector address")

        with self.db.read_cursor() as rcur:
            dest_peer = self._require_verified_dest_peer_ro(rcur, dest_url, cfg, now_ts)

            candidates = self.db.list_active_bridges_ro(
                rcur, now_ts,
                source_url=pub_u, dest_url=dest_url,
                amount_nah=deliver_nah, cfg=cfg,
                bridge_address=req_baddr,
                exclude_cid=exclude_cid,
                require_free_vault=False,
            )
            if req_bid:
                candidates = [c for c in candidates if c["bridge_id"] == req_bid]
            elif not req_baddr and clean_s:
                non_self = [c for c in candidates if c["bridge_address"] != clean_s]
                if non_self:
                    candidates = non_self
            if not candidates:
                raise ValueError(
                    "No active cross-Station connector currently has enough receiving room for this destination and amount"
                )

            chosen, target_ch_id = None, ""
            free_v = self.db.free_vault_nah_ro(rcur, now_ts, cfg)

            for bq in candidates:
                b_addr = bq["bridge_address"]
                loc_fee, br_fee = _htlc_fees(int(bq["fee_ppm"]))
                r_amt = int(deliver_nah) + br_fee

                pocket_ok = False
                if src_u == "POCKET" or free_v >= r_amt:
                    try:
                        self.db.assert_recipient_pocket_can_receive_ro(rcur, b_addr, r_amt, cfg)
                        pocket_ok = True
                    except ValueError:
                        pocket_ok = False

                if pocket_ok:
                    chosen, target_ch_id = (bq, loc_fee, br_fee), ""
                    break

                if r_amt >= min_ch_fl:
                    ch_rows = rcur.execute(
                        "SELECT * FROM channels WHERE user_address = ? AND channel_id != ? "
                        "AND status = 'ACTIVE' AND htlc_amount_nah = 0 ORDER BY station_nah DESC",
                        (b_addr, str(exclude_cid or "")),
                    ).fetchall()
                    for bch in ch_rows:
                        if self._channel_inbound_room_if_ready_ro(rcur, bch) >= r_amt:
                            chosen, target_ch_id = (bq, loc_fee, br_fee), bch["channel_id"]
                            break
                    if chosen is not None:
                        break

            if chosen is None:
                raise ValueError(
                    "Cross-Station connector receiving room is temporarily busy — try again in a few seconds"
                )

        bq, loc_fee, br_fee = chosen
        up_gap = route_upstream_cltv_gap(src_u, bool(target_ch_id))
        min_bridge_delta = max(
            BRIDGE_OUTBOUND_HTLC_CLTV_DELTA,
            up_gap + BRIDGE_MIN_CLTV_GAP + BRIDGE_DEST_MIN_FORWARD_BLOCKS,
        )
        up_cltv = _pick_up_cltv(min_bridge_delta, emit_ack_flag=False)
        max_dest_cltv = (up_cltv - up_gap) - BRIDGE_MIN_CLTV_GAP
        fwd_env = {
            "dest_station_url": dest_url,
            "dest_station_pubkey_hex": dest_peer["channel_pubkey_hex"],
            "bridge_id": bq["bridge_id"],
            "bridge_address": bq["bridge_address"],
            "final_recipient_address": final_recip_addr,
            "final_recipient_channel_id": final_recip_cid,
            "final_deliver_nah": int(deliver_nah),
            "bridge_fee_nah": int(br_fee),
            "max_downstream_cltv": int(max_dest_cltv),
        }

        return _pack_htlc_route_plan(
            dest_url=dest_url,
            target_ch_id=target_ch_id,
            target_addr=bq["bridge_address"],
            final_recip_addr=final_recip_addr,
            final_recip_cid=final_recip_cid,
            deliver_nah=deliver_nah,
            loc_fee=loc_fee,
            br_fee=br_fee,
            br_ppm=bq["fee_ppm"],
            bridge_id=bq["bridge_id"],
            up_cltv=up_cltv,
            up_gap=up_gap,
            btc_tip=btc_tip,
            min_delta=min_bridge_delta,
            fwd_env=fwd_env,
            max_dest_cltv=max_dest_cltv,
        )

    # --- D. Zero-Probe Payment & Bitcoin Ceremony /quote Engine ---
    def _evaluate_sponsored_withdraw_ro(
        self, cur, v_list, amt, half_rate, now_ts, cfg, *, strict_errors=False
    ):
        """Shared zero-BTC sponsored withdrawal input selector, exact-fee estimator & surge pricer."""
        relay_fl = cfg.relay_feerate_floor()
        prot_fl = cfg.protected_vault_sat_floor()
        exit_fee = effective_pocket_exit_fee_sats(cfg)
        has_pub = bool(_public_url(cfg))

        free_sats = self.db.query_unlocked_confirmed_sats_ro(cur, now_ts)
        u_tot_sats = sum(int(s["sats_value"]) for s in free_sats)
        bond_sats = (
            self.db.vault_bond_sats_ro(cur, include_trusted_mempool=False)
            if has_pub else None
        )
        min_bond_s = int(cfg.min_peer_bond_sats) if has_pub else 0

        can_try = bool(
            int(cfg.sponsored_nah_per_ksat) > 0
            and half_rate <= float(cfg.sponsored_max_feerate)
            and v_list
        )
        sat_pick = (
            select_sponsored_sat_inputs(
                free_sats, v_list, half_rate,
                min_relay_feerate=relay_fl,
                protected_sat_floor=prot_fl,
                total_vault_bond_sats=bond_sats,
                min_peer_bond_sats=min_bond_s,
            )
            if can_try else []
        )
        if strict_errors and not sat_pick:
            raise ValueError(
                "Station spare BTC fee reserve is temporarily low — attach a BTC fee coin or retry shortly"
            )

        exact_est = (
            estimate_exact_sponsored_withdraw_fee_sats(
                v_list, sat_pick, self.vault_pubkey32, amt, half_rate,
                usable_sats=u_tot_sats,
                protected_sat_floor=prot_fl,
                total_vault_bond_sats=bond_sats,
                min_peer_bond_sats=min_bond_s,
                min_relay_feerate=relay_fl,
            )
            if sat_pick else None
        )
        if strict_errors and exact_est is None:
            raise ValueError(
                "Station spare BTC fee reserve cannot cover this zero-BTC withdrawal right now"
            )

        rec_fee = (
            int(exact_est["recommended_fee_sats"])
            if exact_est is not None
            else int(estimate_l1_ceremony_fee_quote(
                "SPONSORED_WITHDRAW", half_rate,
                vault_input_count=max(1, len(v_list)),
                user_input_count=1,
                min_relay_feerate=relay_fl,
            )["recommended_fee_sats"])
        )
        spons_q = compute_sponsored_exit_quote(
            rec_fee, exit_fee,
            (cfg.sponsored_nah_per_ksat if exact_est is not None else 0),
            u_tot_sats, prot_fl,
            surge_bps=self.db.get_decayed_surge_bps(cur, now_ts),
            picked_sats=sum(int(s["sats_value"]) for s in sat_pick),
            total_vault_bond_sats=bond_sats,
            min_peer_bond_sats=min_bond_s,
        )
        if strict_errors and not spons_q["available"]:
            raise ValueError(
                "Zero-BTC withdrawal is temporarily unavailable to protect Station Vault reserves"
            )
        return sat_pick, exact_est, rec_fee, spons_q

    def quote_operation(self, params=None):
        """Zero-probe quote engine for nah: QR URIs, instant/HTLC payments & Bitcoin L1 ceremonies."""
        p = dict(params) if isinstance(params, dict) else {}
        cfg = self.cfg
        now_ts = int(time.time())

        decoded_uri = None
        raw_uri = p.get("uri") or p.get("nah_uri")
        if raw_uri:
            decoded_uri = decode_nah_payment_uri(
                raw_uri,
                forbidden_addrs=self.forbidden_user_addresses(),
                verify_sig=True, now_ts=now_ts,
                allow_loopback_http=cfg.allow_loopback_peers,
                local_station_url=_public_url(cfg),
            )
            for src_k, dst_k in (
                ("recipient_address", "recipient_address"),
                ("recipient_channel_id", "recipient_channel_id"),
                ("station_url", "dest_station_url"),
                ("payment_hash_hex", "payment_hash_hex"),
                ("invoice_sig_hex", "invoice_sig_hex"),
                ("amount_nah", "amount_nah"),
                ("invoice_expiry", "invoice_expiry"),
                ("preferred_rail", "rail"),
            ):
                if decoded_uri.get(src_k) and not p.get(dst_k):
                    p[dst_k] = decoded_uri[src_k]

        rail = str(p.get("rail") or p.get("action") or "AUTO").strip().upper()
        if rail in ("DUAL_OPEN", "SINGLE_OPEN", "COOP_CLOSE", "REFUND", "WITHDRAW", "POCKET_WITHDRAW", "SPONSORED_WITHDRAW"):
            res = self._quote_l1_ceremony(rail, p, now_ts)
        else:
            res = self._quote_offchain_transfer(rail, p, now_ts)
        if decoded_uri is not None:
            res["decoded_uri"] = decoded_uri
        return res

    def _quote_l1_ceremony(self, rail, p, now_ts):
        cfg = self.cfg
        half_rate = float(self.node.get_fee_estimates()["half_hour_sat_vb"])
        relay_fl = cfg.relay_feerate_floor()
        u_ins = parse_strict_int(p.get("user_input_count", 1), "User coin count", 1, 12)

        with self.db.read_cursor() as rcur:
            peel_min = self._resolve_carrier_peel_min_ro(rcur, now_ts, cfg)

            if rail in ("WITHDRAW", "POCKET_WITHDRAW", "SPONSORED_WITHDRAW"):
                amt = parse_strict_int(
                    p.get("amount_nah", cfg.min_l1_withdraw_nah),
                    "Withdrawal amount", cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS,
                )
                v_list = self._select_and_lock_vault_packets_db(
                    rcur, amt, now_ts,
                    max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
                    confirmed_only=False, raise_on_shortfall=False,
                )
                exit_fee = effective_pocket_exit_fee_sats(cfg)
                std_est = _estimate_peeled_ceremony_quote(
                    "POCKET_WITHDRAW", half_rate, relay_fl, peel_min,
                    v_list=v_list, target_nah=amt, st_fee=exit_fee, u_ins=min(4, u_ins),
                )
                _, _, spons_rec_fee, spons_q = self._evaluate_sponsored_withdraw_ro(
                    rcur, v_list, amt, half_rate, now_ts, cfg, strict_errors=False
                )

                return {
                    "rail": ("SPONSORED_WITHDRAW" if (rail == "SPONSORED_WITHDRAW" and spons_q["available"]) else "POCKET_WITHDRAW"),
                    "amount_nah": amt,
                    "vault_packets_available": bool(v_list),
                    "standard_withdraw": _with_l1_ceremony_fee_summary(
                        std_est, amt, exit_fee, "POCKET_WITHDRAW"
                    ),
                    "sponsored_withdraw": {
                        **spons_q,
                        "recommended_fee_sats": spons_rec_fee,
                        "fee_summary": compute_fee_summary(
                            amt, spons_q["sponsored_fee_nah"], 0, 0,
                            "SPONSORED_WITHDRAW",
                            sponsored_sats_covered=spons_q["sponsored_sats_total"],
                        ),
                    },
                }

            if rail in ("DUAL_OPEN", "SINGLE_OPEN"):
                u_nah = parse_strict_int(p.get("user_nah", 0), "Your nah deposit", 0, MAX_CIRCULATING_NAHS)
                g_nah = (
                    parse_strict_int(
                        p.get("inbound_grant_nah", cfg.min_inbound_grant_nahs),
                        "Requested receiving room", 1, MAX_CIRCULATING_NAHS,
                    )
                    if rail == "DUAL_OPEN" else 0
                )
                enforce_channel_nah_cap(u_nah + g_nah, cfg.max_channel_nahs, cfg.cold_wallet_url)
                hr = self.db.query_por_lease_headroom_ro(rcur, now_ts, cfg)

                if rail == "DUAL_OPEN":
                    v_list = self._select_and_lock_vault_packets_db(
                        rcur, g_nah, now_ts,
                        max_inputs=MAX_DUAL_OPEN_VAULT_INPUTS,
                        confirmed_only=True, raise_on_shortfall=False,
                    )
                    st_fee = cfg.effective_dual_open_fee_sats()
                    grant_ok = bool(
                        int(cfg.min_inbound_grant_nahs) <= g_nah <= int(cfg.max_inbound_grant_nahs)
                        and g_nah <= int(hr["max_single_grant_nahs"])
                        and bool(v_list)
                    )
                else:
                    v_list, st_fee, grant_ok = (), 0, True

                est = _estimate_peeled_ceremony_quote(
                    rail, half_rate, relay_fl, peel_min,
                    v_list=v_list, target_nah=g_nah, st_fee=st_fee, u_ins=u_ins,
                )
                return {
                    "rail": rail,
                    "user_nah": u_nah,
                    "inbound_grant_nah": g_nah,
                    "grant_available": grant_ok,
                    "por_lease_headroom": hr,
                    **_with_l1_ceremony_fee_summary(est, u_nah, st_fee, rail),
                }

            cid = _parse_opt_hex16(p.get("channel_id"), "2-of-2 account ID")
            ch_row = self.db.get_channel_ro(rcur, cid) if cid else None
            st_nah = int(ch_row["station_nah"]) if ch_row is not None else 0
            u_nah = int(ch_row["user_nah"]) if ch_row is not None else (safe_nonneg_int(p.get("amount_nah")) or 0)
            st_fee = 0 if rail == "REFUND" else effective_channel_close_fee_sats(ch_row, cfg)
            est = _estimate_peeled_ceremony_quote(
                rail, half_rate, relay_fl, peel_min,
                target_nah=st_nah, st_fee=st_fee, has_station_nah=bool(st_nah > 0),
            )
            return {"rail": rail, **_with_l1_ceremony_fee_summary(est, u_nah, st_fee, rail)}

    def _quote_offchain_transfer(self, rail, p, now_ts):
        cfg = self.cfg
        pub_u = _public_url(cfg)
        amt = self._parse_capped_payment_nah(
            {"amount_nah": p.get("amount_nah", cfg.min_transfer_nah)}, cfg
        )

        clean_s = _parse_opt_p2tr(p.get("sender_address"), "Sender address")
        sender_cid = _parse_opt_hex16(
            p.get("sender_channel_id") or p.get("channel_id"), "Sender 2-of-2 account ID"
        )
        raw_recip = str(p.get("recipient_address") or "").strip()
        clean_r = self._validate_user_recipient_address(raw_recip) if raw_recip else ""
        recip_cid = _parse_opt_hex16(p.get("recipient_channel_id"), "Recipient 2-of-2 account ID")

        dest_url = _resolve_remote_dest_url(p, cfg)
        st_sync = self.node.get_sync_state()
        eff_tip = int(st_sync["effective_tip"] or st_sync["btc_tip"] or 950_000)

        with self.db.read_cursor() as rcur:
            p_row = self.db.get_pocket_ro(rcur, clean_s) if clean_s else None
            if sender_cid:
                ch_row = self.db.get_channel_ro(rcur, sender_cid)
            elif clean_s:
                ch_row = rcur.execute(
                    "SELECT * FROM channels WHERE user_address = ? AND status = 'ACTIVE' "
                    "AND htlc_amount_nah = 0 ORDER BY user_nah DESC LIMIT 1",
                    (clean_s,),
                ).fetchone()
            else:
                ch_row = None

            ch_ppm = effective_channel_fee_ppm(ch_row, cfg)
            pk_ppm = int(cfg.send_fee_ppm)
            free_v = self.db.free_vault_nah_ro(rcur, now_ts, cfg)

            if (
                not dest_url and recip_cid and clean_s and clean_r
                and clean_s == clean_r and rail in ("AUTO", "POCKET_TO_CHANNEL", "REFILL")
            ):
                room = self._channel_inbound_room_if_ready_ro(
                    rcur, self.db.get_channel_ro(rcur, recip_cid)
                )
                if room >= amt:
                    return _format_offchain_quote(
                        "POCKET_TO_CHANNEL", amt, channel_receiving_room_nah=room
                    )

            needs_htlc = bool(
                dest_url or recip_cid or p.get("payment_hash_hex")
                or rail in ("HTLC", "POCKET_HTLC", "CHANNEL_HTLC", "BRIDGE")
            )
            if not needs_htlc:
                recip_pocket_ok, recip_err = True, ""
                if clean_r:
                    try:
                        self.db.assert_recipient_pocket_can_receive_ro(rcur, clean_r, amt, cfg)
                    except ValueError as exc:
                        recip_pocket_ok, recip_err = False, str(exc)

                bounds = self.db.compute_pocket_spendable_bounds(
                    rcur, clean_s, p_row, pk_ppm, cfg, bridge_fee_ppm=0
                )
                _, _, tot_f = compute_pocket_send_fee_nah(amt, pk_ppm, 0)
                tot_f = _apply_full_sweep_quote_fee(amt, tot_f, p_row, bounds)

                ch_f = compute_operator_fee_nah(amt, ch_ppm)
                pk_funded = bool(p_row is None or int(bounds["max_spendable_send_nah"]) >= amt)
                ch_funded = bool(
                    _is_channel_ready_no_htlc(ch_row)
                    and int(ch_row["user_nah"]) >= (amt + ch_f)
                    and free_v >= amt
                )

                use_ch = (
                    rail == "CHANNEL_TO_POCKET"
                    or (rail == "AUTO" and not (p_row is not None and pk_funded) and ch_funded)
                )
                out = _format_offchain_quote(
                    ("CHANNEL_TO_POCKET" if use_ch else "POCKET_TO_POCKET"),
                    amt, (ch_f if use_ch else tot_f),
                    recipient_eligible=recip_pocket_ok,
                    pocket_bounds=bounds,
                )
                if recip_err:
                    out["recipient_note"] = recip_err
                return out

            prefer_ch = bool(
                rail == "CHANNEL_HTLC"
                or (
                    rail in ("AUTO", "HTLC", "BRIDGE")
                    and ch_row is not None
                    and (p_row is None or int(p_row["nah_balance"]) < amt)
                )
            )
            src_mode = "CHANNEL" if prefer_ch else "POCKET"
            eff_src_ppm = ch_ppm if src_mode == "CHANNEL" else pk_ppm

            if not clean_r:
                br_ppm, b_id = 0, ""
                if dest_url and pub_u:
                    b_list = self.db.list_active_bridges_ro(
                        rcur, now_ts, source_url=pub_u,
                        dest_url=dest_url, amount_nah=amt, cfg=cfg, limit=1,
                    )
                    if not b_list:
                        raise ValueError("No active cross-Station connector is available for this destination and amount")
                    br_ppm, b_id = int(b_list[0]["fee_ppm"]), b_list[0]["bridge_id"]
                loc_f, br_f, _ = compute_pocket_send_fee_nah(amt, eff_src_ppm, br_ppm)
                return _format_htlc_quote_response(src_mode, dest_url, b_id, amt, loc_f, br_f)

        quote_body = {
            **p,
            "recipient_address": clean_r,
            "recipient_channel_id": recip_cid,
            "dest_station_url": dest_url,
        }
        plan = self.resolve_outbound_htlc_target(
            quote_body, (clean_s or clean_r), amt, eff_tip, now_ts,
            source_type=src_mode,
            base_fee_ppm=eff_src_ppm,
            exclude_cid=(ch_row["channel_id"] if (src_mode == "CHANNEL" and ch_row is not None) else ""),
            require_cltv=False,
        )
        tot_fee = int(plan["total_debit_nah"]) - amt

        with self.db.read_cursor() as rcur:
            bounds = self.db.compute_pocket_spendable_bounds(
                rcur, clean_s, p_row, pk_ppm, cfg,
                bridge_fee_ppm=int(plan["bridge_fee_ppm"]),
            )

        if src_mode == "POCKET":
            tot_fee = _apply_full_sweep_quote_fee(amt, tot_fee, p_row, bounds)
        br_fee = int(plan["bridge_fee_nah"])

        return _format_htlc_quote_response(
            src_mode, plan["dest_station_url"], plan["bridge_id"],
            amt, tot_fee - br_fee, br_fee,
            target_address=plan["target_address"],
            target_channel_id=plan["target_channel_id"],
            recommended_cltv_expiry=int(plan["recommended_min_cltv"]),
            downstream_cltv=int(plan["downstream_cltv"]),
            pocket_bounds=bounds,
        )


__all__ = [
    "MAX_FUNDING_INPUTS", "MAX_GOSSIP_PROBES_PER_CYCLE",
    "MAX_PEER_BOND_TX_FETCHES", "MAX_PEER_HTTP_BYTES",
    "PEER_ANNOUNCE_RATE_LIMIT_PER_MIN", "PEER_HTTP_TIMEOUT_SEC",
    "PeerHttpError", "StationNodeClient", "StationPeersMixin",
    "clear_peer_gossip_state", "init_peer_gossip_state", "is_3conf_spend",
    "peer_gossip_interval_sec", "resolve_utxo_confs",
]


if __name__ == "__main__":
    print(f"nah_back_network.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
