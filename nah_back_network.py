#!/usr/bin/env python3
"""
nah_back_network.py (v8.0 — Consensus NodeClient, 4-Hop Bond Verifier & Peer HTTP)
High-level timechain verification and peer-to-peer transport client (NodeClient,
inheriting NodeSyncMixin) for the nah Micro-Bank Station:
DNS-pinned SSRF-immune HTTPS/HTTP peer Station requests, exact Decimal BTC-to-
satoshi output and undo-prevout resolution, 3-confirmation user coin and nah-
burn-preventing BTC fee-coin verifiers, 2-of-2 funding consensus state machine
checks, quorum-verified address and Vault UTXO discovery, conservation-bounded
4-hop mempool-ancestor peer Vault bond verification, and Bitcoin L1 directory
beacon discovery.
Requires Files 1, 2, and 8 (nah_back_keys, nah_back_rules, nah_back_sync).
"""

from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import http.client
import json
import socket
import ssl
import time
import urllib.parse

from nah_back_keys import (
    BEACON_ADDRESS, BEACON_SPK, EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS,
    MAX_BOND_UTXO_HINTS, MAX_CIRCULATING_NAHS, MAX_SATS_SUPPLY,
    MAX_VAULT_MEMPOOL_DEPTH, MIN_L1_CONFIRMATIONS, MIN_USER_SAT_UTXO, P2A_SPK,
    RUNE_BLOCK, STATION_VERSION, confirmed_depth, decode_p2tr_address,
    encode_bech32m_p2tr, is_hex64, lift_x, normalize_p2tr_address, p2tr_spk,
    parse_raw_segwit_tx, parse_strict_hex, parse_strict_int,
)
from nah_back_rules import (
    allocate_capped_runestone_outputs, extract_json_block_height,
    extract_l1_beacon_station_url, extract_utxo_txid_vout,
    is_restricted_ip_address, match_vout_entry, normalize_bond_utxo_hints,
    normalize_peer_station_url, parse_strict_json, safe_nonneg_int,
    sanitize_log_str,
)
from nah_back_sync import MAX_EXPLORER_JSON_BYTES, NodeSyncMixin

# ==============================================================================
# IMMUTABLE PEER TRANSPORT & DISCOVERY CONSTANTS
# ==============================================================================
MAX_PEER_JSON_BYTES = 524_288
PEER_HTTP_TIMEOUT_SEC = 6.0
MAX_PINNED_CONNECT_IPS = 3
MAX_BEACON_DISCOVERY_URLS = 64
MAX_BEACON_SCAN_TXS = 128

_SAT_MULT = Decimal(100_000_000)
_SAT_QUANT = Decimal("1")


# === 1. EXACT DECIMAL SATOSHI PARSERS & OUTPUT SCRIPT NORMALIZERS ===
def _btc_to_sats_exact(val):
    if isinstance(val, bool) or val is None:
        return None
    try:
        d = (Decimal(str(val).strip()) * _SAT_MULT).quantize(_SAT_QUANT, rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError):
        return None
    sats = int(d)
    return sats if 0 <= sats <= MAX_SATS_SUPPLY else None


def _spk_to_p2tr_address(spk_bytes):
    b = bytes(spk_bytes or b"")
    if len(b) == 34 and b[:2] == b"\x51\x20" and lift_x(b[2:]) is not None:
        return encode_bech32m_p2tr(b[2:])
    return ""


def _extract_vout_sats_and_spk(out_obj):
    """Extracts (sats_int, spk_bytes) unambiguously across Esplora, Bitcoin Core RPC & nah-core JSON."""
    if not isinstance(out_obj, dict):
        return None, b""

    spk_sub = out_obj.get("scriptPubKey")
    has_core_spk = isinstance(spk_sub, dict)
    raw_spk = (
        spk_sub.get("hex") if has_core_spk
        else (
            out_obj.get("scriptpubkey")
            or out_obj.get("script_pubkey")
            or out_obj.get("spk_hex")
            or ""
        )
    )
    spk_clean = str(raw_spk or "").strip()
    if not spk_clean or (len(spk_clean) % 2) != 0:
        spk_bytes = b""
    else:
        try:
            spk_bytes = bytes.fromhex(spk_clean)
        except ValueError:
            spk_bytes = b""

    for k in ("sats_value", "sats", "value_sats"):
        if out_obj.get(k) is not None:
            s = safe_nonneg_int(out_obj[k])
            if s is not None and s <= MAX_SATS_SUPPLY:
                return int(s), spk_bytes

    if "value" in out_obj and out_obj["value"] is not None:
        v = out_obj["value"]
        if has_core_spk or isinstance(v, float) or (isinstance(v, str) and "." in v):
            s = _btc_to_sats_exact(v)
        else:
            s = safe_nonneg_int(v)
        if s is not None and s <= MAX_SATS_SUPPLY:
            return int(s), spk_bytes

    return None, spk_bytes


# === 2. SSRF-SAFE DNS-PINNED PEER STATION HTTP TRANSPORT ===
class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects TCP directly to a pre-validated IP literal so DNS rebinding is impossible."""

    def __init__(self, pinned_ip, family, port, timeout):
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip
        self._family = family

    def connect(self):
        sock = socket.socket(self._family, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self._pinned_ip, self.port))
        except BaseException:
            sock.close()
            raise
        self.sock = sock


class _PinnedHTTPSConnection(_PinnedHTTPConnection):
    """Wraps a DNS-pinned TCP socket with TLS SNI and hostname certificate verification."""

    def __init__(self, pinned_ip, family, port, server_hostname, ssl_ctx, timeout):
        super().__init__(pinned_ip, family, port, timeout)
        self._server_hostname = server_hostname
        self._ssl_ctx = ssl_ctx

    def connect(self):
        super().connect()
        try:
            self.sock = self._ssl_ctx.wrap_socket(
                self.sock, server_hostname=self._server_hostname
            )
        except BaseException:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
            raise


def _normalize_peer_api_path(base_path, rel_path):
    raw_rel = str(rel_path or "").strip()
    if not raw_rel or any(ord(c) <= 32 or ord(c) >= 127 for c in raw_rel):
        raise ValueError("Peer Station request path is invalid")
    p_part, sep, q_part = raw_rel.partition("?")
    if "#" in raw_rel or ".." in p_part.split("/"):
        raise ValueError("Peer Station request path is invalid")
    clean_rel = "/" + p_part.lstrip("/")
    if not clean_rel.startswith("/station/v1/"):
        clean_rel = "/station/v1" + clean_rel
    full_p = ((base_path or "").rstrip("/") + clean_rel) or "/"
    return f"{full_p}?{q_part}" if sep else full_p


def resolve_pinned_peer_targets(station_url, allow_loopback_http=False):
    """Validates peer URL & resolves every DNS A/AAAA record against SSRF IP restrictions."""
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    parts = urllib.parse.urlsplit(norm_u)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    def_port = 443 if scheme == "https" else 80
    port = int(parts.port or def_port)

    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Could not resolve peer Station hostname ({sanitize_log_str(exc, 80)})")
    if not infos:
        raise ValueError("Peer Station hostname did not resolve to any IP address")

    targets = []
    seen_ips = set()
    for fam, _, _, _, sockaddr in infos:
        if fam not in (socket.AF_INET, socket.AF_INET6) or not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if is_restricted_ip_address(
            ip_str, allow_private=False, allow_loopback=bool(allow_loopback_http)
        ):
            raise ValueError(
                f"Peer Station hostname resolved to a restricted network address ({sanitize_log_str(ip_str, 48)})"
            )
        if ip_str not in seen_ips:
            seen_ips.add(ip_str)
            targets.append((fam, ip_str))

    if not targets:
        raise ValueError("Peer Station hostname did not resolve to a supported IPv4/IPv6 address")

    host_fmt = f"[{host}]" if ":" in host else host
    host_hdr = f"{host_fmt}:{port}" if port != def_port else host_fmt
    return {
        "station_url": norm_u,
        "scheme": scheme,
        "host": host,
        "port": port,
        "base_path": parts.path or "",
        "host_header": host_hdr,
        "targets": targets[:MAX_PINNED_CONNECT_IPS],
    }


def peer_http_request_json(
    station_url, rel_path, method="GET", payload_dict=None,
    timeout=PEER_HTTP_TIMEOUT_SEC, allow_loopback_http=False,
    max_bytes=MAX_PEER_JSON_BYTES,
):
    """Executes a redirect-blocking, DNS-pinned JSON HTTP/1.1 request to a peer Station."""
    verb = str(method or "GET").strip().upper()
    if verb not in ("GET", "POST"):
        raise ValueError("Unsupported peer Station HTTP method")

    resolved = resolve_pinned_peer_targets(station_url, allow_loopback_http=allow_loopback_http)
    req_path = _normalize_peer_api_path(resolved["base_path"], rel_path)
    eff_to = max(1.0, float(timeout))
    cap = max(1024, int(max_bytes))

    body_bytes = None
    headers = {
        "Host": resolved["host_header"],
        "User-Agent": f"nah-station/{STATION_VERSION}",
        "Accept": "application/json",
        "Connection": "close",
    }
    if verb == "POST":
        body_bytes = json.dumps(payload_dict or {}, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(body_bytes))

    ssl_ctx = ssl.create_default_context() if resolved["scheme"] == "https" else None
    last_conn_err = None

    for fam, pinned_ip in resolved["targets"]:
        t0 = time.monotonic()
        if ssl_ctx is not None:
            conn = _PinnedHTTPSConnection(
                pinned_ip, fam, resolved["port"], resolved["host"], ssl_ctx, eff_to
            )
        else:
            conn = _PinnedHTTPConnection(pinned_ip, fam, resolved["port"], eff_to)

        try:
            conn.request(verb, req_path, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if 300 <= status < 400:
                raise ValueError(f"Peer Station HTTP redirects are blocked (HTTP {status})")
            raw = resp.read(cap + 1)
            if len(raw) > cap:
                raise ValueError(f"Peer Station response exceeded {cap:,}-byte safety limit")
            lat_ms = round(max(0.1, (time.monotonic() - t0) * 1000.0), 2)

            if not (200 <= status < 300):
                err_msg = f"HTTP {status}"
                try:
                    err_obj = parse_strict_json(raw)
                    if err_obj.get("error"):
                        err_msg = sanitize_log_str(err_obj["error"], 140)
                except ValueError:
                    pass
                raise ValueError(f"Peer Station rejected request: {err_msg}")

            return parse_strict_json(raw), lat_ms
        except ValueError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            last_conn_err = exc
            continue
        finally:
            try:
                conn.close()
            except OSError:
                pass

    raise ValueError(
        f"Peer Station is unreachable ({sanitize_log_str(last_conn_err or 'connection failed', 100)})"
    )


# === 3. CONSENSUS NODE CLIENT, PEER WRAPPERS & PREVOUT INSPECTORS ===
class NodeClient(NodeSyncMixin):
    """Consensus Bitcoin timechain, nah explorer & SSRF-pinned peer Station client."""

    def __init__(self, cfg, mocks=None):
        self._init_sync_state(cfg, mocks)

    def close(self):
        self._close_sync_resources()

    def _allow_loopback_peers(self):
        return bool(getattr(self.cfg, "allow_loopback_peers", False))

    def fetch_peer_json(self, station_url, rel_path, timeout=PEER_HTTP_TIMEOUT_SEC):
        norm_u = normalize_peer_station_url(
            station_url, allow_loopback_http=self._allow_loopback_peers()
        )
        if "peer_get_fn" in self._mocks:
            res = self._mocks["peer_get_fn"](norm_u, rel_path)
            if isinstance(res, tuple) and len(res) == 2:
                return dict(res[0]), float(res[1])
            return dict(res), 5.0
        if self._mocks:
            raise ValueError("Peer Station network access is mocked offline")
        return peer_http_request_json(
            norm_u, rel_path, method="GET", timeout=timeout,
            allow_loopback_http=self._allow_loopback_peers(),
        )

    def post_peer_json(self, station_url, rel_path, payload_dict, timeout=PEER_HTTP_TIMEOUT_SEC):
        norm_u = normalize_peer_station_url(
            station_url, allow_loopback_http=self._allow_loopback_peers()
        )
        if "peer_post_fn" in self._mocks:
            res = self._mocks["peer_post_fn"](norm_u, rel_path, dict(payload_dict or {}))
            if isinstance(res, tuple) and len(res) == 2:
                return dict(res[0]), float(res[1])
            return dict(res), 5.0
        if self._mocks:
            raise ValueError("Peer Station network access is mocked offline")
        return peer_http_request_json(
            norm_u, rel_path, method="POST", payload_dict=payload_dict,
            timeout=timeout, allow_loopback_http=self._allow_loopback_peers(),
        )

    def _resolve_mock_tx_confs(self, tx_low, btc_tip):
        if "tx_info_fn" in self._mocks:
            info = self._mocks["tx_info_fn"](tx_low)
            if isinstance(info, dict):
                bh = extract_json_block_height(info, btc_tip=btc_tip)
                confs = safe_nonneg_int(info.get("confirmations"))
                if confs is None:
                    confs = confirmed_depth(bh, btc_tip) if bh >= RUNE_BLOCK else 0
                is_c = bool(info.get("confirmed", confs > 0))
                if not is_c:
                    return False, 0, 0
                eff_bh = bh if bh > 0 else (max(1, btc_tip - int(confs) + 1) if (confs > 0 and btc_tip >= RUNE_BLOCK) else 0)
                return True, eff_bh, int(confs)
        if "tx_confirmations_fn" in self._mocks:
            confs = max(0, int(self._mocks["tx_confirmations_fn"](tx_low)))
            if confs <= 0:
                return False, 0, 0
            bh = max(1, btc_tip - confs + 1) if btc_tip >= RUNE_BLOCK else RUNE_BLOCK
            return True, bh, confs
        unconf_set = self._mocks.get("unconfirmed_txids") or ()
        if tx_low in {str(x).lower() for x in unconf_set}:
            return False, 0, 0
        def_c = MIN_L1_CONFIRMATIONS
        bh = max(RUNE_BLOCK, btc_tip - def_c + 1) if btc_tip >= RUNE_BLOCK else RUNE_BLOCK
        return True, bh, def_c

    def get_tx_output_details(self, txid, vout, check_spend=True, candidate_spenders=()):
        """Inspects txid:vout value, scriptPubKey, confirmations & spend state across RPC, HTTP & mocks."""
        tx_low = str(txid or "").strip().lower()
        vo_i = int(vout)
        missing = {
            "exists": False, "txid": tx_low, "vout": vo_i, "sats_value": 0,
            "spk_bytes": b"", "address": "", "confirmed": False,
            "block_height": 0, "confirmations": 0, "spend_state": "TX_MISSING",
            "spent_by_txid": "", "spent_block_height": 0,
        }
        if not is_hex64(tx_low) or vo_i < 0:
            return missing

        _, btc_tip = self.live_tips()

        if self._mocks:
            sats_v, spk_b = None, b""
            is_conf, bh, confs = False, 0, 0
            if "tx_info_fn" in self._mocks:
                info = self._mocks["tx_info_fn"](tx_low)
                if isinstance(info, dict):
                    outs = info.get("vout") if isinstance(info.get("vout"), list) else info.get("outputs")
                    matched = match_vout_entry(outs, vo_i) if isinstance(outs, list) else None
                    if matched is not None:
                        sats_v, spk_b = _extract_vout_sats_and_spk(matched)
            if sats_v is None:
                raw_h = self.fetch_raw_tx_safe(tx_low)
                if not raw_h:
                    return missing
                ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
                if vo_i >= len(ptx["outputs"]):
                    return missing
                sats_v, spk_b = int(ptx["outputs"][vo_i][0]), bytes(ptx["outputs"][vo_i][1])
            is_conf, bh, confs = self._resolve_mock_tx_confs(tx_low, btc_tip)
            sp_state, sp_tx, sp_bh = (
                self.check_outspend(tx_low, vo_i, candidate_txids=candidate_spenders)
                if check_spend else ("UNKNOWN", "", 0)
            )
            if sp_state == "TX_MISSING":
                return missing
            return {
                "exists": True, "txid": tx_low, "vout": vo_i,
                "sats_value": int(sats_v), "spk_bytes": bytes(spk_b),
                "address": _spk_to_p2tr_address(spk_b),
                "confirmed": bool(is_conf), "block_height": int(bh),
                "confirmations": int(confs), "spend_state": sp_state,
                "spent_by_txid": sp_tx, "spent_block_height": int(sp_bh),
            }

        # 1. Local Bitcoin Core RPC fast path (pruned-safe via chainstate gettxout + verbosity-2)
        if self._btc_rpc is not None:
            try:
                utxo_mem = self._btc_rpc.get_txout(tx_low, vo_i, include_mempool=True)
                if isinstance(utxo_mem, dict):
                    sats_v, spk_b = _extract_vout_sats_and_spk(utxo_mem)
                    if sats_v is not None and spk_b:
                        confs = safe_nonneg_int(utxo_mem.get("confirmations")) or 0
                        bh = max(1, btc_tip - confs + 1) if (confs > 0 and btc_tip >= RUNE_BLOCK) else 0
                        return {
                            "exists": True, "txid": tx_low, "vout": vo_i,
                            "sats_value": int(sats_v), "spk_bytes": spk_b,
                            "address": _spk_to_p2tr_address(spk_b),
                            "confirmed": bool(confs > 0), "block_height": int(bh),
                            "confirmations": int(confs), "spend_state": "UNSPENT",
                            "spent_by_txid": "", "spent_block_height": 0,
                        }
                utxo_conf = self._btc_rpc.get_txout(tx_low, vo_i, include_mempool=False)
                if isinstance(utxo_conf, dict):
                    sats_v, spk_b = _extract_vout_sats_and_spk(utxo_conf)
                    if sats_v is not None and spk_b:
                        confs = safe_nonneg_int(utxo_conf.get("confirmations")) or 0
                        bh = max(1, btc_tip - confs + 1) if (confs > 0 and btc_tip >= RUNE_BLOCK) else 0
                        sp_state, sp_tx, sp_bh = (
                            self.check_outspend(tx_low, vo_i, candidate_txids=candidate_spenders)
                            if check_spend else ("SPENT_MEMPOOL", "", 0)
                        )
                        return {
                            "exists": True, "txid": tx_low, "vout": vo_i,
                            "sats_value": int(sats_v), "spk_bytes": spk_b,
                            "address": _spk_to_p2tr_address(spk_b),
                            "confirmed": bool(confs > 0), "block_height": int(bh),
                            "confirmations": int(confs), "spend_state": sp_state,
                            "spent_by_txid": sp_tx, "spent_block_height": int(sp_bh),
                        }
                raw_v = self._btc_rpc.get_verbose_tx_pruned_safe(tx_low)
                if isinstance(raw_v, dict):
                    matched = match_vout_entry(raw_v.get("vout"), vo_i)
                    if matched is None:
                        return missing
                    sats_v, spk_b = _extract_vout_sats_and_spk(matched)
                    if sats_v is not None:
                        confs = safe_nonneg_int(raw_v.get("confirmations")) or 0
                        bh = safe_nonneg_int(raw_v.get("_resolved_bh")) or (
                            max(1, btc_tip - confs + 1) if (confs > 0 and btc_tip >= RUNE_BLOCK) else 0
                        )
                        sp_state, sp_tx, sp_bh = (
                            self.check_outspend(tx_low, vo_i, candidate_txids=candidate_spenders)
                            if check_spend else ("UNKNOWN", "", 0)
                        )
                        return {
                            "exists": True, "txid": tx_low, "vout": vo_i,
                            "sats_value": int(sats_v), "spk_bytes": spk_b,
                            "address": _spk_to_p2tr_address(spk_b),
                            "confirmed": bool(confs > 0), "block_height": int(bh),
                            "confirmations": int(confs), "spend_state": sp_state,
                            "spent_by_txid": sp_tx, "spent_block_height": int(sp_bh),
                        }
            except Exception:
                pass

        # 2. HTTP Explorer /tx/<txid> lookup with raw-hex fallback
        tx_obj = None
        saw_404_all = bool(self._btc_http_bases)
        for base in self._ordered_btc_bases():
            st, obj = self._http_fetch_base(
                "btc", base, (f"/tx/{tx_low}", f"/api/v1/tx/{tx_low}"),
                timeout=5.0, expect_json=True,
            )
            if st == "OK" and isinstance(obj, dict):
                tx_obj = obj
                saw_404_all = False
                break
            if st != "NOT_FOUND":
                saw_404_all = False

        sats_v, spk_b = None, b""
        is_conf, bh, confs = False, 0, 0
        if isinstance(tx_obj, dict):
            outs = tx_obj.get("vout") if isinstance(tx_obj.get("vout"), list) else tx_obj.get("outputs")
            if isinstance(outs, list):
                matched = match_vout_entry(outs, vo_i)
                if matched is None:
                    return missing
                sats_v, spk_b = _extract_vout_sats_and_spk(matched)
            bh = extract_json_block_height(tx_obj, btc_tip=btc_tip)
            st_sub = tx_obj.get("status") if isinstance(tx_obj.get("status"), dict) else {}
            if "confirmed" in st_sub:
                is_conf = bool(st_sub.get("confirmed"))
            elif "confirmed" in tx_obj:
                is_conf = bool(tx_obj.get("confirmed"))
            else:
                is_conf = bool(bh > 0 or (safe_nonneg_int(tx_obj.get("confirmations")) or 0) > 0)
            confs = safe_nonneg_int(tx_obj.get("confirmations"))
            if confs is None:
                confs = confirmed_depth(bh, btc_tip) if (is_conf and bh >= RUNE_BLOCK) else (1 if is_conf else 0)

        if sats_v is None or (not spk_b and sats_v > 0):
            raw_h = self.fetch_raw_tx_safe(tx_low, block_height=bh)
            if not raw_h:
                if saw_404_all or (self.is_pruned_rpc_only and tx_obj is None):
                    return missing
                raise ValueError("Bitcoin explorer is temporarily unavailable")
            ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            if vo_i >= len(ptx["outputs"]):
                return missing
            sats_v, spk_b = int(ptx["outputs"][vo_i][0]), bytes(ptx["outputs"][vo_i][1])
            if tx_obj is None:
                c_pruned = self.get_tx_confirmations_pruned_safe(tx_low, max_vout=max(12, vo_i + 1))
                if c_pruned > 0:
                    is_conf = True
                    confs = c_pruned
                    bh = max(1, btc_tip - c_pruned + 1) if btc_tip >= RUNE_BLOCK else 0

        sp_state, sp_tx, sp_bh = (
            self.check_outspend(tx_low, vo_i, candidate_txids=candidate_spenders)
            if check_spend else ("UNKNOWN", "", 0)
        )
        return {
            "exists": True, "txid": tx_low, "vout": vo_i,
            "sats_value": int(sats_v), "spk_bytes": bytes(spk_b),
            "address": _spk_to_p2tr_address(spk_b),
            "confirmed": bool(is_conf), "block_height": int(bh),
            "confirmations": int(confs), "spend_state": sp_state,
            "spent_by_txid": sp_tx, "spent_block_height": int(sp_bh),
        }

    def _extract_embedded_tx_prevouts(self, tx_obj, inputs):
        if not isinstance(tx_obj, dict):
            return None
        vins = tx_obj.get("vin") if isinstance(tx_obj.get("vin"), list) else tx_obj.get("inputs")
        if not isinstance(vins, list) or len(vins) != len(inputs):
            return None
        resolved = []
        for (want_tx, want_vo), vin in zip(inputs, vins):
            if not isinstance(vin, dict):
                return None
            v_tx = str(vin.get("txid") or vin.get("tx_hash") or "").strip().lower()
            v_vo = safe_nonneg_int(vin.get("vout") if vin.get("vout") is not None else vin.get("output_index"))
            if v_tx != want_tx or v_vo != want_vo:
                return None
            prev = vin.get("prevout") if isinstance(vin.get("prevout"), dict) else None
            if prev is None:
                return None
            sats_v, spk_b = _extract_vout_sats_and_spk(prev)
            if sats_v is None or not spk_b:
                return None
            bh = safe_nonneg_int(prev.get("height") or prev.get("block_height")) or 0
            resolved.append((int(sats_v), bytes(spk_b), int(bh)))
        return resolved

    def _resolve_inputs_with_heights(self, raw_inputs, spending_txid=""):
        clean_ins = []
        for item in (raw_inputs or ()):
            tl, vi = extract_utxo_txid_vout(item)
            if not tl or vi < 0:
                raise ValueError("Invalid transaction input reference")
            clean_ins.append((tl, int(vi)))
        if not clean_ins:
            return []

        sp_tx = str(spending_txid or "").strip().lower()
        if is_hex64(sp_tx):
            if self._mocks and "tx_info_fn" in self._mocks:
                emb = self._extract_embedded_tx_prevouts(self._mocks["tx_info_fn"](sp_tx), clean_ins)
                if emb is not None:
                    return emb
            elif not self._mocks:
                if self._btc_rpc is not None:
                    try:
                        emb = self._extract_embedded_tx_prevouts(
                            self._btc_rpc.get_verbose_tx_pruned_safe(sp_tx), clean_ins
                        )
                        if emb is not None:
                            return emb
                    except Exception:
                        pass
                for base in self._ordered_btc_bases():
                    st, obj = self._http_fetch_base(
                        "btc", base, (f"/tx/{sp_tx}", f"/api/v1/tx/{sp_tx}"),
                        timeout=5.0, expect_json=True,
                    )
                    if st == "OK" and isinstance(obj, dict):
                        emb = self._extract_embedded_tx_prevouts(obj, clean_ins)
                        if emb is not None:
                            return emb
                        break

        out = []
        for in_tx, in_vo in clean_ins:
            det = self.get_tx_output_details(in_tx, in_vo, check_spend=False)
            if not det["exists"] or not det["spk_bytes"]:
                raise ValueError(f"Transaction input coin {in_tx}:{in_vo} could not be found on Bitcoin")
            out.append((int(det["sats_value"]), bytes(det["spk_bytes"]), int(det["block_height"])))
        return out

    def resolve_tx_input_prevouts(self, inputs, spending_txid=""):
        """Resolves [(sats_value, spk_bytes), ...] for all inputs (1-call undo-prevout safe on pruned nodes)."""
        return [
            (sats_v, spk_b)
            for sats_v, spk_b, _ in self._resolve_inputs_with_heights(inputs, spending_txid=spending_txid)
        ]

    # === 4. CONSENSUS USER COIN, FUNDING OUTPUT & WALLET UTXO VERIFIERS ===
    def verify_user_utxos_l1(
        self, outpoint_pairs, user_address, min_confs=MIN_L1_CONFIRMATIONS,
        forbid_nah=False, min_coin_sats=INTERNAL_CARRIER_SATS,
    ):
        """Verifies user-selected coins are unspent, >=3-conf, owned by user_address & safe against accidental nah burns."""
        clean_u = normalize_p2tr_address(user_address, "Wallet address")
        pk_u32 = decode_p2tr_address(clean_u)
        want_spk = p2tr_spk(pk_u32)

        tips = self.synced_dual_tip()
        if tips is None:
            raise ValueError("Station is catching up with the latest Bitcoin block — retry in a few seconds")
        _, _, dual_tip = tips
        req_confs = max(1, int(min_confs))
        eff_min_sats = max(MIN_USER_SAT_UTXO if forbid_nah else INTERNAL_CARRIER_SATS, int(min_coin_sats))

        verified = []
        seen = set()
        for item in (outpoint_pairs or ()):
            tx_l, vo_i = extract_utxo_txid_vout(item)
            if not tx_l or vo_i < 0:
                raise ValueError("Invalid wallet coin reference")
            op = f"{tx_l}:{vo_i}"
            if op in seen:
                raise ValueError(f"Duplicate wallet coin selected ({op})")
            seen.add(op)

            det = self.get_tx_output_details(tx_l, vo_i, check_spend=True)
            if not det["exists"] or det["spend_state"] == "TX_MISSING":
                raise ValueError(f"Selected wallet coin {op} was not found on Bitcoin")
            if det["spend_state"] != "UNSPENT":
                raise ValueError(f"Selected wallet coin {op} has already been spent")
            if det["spk_bytes"] != want_spk:
                raise ValueError(f"Selected wallet coin {op} does not belong to {clean_u}")
            if int(det["sats_value"]) < eff_min_sats:
                raise ValueError(
                    f"Selected wallet coin {op} ({int(det['sats_value']):,} sats) is below the "
                    f"{eff_min_sats:,}-sat minimum"
                )

            bh = int(det["block_height"])
            eff_confs = (
                min(int(det["confirmations"]), confirmed_depth(bh, dual_tip))
                if bh >= RUNE_BLOCK else int(det["confirmations"])
            )
            if not det["confirmed"] or eff_confs < req_confs:
                raise ValueError(
                    f"Selected wallet coin {op} has {eff_confs}/{req_confs} Bitcoin confirmations — "
                    f"wait for {req_confs} confirmations and try again"
                )

            nah_res = self.query_tx_output_nah(tx_l, vo_i, clean_addr=clean_u, unspent_verified=True)
            if nah_res is None:
                raise ValueError("nah balance explorer is catching up — retry in a few seconds")
            nah_amt, idx_tip = int(nah_res[0]), int(nah_res[1])
            if bh >= RUNE_BLOCK and confirmed_depth(bh, idx_tip) < req_confs:
                raise ValueError("nah balance explorer is finishing 3-confirmation verification — retry shortly")
            if forbid_nah and nah_amt > 0:
                raise ValueError(
                    f"Selected BTC fee coin {op} carries {nah_amt:,} nah and cannot be spent as plain BTC network gas"
                )

            verified.append({
                "outpoint": op,
                "txid": tx_l,
                "vout": vo_i,
                "sats_value": int(det["sats_value"]),
                "nah_amount": nah_amt,
                "confirmations": eff_confs,
                "block_height": bh,
            })

        if not verified:
            raise ValueError("Select at least one confirmed wallet coin")
        return verified

    def verify_funding_output_l1(
        self, funding_txid, funding_vout, expected_spk,
        expected_sats, expected_nah, min_confs=MIN_L1_CONFIRMATIONS,
    ):
        """Evaluates a 2-of-2 deposit coin on Bitcoin L1 -> SYNCING | MISSING | SPENT | MISMATCH | CONFIRMING | CONFIRMED_VALID."""
        f_tx = parse_strict_hex(funding_txid, 32, "Account funding transaction ID").hex()
        f_vo = parse_strict_int(funding_vout, "Account funding output number", 0, 65535)
        exp_spk = bytes(expected_spk)
        exp_sats = int(expected_sats)
        exp_nah = int(expected_nah)
        req_confs = max(1, int(min_confs))

        tips = self.synced_dual_tip()
        if tips is None:
            return {"state": "SYNCING"}
        _, _, dual_tip = tips

        try:
            det = self.get_tx_output_details(f_tx, f_vo, check_spend=True)
        except ValueError:
            return {"state": "SYNCING"}

        if not det["exists"] or det["spend_state"] == "TX_MISSING":
            return {"state": "MISSING"}
        if det["spend_state"] in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
            return {
                "state": "SPENT",
                "spend_state": det["spend_state"],
                "spent_by_txid": det["spent_by_txid"],
                "spent_block_height": int(det["spent_block_height"]),
            }
        if det["spend_state"] != "UNSPENT":
            return {"state": "SYNCING"}

        act_sats = int(det["sats_value"])
        spk_ok = (det["spk_bytes"] == exp_spk)
        bh = int(det["block_height"])
        eff_confs = (
            min(int(det["confirmations"]), confirmed_depth(bh, dual_tip))
            if bh >= RUNE_BLOCK else int(det["confirmations"])
        )

        f_addr = _spk_to_p2tr_address(exp_spk)
        if not spk_ok or act_sats != exp_sats:
            act_nah = 0
            if spk_ok and det["confirmed"] and eff_confs >= req_confs:
                nah_res = self.query_tx_output_nah(f_tx, f_vo, clean_addr=f_addr, unspent_verified=True)
                if nah_res is None:
                    return {"state": "SYNCING"}
                act_nah = int(nah_res[0])
            return {
                "state": "MISMATCH",
                "spk_match": spk_ok,
                "actual_sats": act_sats,
                "actual_nah": act_nah,
                "confirmed": bool(det["confirmed"]),
                "confirmations": eff_confs,
                "block_height": bh,
            }

        if not det["confirmed"] or eff_confs < req_confs:
            return {
                "state": "CONFIRMING",
                "confirmations": eff_confs,
                "actual_sats": act_sats,
                "block_height": bh,
            }

        nah_res = self.query_tx_output_nah(f_tx, f_vo, clean_addr=f_addr, unspent_verified=True)
        if nah_res is None:
            return {"state": "SYNCING"}
        act_nah, idx_tip = int(nah_res[0]), int(nah_res[1])
        if bh >= RUNE_BLOCK and confirmed_depth(bh, idx_tip) < req_confs:
            return {"state": "CONFIRMING", "confirmations": confirmed_depth(bh, idx_tip), "actual_sats": act_sats, "block_height": bh}

        if act_nah != exp_nah:
            return {
                "state": "MISMATCH",
                "spk_match": True,
                "actual_sats": act_sats,
                "actual_nah": act_nah,
                "confirmed": True,
                "confirmations": eff_confs,
                "block_height": bh,
            }

        return {
            "state": "CONFIRMED_VALID",
            "confirmations": eff_confs,
            "block_height": bh,
            "actual_sats": act_sats,
            "actual_nah": act_nah,
        }

    def _fetch_btc_address_utxo_map(self, clean_addr, btc_tip):
        """Fetches unspent BTC UTXOs for clean_addr across mocks, chainstate RPC, or HTTP explorers."""
        want_spk = p2tr_spk(decode_p2tr_address(clean_addr))
        if self._mocks:
            if "address_utxos_fn" not in self._mocks:
                return {}
            raw_items = self._mocks["address_utxos_fn"](clean_addr) or ()
            out = {}
            for it in raw_items:
                tl, vi = extract_utxo_txid_vout(it)
                if not tl or vi < 0:
                    continue
                s_val, spk_b = _extract_vout_sats_and_spk(it)
                if spk_b and spk_b != want_spk:
                    continue
                if s_val is None or s_val <= 0:
                    continue
                bh = extract_json_block_height(it, btc_tip=btc_tip)
                confs = safe_nonneg_int(it.get("confirmations"))
                is_c = bool(it.get("confirmed", (bh > 0 or (confs is not None and confs > 0))))
                if not is_c:
                    bh, confs = 0, 0
                elif confs is None:
                    confs = confirmed_depth(bh, btc_tip) if bh >= RUNE_BLOCK else MIN_L1_CONFIRMATIONS
                op = f"{tl}:{vi}"
                out[op] = {
                    "outpoint": op, "txid": tl, "vout": int(vi),
                    "sats_value": int(s_val), "confirmed": is_c,
                    "block_height": int(bh), "confirmations": int(confs),
                    "nah_hint": (
                        int(it["nah_amount"])
                        if it.get("nah_amount") is not None else None
                    ),
                }
            return out

        if self._btc_rpc is not None:
            scanned = self._btc_rpc.scan_address_utxos_chainstate(clean_addr)
            if scanned is not None:
                out = {}
                for it in scanned:
                    tl, vi = it["txid"], int(it["vout"])
                    # Filter out coins already spent in mempool (scantxoutset scans confirmed chainstate only)
                    try:
                        live_mem = self._btc_rpc.get_txout(tl, vi, include_mempool=True)
                    except Exception:
                        live_mem = it
                    if live_mem is None:
                        continue
                    bh = int(it.get("block_height", 0))
                    confs = safe_nonneg_int((live_mem if isinstance(live_mem, dict) else {}).get("confirmations"))
                    if confs is None:
                        confs = confirmed_depth(bh, btc_tip) if bh >= RUNE_BLOCK else 1
                    op = f"{tl}:{vi}"
                    out[op] = {
                        "outpoint": op, "txid": tl, "vout": vi,
                        "sats_value": int(it["sats_value"]),
                        "confirmed": bool(confs > 0),
                        "block_height": bh, "confirmations": int(confs),
                        "nah_hint": None,
                    }
                return out
            if self.is_pruned_rpc_only:
                raise ValueError("Local Bitcoin node chainstate scan is busy — retry in a few seconds")

        for base in self._ordered_btc_bases():
            st, arr = self._http_fetch_base(
                "btc", base, (f"/address/{clean_addr}/utxo", f"/api/v1/address/{clean_addr}/utxos"),
                timeout=6.0, expect_json=True,
            )
            if st == "OK" and isinstance(arr, list):
                out = {}
                for it in arr:
                    if not isinstance(it, dict):
                        continue
                    tl, vi = extract_utxo_txid_vout(it)
                    if not tl or vi < 0:
                        continue
                    s_val, spk_b = _extract_vout_sats_and_spk(it)
                    if spk_b and spk_b != want_spk:
                        continue
                    if s_val is None or s_val <= 0:
                        continue
                    bh = extract_json_block_height(it, btc_tip=btc_tip)
                    st_sub = it.get("status") if isinstance(it.get("status"), dict) else {}
                    is_c = bool(st_sub["confirmed"]) if "confirmed" in st_sub else bool(
                        it.get("confirmed", bh > 0 or (safe_nonneg_int(it.get("confirmations")) or 0) > 0)
                    )
                    confs = safe_nonneg_int(it.get("confirmations"))
                    if not is_c:
                        bh, confs = 0, 0
                    elif confs is None:
                        confs = confirmed_depth(bh, btc_tip) if bh >= RUNE_BLOCK else 1
                    op = f"{tl}:{vi}"
                    out[op] = {
                        "outpoint": op, "txid": tl, "vout": int(vi),
                        "sats_value": int(s_val), "confirmed": is_c,
                        "block_height": int(bh), "confirmations": int(confs),
                        "nah_hint": None,
                    }
                return out

        raise ValueError("Bitcoin explorer is temporarily unavailable")

    def list_address_utxos(self, address, min_confs=MIN_L1_CONFIRMATIONS, require_quorum_sync=False):
        """Lists quorum-verified nah_utxos & plain-BTC sat_utxos without ever misclassifying unindexed nah as gas."""
        clean_a = normalize_p2tr_address(address, "Wallet address")
        want_spk = p2tr_spk(decode_p2tr_address(clean_a))
        req_confs = max(1, int(min_confs))

        if require_quorum_sync:
            tips = self.synced_dual_tip()
            if tips is None:
                raise ValueError("Explorer block heights are catching up — retry in a few seconds")
            nah_tip, btc_tip, dual_tip = tips
        else:
            nah_tip, btc_tip = self.live_tips()
            if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK:
                raise ValueError("Explorer block heights are unavailable — retry in a few seconds")
            dual_tip = min(nah_tip, btc_tip)

        btc_map = self._fetch_btc_address_utxo_map(clean_a, btc_tip)

        if self._mocks:
            idx_tip = nah_tip
            nah_map = {}
            idx_complete = ("query_tx_nah_fn" not in self._mocks)
            for op, b_ent in btc_map.items():
                if b_ent["nah_hint"] is not None:
                    if b_ent["nah_hint"] > 0:
                        nah_map[op] = {"nah_amount": b_ent["nah_hint"], "sats_value": b_ent["sats_value"], "block_height": b_ent["block_height"]}
                elif "query_tx_nah_fn" in self._mocks:
                    q_res = self.query_tx_output_nah(b_ent["txid"], b_ent["vout"])
                    if q_res is None:
                        raise ValueError("nah balance explorer is catching up")
                    if int(q_res[0]) > 0:
                        nah_map[op] = {"nah_amount": int(q_res[0]), "sats_value": b_ent["sats_value"], "block_height": b_ent["block_height"]}
                idx_complete = True
        else:
            idx_res = self._fetch_indexer_address_utxos(clean_a)
            if idx_res is None:
                raise ValueError("nah balance explorer is temporarily unavailable")
            idx_tip, nah_map, idx_complete = idx_res

        eff_tip = min(dual_tip, idx_tip)
        all_ops = list(dict.fromkeys([*btc_map.keys(), *nah_map.keys()]))

        nah_utxos, sat_utxos, unclassified = [], [], []
        for op in all_ops:
            b_ent = btc_map.get(op)
            n_ent = nah_map.get(op)
            if b_ent is None and n_ent is not None:
                det = self.get_tx_output_details(n_ent["txid"], n_ent["vout"], check_spend=True)
                if not det["exists"] or det["spend_state"] != "UNSPENT" or det["spk_bytes"] != want_spk:
                    continue
                b_ent = {
                    "outpoint": op, "txid": det["txid"], "vout": int(det["vout"]),
                    "sats_value": int(det["sats_value"]), "confirmed": bool(det["confirmed"]),
                    "block_height": int(det["block_height"]), "confirmations": int(det["confirmations"]),
                }
            if b_ent is None:
                continue

            bh = int(b_ent["block_height"])
            is_c = bool(b_ent["confirmed"])
            confs = (
                min(int(b_ent["confirmations"]), confirmed_depth(bh, eff_tip))
                if (is_c and bh >= RUNE_BLOCK) else int(b_ent["confirmations"])
            )
            is_3conf = bool(is_c and confs >= req_confs)

            nah_amt = int(n_ent["nah_amount"]) if n_ent is not None else None
            if nah_amt is None:
                if is_c and idx_complete and (bh == 0 or bh <= idx_tip):
                    nah_amt = 0
                elif is_c:
                    q_res = self.query_tx_output_nah(
                        b_ent["txid"], b_ent["vout"], clean_addr=clean_a, unspent_verified=True
                    )
                    if q_res is not None and (bh == 0 or q_res[1] >= bh):
                        nah_amt = int(q_res[0])

            rec = {
                "outpoint": op,
                "txid": b_ent["txid"],
                "vout": int(b_ent["vout"]),
                "sats_value": int(b_ent["sats_value"]),
                "confirmed": is_3conf,
                "confirmations": confs,
                "block_height": bh,
            }
            if nah_amt is not None and nah_amt > 0:
                nah_utxos.append({**rec, "nah_amount": nah_amt})
            elif nah_amt == 0 and is_c:
                sat_utxos.append(rec)
            else:
                unclassified.append(rec)

        nah_utxos.sort(key=lambda u: (-int(u["confirmed"]), -int(u["nah_amount"]), u["outpoint"]))
        sat_utxos.sort(key=lambda u: (-int(u["confirmed"]), -int(u["sats_value"]), u["outpoint"]))
        return {
            "address": clean_a,
            "nah_tip": int(idx_tip),
            "btc_tip": int(btc_tip),
            "nah_utxos": nah_utxos,
            "sat_utxos": sat_utxos,
            "unclassified_utxos": unclassified,
        }

    def discover_confirmed_vault_utxos(self, vault_address, min_confs=MIN_L1_CONFIRMATIONS):
        """Returns (confirmed_nah_tuples, confirmed_sats_tuples, dual_tip) for StationDB.prune_and_reconcile_l1."""
        tips = self.synced_dual_tip()
        if tips is None:
            return None, None, 0
        try:
            res = self.list_address_utxos(
                vault_address, min_confs=min_confs, require_quorum_sync=True
            )
        except ValueError:
            return None, None, 0

        conf_nah = [
            (u["outpoint"], u["txid"], int(u["vout"]), int(u["nah_amount"]), int(u["sats_value"]))
            for u in res["nah_utxos"]
            if u["confirmed"] and int(u["nah_amount"]) > 0 and int(u["sats_value"]) >= INTERNAL_CARRIER_SATS
        ]
        conf_sats = [
            (u["outpoint"], u["txid"], int(u["vout"]), int(u["sats_value"]))
            for u in res["sat_utxos"]
            if u["confirmed"] and int(u["sats_value"]) >= INTERNAL_CARRIER_SATS
        ]
        return conf_nah, conf_sats, min(int(res["nah_tip"]), int(res["btc_tip"]))

    # === 5. 4-HOP PEER VAULT BOND VERIFIER & L1 DIRECTORY BEACON SCANNER ===
    def verify_peer_vault_bond_l1(
        self, vault_address, bond_utxo_hints=(), min_confs=MIN_L1_CONFIRMATIONS
    ):
        """Verifies 3-conf peer Vault nah & BTC bond, walking up to 4 hops of Vault-backed mempool/1-2-conf change."""
        clean_v = normalize_p2tr_address(vault_address, "Peer Vault address")
        vault_spk = p2tr_spk(decode_p2tr_address(clean_v))
        req_confs = max(1, int(min_confs))

        tips = self.synced_dual_tip()
        if tips is None:
            raise ValueError("Explorer block heights are catching up — cannot verify peer Station bond yet")
        _, _, dual_tip = tips

        cand_ops = list(normalize_bond_utxo_hints(bond_utxo_hints, max_hints=MAX_BOND_UTXO_HINTS))
        try:
            addr_u = self.list_address_utxos(clean_v, min_confs=req_confs, require_quorum_sync=True)
            for u in (*addr_u["nah_utxos"], *addr_u["sat_utxos"], *addr_u["unclassified_utxos"]):
                if u["outpoint"] not in cand_ops:
                    cand_ops.append(u["outpoint"])
        except ValueError:
            if not cand_ops:
                raise

        claimed_roots = set()
        tx_alloc_cache = {}
        visiting_txs = set()

        def _eval_intermediate_tx(tx_low, depth):
            if tx_low in tx_alloc_cache:
                return tx_alloc_cache[tx_low]
            if depth > MAX_VAULT_MEMPOOL_DEPTH or tx_low in visiting_txs:
                return {}
            raw_h = self.fetch_raw_tx_safe(tx_low)
            if not raw_h:
                tx_alloc_cache[tx_low] = {}
                return {}
            try:
                ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            except ValueError:
                tx_alloc_cache[tx_low] = {}
                return {}

            visiting_txs.add(tx_low)
            try:
                try:
                    prevs = self._resolve_inputs_with_heights(
                        [(it, iv) for it, iv, _ in ptx["inputs"]], spending_txid=tx_low
                    )
                except ValueError:
                    tx_alloc_cache[tx_low] = {}
                    return {}

                in_vault_nah = 0
                in_vault_sats = 0
                ext_nah_total = 0
                all_ins_vault = True
                all_ext_nah_known = True
                saw_pruned_vault_root_nah = False
                pending_roots = []

                for (in_tx, in_vo, _), (p_sats, p_spk, p_bh) in zip(ptx["inputs"], prevs):
                    in_op = f"{in_tx}:{int(in_vo)}"
                    if p_bh >= RUNE_BLOCK:
                        in_confs = confirmed_depth(p_bh, dual_tip)
                    else:
                        det_p = self.get_tx_output_details(in_tx, in_vo, check_spend=False)
                        in_confs = int(det_p["confirmations"]) if det_p["exists"] else 0

                    if p_spk != vault_spk:
                        all_ins_vault = False
                        # Reject chains depending on unconfirmed external inputs (RBF eviction risk)
                        if in_confs < req_confs:
                            tx_alloc_cache[tx_low] = {}
                            return {}
                        q_ext = self.query_tx_output_nah(in_tx, in_vo, unspent_verified=False)
                        if q_ext is not None:
                            ext_nah_total += int(q_ext[0])
                        else:
                            all_ext_nah_known = False
                        continue

                    if in_confs >= req_confs:
                        if in_op in claimed_roots or in_op in pending_roots:
                            tx_alloc_cache[tx_low] = {}
                            return {}
                        pending_roots.append(in_op)
                        in_vault_sats += int(p_sats)
                        q_root = self.query_tx_output_nah(
                            in_tx, in_vo, clean_addr=clean_v, unspent_verified=False
                        )
                        if q_root is not None:
                            in_vault_nah += int(q_root[0])
                        else:
                            saw_pruned_vault_root_nah = True
                    else:
                        parent_map = _eval_intermediate_tx(in_tx, depth + 1)
                        p_credit = parent_map.get(int(in_vo))
                        if p_credit is None:
                            tx_alloc_cache[tx_low] = {}
                            return {}
                        in_vault_nah += int(p_credit[0])
                        in_vault_sats += int(p_credit[1])

                claimed_roots.update(pending_roots)

                # If tx_low is already mined (1..2 confs), pure-Vault, and a UTXO-only nah DB pruned parent nah,
                # read quorum-indexed nah directly on tx_low's outputs (0% inflation Rune cannot mint new nah).
                tx_confs = self.get_tx_confirmations_pruned_safe(tx_low, max_vout=max(12, len(ptx["outputs"])))
                if saw_pruned_vault_root_nah and all_ins_vault and tx_confs > 0 and in_vault_nah == 0:
                    for idx_o, (_, o_spk) in enumerate(ptx["outputs"]):
                        if bytes(o_spk) == vault_spk:
                            qo = self.query_tx_output_nah(tx_low, idx_o, clean_addr=clean_v, unspent_verified=False)
                            if qo is not None:
                                in_vault_nah += int(qo[0])

                rs = allocate_capped_runestone_outputs(
                    ptx["outputs"], in_vault_nah + ext_nah_total,
                    exact_input_nah=bool(all_ins_vault or all_ext_nah_known),
                    taint_open_when_zero=False,
                )
                rem_nah = in_vault_nah
                rem_sats = in_vault_sats
                per_vo = {}
                for idx_o, (o_sats, o_spk) in enumerate(ptx["outputs"]):
                    sats_i = int(o_sats)
                    spk_b = bytes(o_spk)
                    if spk_b != vault_spk or sats_i < INTERNAL_CARRIER_SATS or spk_b in (P2A_SPK, BEACON_SPK):
                        continue
                    raw_n = int(rs["alloc"].get(idx_o, 0))
                    cred_n = min(rem_nah, raw_n)
                    rem_nah = max(0, rem_nah - cred_n)
                    cred_s = min(rem_sats, sats_i)
                    rem_sats = max(0, rem_sats - cred_s)
                    per_vo[idx_o] = (cred_n, cred_s)

                tx_alloc_cache[tx_low] = per_vo
                return per_vo
            finally:
                visiting_txs.discard(tx_low)

        bond_nahs = 0
        bond_sats = 0
        verified_cnt = 0
        seen_unspent = set()

        for op in cand_ops:
            if op in seen_unspent:
                continue
            tx_l, vo_i = extract_utxo_txid_vout(op)
            if not tx_l or vo_i < 0:
                continue
            det = self.get_tx_output_details(tx_l, vo_i, check_spend=True)
            if (
                not det["exists"]
                or det["spend_state"] != "UNSPENT"
                or det["spk_bytes"] != vault_spk
                or int(det["sats_value"]) < INTERNAL_CARRIER_SATS
            ):
                continue
            seen_unspent.add(op)

            bh = int(det["block_height"])
            eff_confs = (
                min(int(det["confirmations"]), confirmed_depth(bh, dual_tip))
                if (det["confirmed"] and bh >= RUNE_BLOCK) else int(det["confirmations"])
            )

            if det["confirmed"] and eff_confs >= req_confs:
                if op in claimed_roots:
                    continue
                q_res = self.query_tx_output_nah(tx_l, vo_i, clean_addr=clean_v, unspent_verified=True)
                if q_res is None:
                    continue
                n_amt, idx_tip = int(q_res[0]), int(q_res[1])
                if bh >= RUNE_BLOCK and confirmed_depth(bh, idx_tip) < req_confs:
                    continue
                claimed_roots.add(op)
                bond_nahs += n_amt
                bond_sats += int(det["sats_value"])
                verified_cnt += 1
            else:
                tx_map = _eval_intermediate_tx(tx_l, 1)
                cred = tx_map.get(vo_i)
                if cred is not None and (cred[0] > 0 or cred[1] > 0):
                    bond_nahs += int(cred[0])
                    bond_sats += int(cred[1])
                    verified_cnt += 1

        return {
            "vault_address": clean_v,
            "confirmed_bond_nahs": min(MAX_CIRCULATING_NAHS, bond_nahs),
            "confirmed_bond_sats": min(MAX_SATS_SUPPLY, bond_sats),
            "verified_utxo_count": verified_cnt,
            "dual_tip": dual_tip,
        }

    def discover_l1_beacon_station_urls(self, max_urls=MAX_BEACON_DISCOVERY_URLS):
        """Scans BEACON_ADDRESS outputs on Bitcoin L1 to discover announced peer Station URLs."""
        allow_loop = self._allow_loopback_peers()
        self_url = str(getattr(self.cfg, "public_url", "") or "").strip()
        cap = max(1, min(256, int(max_urls)))

        if "beacon_urls_fn" in self._mocks:
            out = []
            for raw_u in (self._mocks["beacon_urls_fn"]() or ()):
                try:
                    nu = normalize_peer_station_url(raw_u, allow_loopback_http=allow_loop)
                except ValueError:
                    continue
                if nu != self_url and nu not in out:
                    out.append(nu)
                    if len(out) >= cap:
                        break
            return out
        if self._mocks:
            return []

        found = []

        def _harvest_spks(spk_iterable):
            for spk_b in spk_iterable:
                u = extract_l1_beacon_station_url(spk_b, allow_loopback_http=allow_loop)
                if u and u != self_url and u not in found:
                    found.append(u)
                    if len(found) >= cap:
                        return True
            return False

        # 1. HTTP Explorer /address/<BEACON_ADDRESS>/txs (single-request discovery)
        for base in self._ordered_btc_bases():
            st, arr = self._http_fetch_base(
                "btc", base, f"/address/{BEACON_ADDRESS}/txs", timeout=6.0, expect_json=True
            )
            if st == "OK" and isinstance(arr, list):
                for tx_obj in arr[:MAX_BEACON_SCAN_TXS]:
                    if not isinstance(tx_obj, dict):
                        continue
                    outs = tx_obj.get("vout") if isinstance(tx_obj.get("vout"), list) else tx_obj.get("outputs")
                    if not isinstance(outs, list):
                        continue
                    spks = []
                    has_beacon_carrier = False
                    for o in outs:
                        s_v, spk_b = _extract_vout_sats_and_spk(o)
                        if spk_b == BEACON_SPK and (s_v or 0) >= EXTERNAL_CARRIER_SATS:
                            has_beacon_carrier = True
                        elif spk_b.startswith(b"\x6a"):
                            spks.append(spk_b)
                    if has_beacon_carrier and _harvest_spks(spks):
                        return found
                if found:
                    return found

        # 2. Chainstate / UTXO scan fallback (works on sovereign Bitcoin Core RPC & UTXO-only explorers)
        try:
            _, btc_tip = self.live_tips()
            u_map = self._fetch_btc_address_utxo_map(BEACON_ADDRESS, btc_tip)
        except ValueError:
            return found

        seen_txs = set()
        for ent in list(u_map.values())[:MAX_BEACON_SCAN_TXS]:
            if int(ent["sats_value"]) < EXTERNAL_CARRIER_SATS or ent["txid"] in seen_txs:
                continue
            seen_txs.add(ent["txid"])
            raw_h = self.fetch_raw_tx_safe(ent["txid"], block_height=int(ent.get("block_height", 0)))
            if not raw_h:
                continue
            try:
                ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            except ValueError:
                continue
            if _harvest_spks(bytes(spk) for _, spk in ptx["outputs"] if bytes(spk).startswith(b"\x6a")):
                return found

        return found


__all__ = [
    "MAX_BEACON_DISCOVERY_URLS", "MAX_BEACON_SCAN_TXS", "MAX_PEER_JSON_BYTES",
    "MAX_PINNED_CONNECT_IPS", "NodeClient", "PEER_HTTP_TIMEOUT_SEC",
    "peer_http_request_json", "resolve_pinned_peer_targets",
]


if __name__ == "__main__":
    print(f"nah_back_network.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
