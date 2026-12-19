#!/usr/bin/env python3
"""nah_back_node.py (v8.0 — Sovereign Bitcoin RPC, nah_core SQLite, Explorer/Peer HTTP & L1 Verifiers)"""

import base64
import collections
import contextlib
from decimal import Decimal, InvalidOperation
import http.client
import json
import os
import socket
import sqlite3
import ssl
import threading
import time
import urllib.parse

from nah_back_keys import (
    AUTH_MAX_FUTURE_SKEW_SEC, BEACON_ADDRESS, BEACON_SPK, ConfigHolderMixin,
    DEFAULT_BTC_RPC_URL, DEFAULT_EXPLORER_API, DEFAULT_FALLBACK_MEMPOOL_API,
    DEFAULT_NAH_CORE_DB, INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS,
    MAX_CIRCULATING_NAHS, MAX_CONSENSUS_TX_HEX_BYTES, MAX_DEPOSIT_TX_HEX_BYTES,
    MAX_SATS_SUPPLY, MAX_USER_SAT_INPUTS_PER_WITHDRAW, MAX_VAULT_MEMPOOL_DEPTH,
    MIN_L1_CONFIRMATIONS, MIN_RELAY_FEERATE_SAT_VB, MIN_USER_SAT_UTXO,
    NAH_RUNE_SPACED_NAME, QUORUM_MAX_TIP_DELTA_BLOCKS, RUNE_BLOCK, RUNE_TX,
    STATION_VERSION, TapSighashMidstate, addr_to_p2tr_spk,
    allocate_capped_runestone_outputs, allocate_runestone_nah_outputs,
    append_unique_urls, clamp_feerate, clean_endpoint, clean_hex64,
    close_quietly, compact_json, compute_taproot_keypath_sighash,
    conf_fields, confirmed_depth, confirmed_utxo_confs, decode_p2tr_address,
    encode_outpoint_le, extract_l1_beacon_station_url, extract_utxo_txid_vout,
    extract_vout_idx, is_even_hex_str, is_loopback_peer,
    is_restricted_ip_address, lru_put_bounded, normalize_bond_utxo_hints,
    normalize_p2tr_address, normalize_peer_station_url,
    open_readonly_sqlite_conn, outpoint_dict, p2tr_spk, parse_raw_segwit_tx,
    parse_strict_int, parse_strict_json, parse_tx_hex_or_none,
    parse_tx_wire_from_buf, parse_user_outpoint_list, read_varint,
    require_json_dict, resolve_safe_path, resolve_utxo_confs, row_get,
    safe_nonneg_int, safe_pos_float, sanitize_log_str, scan_raw_tx_outspends,
    schnorr_verify, sql_int_ro, unix_ts, validate_http_endpoint_url,
)

MAX_HTTP_JSON_BYTES = 2_000_000
MAX_HTTP_HEX_BYTES = MAX_CONSENSUS_TX_HEX_BYTES + 4_096
MAX_RPC_RESP_BYTES = 16_777_216
HTTP_TIMEOUT_SEC, RPC_TIMEOUT_SEC, RPC_SCANTXOUTSET_TIMEOUT_SEC = 10.0, 12.0, 60.0

TIP_CACHE_TTL_SEC, FEE_CACHE_TTL_SEC, FEE_STALE_MAX_SEC = 3.0, 20.0, 600.0
FALLBACK_QUORUM_TTL_SEC, FALLBACK_ERR_RETRY_SEC = 60.0, 15.0
SCANTXOUTSET_CACHE_TTL_SEC, BEACON_CACHE_TTL_SEC = 3_600.0, 900.0

LOCAL_NAH_RO_POOL_MAX = 4
NAH_CORE_UNDO_WINDOW_BLOCKS = 144
RECENT_BLOCK_CACHE_MAX = 48
MEMPOOL_SYNC_MIN_INTERVAL_SEC = 1.0
MEMPOOL_RPC_BATCH_SIZE = 250
MAX_TRACKED_MEMPOOL_TXS = 100_000

PEER_HTTP_TIMEOUT_SEC = 6.0
MAX_PEER_HTTP_BYTES = 262_144
MAX_PEER_BOND_TX_FETCHES, MAX_DEPOSIT_ANCESTOR_FETCHES = 32, 64
UNREACHABLE_NODE_ERR = "Bitcoin node or explorer is temporarily unreachable — try again in a few seconds"

_MEMPOOL_HEIGHT = 0x7FFFFFFF
_RPC_TRANSIENT_CODES = frozenset((-28, -20, -9))
_NAH_RUNE_ID_STR, _NAH_RUNE_CLEAN = f"{RUNE_BLOCK}:{RUNE_TX}", "NAHSOVEREIGNDIAMOND"
_INLINE_RUNE_KEYS = ("nah_amount", "amount_nah", "nah", "runes", "rune_id", "rune")
_NAH_STATUS_EXPLICIT_KEYS = ("nah_tip", "synced_height", "synced_block", "last_indexed_block", "sync_height", "indexer")
_PAGINATION_FLAG_KEYS = ("has_more", "truncated", "next_cursor", "next", "next_page", "next_offset")
_SATS_PER_BTC_DEC, _SAT_VB_PER_BTC_KVB_DEC = Decimal("100000000"), Decimal("100000")

_BCAST_ALREADY_TOKENS = (
    "already in block chain", "already in mempool", "txn-already-in-mempool",
    "txn-already-known", "transaction already exists", "already known",
    "outputs already in utxo set",
)
_BCAST_CONFLICT_TOKENS = (
    "txn-mempool-conflict", "missingorspent", "missing inputs",
    "bad-txns-spends-conflicting-tx", "insufficientfee, rejecting replacement",
    "replacement-adds-unconfirmed", "too many potential replacements",
)
_BCAST_FEELOW_TOKENS = (
    "min relay fee not met", "mempool min fee not met", "insufficient fee", "feerate", "fee too low",
)


class SyncBackendError(RuntimeError):
    pass


class PeerHttpError(RuntimeError):
    pass


# === 1. TIMECHAIN RESULT ENVELOPES, NODE DETECTION & JSON NORMALIZERS ===
def _probe_tcp_port(host, port, timeout=0.35):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _first_existing_regular_file(candidates):
    for cand in candidates:
        c = str(cand or "").strip()
        if c and os.path.isfile(c) and not os.path.islink(c):
            return os.path.abspath(c)
    return ""


def detect_local_sovereign_node(base_dir=".", probe_rpc_port=True):
    abs_base = resolve_safe_path(base_dir, ".")
    search_dirs = (abs_base, "/opt/nah-core", os.path.expanduser("~/nah-core"))
    found_nah_db = _first_existing_regular_file((
        os.getenv("NAH_DB_PATH", ""),
        *(os.path.join(d, DEFAULT_NAH_CORE_DB) for d in search_dirs),
        *(os.path.join(d, "nah_core.sqlite") for d in search_dirs[:2]),
    ))
    if not found_nah_db:
        for script_dir in search_dirs:
            sp = os.path.join(script_dir, "nah_core.py")
            if os.path.isfile(sp) and not os.path.islink(sp):
                found_nah_db = os.path.join(os.path.abspath(script_dir), DEFAULT_NAH_CORE_DB)
                break

    found_cookie = _first_existing_regular_file((
        os.getenv("BTC_RPC_COOKIE", ""),
        os.path.expanduser("~/.bitcoin/.cookie"),
        "/var/lib/bitcoind/.cookie",
        "/data/bitcoin/.cookie",
        os.path.expanduser("~/umbrel/app-data/bitcoin/data/bitcoin/.cookie"),
    ))
    if found_nah_db and (bool(found_cookie) or (bool(probe_rpc_port) and _probe_tcp_port("127.0.0.1", 8332))):
        return {
            "mode": "SOVEREIGN_NODE",
            "nah_core_db": found_nah_db,
            "btc_rpc_url": (os.getenv("BTC_RPC_URL", DEFAULT_BTC_RPC_URL).strip() or DEFAULT_BTC_RPC_URL),
            "btc_rpc_cookie": (found_cookie or os.path.expanduser("~/.bitcoin/.cookie")),
            "explorer_api": "",
            "fallback_mempool_api": "",
        }
    return {
        "mode": "CLOUD_EXPLORER",
        "nah_core_db": "", "btc_rpc_url": "", "btc_rpc_cookie": "",
        "explorer_api": DEFAULT_EXPLORER_API, "fallback_mempool_api": DEFAULT_FALLBACK_MEMPOOL_API,
    }


def is_3conf_spend(sp_dict, eff_tip):
    return bool(
        isinstance(sp_dict, dict)
        and sp_dict.get("spent")
        and confirmed_utxo_confs(sp_dict, eff_tip, default_confirmed_confs=MIN_L1_CONFIRMATIONS) >= MIN_L1_CONFIRMATIONS
    )


def tx_status_dict(seen=False, confirmed=False, block_height=0, confirmations=0, **extra):
    return {
        "seen": bool(seen), "confirmed": bool(confirmed),
        "block_height": int(block_height or 0), "confirmations": int(confirmations or 0),
        **extra,
    }


def normalize_fee_rates_dict(min_r, econ_r=None, hour_r=None, half_r=None, fast_r=None):
    m_min = clamp_feerate(min_r, default=MIN_RELAY_FEERATE_SAT_VB)
    econ = clamp_feerate(econ_r, m_min, default=m_min)
    hr = clamp_feerate(hour_r, econ, default=econ)
    half = clamp_feerate(half_r, hr, default=hr)
    fast = clamp_feerate(fast_r, half, default=half)
    return {
        "fastest_sat_vb": round(fast, 3), "half_hour_sat_vb": round(half, 3),
        "hour_sat_vb": round(hr, 3), "economy_sat_vb": round(econ, 3), "minimum_sat_vb": round(m_min, 3),
    }


def make_broadcast_result(
    txid, *, accepted=False, already_known=False, conflict=False, fee_too_low=False, transient=False, error=""
):
    return {
        "accepted": bool(accepted), "txid": str(txid), "already_known": bool(already_known),
        "conflict": bool(conflict), "fee_too_low": bool(fee_too_low),
        "transient": bool(transient), "error": str(error),
    }


def normalize_nah_core_address(addr):
    return addr.strip().lower() if (isinstance(addr, str) and decode_p2tr_address(addr) is not None) else ""


def match_vout_entry(outs_list, vo_i):
    if not isinstance(outs_list, list):
        return None
    want, any_explicit = int(vo_i), False
    for o in outs_list:
        if not isinstance(o, dict):
            continue
        idx_i = extract_vout_idx(o)
        if idx_i is None and ":" in str(o.get("outpoint") or ""):
            _, parsed_vi = extract_utxo_txid_vout(o["outpoint"])
            if parsed_vi >= 0:
                idx_i = parsed_vi
        if idx_i is not None:
            any_explicit = True
            if int(idx_i) == want:
                return o
    return None if any_explicit else (outs_list[want] if (0 <= want < len(outs_list)) else None)


def extract_json_block_height(obj, btc_tip=0):
    if not isinstance(obj, dict):
        return 0
    st_sub = obj.get("status") if isinstance(obj.get("status"), dict) else {}
    if (st_sub.get("confirmed") if "confirmed" in st_sub else obj.get("confirmed")) is False:
        return 0
    for cand in (obj.get("_resolved_bh"), st_sub.get("block_height"), obj.get("block_height"), obj.get("created_height"), obj.get("height")):
        bh = safe_nonneg_int(cand)
        if bh is not None and bh > 0:
            return int(bh)
    confs = safe_nonneg_int(obj.get("confirmations"))
    if confs is not None and confs > 0 and int(btc_tip) >= RUNE_BLOCK:
        return max(1, int(btc_tip) - int(confs) + 1)
    return 0


def _is_nah_rune_tag(val):
    if val is None:
        return False
    s = str(val).strip()
    return s == _NAH_RUNE_ID_STR or "".join(ch for ch in s.upper() if "A" <= ch <= "Z") == _NAH_RUNE_CLEAN


def extract_nah_amount(obj):
    if not isinstance(obj, dict):
        return safe_nonneg_int(obj)
    for rk in ("rune_id", "rune"):
        if obj.get(rk) is not None and not _is_nah_rune_tag(obj[rk]):
            return 0
    has_rune_tag = obj.get("rune_id") is not None or obj.get("rune") is not None
    for k in ("nah_amount", "amount_nah", "nah") + (("amount",) if has_rune_tag else ()):
        v = safe_nonneg_int(obj.get(k))
        if v is not None:
            return min(MAX_CIRCULATING_NAHS, int(v))
    if has_rune_tag and obj.get("amount") is not None:
        return 0

    runes, tot = obj.get("runes"), 0
    if isinstance(runes, dict):
        for rk, rv in runes.items():
            if _is_nah_rune_tag(rk):
                tot += safe_nonneg_int(rv.get("amount") if isinstance(rv, dict) else rv) or 0
    elif isinstance(runes, list):
        for ent in runes:
            if isinstance(ent, dict) and (_is_nah_rune_tag(ent.get("rune_id")) or _is_nah_rune_tag(ent.get("rune"))):
                tot += safe_nonneg_int(ent.get("amount") if ent.get("amount") is not None else ent.get("nah_amount")) or 0
    return min(MAX_CIRCULATING_NAHS, tot)


def extract_node_tip_height(obj):
    if not isinstance(obj, dict):
        v = safe_nonneg_int(obj)
        return int(v) if v is not None else 0
    keys = (
        "synced_height", "synced_block", "tip_height", "block_height", "height", "nah_tip",
        "btc_tip", "best_block_height", "last_indexed_block", "sync_height", "blocks", "chain_tip",
    )
    for d in (obj, *(obj[k] for k in ("status", "data", "result", "indexer", "chain") if isinstance(obj.get(k), dict))):
        for k in keys:
            v = safe_nonneg_int(d.get(k))
            if v is not None and v > 0:
                return int(v)
    return 0


def _drain_and_close_pool(owner, lock, pool_list):
    with lock:
        owner._closed = True
        items = list(pool_list)
        pool_list.clear()
    close_quietly(*items)


def _lru_get(lock, odict, key):
    with lock:
        if (hit := odict.get(key)) is not None:
            odict.move_to_end(key)
        return hit


def _is_unspendable_or_missing_vout(raw_tx_hex, vo_i):
    if (parsed := parse_tx_hex_or_none(raw_tx_hex)) is None:
        return False
    outs = parsed["outputs"]
    return int(vo_i) >= len(outs) or bytes(outs[int(vo_i)][1]).startswith(b"\x6a")


def _mul_decimal(val, factor):
    if val is None or isinstance(val, bool):
        return None
    try:
        dec = Decimal(str(val))
        return (dec * factor) if dec.is_finite() else None
    except (InvalidOperation, ValueError):
        return None


def _btc_to_sats(val):
    if (prod := _mul_decimal(val, _SATS_PER_BTC_DEC)) is None:
        return None
    sats = int(prod.to_integral_value())
    return sats if (0 <= sats <= MAX_SATS_SUPPLY) else None


def _btc_kvb_to_sat_vb(val):
    prod = _mul_decimal(val, _SAT_VB_PER_BTC_KVB_DEC)
    return safe_pos_float(float(prod), None) if prod is not None else None


def _has_inline_rune_fields(obj):
    return isinstance(obj, dict) and any(k in obj for k in _INLINE_RUNE_KEYS)


def _extract_vout_address(vo_obj):
    return normalize_nah_core_address((vo_obj.get("scriptpubkey_address") or vo_obj.get("address") or "")) if isinstance(vo_obj, dict) else ""


def _nah_op_dict(amt_obj, bh_obj, addr_raw, btc_tip):
    return {
        "nah_amount": int(extract_nah_amount(amt_obj) or 0),
        "block_height": extract_json_block_height(bh_obj, btc_tip=btc_tip),
        "address": normalize_nah_core_address(addr_raw or ""),
    }


def _outspend_res(spent=False, parent_seen=False, spending_txid="", confirmed=False, block_height=0):
    if not spent:
        return {"spent": False, "parent_seen": bool(parent_seen)}
    return {
        "spent": True, "parent_seen": True, "spending_txid": str(spending_txid or ""),
        "confirmed": bool(confirmed), "block_height": int(block_height or 0),
    }


def extract_tx_vout_list(tx_obj):
    if not isinstance(tx_obj, dict):
        return None
    return next((tx_obj[k] for k in ("vout", "outputs") if isinstance(tx_obj.get(k), list)), None)


def extract_vout_spk_hex(vo_obj):
    if not isinstance(vo_obj, dict):
        return ""
    spk_sub = vo_obj.get("scriptPubKey")
    return str(vo_obj.get("scriptpubkey") or (spk_sub.get("hex") if isinstance(spk_sub, dict) else "") or "").strip().lower()


def extract_tx_vout_sats_and_spk(tx_obj, vout_index):
    vo_obj = match_vout_entry(extract_tx_vout_list(tx_obj), int(vout_index))
    if not isinstance(vo_obj, dict):
        return None, None, ""
    raw_val = vo_obj.get("value") if vo_obj.get("value") is not None else vo_obj.get("sats_value")
    sats = safe_nonneg_int(raw_val)
    if sats is None and vo_obj.get("value") is not None:
        sats = _btc_to_sats(vo_obj.get("value"))
    return vo_obj, sats, extract_vout_spk_hex(vo_obj)


def _fetch_http_tx_and_vouts(hc, tx_low):
    if (tx_obj := hc.get_json(f"/tx/{tx_low}")) is None:
        return None, None
    if (vouts := extract_tx_vout_list(tx_obj)) is None:
        raise SyncBackendError("Invalid explorer /tx payload")
    return tx_obj, vouts


def _fetch_http_outspend(hc, tx_low, vo_i, btc_tip=0):
    if (sp_obj := hc.get_json(f"/tx/{tx_low}/outspend/{int(vo_i)}")) is None:
        return None
    if not isinstance(sp_obj, dict) or "spent" not in sp_obj:
        raise SyncBackendError("Invalid explorer /outspend payload")
    if not bool(sp_obj.get("spent")):
        return _outspend_res(False, False)
    sp_bh = extract_json_block_height(sp_obj, btc_tip=btc_tip)
    return _outspend_res(True, True, clean_hex64(sp_obj.get("txid")), (sp_bh > 0), sp_bh)


def _broadcast_result_from_error(tx_low, raw_err):
    low = str(raw_err or "").strip().lower()
    if any(tok in low for tok in _BCAST_ALREADY_TOKENS):
        return make_broadcast_result(tx_low, accepted=True, already_known=True)
    return make_broadcast_result(
        tx_low,
        conflict=any(tok in low for tok in _BCAST_CONFLICT_TOKENS),
        fee_too_low=any(tok in low for tok in _BCAST_FEELOW_TOKENS),
        error=sanitize_log_str(raw_err, 140),
    )


def _make_raw_utxo_entry(tx_low, vo_i, sats_value, spk_hex, nah_amount, nah_known, confirmed, bh, eff_tip):
    return outpoint_dict(
        tx_low, vo_i, sats_value=int(sats_value), spk_hex=str(spk_hex),
        nah_amount=int(nah_amount), nah_known=bool(nah_known), **conf_fields(bh, eff_tip, confirmed),
    )


def _resolve_tx_height_hint(tx_low, height_hint=0, nah_reader=None):
    bh = int(height_hint or 0)
    if bh <= 0 and nah_reader is not None:
        with contextlib.suppress(SyncBackendError):
            bh = int(nah_reader.find_tx_block_height(tx_low) or 0)
    return bh if bh >= 1 else 0


# === 2. UNIFIED DNS-PINNED HTTP TRANSPORT (EXPLORER & PEER CLIENTS) ===
def _validate_rel_http_target(base_path, path, err_cls, label):
    rel = str(path or "").strip()
    if not rel.startswith("/"):
        rel = "/" + rel
    if "\r" in rel or "\n" in rel:
        raise err_cls(f"Invalid {label} request path")
    q_parts = urllib.parse.urlsplit(rel)
    if ".." in q_parts.path.split("/"):
        raise err_cls(f"{label} request path cannot contain '..'")
    return rel, f"{base_path}{q_parts.path}" + (f"?{q_parts.query}" if q_parts.query else "")


def _build_http_headers(accept, content_type="", body_bytes=None):
    headers = {"User-Agent": f"nah-station/{STATION_VERSION}", "Accept": accept, "Connection": "close"}
    if content_type:
        headers["Content-Type"] = content_type
    if body_bytes is not None:
        headers["Content-Length"] = str(len(body_bytes))
    return headers


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, pinned_sockaddr, sock_family, timeout, ssl_context=None):
        if ssl_context is not None:
            self.default_port = http.client.HTTPS_PORT
        clean_host = str(host or "").strip().strip("[]")
        super().__init__(clean_host, port=int(port), timeout=timeout)
        self._pinned_sockaddr, self._sock_family, self._ssl_context = pinned_sockaddr, sock_family, ssl_context

    def connect(self):
        sock = socket.socket(self._sock_family, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._pinned_sockaddr)
            self.sock = self._ssl_context.wrap_socket(sock, server_hostname=self.host) if self._ssl_context is not None else sock
        except BaseException:
            sock.close()
            raise


def _resolve_validated_targets(host, port, *, allow_loopback, err_cls, label):
    try:
        infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
    except OSError as exc:
        raise err_cls(f"Could not resolve {label} host ({sanitize_log_str(host, 64)})") from exc
    if not infos:
        raise err_cls(f"{label} host returned no IP addresses ({sanitize_log_str(host, 64)})")

    targets, seen = [], set()
    for af, _, _, _, sockaddr in infos:
        if af not in (socket.AF_INET, socket.AF_INET6) or not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if is_restricted_ip_address(ip_str, allow_private=False, allow_loopback=allow_loopback):
            raise err_cls(f"{label} hostname resolved to a restricted non-public IP address")
        key = (af, ip_str, int(sockaddr[1]))
        if key not in seen:
            seen.add(key)
            targets.append((af, sockaddr))
    if not targets:
        raise err_cls(f"{label} host resolved to no usable IPv4/IPv6 addresses")
    return targets


def _pinned_http_exchange(
    scheme, host, port, request_target, *, method="GET", body_bytes=None,
    headers=None, timeout=HTTP_TIMEOUT_SEC, max_bytes=MAX_PEER_HTTP_BYTES,
    allow_loopback=False, err_cls=PeerHttpError, label="Peer Station",
):
    eff_loop = bool(allow_loopback and is_loopback_peer(host))
    targets = _resolve_validated_targets(host, port, allow_loopback=eff_loop, err_cls=err_cls, label=label)
    eff_to, cap = max(1.0, float(timeout)), max(256, int(max_bytes))
    ssl_ctx = None
    if scheme == "https":
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    last_err = None
    for af, sockaddr in targets[:3]:
        t0 = time.monotonic()
        conn = _PinnedHTTPConnection(host, port, sockaddr, af, eff_to, ssl_context=ssl_ctx)
        try:
            conn.request(method, request_target, body=body_bytes, headers=dict(headers or {}))
            resp = conn.getresponse()
            raw = resp.read(cap + 1)
            latency_ms = round(max(0.5, (time.monotonic() - t0) * 1000.0), 2)
            if len(raw) > cap:
                raise err_cls(f"{label} response exceeded maximum allowed size")
            return int(resp.status), (resp.getheader("Location") or ""), raw, latency_ms
        except err_cls:
            raise
        except (http.client.HTTPException, ssl.SSLError, OSError, TimeoutError) as exc:
            last_err = exc
        finally:
            close_quietly(conn)

    raise err_cls(f"{label} unreachable ({sanitize_log_str(host, 64)}): {sanitize_log_str(last_err, 96)}")


def _peer_http_request_json(
    station_url, path, *, method="GET", payload_dict=None,
    timeout=PEER_HTTP_TIMEOUT_SEC, max_bytes=MAX_PEER_HTTP_BYTES, allow_loopback_http=False,
):
    norm_base = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    parts = urllib.parse.urlsplit(norm_base)
    scheme, host = parts.scheme, (parts.hostname or "")
    port = int(parts.port or (443 if scheme == "https" else 80))
    _, full_path = _validate_rel_http_target(parts.path, path, PeerHttpError, "peer Station")
    body_bytes = compact_json(payload_dict).encode("utf-8") if payload_dict is not None else None
    headers = _build_http_headers(
        "application/json", content_type=("application/json" if body_bytes is not None else ""), body_bytes=body_bytes
    )
    code, _, raw, latency_ms = _pinned_http_exchange(
        scheme, host, port, full_path, method=method, body_bytes=body_bytes, headers=headers,
        timeout=timeout, max_bytes=max_bytes, allow_loopback=allow_loopback_http, err_cls=PeerHttpError, label="Peer Station",
    )
    if 300 <= code < 400:
        raise PeerHttpError("Redirect rejected")
    try:
        parsed = parse_strict_json(raw)
    except ValueError as exc:
        if code >= 400:
            raise PeerHttpError(sanitize_log_str(raw.decode("utf-8", errors="replace") or f"HTTP {code}", 120)) from exc
        raise PeerHttpError(f"Peer Station returned invalid JSON: {sanitize_log_str(exc, 80)}") from exc
    if code >= 400:
        raise PeerHttpError(sanitize_log_str(parsed.get("error") or f"HTTP {code}", 120))
    return parsed, latency_ms


def _is_paginated_utxo_envelope(obj, arr_len):
    if not isinstance(obj, dict):
        return False
    if any(bool(obj.get(k)) for k in _PAGINATION_FLAG_KEYS):
        return True
    tot = safe_nonneg_int(obj.get("total") if obj.get("total") is not None else obj.get("total_count"))
    if tot is not None and tot > int(arr_len):
        return True
    lim = safe_nonneg_int(obj.get("limit") if obj.get("limit") is not None else obj.get("page_size"))
    return bool(lim is not None and 0 < lim <= int(arr_len))


class _ExplorerHttpClient:
    def __init__(self, base_url):
        self.base_url = clean_endpoint(base_url)
        if self.base_url:
            try:
                self._scheme, self._host, self._port, self._base_path = validate_http_endpoint_url(
                    self.base_url, allow_loopback=True, label="Explorer"
                )
            except ValueError as exc:
                raise SyncBackendError(str(exc)) from exc
        else:
            self._scheme = self._host = self._base_path = ""
            self._port = 0
        self._cap_lock = threading.Lock()
        self._nah_utxo_route = self._nah_outpoint_route = self._nah_status_route = None

    def _probe_cached_json_route(
        self, attr, defaults, parse_fn, *, cache_none_on_miss=False, fail_if_cached_misses=False, fmt_kw=None
    ):
        with self._cap_lock:
            cached = getattr(self, attr)
        if cached == "NONE":
            return None
        for tpl in ((cached,) if cached else defaults):
            obj = self.get_json(tpl.format(**fmt_kw) if fmt_kw else tpl)
            if obj is not None and (parsed := parse_fn(obj, tpl)) is not None:
                with self._cap_lock:
                    setattr(self, attr, tpl)
                return parsed
        if cached and fail_if_cached_misses:
            raise SyncBackendError(f"Explorer endpoint route {sanitize_log_str(cached, 48)} unavailable")
        if cache_none_on_miss and not cached:
            with self._cap_lock:
                setattr(self, attr, "NONE")
        return None

    def _request_raw(
        self, path, *, method="GET", body_bytes=None, content_type="",
        max_bytes=MAX_HTTP_JSON_BYTES, timeout=HTTP_TIMEOUT_SEC,
    ):
        if not self.base_url:
            raise SyncBackendError("Explorer API is disabled")
        rel, req_target = _validate_rel_http_target(self._base_path, path, SyncBackendError, "explorer")
        cur_scheme, cur_host, cur_port = self._scheme, self._host, self._port
        headers = _build_http_headers(
            "application/json, text/plain;q=0.9, */*;q=0.5", content_type=content_type, body_bytes=body_bytes
        )

        for hop in range(3):
            code, loc_hdr, raw, _ = _pinned_http_exchange(
                cur_scheme, cur_host, cur_port, req_target, method=method, body_bytes=body_bytes, headers=headers,
                timeout=timeout, max_bytes=max_bytes, allow_loopback=(hop == 0), err_cls=SyncBackendError, label="Explorer",
            )
            if 300 <= code < 400:
                if method != "GET" or not loc_hdr or hop == 2:
                    raise SyncBackendError("Explorer redirect rejected")
                cur_host_fmt = f"[{cur_host}]" if ":" in cur_host else cur_host
                next_full = urllib.parse.urljoin(f"{cur_scheme}://{cur_host_fmt}:{cur_port}{req_target}", loc_hdr.strip())
                if "\r" in next_full or "\n" in next_full:
                    raise SyncBackendError("Invalid explorer redirect URL")
                nu = urllib.parse.urlsplit(next_full)
                if nu.fragment:
                    raise SyncBackendError("Explorer redirect URL cannot contain #fragment")
                try:
                    cur_scheme, cur_host, cur_port, clean_p = validate_http_endpoint_url(
                        f"{nu.scheme}://{nu.netloc}{nu.path or '/'}",
                        allow_loopback=False, label="Explorer redirect",
                    )
                except ValueError as exc:
                    raise SyncBackendError(str(exc)) from exc
                req_target = (clean_p or "/") + (f"?{nu.query}" if nu.query else "")
                continue
            txt = raw.decode("utf-8", errors="replace")
            if (code == 404 and method == "GET") or (code in (400, 422) and method != "GET"):
                return code, txt
            if code >= 400:
                raise SyncBackendError(f"Explorer HTTP {code} on {sanitize_log_str(rel, 64)}: {sanitize_log_str(txt, 96)}")
            return code, txt
        raise SyncBackendError("Explorer redirect limit exceeded")

    def get_json(self, path, timeout=HTTP_TIMEOUT_SEC):
        code, txt = self._request_raw(path, method="GET", max_bytes=MAX_HTTP_JSON_BYTES, timeout=timeout)
        if code == 404:
            return None
        try:
            return json.loads(txt)
        except ValueError as exc:
            raise SyncBackendError(f"Invalid JSON from explorer ({sanitize_log_str(path, 48)})") from exc

    def get_text(self, path, max_bytes=MAX_HTTP_HEX_BYTES, timeout=HTTP_TIMEOUT_SEC):
        code, txt = self._request_raw(path, method="GET", max_bytes=max_bytes, timeout=timeout)
        return None if code == 404 else txt.strip()

    def post_raw(self, path, payload_bytes, content_type="text/plain", timeout=HTTP_TIMEOUT_SEC):
        return self._request_raw(
            path, method="POST", body_bytes=payload_bytes, content_type=content_type, max_bytes=65_536, timeout=timeout
        )

    def fetch_btc_tip(self):
        if (txt := self.get_text("/blocks/tip/height", max_bytes=256)) is not None:
            if (v := safe_nonneg_int(txt)) is not None and v > 0:
                return int(v)
            with contextlib.suppress(ValueError):
                if (v2 := extract_node_tip_height(json.loads(txt))) > 0:
                    return int(v2)
        st = self.get_json("/status")
        if (tip := extract_node_tip_height(st) if st is not None else 0) <= 0:
            raise SyncBackendError("Explorer did not return a valid Bitcoin tip height")
        return int(tip)

    def fetch_nah_tip(self):
        def _parse_status(obj, tpl):
            if tpl == "/status" and not (isinstance(obj, dict) and any(k in obj for k in _NAH_STATUS_EXPLICIT_KEYS)):
                return None
            return int(t) if (t := extract_node_tip_height(obj)) > 0 else None

        hit = self._probe_cached_json_route(
            "_nah_status_route", ("/nah/status", "/runes/status", "/status"),
            _parse_status, fail_if_cached_misses=True,
        )
        if hit is None:
            raise SyncBackendError("Explorer did not return a valid nah indexer tip height")
        return int(hit)

    def fetch_nah_address_state(self, clean_addr, btc_tip=0):
        def _parse_utxos(obj, _tpl):
            arr = (
                obj if isinstance(obj, list)
                else next((obj[k] for k in ("utxos", "outputs", "data") if isinstance(obj.get(k), list)), None)
                if isinstance(obj, dict) else None
            )
            if not isinstance(arr, list):
                return None
            out = {}
            for it in arr:
                tl, vi = extract_utxo_txid_vout(it)
                if tl and vi >= 0 and (amt := extract_nah_amount(it)):
                    out[f"{tl}:{vi}"] = {
                        "nah_amount": int(amt),
                        "block_height": extract_json_block_height(it, btc_tip=btc_tip),
                    }
            return {
                "map": out,
                "authoritative": (not _is_paginated_utxo_envelope(obj, len(arr))),
                "synced_height": (extract_node_tip_height(obj) if isinstance(obj, dict) else 0),
            }

        hit = self._probe_cached_json_route(
            "_nah_utxo_route", ("/nah/utxos/{addr}", "/nah/address/{addr}/utxos", "/nah/address/{addr}"),
            _parse_utxos, cache_none_on_miss=True, fmt_kw={"addr": clean_addr},
        )
        return hit if hit is not None else {"map": {}, "authoritative": False, "synced_height": 0}

    def fetch_nah_outpoint(self, tx_low, vo_i, btc_tip=0):
        hit = self._probe_cached_json_route(
            "_nah_outpoint_route", ("/nah/outpoint/{op}", "/nah/utxo/{op}"),
            lambda obj, _t: (_nah_op_dict(obj, obj, obj.get("address"), btc_tip) if isinstance(obj, dict) else None),
            cache_none_on_miss=True, fmt_kw={"op": f"{tx_low}:{int(vo_i)}"},
        )
        if hit is not None:
            return hit
        tx_obj = self.get_json(f"/tx/{tx_low}")
        vo_obj, _, _ = extract_tx_vout_sats_and_spk(tx_obj, vo_i)
        if vo_obj is None or not _has_inline_rune_fields(vo_obj):
            return None
        return _nah_op_dict(vo_obj, tx_obj, _extract_vout_address(vo_obj), btc_tip)


# === 3. DIRECT nah_core.py v2.2 READ-ONLY SQLITE ADAPTER ===
class _LocalNahSqliteReader:
    def __init__(self, db_path):
        raw = clean_endpoint(db_path)
        self.db_path = resolve_safe_path(raw) if raw else ""
        self._pool_lock = threading.Lock()
        self._pool = []
        self._meta_checked = self._closed = False

    def close(self):
        _drain_and_close_pool(self, self._pool_lock, self._pool)

    def _run_query(self, fn):
        if not self.db_path or self._closed:
            raise SyncBackendError("Local nah_core SQLite database is not configured")
        if not os.path.exists(self.db_path):
            raise SyncBackendError(f"Local nah_core database not found ({self.db_path})")

        for attempt in range(2):
            with self._pool_lock:
                conn = self._pool.pop() if self._pool else None
            try:
                if conn is None:
                    conn = open_readonly_sqlite_conn(self.db_path, timeout=4.0)
                if not self._meta_checked:
                    self._verify_schema_once(conn)
                res = fn(conn)
                with self._pool_lock:
                    if not self._closed and len(self._pool) < LOCAL_NAH_RO_POOL_MAX:
                        self._pool.append(conn)
                        conn = None
                return res
            except sqlite3.Error as exc:
                if attempt == 1:
                    raise SyncBackendError(f"Local nah_core SQLite read failed: {sanitize_log_str(exc, 96)}") from exc
            finally:
                close_quietly(conn)
        raise SyncBackendError("Local nah_core SQLite read failed")

    def _verify_schema_once(self, conn):
        tbls = {
            str(r[0]) for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('nah_utxos', 'indexed_blocks', 'nah_meta')"
            ).fetchall()
        }
        if "nah_utxos" not in tbls or "indexed_blocks" not in tbls:
            raise SyncBackendError("Local nah_core SQLite database is missing required v2.2 tables (nah_utxos, indexed_blocks)")
        if "nah_meta" in tbls:
            meta = conn.execute("SELECT rune_name, divisibility, mintable FROM nah_meta WHERE id = 1").fetchone()
            if meta is not None and (
                str(meta[0] or "") != NAH_RUNE_SPACED_NAME or int(meta[1] or 0) != 0 or int(meta[2] or 0) != 0
            ):
                raise SyncBackendError("Local nah_core SQLite nah_meta does not match fixed-supply NAH•SOVEREIGN•DIAMOND")
        self._meta_checked = True

    def get_synced_tip(self):
        return self._run_query(lambda conn: sql_int_ro(conn, "SELECT MAX(height) FROM indexed_blocks"))

    def get_block_hash(self, height):
        row = self._run_query(lambda conn: conn.execute("SELECT block_hash FROM indexed_blocks WHERE height = ?", (int(height),)).fetchone())
        return clean_hex64(row[0]) if (row is not None and row[0]) else ""

    def get_unspent_address_nah(self, address):
        if not (clean_a := normalize_nah_core_address(address)):
            return []

        def _q(conn):
            out = []
            for r in conn.execute(
                "SELECT outpoint, amount, created_height FROM nah_utxos WHERE address = ? AND spent_height IS NULL",
                (clean_a,),
            ).fetchall():
                tl, vi = extract_utxo_txid_vout(r[0])
                amt = int(r[1] or 0)
                if tl and vi >= 0 and 0 < amt <= MAX_CIRCULATING_NAHS:
                    out.append(outpoint_dict(tl, vi, nah_amount=amt, block_height=int(r[2] or 0)))
            return out

        return self._run_query(_q)

    def get_outpoint_nah_record(self, txid, vout):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return None
        op = f"{tx_l}:{vo_i}"
        row = self._run_query(
            lambda conn: conn.execute(
                "SELECT address, amount, created_height, spent_height FROM nah_utxos WHERE outpoint = ?", (op,)
            ).fetchone()
        )
        return None if row is None else {
            "outpoint": op,
            "address": normalize_nah_core_address(row[0] or ""),
            "nah_amount": min(MAX_CIRCULATING_NAHS, max(0, int(row[1] or 0))),
            "block_height": int(row[2] or 0),
            "spent_height": (int(row[3]) if row[3] is not None else None),
        }

    def find_tx_block_height(self, txid):
        if not (tx_l := clean_hex64(txid)):
            return 0
        bh = self._run_query(
            lambda conn: sql_int_ro(
                conn, "SELECT MAX(created_height) FROM nah_utxos WHERE outpoint >= ? AND outpoint < ?",
                (f"{tx_l}:", f"{tx_l};"),
            )
        )
        return bh if bh >= RUNE_BLOCK else 0


# === 4. PRUNED BITCOIN CORE KEEP-ALIVE RPC CLIENT & COMPACT BLOCK/MEMPOOL INDEX ===
def _index_raw_block_bytes(raw_hex):
    raw = bytes.fromhex(raw_hex)
    if len(raw) <= 80:
        raise ValueError("Truncated raw block")
    n_tx, pos = read_varint(raw, 80)
    txids32, outspends = set(), {}
    for _ in range(n_tx):
        txid_be, spent_ops, pos = parse_tx_wire_from_buf(raw, pos, fast_outspends=True)
        txids32.add(txid_be)
        for sk in spent_ops:
            outspends[sk] = txid_be
    return txids32, outspends


class _RpcMethodError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(str(message))
        self.code, self.rpc_message = int(code), str(message)


class _LocalBitcoinRpcClient:
    def __init__(self, rpc_url, rpc_cookie="", rpc_user="", rpc_pass=""):
        self.rpc_url = clean_endpoint(rpc_url)
        raw_ck = clean_endpoint(rpc_cookie)
        self.rpc_cookie = resolve_safe_path(raw_ck) if raw_ck else ""
        self.rpc_user, self.rpc_pass = str(rpc_user or "").strip(), str(rpc_pass or "")

        parsed = urllib.parse.urlparse(self.rpc_url or DEFAULT_BTC_RPC_URL)
        self._scheme = (parsed.scheme or "http").lower()
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or (443 if self._scheme == "https" else 8332)
        self._path = parsed.path or "/"
        self._url_auth = f"{parsed.username}:{parsed.password or ''}" if parsed.username else ""
        if self.rpc_url and not is_loopback_peer(self._host):
            if is_restricted_ip_address(self._host, allow_private=True, allow_loopback=True):
                raise SyncBackendError("Invalid Bitcoin Core RPC host address")

        self._conn_pool_lock = threading.Lock()
        self._idle_conns = []
        self._hdr_lock, self._bhash_heights = threading.Lock(), collections.OrderedDict()
        self._blk_idx_lock, self._blk_idx_cache = threading.Lock(), collections.OrderedDict()
        self._scan_cache_lock, self._scan_rpc_lock = threading.Lock(), threading.Lock()
        self._scan_cache, self._pinned_scan_key = collections.OrderedDict(), ""
        self._mp_lock = threading.Lock()
        self._mp_last_sync_mono = 0.0
        self._mp_tx_ops, self._mp_outspends = collections.OrderedDict(), {}
        self._batch_rpc_supported = True
        self._closed = False

    def close(self):
        _drain_and_close_pool(self, self._conn_pool_lock, self._idle_conns)

    def _eff_tip(self, tip_height):
        return int(tip_height) if int(tip_height or 0) > 0 else self.get_chain_info()["btc_tip"]

    def _remember_bhash_height(self, bhash, height):
        with self._hdr_lock:
            lru_put_bounded(self._bhash_heights, bhash, int(height), 512)

    def _height_from_confs_or_hash(self, confs, raw_mined_bhash, eff_tip):
        if (c_i := int(confs or 0)) <= 0:
            return 0
        bh = self._resolve_block_height(raw_mined_bhash)
        return bh if bh > 0 else ((eff_tip - c_i + 1) if eff_tip >= c_i else 0)

    def _resolve_auth_header(self):
        if self._url_auth:
            cred = self._url_auth
        elif self.rpc_user or self.rpc_pass:
            cred = f"{self.rpc_user or 'bitcoin'}:{self.rpc_pass}"
        else:
            cookie_p, cred = (self.rpc_cookie or os.path.expanduser("~/.bitcoin/.cookie")), ""
            if cookie_p and os.path.exists(cookie_p):
                cookie_p = resolve_safe_path(cookie_p)
                with contextlib.suppress(OSError):
                    with open(cookie_p, "r", encoding="utf-8") as f:
                        cred = f.read().strip()
            cred = cred or "bitcoin:password"
        return f"Basic {base64.b64encode(cred.encode('utf-8')).decode('ascii')}"

    def _http_post_rpc(self, payload_obj, method_label, timeout):
        if not self.rpc_url or self._closed:
            raise SyncBackendError("Local Bitcoin Core RPC is not configured")
        payload_bytes, eff_to = compact_json(payload_obj).encode("utf-8"), max(2.0, float(timeout))

        for attempt in range(2):
            with self._conn_pool_lock:
                conn = self._idle_conns.pop() if (attempt == 0 and self._idle_conns and eff_to == RPC_TIMEOUT_SEC) else None
            if conn is None:
                cls = http.client.HTTPSConnection if self._scheme == "https" else http.client.HTTPConnection
                conn = cls(self._host, self._port, timeout=eff_to)
            else:
                conn.timeout = eff_to

            headers = {"Content-Type": "text/plain", "Authorization": self._resolve_auth_header(), "Connection": "keep-alive"}
            try:
                conn.request("POST", self._path, body=payload_bytes, headers=headers)
                resp = conn.getresponse()
                raw_b = resp.read(MAX_RPC_RESP_BYTES + 1)
                if len(raw_b) > MAX_RPC_RESP_BYTES:
                    raise SyncBackendError(f"Bitcoin RPC response exceeded 16 MB safety limit ({method_label})")
                status_code, txt = int(resp.status), raw_b.decode("utf-8", errors="replace")
                if status_code == 401 and attempt == 0:
                    continue
                if status_code >= 400 and not txt.lstrip().startswith(("{", "[")):
                    raise SyncBackendError(f"Bitcoin RPC HTTP {status_code} ({method_label})")
                parsed = json.loads(txt)
                with self._conn_pool_lock:
                    if not self._closed and eff_to == RPC_TIMEOUT_SEC and len(self._idle_conns) < 6:
                        self._idle_conns.append(conn)
                        conn = None
                return parsed
            except SyncBackendError:
                raise
            except (http.client.HTTPException, OSError, ConnectionError, ValueError) as exc:
                if attempt == 1:
                    raise SyncBackendError(f"Bitcoin Core RPC error ({method_label}): {sanitize_log_str(exc, 96)}") from exc
            finally:
                close_quietly(conn)
        raise SyncBackendError(f"Bitcoin Core RPC error ({method_label})")

    def call(self, method, params=None, timeout=RPC_TIMEOUT_SEC):
        obj = self._http_post_rpc(
            {"jsonrpc": "1.0", "id": "nah-station", "method": str(method), "params": list(params or ())},
            str(method), timeout,
        )
        if not isinstance(obj, dict):
            raise SyncBackendError(f"Invalid Bitcoin RPC object ({method})")
        if (err := obj.get("error")) is not None:
            if isinstance(err, dict):
                raise _RpcMethodError(int(err.get("code", -1)), str(err.get("message", "")))
            raise _RpcMethodError(-1, str(err))
        return obj.get("result")

    def _fetch_mempool_outspends_batch(self, txid_list):
        txids = [t for raw_t in (txid_list or ()) if (t := clean_hex64(raw_t))]
        if not txids:
            return {}
        if self._batch_rpc_supported and len(txids) > 1:
            try:
                reqs = [{"jsonrpc": "1.0", "id": idx, "method": "getrawtransaction", "params": [tx_h, False]} for idx, tx_h in enumerate(txids)]
                res_list = self._http_post_rpc(reqs, "getrawtransaction_batch", RPC_TIMEOUT_SEC)
                if isinstance(res_list, list):
                    return {
                        sc[0]: sc[1]
                        for item in res_list
                        if isinstance(item, dict) and item.get("error") is None
                        and (sc := scan_raw_tx_outspends(item.get("result"))) is not None
                    }
                self._batch_rpc_supported = False
            except (_RpcMethodError, SyncBackendError):
                self._batch_rpc_supported = False

        return {
            sc[0]: sc[1]
            for tx_h in txids
            if (sc := scan_raw_tx_outspends(self._get_raw_tx_rpc(tx_h, False))) is not None
        }

    def _call_opt(self, method, params=None):
        with contextlib.suppress(_RpcMethodError):
            return self.call(method, params)
        return None

    def _get_raw_tx_rpc(self, tx_low, verbose=False, block_hash=""):
        verb_arg = 2 if verbose == 2 else bool(verbose)
        try:
            return self.call("getrawtransaction", [tx_low, verb_arg] + ([block_hash] if block_hash else []))
        except _RpcMethodError as exc:
            if verb_arg == 2 or block_hash or exc.code == -5:
                return None
            raise SyncBackendError(f"Bitcoin RPC getrawtransaction failed: {sanitize_log_str(exc, 96)}") from exc

    def _try_direct_or_hinted_raw_tx(self, tx_low, verbose, height_hint=0, nah_reader=None):
        nonempty = lambda v: v is not None and (not isinstance(v, str) or bool(v.strip()))
        if nonempty(hit := self._get_raw_tx_rpc(tx_low, verbose)):
            return hit, 0
        if (hint_h := _resolve_tx_height_hint(tx_low, height_hint, nah_reader)) >= 1:
            if hint_bh := self.get_block_hash(hint_h, nah_reader=nah_reader):
                if nonempty(hit := self._get_raw_tx_rpc(tx_low, verbose, hint_bh)):
                    return hit, hint_h
        return None, hint_h

    def get_chain_info(self):
        info = self.call("getblockchaininfo")
        if not isinstance(info, dict):
            return {"btc_tip": int(safe_nonneg_int(self.call("getblockcount")) or 0), "ibd": False}
        blocks = safe_nonneg_int(info.get("blocks")) or 0
        headers = safe_nonneg_int(info.get("headers")) or blocks
        return {"btc_tip": int(blocks), "ibd": bool(info.get("initialblockdownload", False)) or (headers > blocks + 6)}

    def _resolve_block_height(self, block_hash):
        if not (bh_low := clean_hex64(block_hash)):
            return 0
        if (hit := _lru_get(self._hdr_lock, self._bhash_heights, bh_low)) is not None:
            return int(hit)
        hdr = self._call_opt("getblockheader", [bh_low, True])
        if (h_i := safe_nonneg_int(hdr.get("height") if isinstance(hdr, dict) else None) or 0) > 0:
            self._remember_bhash_height(bh_low, h_i)
        return int(h_i)

    def get_block_hash(self, height, nah_reader=None):
        if (h_i := int(height)) <= 0:
            return ""
        if nah_reader is not None and h_i >= RUNE_BLOCK:
            with contextlib.suppress(SyncBackendError):
                if nh := clean_hex64(nah_reader.get_block_hash(h_i)):
                    return nh
        if bhash := clean_hex64(self._call_opt("getblockhash", [h_i])):
            self._remember_bhash_height(bhash, h_i)
        return bhash

    def _verified_nah_block_hash(self, height, eff_tip, nah_reader):
        h_i = int(height)
        if nah_reader is None or not (RUNE_BLOCK <= h_i <= int(eff_tip)):
            return ""
        with contextlib.suppress(SyncBackendError):
            if not (rpc_bh := self.get_block_hash(h_i)):
                return ""
            if nah_bh := clean_hex64(nah_reader.get_block_hash(h_i)):
                return rpc_bh if nah_bh == rpc_bh else ""
            if h_i <= (int(eff_tip) - NAH_CORE_UNDO_WINDOW_BLOCKS):
                anchor_h = min(int(eff_tip), int(nah_reader.get_synced_tip() or 0))
                if anchor_h >= RUNE_BLOCK and clean_hex64(nah_reader.get_block_hash(anchor_h)) == self.get_block_hash(anchor_h):
                    return rpc_bh
        return ""

    def _get_or_parse_block_index(self, height, tip_height, nah_reader=None):
        h_i = int(height)
        if not (bhash := self.get_block_hash(h_i, nah_reader=nah_reader)):
            return None
        if (cached := _lru_get(self._blk_idx_lock, self._blk_idx_cache, bhash)) is not None:
            return cached
        raw_blk = self._call_opt("getblock", [bhash, 0])
        if not isinstance(raw_blk, str) or len(raw_blk) <= 160:
            return None
        try:
            txids32, outspends = _index_raw_block_bytes(raw_blk)
        except (ValueError, IndexError):
            return None

        entry = {"height": h_i, "block_hash": bhash, "txids32": txids32, "outspends": outspends}
        if (int(tip_height) - h_i) <= RECENT_BLOCK_CACHE_MAX:
            with self._blk_idx_lock:
                lru_put_bounded(self._blk_idx_cache, bhash, entry, RECENT_BLOCK_CACHE_MAX)
        return entry

    def has_recent_blocks_indexed(self, tip_height, min_blocks=MIN_L1_CONFIRMATIONS, nah_reader=None):
        if (eff_tip := self._eff_tip(tip_height)) < RUNE_BLOCK:
            return False
        lo_h = max(RUNE_BLOCK, eff_tip - max(1, int(min_blocks)) + 1)
        return all(self._get_or_parse_block_index(h, eff_tip, nah_reader=nah_reader) is not None for h in range(eff_tip, lo_h - 1, -1))

    def get_fee_estimates(self, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB):
        mem_min = clamp_feerate(min_relay_feerate, default=MIN_RELAY_FEERATE_SAT_VB)
        if isinstance(mp := self._call_opt("getmempoolinfo"), dict):
            for mk in ("mempoolminfee", "minrelaytxfee"):
                if (r := _btc_kvb_to_sat_vb(mp.get(mk))) is not None:
                    mem_min = max(mem_min, r)

        rates = {}
        for key, blocks in (("fastest", 1), ("half_hour", 3), ("hour", 6), ("economy", 12)):
            if isinstance(est := self._call_opt("estimatesmartfee", [blocks]), dict):
                if (r := _btc_kvb_to_sat_vb(est.get("feerate"))) is not None:
                    rates[key] = r
        if not rates:
            return None
        econ_cand = rates.get("economy") or rates.get("hour") or rates.get("half_hour") or rates.get("fastest")
        return normalize_fee_rates_dict(mem_min, econ_cand, rates.get("hour"), rates.get("half_hour"), rates.get("fastest"))

    def get_txout(self, txid, vout, include_mempool=True, tip_height=0):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l or not isinstance(res := self.call("gettxout", [tx_l, vo_i, bool(include_mempool)]), dict):
            return {"unspent": False}

        sats = _btc_to_sats(res.get("value"))
        spk_obj = res.get("scriptPubKey") if isinstance(res.get("scriptPubKey"), dict) else {}
        spk_hex = str(spk_obj.get("hex") or "").strip().lower()
        confs = safe_nonneg_int(res.get("confirmations")) or 0
        if sats is None or not spk_hex:
            return {"unspent": False}

        bh = 0
        if confs > 0 and (best_tip := self._resolve_block_height(res.get("bestblock")) or int(tip_height or 0)) >= confs:
            bh = best_tip - confs + 1
        return {
            "unspent": True, "sats_value": sats, "spk_hex": spk_hex,
            "address": normalize_nah_core_address(spk_obj.get("address") or ""),
            "confirmed": bool(confs > 0), "confirmations": int(confs), "block_height": int(bh),
        }

    def _find_tx_block_in_window(self, tx_low, tip_height, height_hint=0, nah_reader=None):
        tip_i, hint_h = int(tip_height), _resolve_tx_height_hint(tx_low, height_hint, nah_reader)
        if 0 < hint_h < (tip_i - RECENT_BLOCK_CACHE_MAX + 1):
            return 0, ""
        tx_be, lo_h, seen_h = bytes.fromhex(tx_low), max(RUNE_BLOCK, tip_i - RECENT_BLOCK_CACHE_MAX + 1), set()
        for raw_h in (*((hint_h,) if hint_h >= RUNE_BLOCK else ()), *range(tip_i, lo_h - 1, -1)):
            h = int(raw_h)
            if RUNE_BLOCK <= h <= tip_i and h not in seen_h:
                seen_h.add(h)
                idx_ent = self._get_or_parse_block_index(h, tip_i, nah_reader=nah_reader)
                if idx_ent is None and h != hint_h:
                    break
                if idx_ent is not None and tx_be in idx_ent["txids32"]:
                    return int(idx_ent["height"]), str(idx_ent["block_hash"])
        return 0, ""

    def get_raw_tx_hex(self, txid, tip_height=0, height_hint=0, nah_reader=None):
        if not (tx_l := clean_hex64(txid)):
            return ""
        raw, hint_h = self._try_direct_or_hinted_raw_tx(tx_l, False, height_hint, nah_reader)
        if isinstance(raw, str):
            return raw.strip().lower()
        _, bhash = self._find_tx_block_in_window(tx_l, self._eff_tip(tip_height), height_hint=hint_h, nah_reader=nah_reader)
        if not bhash:
            return ""
        raw = self._get_raw_tx_rpc(tx_l, False, bhash)
        return raw.strip().lower() if isinstance(raw, str) else ""

    def get_tx_status(self, txid, tip_height=0, height_hint=0, nah_reader=None):
        if not (tx_l := clean_hex64(txid)):
            return tx_status_dict(block_hash="")

        eff_tip = self._eff_tip(tip_height)
        verbose, hint_h = self._try_direct_or_hinted_raw_tx(tx_l, True, height_hint, nah_reader)
        if isinstance(verbose, dict):
            confs = safe_nonneg_int(verbose.get("confirmations")) or 0
            bhash = clean_hex64(verbose.get("blockhash"))
            bh = self._height_from_confs_or_hash(confs, bhash, eff_tip)
            return tx_status_dict(True, (confs > 0), bh, confs, block_hash=bhash)

        for probe_vo in range(10):
            utx = self.get_txout(tx_l, probe_vo, include_mempool=False, tip_height=eff_tip)
            if utx.get("unspent") and utx.get("confirmed"):
                bh = int(utx["block_height"])
                return tx_status_dict(
                    True, True, bh, utx["confirmations"],
                    block_hash=(self.get_block_hash(bh, nah_reader=nah_reader) if bh > 0 else ""),
                )

        if bhash := self._verified_nah_block_hash(hint_h, eff_tip, nah_reader):
            return tx_status_dict(True, True, hint_h, confirmed_depth(hint_h, eff_tip), block_hash=bhash)

        bh, bhash = self._find_tx_block_in_window(tx_l, eff_tip, height_hint=hint_h, nah_reader=nah_reader)
        if bh > 0 and bhash:
            return tx_status_dict(True, True, bh, confirmed_depth(bh, eff_tip), block_hash=bhash)
        return tx_status_dict(block_hash="")

    def get_tx_undo_prevouts(self, txid, tip_height=0, height_hint=0, nah_reader=None):
        if not (tx_l := clean_hex64(txid)):
            return {}
        eff_tip = self._eff_tip(tip_height)
        v2, hint_h = self._try_direct_or_hinted_raw_tx(tx_l, 2, height_hint, nah_reader)
        tx_bh = hint_h
        if not isinstance(v2, dict):
            st = self.get_tx_status(tx_l, tip_height=eff_tip, height_hint=hint_h, nah_reader=nah_reader)
            if bhash := clean_hex64(st.get("block_hash")):
                v2 = self._get_raw_tx_rpc(tx_l, 2, bhash)
                tx_bh = int(st.get("block_height") or 0)
        if not isinstance(v2, dict) or not isinstance(vins := v2.get("vin"), list):
            return {}

        confs = safe_nonneg_int(v2.get("confirmations")) or 0
        if tx_bh <= 0 and confs > 0:
            tx_bh = self._height_from_confs_or_hash(confs, v2.get("blockhash"), eff_tip)
        max_parent_h = min(eff_tip, tx_bh) if tx_bh >= 1 else eff_tip

        out = {}
        for vin_ent in vins:
            if not isinstance(vin_ent, dict) or not isinstance(po := vin_ent.get("prevout"), dict):
                continue
            in_tx, in_vo = extract_utxo_txid_vout((vin_ent.get("txid"), vin_ent.get("vout")))
            if not in_tx or in_vo < 0:
                continue
            sats = _btc_to_sats(po.get("value"))
            if sats is None:
                sats = safe_nonneg_int(po.get("sats_value"))
            spk_obj = po.get("scriptPubKey") if isinstance(po.get("scriptPubKey"), dict) else {}
            spk_hex = str(spk_obj.get("hex") or "").strip().lower()
            if sats is None or not is_even_hex_str(spk_hex):
                continue
            raw_h = safe_nonneg_int(po.get("height")) or 0
            p_bh = int(raw_h) if (1 <= int(raw_h) <= max_parent_h and int(raw_h) < _MEMPOOL_HEIGHT) else 0
            out[f"{in_tx}:{in_vo}"] = {
                "sats_value": int(sats),
                "spk_bytes": bytes.fromhex(spk_hex),
                "block_height": p_bh,
                "spent_in_height": int(tx_bh if confs > 0 else 0),
            }
        return out

    def _evict_mempool_tx_locked(self, tx_low):
        if old_ops := self._mp_tx_ops.pop(tx_low, None):
            for op36 in old_ops:
                if self._mp_outspends.get(op36) == tx_low:
                    self._mp_outspends.pop(op36, None)

    def _record_mempool_tx_ops_locked(self, tx_l, spent_ops):
        self._evict_mempool_tx_locked(tx_l)
        self._mp_tx_ops[tx_l] = spent_ops
        self._mp_tx_ops.move_to_end(tx_l)
        for op36 in spent_ops:
            self._mp_outspends[op36] = tx_l
        while len(self._mp_tx_ops) > MAX_TRACKED_MEMPOOL_TXS:
            oldest_tx, old_ops = self._mp_tx_ops.popitem(last=False)
            for op36 in (old_ops or ()):
                if self._mp_outspends.get(op36) == oldest_tx:
                    self._mp_outspends.pop(op36, None)

    def _sync_mempool_outspends(self, force_refresh=False):
        now_m = time.monotonic()
        with self._mp_lock:
            if not force_refresh and (now_m - self._mp_last_sync_mono) < MEMPOOL_SYNC_MIN_INTERVAL_SEC:
                return dict(self._mp_outspends)
            known_txs = set(self._mp_tx_ops.keys())

        if not isinstance(mp_txids := self._call_opt("getrawmempool", [False]), list):
            with self._mp_lock:
                return dict(self._mp_outspends)

        live_set = {t for raw_t in mp_txids if (t := clean_hex64(raw_t))}
        new_txs = [t for t in live_set if t not in known_txs]
        departed_txs = [t for t in known_txs if t not in live_set]

        fetched_ops = {}
        for off in range(0, len(new_txs), MEMPOOL_RPC_BATCH_SIZE):
            fetched_ops.update(self._fetch_mempool_outspends_batch(new_txs[off : off + MEMPOOL_RPC_BATCH_SIZE]))

        with self._mp_lock:
            for d_tx in departed_txs:
                self._evict_mempool_tx_locked(d_tx)
            for n_tx, spent_ops in fetched_ops.items():
                self._record_mempool_tx_ops_locked(n_tx, spent_ops)
            self._mp_last_sync_mono = time.monotonic()
            return dict(self._mp_outspends)

    def _is_live_mempool_spender(self, cand_tx, op36, parent_conf_unspent):
        if parent_conf_unspent:
            raw_h = self._get_raw_tx_rpc(cand_tx, False)
        else:
            verbose = self._get_raw_tx_rpc(cand_tx, True)
            raw_h = verbose.get("hex") if (isinstance(verbose, dict) and (safe_nonneg_int(verbose.get("confirmations")) or 0) == 0) else None
        if (sc := scan_raw_tx_outspends(raw_h)) is not None and op36 in sc[1]:
            return True
        with self._mp_lock:
            self._evict_mempool_tx_locked(cand_tx)
        return False

    def _find_mempool_spender(self, tx_low, op36, *, parent_conf_unspent=False):
        ent = self._call_opt("getmempoolentry", [tx_low])
        if isinstance(ent, dict) and isinstance(ent.get("spentby"), list):
            for child_tx in ent["spentby"]:
                if (
                    (c_low := clean_hex64(child_tx))
                    and (sc := scan_raw_tx_outspends(self._get_raw_tx_rpc(c_low, False))) is not None
                    and op36 in sc[1]
                ):
                    with self._mp_lock:
                        self._record_mempool_tx_ops_locked(sc[0], sc[1])
                    return c_low

        for force in ((None, False, True) if (parent_conf_unspent or isinstance(ent, dict)) else (None, False)):
            if force is None:
                with self._mp_lock:
                    hit = self._mp_outspends.get(op36, "")
            else:
                hit = self._sync_mempool_outspends(force_refresh=force).get(op36, "")
            if hit and self._is_live_mempool_spender(hit, op36, parent_conf_unspent):
                return hit
        return ""

    def get_outpoint_spend(self, txid, vout, tip_height=0, height_hint=0, nah_reader=None):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return _outspend_res(False, False)

        eff_tip = self._eff_tip(tip_height)
        if self.get_txout(tx_l, vo_i, include_mempool=True, tip_height=eff_tip).get("unspent"):
            return _outspend_res(False, True)

        direct_raw = self._get_raw_tx_rpc(tx_l, False)
        has_direct_raw = isinstance(direct_raw, str) and bool(direct_raw.strip())
        if has_direct_raw and _is_unspendable_or_missing_vout(direct_raw, vo_i):
            return _outspend_res(False, True)

        op_key = encode_outpoint_le(tx_l, vo_i)
        conf_unspent = bool(self.get_txout(tx_l, vo_i, include_mempool=False, tip_height=eff_tip).get("unspent"))
        sp_mem = self._find_mempool_spender(tx_l, op_key, parent_conf_unspent=conf_unspent)
        if conf_unspent or sp_mem:
            return _outspend_res(True, True, sp_mem, False, 0)

        if nah_reader is not None:
            with contextlib.suppress(SyncBackendError):
                nrec = nah_reader.get_outpoint_nah_record(tx_l, vo_i)
                if nrec is not None and nrec.get("spent_height") is not None:
                    sp_h = int(nrec["spent_height"])
                    if self._verified_nah_block_hash(sp_h, eff_tip, nah_reader):
                        idx_ent = self._get_or_parse_block_index(sp_h, eff_tip, nah_reader=nah_reader)
                        sp_tx = idx_ent["outspends"][op_key].hex() if (idx_ent is not None and op_key in idx_ent["outspends"]) else ""
                        return _outspend_res(True, True, sp_tx, True, sp_h)

        lo_h = max(RUNE_BLOCK, int(height_hint or 0), eff_tip - RECENT_BLOCK_CACHE_MAX + 1)
        contiguous_floor = eff_tip + 1
        for h in range(eff_tip, lo_h - 1, -1):
            if (idx_ent := self._get_or_parse_block_index(h, eff_tip, nah_reader=nah_reader)) is None:
                break
            if (sp_be := idx_ent["outspends"].get(op_key)) is not None:
                return _outspend_res(True, True, sp_be.hex(), True, h)
            contiguous_floor = h

        parent_st = self.get_tx_status(tx_l, tip_height=eff_tip, height_hint=height_hint, nah_reader=nah_reader)
        if not parent_st.get("seen"):
            return _outspend_res(False, False)

        parent_bh = int(parent_st.get("block_height") or height_hint or 0)
        if not has_direct_raw:
            raw_p = self.get_raw_tx_hex(tx_l, tip_height=eff_tip, height_hint=parent_bh, nah_reader=nah_reader)
            if raw_p and _is_unspendable_or_missing_vout(raw_p, vo_i):
                return _outspend_res(False, True)
        if not parent_st.get("confirmed"):
            return _outspend_res(True, True, "", False, 0)
        if parent_bh >= contiguous_floor:
            return _outspend_res(False, True)
        if contiguous_floor > eff_tip:
            return _outspend_res(True, True, "", False, 0)
        return _outspend_res(True, True, "", True, max(RUNE_BLOCK, parent_bh, contiguous_floor - 1))

    def _read_scan_cache(self, clean_a, eff_tip, tip_bhash):
        now_m = time.monotonic()
        with self._scan_cache_lock:
            cached = self._scan_cache.get(clean_a)
            if (
                cached is not None
                and (now_m - cached[0]) < SCANTXOUTSET_CACHE_TTL_SEC
                and cached[1] == eff_tip
                and bool(tip_bhash)
                and cached[2] == tip_bhash
            ):
                self._scan_cache.move_to_end(clean_a)
                return list(cached[3])
        return None

    def _write_scan_cache(self, clean_a, rec_tip, rec_bhash, raw_items):
        with self._scan_cache_lock:
            self._scan_cache[clean_a] = (time.monotonic(), rec_tip, rec_bhash, list(raw_items))
            self._scan_cache.move_to_end(clean_a)
            while len(self._scan_cache) > 64:
                evict_k, _ = next(iter(self._scan_cache.items()))
                if evict_k == self._pinned_scan_key:
                    self._scan_cache.move_to_end(evict_k)
                    evict_k, _ = next(iter(self._scan_cache.items()))
                self._scan_cache.pop(evict_k, None)

    def pin_scan_cache_address(self, address):
        if clean_a := normalize_nah_core_address(address):
            with self._scan_cache_lock:
                self._pinned_scan_key = clean_a

    def list_confirmed_address_utxos(self, address, tip_height=0, *, wait_for_scan=True):
        if not (clean_a := normalize_nah_core_address(address)):
            return []
        eff_tip = self._eff_tip(tip_height)
        tip_bhash = self.get_block_hash(eff_tip)
        raw_items = self._read_scan_cache(clean_a, eff_tip, tip_bhash)

        if raw_items is None:
            if not self._scan_rpc_lock.acquire(blocking=bool(wait_for_scan)):
                raise SyncBackendError("SCAN_BUSY")
            try:
                raw_items = self._read_scan_cache(clean_a, eff_tip, tip_bhash)
                if raw_items is None:
                    try:
                        res = self.call("scantxoutset", ["start", [f"addr({clean_a})"]], timeout=RPC_SCANTXOUTSET_TIMEOUT_SEC)
                    except _RpcMethodError as exc:
                        raise SyncBackendError(f"Bitcoin RPC scantxoutset busy/failed: {sanitize_log_str(exc, 80)}") from exc
                    if not isinstance(res, dict) or not res.get("success", False):
                        raise SyncBackendError("Bitcoin RPC scantxoutset did not complete")
                    raw_items = list(res.get("unspents") or ())
                    rec_bhash = clean_hex64(res.get("bestblock")) or tip_bhash
                    self._write_scan_cache(clean_a, self._resolve_block_height(rec_bhash) or eff_tip, rec_bhash, raw_items)
            finally:
                self._scan_rpc_lock.release()

        out = []
        for it in raw_items:
            if not isinstance(it, dict):
                continue
            tx_l, vo_i = extract_utxo_txid_vout((it.get("txid"), it.get("vout")))
            if not tx_l or _btc_to_sats(it.get("amount")) is None:
                continue
            live = self.get_txout(tx_l, vo_i, include_mempool=True, tip_height=eff_tip)
            if live.get("unspent"):
                out.append(outpoint_dict(
                    tx_l, vo_i, sats_value=int(live["sats_value"]), spk_hex=live["spk_hex"],
                    confirmed=True, block_height=int((safe_nonneg_int(it.get("height")) or 0) or live["block_height"]),
                ))
        return out

    def broadcast_tx(self, clean_hex, tx_low):
        try:
            return make_broadcast_result(clean_hex64(self.call("sendrawtransaction", [clean_hex])) or tx_low, accepted=True)
        except _RpcMethodError as exc:
            if exc.code in _RPC_TRANSIENT_CODES:
                raise SyncBackendError(
                    f"Bitcoin RPC transient state ({exc.code}): {sanitize_log_str(exc.rpc_message, 80)}"
                ) from exc
            return _broadcast_result_from_error(tx_low, exc.rpc_message)


def _extract_beacon_tx_spks(item):
    if isinstance(item.get("raw_hex"), str) and item["raw_hex"]:
        parsed = parse_tx_hex_or_none(item["raw_hex"])
        return [bytes(spk) for _, spk in parsed["outputs"]] if parsed is not None else ()
    if not (vouts := extract_tx_vout_list(item)):
        return ()
    return [
        bytes.fromhex(sh) for vo in vouts
        if (sh := extract_vout_spk_hex(vo)) and len(sh) <= 200 and is_even_hex_str(sh)
    ]


# === 5. UNIFIED STATION NODE CLIENT (TIMECHAIN, L1 VERIFIERS, BONDS & PEER HTTP) ===
class StationNodeClient(ConfigHolderMixin):
    def __init__(self, cfg=None):
        self._init_config_holder(cfg)
        c = self.cfg
        nah_db, rpc_url = clean_endpoint(c.nah_core_db), clean_endpoint(c.btc_rpc_url)
        exp_url = clean_endpoint(c.explorer_api) if cfg is not None else ""
        mem_url = clean_endpoint(c.fallback_mempool_api) if cfg is not None else ""

        self._local_nah = _LocalNahSqliteReader(nah_db) if nah_db else None
        self._local_rpc = (
            _LocalBitcoinRpcClient(rpc_url, rpc_cookie=c.btc_rpc_cookie, rpc_user=c.btc_rpc_user, rpc_pass=c.btc_rpc_pass)
            if rpc_url else None
        )
        self._explorer = _ExplorerHttpClient(exp_url) if exp_url else None
        self._mempool = _ExplorerHttpClient(mem_url) if (mem_url and mem_url != exp_url) else None
        self._local_usable = True

        self._tip_lock, self._tip_cache = threading.Lock(), {"mono": 0.0, "state": None}
        self._fb_tip_lock, self._fb_tip_cache = threading.Lock(), {"mono": 0.0, "tip": 0}
        self._fee_lock, self._fee_cache = threading.Lock(), {"mono": 0.0, "rates": None}
        self._beacon_lock, self._beacon_cache = threading.Lock(), {"mono": 0.0, "tip": 0, "max_txs": 0, "res": None}

    @staticmethod
    def _get_cached_dict(lock, cache, key, now_m, ttl_sec):
        with lock:
            val = cache[key]
            if val is not None and (now_m - cache["mono"]) < ttl_sec:
                return dict(val)
        return None

    @staticmethod
    def _set_cached_dict(lock, cache, key, val):
        with lock:
            cache["mono"], cache[key] = time.monotonic(), val
        return dict(val)

    def _can_use_local(self):
        return self._explorer is None or self._local_usable

    def _active_nah_reader(self):
        return self._local_nah if self._can_use_local() else None

    def _call_rpc(self, fn, *, force_local=False):
        if self._local_rpc is not None and (force_local or self._can_use_local()):
            with contextlib.suppress(SyncBackendError):
                return True, fn(self._local_rpc)
        return False, None

    def _call_nah(self, fn, default=None, *, force_local=False):
        if self._local_nah is not None and (force_local or self._can_use_local()):
            with contextlib.suppress(SyncBackendError):
                return fn(self._local_nah)
        return default

    def _query_local_nah_record(self, tx_l, vo_i, *, raise_on_err=False):
        if (nah_r := self._active_nah_reader()) is None:
            return False, None
        try:
            return True, nah_r.get_outpoint_nah_record(tx_l, vo_i)
        except SyncBackendError:
            if raise_on_err:
                raise
            return False, None

    def _is_fallback_tip_quorum_ok(self, btc_tip, *, force_refresh=False):
        if self._mempool is None or int(btc_tip) < RUNE_BLOCK:
            return True
        now_m = time.monotonic()
        with self._fb_tip_lock:
            age = now_m - self._fb_tip_cache["mono"]
            ttl = FALLBACK_QUORUM_TTL_SEC if self._fb_tip_cache["tip"] > 0 else FALLBACK_ERR_RETRY_SEC
            fb_tip = (
                self._fb_tip_cache["tip"]
                if (not force_refresh and self._fb_tip_cache["mono"] > 0.0 and age < ttl)
                else None
            )
        if fb_tip is None:
            try:
                fb_tip = int(self._mempool.fetch_btc_tip())
            except SyncBackendError:
                fb_tip = 0
            with self._fb_tip_lock:
                self._fb_tip_cache["mono"], self._fb_tip_cache["tip"] = time.monotonic(), fb_tip
        return not (fb_tip >= RUNE_BLOCK and (fb_tip - int(btc_tip)) > (QUORUM_MAX_TIP_DELTA_BLOCKS * 2))

    @property
    def sync_mode(self):
        has_local = bool(self._local_nah is not None and self._local_rpc is not None)
        return ("SOVEREIGN_NODE" if self._explorer is None else "HYBRID_NODE") if has_local else "CLOUD_EXPLORER"

    def close(self):
        close_quietly(self._local_nah, self._local_rpc)

    def _tips(self):
        st = self.get_sync_state()
        btc_tip = int(st["btc_tip"])
        return btc_tip, int(st["effective_tip"] or btc_tip)

    def _btc_http_clients(self):
        return [hc for hc in (self._explorer, self._mempool) if hc is not None]

    def _query_btc_http(self, fn, *, local_ok=False, healthy_default=None):
        http_ok = http_err = False
        for hc in self._btc_http_clients():
            try:
                res = fn(hc)
                http_ok = True
                if res is not None:
                    return res
            except SyncBackendError:
                http_err = True
        return healthy_default if ((http_ok or local_ok) and not http_err) else None

    def get_sync_state(self, force_refresh=False):
        now_m = time.monotonic()
        if not force_refresh and (hit := self._get_cached_dict(self._tip_lock, self._tip_cache, "state", now_m, TIP_CACHE_TTL_SEC)) is not None:
            return hit

        ok_rpc, ci = self._call_rpc(lambda r: r.get_chain_info(), force_local=True)
        rpc_tip, rpc_ibd = (int(ci["btc_tip"]), bool(ci["ibd"])) if ok_rpc else (0, False)
        rpc_has_tip = bool(ok_rpc and rpc_tip >= RUNE_BLOCK and not rpc_ibd)
        local_nah_tip = self._call_nah(lambda n: int(n.get_synced_tip()), default=0, force_local=True)

        local_pair_ok = False
        if rpc_has_tip and local_nah_tip >= RUNE_BLOCK and abs(rpc_tip - local_nah_tip) <= QUORUM_MAX_TIP_DELTA_BLOCKS:
            pair_tip = min(rpc_tip, local_nah_tip)
            nah_bh = self._call_nah(lambda n: clean_hex64(n.get_block_hash(pair_tip)), default="", force_local=True)
            ok_bh, rpc_bh = self._call_rpc(lambda r: r.get_block_hash(pair_tip, nah_reader=None), force_local=True)
            local_pair_ok = bool(ok_bh and nah_bh and rpc_bh == nah_bh)

        if self._explorer is None:
            self._local_usable = True
            btc_tip, ibd, nah_tip = rpc_tip, rpc_ibd, local_nah_tip
            fork_locked = bool(rpc_has_tip and local_nah_tip >= RUNE_BLOCK and local_pair_ok)
        else:
            exp_nah_tip = 0
            if not local_pair_ok:
                with contextlib.suppress(SyncBackendError):
                    exp_nah_tip = int(self._explorer.fetch_nah_tip())
            if self._local_nah is not None:
                self._local_usable = local_pair_ok
            else:
                self._local_usable = bool(
                    rpc_has_tip and exp_nah_tip >= RUNE_BLOCK and abs(rpc_tip - exp_nah_tip) <= QUORUM_MAX_TIP_DELTA_BLOCKS
                )
            btc_tip, ibd = (rpc_tip, False) if self._local_usable else (0, False)
            if btc_tip <= 0 and (t_http := self._query_btc_http(lambda hc: (t if (t := hc.fetch_btc_tip()) > 0 else None))) is not None:
                btc_tip = int(t_http)
            nah_tip = local_nah_tip if (self._local_usable and local_nah_tip >= RUNE_BLOCK) else exp_nah_tip
            fork_locked = True if self._local_usable else self._is_fallback_tip_quorum_ok(btc_tip, force_refresh=force_refresh)

        eff_tip = min(btc_tip, nah_tip) if (btc_tip > 0 and nah_tip > 0) else 0
        synced = bool(
            not ibd and fork_locked and btc_tip >= RUNE_BLOCK and nah_tip >= RUNE_BLOCK
            and abs(btc_tip - nah_tip) <= QUORUM_MAX_TIP_DELTA_BLOCKS
        )
        return self._set_cached_dict(self._tip_lock, self._tip_cache, "state", {
            "synced": synced, "btc_tip": btc_tip, "nah_tip": nah_tip,
            "effective_tip": eff_tip, "sync_mode": self.sync_mode,
        })

    def is_indexer_synced(self):
        return bool(self.get_sync_state()["synced"])

    def get_consensus_tip(self):
        st = self.get_sync_state()
        return int(st["effective_tip"]) if st["synced"] else 0

    def require_synced_tip(self):
        if (eff_tip := self.get_consensus_tip()) < RUNE_BLOCK:
            raise ValueError("Station is catching up with the latest Bitcoin block — try again in a few seconds")
        return eff_tip

    def get_fee_estimates(self, force_refresh=False):
        now_m, floor_r = time.monotonic(), clamp_feerate(self.cfg.min_relay_feerate)
        if not force_refresh and (hit := self._get_cached_dict(self._fee_lock, self._fee_cache, "rates", now_m, FEE_CACHE_TTL_SEC)) is not None:
            return hit

        _, parsed = self._call_rpc(lambda r: r.get_fee_estimates(min_relay_feerate=floor_r))
        if parsed is None:
            for hc in (self._mempool, self._explorer):
                if hc is not None and (parsed := self._fetch_http_fees(hc, floor_r)) is not None:
                    break

        if parsed is None:
            if (stale := self._get_cached_dict(self._fee_lock, self._fee_cache, "rates", now_m, FEE_STALE_MAX_SEC)) is not None:
                return stale
            def_base = max(floor_r, 1.5)
            parsed = normalize_fee_rates_dict(floor_r, max(floor_r, 1.0), def_base, def_base, max(def_base, 2.0))

        return self._set_cached_dict(self._fee_lock, self._fee_cache, "rates", {**parsed, "updated_at": unix_ts()})

    @staticmethod
    def _fetch_http_fees(hc, floor_r):
        def _opt_json(path):
            with contextlib.suppress(SyncBackendError):
                return obj if isinstance(obj := hc.get_json(path), dict) else None
            return None

        if (rec := _opt_json("/v1/fees/recommended")) is not None and rec.get("halfHourFee") is not None:
            return normalize_fee_rates_dict(
                max(floor_r, safe_pos_float(rec.get("minimumFee"), floor_r)),
                rec.get("economyFee"), rec.get("hourFee"), rec.get("halfHourFee"), rec.get("fastestFee"),
            )
        if est := _opt_json("/fee-estimates"):
            return normalize_fee_rates_dict(
                max(floor_r, safe_pos_float(est.get("144") or est.get("504"), floor_r)),
                est.get("12") or est.get("25"), est.get("6"), est.get("3") or est.get("2"), est.get("1"),
            )
        return None

    def get_raw_tx_hex(self, txid, height_hint=0):
        if not (tx_l := clean_hex64(txid)):
            return ""
        tip, _ = self._tips()
        nah_r = self._active_nah_reader()
        any_healthy, raw_h = self._call_rpc(
            lambda r: r.get_raw_tx_hex(tx_l, tip_height=tip, height_hint=height_hint, nah_reader=nah_r)
        )
        if raw_h:
            return raw_h

        def _from_http(hc):
            txt = hc.get_text(f"/tx/{tx_l}/hex", max_bytes=MAX_HTTP_HEX_BYTES)
            return txt.lower() if (txt and len(txt) >= 20 and is_even_hex_str(txt)) else None

        return self._query_btc_http(_from_http, local_ok=any_healthy, healthy_default="") or ""

    def get_tx_status(self, txid, height_hint=0):
        if not (tx_l := clean_hex64(txid)):
            return tx_status_dict()
        btc_tip, eff_tip = self._tips()
        nah_r = self._active_nah_reader()
        any_healthy, res = self._call_rpc(
            lambda r: r.get_tx_status(tx_l, tip_height=btc_tip, height_hint=height_hint, nah_reader=nah_r)
        )
        if any_healthy and res["seen"]:
            bh, confs = resolve_utxo_confs(res, eff_tip)
            return tx_status_dict(True, res["confirmed"], bh, confs)

        def _from_http(hc):
            if not isinstance(obj := hc.get_json(f"/tx/{tx_l}"), dict):
                return None
            cf = conf_fields(extract_json_block_height(obj, btc_tip=btc_tip), eff_tip)
            return tx_status_dict(True, cf["confirmed"], cf["block_height"], cf["confirmations"])

        return self._query_btc_http(_from_http, local_ok=any_healthy, healthy_default=tx_status_dict())

    def get_tx_undo_prevouts(self, txid, height_hint=0, *, strict_backend=False):
        if not (tx_l := clean_hex64(txid)) or self._local_rpc is None or not self._can_use_local():
            return {}
        tip, _ = self._tips()
        try:
            res = self._local_rpc.get_tx_undo_prevouts(
                tx_l, tip_height=tip, height_hint=height_hint, nah_reader=self._active_nah_reader()
            )
            return res if isinstance(res, dict) else {}
        except SyncBackendError:
            if strict_backend and not self._btc_http_clients():
                raise
            return {}

    def _make_undo_loader(self, txid, *, height_hint=0, strict_backend=False):
        cache = [None]

        def _load(op_key):
            if cache[0] is None:
                cache[0] = self.get_tx_undo_prevouts(txid, height_hint=height_hint, strict_backend=strict_backend)
            return cache[0].get(op_key)

        return _load

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return {"unspent": False}
        btc_tip, eff_tip = self._tips()

        ok_rpc, utx = self._call_rpc(lambda r: r.get_txout(tx_l, vo_i, include_mempool=include_mempool, tip_height=btc_tip))
        if ok_rpc:
            if utx.get("unspent"):
                utx.update(conf_fields(utx["block_height"], eff_tip, utx["confirmed"]))
            return utx

        def _from_http(hc):
            tx_obj, _ = _fetch_http_tx_and_vouts(hc, tx_l)
            if tx_obj is None:
                return None
            vo_obj, sats, spk_hex = extract_tx_vout_sats_and_spk(tx_obj, vo_i)
            if vo_obj is None:
                return {"unspent": False}
            if sats is None or not spk_hex:
                raise SyncBackendError("Invalid explorer /tx output fields")
            cf = conf_fields(extract_json_block_height(tx_obj, btc_tip=btc_tip), eff_tip)
            if not include_mempool and not cf["confirmed"]:
                return {"unspent": False}
            if (sp := _fetch_http_outspend(hc, tx_l, vo_i, btc_tip=btc_tip)) is None:
                raise SyncBackendError("Explorer /outspend endpoint unavailable")
            if sp["spent"] and (include_mempool or sp["confirmed"]):
                return {"unspent": False}
            return {"unspent": True, "sats_value": int(sats), "spk_hex": spk_hex, "address": _extract_vout_address(vo_obj), **cf}

        return self._query_btc_http(_from_http, healthy_default={"unspent": False})

    def get_outpoint_spend(self, txid, vout, height_hint=0):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return _outspend_res(False, False)
        btc_tip, _ = self._tips()
        nah_r = self._active_nah_reader()

        ok_rpc, res = self._call_rpc(
            lambda r: r.get_outpoint_spend(tx_l, vo_i, tip_height=btc_tip, height_hint=height_hint, nah_reader=nah_r)
        )
        if ok_rpc and (not res.get("spent") or res.get("spending_txid") or not self._btc_http_clients()):
            return res

        def _from_http(hc):
            sp = _fetch_http_outspend(hc, tx_l, vo_i, btc_tip=btc_tip)
            if sp is not None and sp["spent"]:
                return sp
            tx_obj, vouts = _fetch_http_tx_and_vouts(hc, tx_l)
            if tx_obj is None:
                return None
            if sp is None and match_vout_entry(vouts, vo_i) is not None:
                raise SyncBackendError("Explorer /outspend endpoint unavailable")
            return _outspend_res(False, True)

        http_res = self._query_btc_http(
            _from_http, local_ok=ok_rpc, healthy_default=(res if ok_rpc else _outspend_res(False, False))
        )
        return http_res if http_res is not None else (res if ok_rpc else None)

    def _fetch_explorer_nah_outpoint(self, tx_l, vo_i):
        if self._explorer is not None:
            with contextlib.suppress(SyncBackendError):
                return self._explorer.fetch_nah_outpoint(tx_l, vo_i, btc_tip=self._tips()[0])
        return None

    def _unspent_local_zero_nah_rec(self, tx_l, vo_i):
        st = self.get_sync_state()
        nah_tip = int(st["nah_tip"])
        if st["synced"] and nah_tip >= RUNE_BLOCK:
            utx = self.get_live_outpoint(tx_l, vo_i, include_mempool=False)
            if (
                isinstance(utx, dict) and utx.get("unspent") and utx.get("confirmed")
                and 1 <= int(utx["block_height"]) <= nah_tip
            ):
                return {
                    "outpoint": f"{tx_l}:{vo_i}",
                    "address": normalize_nah_core_address(utx.get("address") or ""),
                    "nah_amount": 0,
                    "block_height": int(utx["block_height"]),
                    "spent_height": None,
                }
        return None

    def lookup_nah_outpoint_raw(self, txid, vout):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return None
        local_ok, rec = self._query_local_nah_record(tx_l, vo_i)
        if local_ok and (rec is not None or (rec := self._unspent_local_zero_nah_rec(tx_l, vo_i)) is not None):
            return rec
        return self._fetch_explorer_nah_outpoint(tx_l, vo_i)

    def resolve_confirmed_outpoint_nah(
        self, txid, vout, block_height=0, parsed_tx=None, *,
        spent_in_height=None, known_unspent_confirmed=False,
        raise_on_local_err=False, parse_raw_fallback=True,
    ):
        tx_l, vo_i, bh = str(txid or "").strip().lower(), int(vout), int(block_height or 0)
        if 0 < bh < RUNE_BLOCK:
            return 0, True
        if self._active_nah_reader() is not None:
            local_ok, lrec = self._query_local_nah_record(tx_l, vo_i, raise_on_err=raise_on_local_err)
            if local_ok:
                if lrec is not None:
                    return int(lrec["nah_amount"]), True
                st = self.get_sync_state()
                nah_tip = int(st["nah_tip"])
                if st["synced"] and RUNE_BLOCK <= bh <= nah_tip:
                    undo_floor = max(RUNE_BLOCK, nah_tip - NAH_CORE_UNDO_WINDOW_BLOCKS + 2)
                    if (
                        known_unspent_confirmed
                        or bh >= undo_floor
                        or (
                            spent_in_height is not None
                            and (int(spent_in_height) == 0 or undo_floor <= int(spent_in_height) <= nah_tip)
                        )
                    ):
                        return 0, True
                if not (known_unspent_confirmed and bh >= 1) and self._unspent_local_zero_nah_rec(tx_l, vo_i) is not None:
                    return 0, True
            rec = self._fetch_explorer_nah_outpoint(tx_l, vo_i)
        else:
            rec = self.lookup_nah_outpoint_raw(tx_l, vo_i)
        if rec is not None:
            return int(rec["nah_amount"]), True
        if not parse_raw_fallback:
            return 0, False
        parsed = parsed_tx if parsed_tx is not None else parse_tx_hex_or_none(self.get_raw_tx_hex(tx_l, height_hint=bh))
        if parsed is not None:
            rs_open = allocate_runestone_nah_outputs(parsed["outputs"], input_nah=None)
            if rs_open["status"] == "CENOTAPH" or (
                vo_i not in rs_open["open_vouts"] and int(rs_open["alloc"].get(vo_i, 0)) == 0
            ):
                return 0, True
        return 0, False

    def _lookup_input_height_and_nah_rec(self, tx_low, vo_i, *, strict_backend=False, undo_loader=None):
        if (nah_r := self._active_nah_reader()) is not None and strict_backend and not self._btc_http_clients():
            nah_r.get_synced_tip()
        nrec = self.lookup_nah_outpoint_raw(tx_low, vo_i)
        bh = int(nrec["block_height"]) if (nrec is not None and int(nrec.get("block_height") or 0) >= 1) else 0
        if bh <= 0 and undo_loader is not None:
            u_ent = undo_loader(f"{tx_low}:{int(vo_i)}")
            if isinstance(u_ent, dict) and int(u_ent.get("block_height") or 0) >= 1:
                bh = int(u_ent["block_height"])
        if bh <= 0:
            st = self.get_tx_status(tx_low)
            if st is None and strict_backend:
                raise SyncBackendError(UNREACHABLE_NODE_ERR)
            if isinstance(st, dict) and st.get("confirmed"):
                bh = int(st["block_height"])
        return bh, nrec

    def _resolve_tx_input_3conf_nah(
        self, tx_low, vo_i, eff_tip, *, undo_loader=None, parsed_tx_cache=None, strict_backend=False
    ):
        bh, nrec = self._lookup_input_height_and_nah_rec(
            tx_low, vo_i, strict_backend=strict_backend, undo_loader=undo_loader
        )
        if confirmed_depth(bh, eff_tip) < MIN_L1_CONFIRMATIONS:
            return bh, nrec, False, 0, False
        if nrec is not None:
            return bh, nrec, True, int(nrec["nah_amount"]), True
        u_ent = undo_loader(f"{tx_low}:{int(vo_i)}") if (undo_loader is not None and bh >= RUNE_BLOCK) else None
        sp_h = u_ent.get("spent_in_height") if isinstance(u_ent, dict) else None
        cached_tx = parsed_tx_cache.get(tx_low) if isinstance(parsed_tx_cache, dict) else None
        in_nah, in_known = self.resolve_confirmed_outpoint_nah(
            tx_low, vo_i, block_height=bh, parsed_tx=cached_tx, spent_in_height=sp_h
        )
        return bh, nrec, True, int(in_nah), bool(in_known)

    def _make_nah_tx_tracer(
        self, eff_tip, *, target_spk=None, target_addr="", parsed_tx_cache=None,
        max_fetches=MAX_PEER_BOND_TX_FETCHES, strict_backend=False,
    ):
        tx_memo = {}
        tx_cache = {} if parsed_tx_cache is None else parsed_tx_cache
        fetch_budget = [max(1, int(max_fetches))]
        has_local_nah = self._active_nah_reader() is not None
        tgt_spk_b = bytes(target_spk) if target_spk is not None else None

        def _get_parsed_tx(tx_low, bh_hint=0):
            if tx_low in tx_cache:
                return tx_cache[tx_low]
            if fetch_budget[0] <= 0:
                tx_cache[tx_low] = None
                return None
            fetch_budget[0] -= 1
            tx_cache[tx_low] = parse_tx_hex_or_none(self.get_raw_tx_hex(tx_low, height_hint=bh_hint))
            return tx_cache[tx_low]

        def _trace_tx(tx_low, depth_left, bh_hint=0):
            if tx_low in tx_memo:
                return tx_memo[tx_low]
            empty = {
                "total_alloc": {}, "target_alloc": {}, "target_sat_alloc": {},
                "exact": False, "target_sat_roots": {}, "target_nah_roots": {},
            }
            if depth_left <= 0 or (parsed := _get_parsed_tx(tx_low, bh_hint=bh_hint)) is None:
                if depth_left > 0:
                    tx_memo[tx_low] = empty
                return empty

            total_in_nah = target_in_nah = target_in_sats = 0
            exact_inputs = True
            target_sat_roots, target_nah_roots = {}, {}
            undo_loader = self._make_undo_loader(tx_low, height_hint=bh_hint, strict_backend=strict_backend)

            for in_tx, in_vo, _ in parsed["inputs"]:
                p_tx, p_vo = str(in_tx).lower(), int(in_vo)
                p_op = f"{p_tx}:{p_vo}"
                p_bh, nrec, is_3conf, in_nah, in_known = self._resolve_tx_input_3conf_nah(
                    p_tx, p_vo, eff_tip, undo_loader=undo_loader,
                    parsed_tx_cache=tx_cache, strict_backend=strict_backend,
                )
                if is_3conf:
                    if in_known:
                        total_in_nah += in_nah
                    else:
                        exact_inputs = False

                    if tgt_spk_b is not None:
                        p_out = self.resolve_parent_output_sats_and_spk(
                            p_tx, p_vo, height_hint=p_bh, parsed_tx_loader=_get_parsed_tx, undo_loader=undo_loader
                        )
                        is_tgt_parent = (
                            (p_out is not None and p_out[1] == tgt_spk_b)
                            or (p_out is None and has_local_nah and nrec is not None and in_nah > 0 and nrec.get("address") == target_addr)
                        )
                        if is_tgt_parent:
                            in_sats = int(p_out[0]) if p_out is not None else INTERNAL_CARRIER_SATS
                            target_in_sats += in_sats
                            target_sat_roots[p_op] = in_sats
                            if in_nah > 0:
                                target_in_nah += in_nah
                                target_nah_roots[p_op] = in_nah
                elif depth_left > 1:
                    anc = _trace_tx(p_tx, depth_left - 1, bh_hint=p_bh)
                    total_in_nah += int(anc["total_alloc"].get(p_vo, 0))
                    if not anc["exact"] and nrec is None:
                        exact_inputs = False
                    if tgt_spk_b is not None:
                        p_parsed = tx_cache.get(p_tx)
                        if p_parsed is not None and 0 <= p_vo < len(p_parsed["outputs"]) and bytes(p_parsed["outputs"][p_vo][1]) == tgt_spk_b:
                            v_hop_nah = int(anc["target_alloc"].get(p_vo, 0))
                            v_hop_sats = int(anc["target_sat_alloc"].get(p_vo, 0))
                            target_in_nah += v_hop_nah
                            target_in_sats += v_hop_sats
                            if v_hop_sats > 0:
                                target_sat_roots.update(anc["target_sat_roots"])
                            if v_hop_nah > 0:
                                target_nah_roots.update(anc["target_nah_roots"])
                else:
                    exact_inputs = False

            rs = allocate_capped_runestone_outputs(parsed["outputs"], total_in_nah, exact_input_nah=exact_inputs)
            target_alloc, target_sat_alloc = {}, {}
            if tgt_spk_b is not None:
                rem_v_nah, rem_v_sats = target_in_nah, target_in_sats
                for vo_idx, (out_sats, out_spk) in enumerate(parsed["outputs"]):
                    if bytes(out_spk) != tgt_spk_b:
                        continue
                    if rem_v_sats > 0 and (s_cred := min(int(out_sats), rem_v_sats)) > 0:
                        target_sat_alloc[vo_idx] = s_cred
                        rem_v_sats -= s_cred
                    if rem_v_nah > 0 and (n_cred := min(int(rs["alloc"].get(vo_idx, 0)), rem_v_nah)) > 0:
                        target_alloc[vo_idx] = n_cred
                        rem_v_nah -= n_cred

            res = {
                "total_alloc": rs["alloc"], "target_alloc": target_alloc, "target_sat_alloc": target_sat_alloc,
                "exact": bool(exact_inputs and rs["status"] != "CENOTAPH"),
                "target_sat_roots": target_sat_roots, "target_nah_roots": target_nah_roots,
            }
            tx_memo[tx_low] = res
            return res

        return tx_cache, _trace_tx

    def pin_scan_cache_address(self, address):
        if self._local_rpc is not None:
            self._local_rpc.pin_scan_cache_address(address)

    def list_address_utxos_raw(self, address, sat_hints=(), allow_chainstate_scan=True):
        if not (clean_a := normalize_nah_core_address(address)):
            return None
        st_sync = self.get_sync_state()
        btc_tip = int(st_sync["btc_tip"])
        eff_tip = int(st_sync["effective_tip"] or btc_tip)
        merged = {}
        use_local = bool(self._local_nah is not None and self._local_rpc is not None and self._can_use_local())
        local_ok = exp_ok = any_source_ok = False

        def _record_rpc_utxo(tl, vi, sats_val, spk_h, is_conf, bh, known_nah=None):
            bh_i = int(bh or 0)
            if known_nah is not None:
                n_amt, n_known = int(known_nah), True
            elif not is_conf:
                n_amt, n_known = 0, False
            else:
                n_amt, n_known = self.resolve_confirmed_outpoint_nah(
                    tl, vi, block_height=bh_i, known_unspent_confirmed=True,
                    raise_on_local_err=True, parse_raw_fallback=False,
                )
            merged[f"{tl}:{vi}"] = _make_raw_utxo_entry(tl, vi, sats_val, spk_h, n_amt, n_known, is_conf, bh_i, eff_tip)

        def _scan_local_chainstate():
            wait_scan = allow_chainstate_scan != "NONBLOCKING"
            try:
                scanned = self._local_rpc.list_confirmed_address_utxos(
                    clean_a, tip_height=btc_tip, wait_for_scan=wait_scan
                )
            except SyncBackendError as exc:
                if not wait_scan and str(exc) == "SCAN_BUSY":
                    raise ValueError(
                        "Bitcoin node coin scan is currently busy — pass sat_hints or retry in a few seconds"
                    ) from exc
                raise
            for sc in scanned:
                if sc["outpoint"] not in merged:
                    _record_rpc_utxo(sc["txid"], sc["vout"], sc["sats_value"], sc["spk_hex"], True, sc["block_height"])

        if use_local:
            try:
                rpc_probed = False
                for nr in self._local_nah.get_unspent_address_nah(clean_a):
                    rpc_probed = True
                    live = self._local_rpc.get_txout(nr["txid"], nr["vout"], include_mempool=True, tip_height=btc_tip)
                    if live.get("unspent"):
                        bh = int(nr["block_height"] or live["block_height"])
                        _record_rpc_utxo(
                            nr["txid"], nr["vout"], live["sats_value"], live["spk_hex"],
                            (bh >= RUNE_BLOCK), bh, known_nah=nr["nah_amount"],
                        )

                for hint in (sat_hints or ()):
                    tl, vi = extract_utxo_txid_vout(hint)
                    op = f"{tl}:{vi}" if (tl and vi >= 0) else ""
                    if not op or op in merged:
                        continue
                    rpc_probed = True
                    live = self._local_rpc.get_txout(tl, vi, include_mempool=True, tip_height=btc_tip)
                    if live.get("unspent") and (not live["address"] or live["address"] == clean_a):
                        _record_rpc_utxo(tl, vi, live["sats_value"], live["spk_hex"], live["confirmed"], live["block_height"])

                if allow_chainstate_scan and self._explorer is None:
                    _scan_local_chainstate()
                    rpc_probed = True
                elif not rpc_probed:
                    ci = self._local_rpc.get_chain_info()
                    if ci.get("ibd") or int(ci.get("btc_tip", 0)) < RUNE_BLOCK:
                        raise SyncBackendError("Bitcoin Core RPC is not synced")
                local_ok = True
                if self._explorer is None or not allow_chainstate_scan:
                    any_source_ok = True
            except SyncBackendError:
                merged.clear()

        if self._explorer is not None:
            with contextlib.suppress(SyncBackendError):
                nah_state = self._explorer.fetch_nah_address_state(clean_a, btc_tip=btc_tip)
                exp_utxos = self._explorer.get_json(f"/address/{clean_a}/utxo")
                nah_map = nah_state["map"]
                exp_nah_tip = int(st_sync["nah_tip"])
                if (sh := int(nah_state["synced_height"])) > 0:
                    exp_nah_tip = min(exp_nah_tip, sh) if exp_nah_tip > 0 else sh

                if isinstance(exp_utxos, list):
                    exp_ok = any_source_ok = True
                    for it in exp_utxos:
                        tl, vi = extract_utxo_txid_vout(it)
                        op = f"{tl}:{vi}" if (tl and vi >= 0) else ""
                        if not op or op in merged:
                            continue
                        sats = safe_nonneg_int(it.get("value") if it.get("value") is not None else it.get("sats_value"))
                        if sats is None:
                            continue
                        bh = extract_json_block_height(it, btc_tip=btc_tip)
                        if op in nah_map:
                            n_amt, n_known = int(nah_map[op]["nah_amount"]), True
                            bh = bh or int(nah_map[op]["block_height"])
                        elif _has_inline_rune_fields(it):
                            n_amt, n_known = int(extract_nah_amount(it) or 0), True
                        elif 0 < bh < RUNE_BLOCK:
                            n_amt, n_known = 0, True
                        elif use_local and bh >= RUNE_BLOCK:
                            n_amt, n_known = self.resolve_confirmed_outpoint_nah(
                                tl, vi, block_height=bh, known_unspent_confirmed=True, parse_raw_fallback=False
                            )
                        else:
                            n_amt = 0
                            n_known = bool(
                                nah_state["authoritative"] and st_sync["synced"]
                                and exp_nah_tip >= RUNE_BLOCK and RUNE_BLOCK <= bh <= (exp_nah_tip - MIN_L1_CONFIRMATIONS + 1)
                            )
                        merged[op] = _make_raw_utxo_entry(
                            tl, vi, sats, str(it.get("scriptpubkey") or "").strip().lower(), n_amt, n_known, (bh > 0), bh, eff_tip
                        )

            if local_ok and not exp_ok and allow_chainstate_scan:
                try:
                    _scan_local_chainstate()
                    any_source_ok = True
                except SyncBackendError:
                    merged.clear()
                    any_source_ok = False

        return list(merged.values()) if any_source_ok else None

    def fetch_address_txs_raw(self, address):
        if not (clean_a := normalize_nah_core_address(address)):
            return []
        arr = self._query_btc_http(lambda hc: (a if isinstance(a := hc.get_json(f"/address/{clean_a}/txs"), list) else None))
        if arr is not None:
            return arr

        def _from_rpc(rpc):
            btc_tip, _ = self._tips()
            nah_r = self._active_nah_reader()
            utxos = sorted(
                rpc.list_confirmed_address_utxos(clean_a, tip_height=btc_tip),
                key=lambda u: (-int(u["block_height"]), u["outpoint"]),
            )
            txs, seen = [], set()
            for u in utxos[:64]:
                tl = u["txid"]
                if tl not in seen:
                    seen.add(tl)
                    if raw_h := rpc.get_raw_tx_hex(tl, tip_height=btc_tip, height_hint=u["block_height"], nah_reader=nah_r):
                        txs.append({"txid": tl, "raw_hex": raw_h, "block_height": int(u["block_height"])})
            return txs

        ok, txs = self._call_rpc(_from_rpc)
        return txs if ok else None

    def broadcast_raw_tx(self, raw_tx_hex):
        clean_h = str(raw_tx_hex or "").strip().lower()
        tx_l = parse_raw_segwit_tx(clean_h, consensus_permissive=False)["txid"]
        last_err = "No Bitcoin broadcast backend is reachable"
        first_rejection = None

        if self._local_rpc is not None and self._can_use_local():
            try:
                res = self._local_rpc.broadcast_tx(clean_h, tx_l)
                if res["accepted"]:
                    return res
                first_rejection = res
            except SyncBackendError as exc:
                last_err = sanitize_log_str(exc, 140)

        for hc in self._btc_http_clients():
            try:
                code, body = hc.post_raw("/tx", clean_h.encode("ascii"), content_type="text/plain")
                clean_b = clean_hex64(body.strip().strip('"'))
                if 200 <= code < 300 and (not body.strip() or clean_b):
                    return make_broadcast_result((clean_b or tx_l), accepted=True)
                rej = _broadcast_result_from_error(tx_l, body)
                if rej["accepted"]:
                    return rej
                if first_rejection is None or (not first_rejection["conflict"] and rej["conflict"]):
                    first_rejection = rej
            except SyncBackendError as exc:
                last_err = sanitize_log_str(exc, 140)

        return first_rejection if first_rejection is not None else make_broadcast_result(tx_l, transient=True, error=last_err)

    # --- A. Burn-Guarded Coin Verifiers, L1 Deposit/Eviction Inspectors & Vault Scanner ---
    def _scan_address_utxos_classified(self, clean_addr, eff_tip, sat_hints=(), allow_chainstate_scan=True):
        exp_spk_hex = addr_to_p2tr_spk(clean_addr).hex()
        raw_list = self.list_address_utxos_raw(clean_addr, sat_hints=sat_hints, allow_chainstate_scan=allow_chainstate_scan)
        if raw_list is None:
            return None

        live_by_op, confirming, resolved_3conf, parsed_cache = {}, [], [], {}
        for u in raw_list:
            tx_l, vo_i, sats = str(u["txid"]).lower(), int(u["vout"]), int(u["sats_value"])
            spk_h = str(u.get("spk_hex") or exp_spk_hex).lower()
            if spk_h and spk_h != exp_spk_hex:
                continue
            live_by_op[f"{tx_l}:{vo_i}"] = u

            bh, confs = resolve_utxo_confs(u, eff_tip)
            if not u.get("confirmed", bh > 0) or confs < MIN_L1_CONFIRMATIONS:
                confirming.append(outpoint_dict(
                    tx_l, vo_i, sats_value=sats, nah_amount=int(u.get("nah_amount") or 0), confirmations=confs
                ))
                continue
            if sats < INTERNAL_CARRIER_SATS:
                continue

            n_amt, n_known = int(u.get("nah_amount") or 0), bool(u.get("nah_known"))
            if not n_known:
                if tx_l not in parsed_cache:
                    parsed_cache[tx_l] = parse_tx_hex_or_none(self.get_raw_tx_hex(tx_l, height_hint=bh))
                r_amt, r_known = self.resolve_confirmed_outpoint_nah(
                    tx_l, vo_i, block_height=bh, parsed_tx=parsed_cache[tx_l], known_unspent_confirmed=True
                )
                if r_known:
                    n_amt, n_known = r_amt, True
            resolved_3conf.append(outpoint_dict(
                tx_l, vo_i, sats_value=sats, nah_amount=n_amt, nah_known=n_known, block_height=bh, confirmations=confs
            ))
        return {"live_by_op": live_by_op, "confirming": confirming, "resolved_3conf": resolved_3conf}

    def list_verified_wallet_coins(self, address, sat_hints=()):
        clean_a = normalize_p2tr_address(address, "Wallet address")
        eff_tip = self.require_synced_tip()
        scanned = self._scan_address_utxos_classified(
            clean_a, eff_tip, sat_hints=sat_hints, allow_chainstate_scan=(False if sat_hints else "NONBLOCKING")
        )
        if scanned is None:
            raise ValueError(UNREACHABLE_NODE_ERR)

        nah_coins, btc_fee_coins, confirming_coins = [], [], scanned["confirming"]
        coin_keys = ("outpoint", "txid", "vout", "sats_value", "nah_amount", "block_height", "confirmations")
        for item in scanned["resolved_3conf"]:
            entry = {k: item[k] for k in coin_keys}
            if item["nah_amount"] > 0:
                nah_coins.append(entry)
            elif item["nah_known"] and item["sats_value"] >= MIN_USER_SAT_UTXO:
                btc_fee_coins.append(entry)

        nah_coins.sort(key=lambda c: (-int(c["nah_amount"]), -int(c["sats_value"]), c["outpoint"]))
        btc_fee_coins.sort(key=lambda c: (-int(c["sats_value"]), c["outpoint"]))
        confirming_coins.sort(key=lambda c: (-int(c["confirmations"]), -int(c["nah_amount"]), c["outpoint"]))
        return {
            "address": clean_a, "synced_tip": eff_tip,
            "nah_coins": nah_coins, "btc_fee_coins": btc_fee_coins, "confirming_coins": confirming_coins,
        }

    def verify_user_pure_btc_inputs(self, user_address, raw_outpoints, min_sats=MIN_USER_SAT_UTXO):
        clean_u = normalize_p2tr_address(user_address, "Wallet address")
        eff_tip = self.require_synced_tip()
        exp_spk_hex = addr_to_p2tr_spk(clean_u).hex()
        floor_s = max(INTERNAL_CARRIER_SATS, int(min_sats))
        out = []
        for tx_low, vo_i in parse_user_outpoint_list(
            raw_outpoints, max_inputs=MAX_USER_SAT_INPUTS_PER_WITHDRAW, item_label="BTC fee coin"
        ):
            op = f"{tx_low}:{vo_i}"
            if (live := self.get_live_outpoint(tx_low, vo_i, include_mempool=True)) is None:
                raise ValueError(UNREACHABLE_NODE_ERR)
            if not live.get("unspent"):
                raise ValueError(f"BTC fee coin {op} is already spent or missing on Bitcoin")
            if str(live.get("spk_hex") or "").lower() != exp_spk_hex:
                raise ValueError(f"BTC fee coin {op} does not belong to your wallet address")
            bh, confs = resolve_utxo_confs(live, eff_tip)
            if not live.get("confirmed") or confs < MIN_L1_CONFIRMATIONS:
                raise ValueError(
                    f"BTC fee coin {op} needs {MIN_L1_CONFIRMATIONS} Bitcoin confirmations (currently {confs}/{MIN_L1_CONFIRMATIONS})"
                )
            n_amt, n_known = self.resolve_confirmed_outpoint_nah(
                tx_low, vo_i, block_height=bh, known_unspent_confirmed=True
            )
            if not n_known:
                raise ValueError(f"Station is still verifying nah token state for BTC fee coin {op} — retry in a few seconds")
            if n_amt > 0:
                raise ValueError(
                    f"BTC fee coin {op} carries {n_amt:,} nah — select a plain-BTC fee coin so your nah is never burned"
                )
            if (sats_v := int(live["sats_value"])) < floor_s:
                raise ValueError(f"BTC fee coin {op} ({sats_v} sats) must be at least {floor_s} sats")
            out.append(outpoint_dict(tx_low, vo_i, sats_value=sats_v, nah_amount=0, block_height=bh, confirmations=confs))
        return out

    def resolve_parent_output_sats_and_spk(
        self, txid, vout, *, height_hint=0, parsed_tx_loader=None, allow_explorer_json=False, undo_loader=None
    ):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return None
        utx = self.get_live_outpoint(tx_l, vo_i, include_mempool=False)
        if isinstance(utx, dict) and utx.get("unspent") and utx.get("spk_hex"):
            with contextlib.suppress(ValueError):
                return int(utx["sats_value"]), bytes.fromhex(str(utx["spk_hex"]))

        bh_hint = int(height_hint or 0)
        if bh_hint <= 0 and (nrec := self.lookup_nah_outpoint_raw(tx_l, vo_i)) is not None:
            bh_hint = int(nrec["block_height"])
        p_parent = (
            parsed_tx_loader(tx_l, bh_hint)
            if parsed_tx_loader is not None
            else parse_tx_hex_or_none(self.get_raw_tx_hex(tx_l, height_hint=bh_hint))
        )
        if p_parent is not None and 0 <= vo_i < len(p_parent["outputs"]):
            s_val, spk_b = p_parent["outputs"][vo_i]
            return int(s_val), bytes(spk_b)

        if allow_explorer_json:
            def _from_http(hc):
                _, sats, spk_h = extract_tx_vout_sats_and_spk(hc.get_json(f"/tx/{tx_l}"), vo_i)
                if sats is not None and spk_h:
                    with contextlib.suppress(ValueError):
                        return int(sats), bytes.fromhex(spk_h)
                return None

            if (http_hit := self._query_btc_http(_from_http)) is not None:
                return http_hit

        if undo_loader is not None and (u_ent := undo_loader(f"{tx_l}:{vo_i}")) is not None:
            return int(u_ent["sats_value"]), bytes(u_ent["spk_bytes"])
        return None

    def verify_l1_deposit_tx(
        self, raw_tx_hex, dep_vout, amount_nah, pk_depositor32, vault_pubkey32,
        station_pubkey32=None, *, eff_tip=None, now_ts=None, parsed_tx=None,
    ):
        tip = self.require_synced_tip() if eff_tip is None else int(eff_tip)
        amt = parse_strict_int(amount_nah, "Deposit amount", 1, MAX_CIRCULATING_NAHS)
        if isinstance(raw_tx_hex, str) and len(raw_tx_hex.strip()) > MAX_DEPOSIT_TX_HEX_BYTES:
            raise ValueError("Deposit transaction exceeds standard Bitcoin size limit")
        parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=False)
        if not isinstance(parsed, dict):
            raise ValueError("Deposit transaction could not be read")
        if (ver := int(parsed.get("version", 0))) not in (1, 2):
            raise ValueError("Deposit transaction must use standard Bitcoin format (version 1 or 2)")
        ins, outs = list(parsed.get("inputs") or ()), list(parsed.get("outputs") or ())
        if not (1 <= len(ins) <= 64) or not (1 <= len(outs) <= 64):
            raise ValueError("Deposit transaction must have between 1 and 64 inputs and outputs")
        if int(parsed.get("vsize", 0)) > (MAX_DEPOSIT_TX_HEX_BYTES // 2):
            raise ValueError("Deposit transaction exceeds standard Bitcoin size limit")
        if ver >= 2 and any(int(seq) < 0x80000000 and (int(seq) & 0x007FFFFF) != 0 for _, _, seq in ins):
            raise ValueError("Deposit transaction cannot include block-delay locks on input coins")

        lt = int(parsed.get("locktime", 0))
        if lt > 0 and any(int(seq) < 0xFFFFFFFF for _, _, seq in ins):
            if lt < 500_000_000:
                if tip < RUNE_BLOCK:
                    raise ValueError(f"Deposit transaction uses a block-height lock ({lt}) while current Bitcoin block height is unknown")
                if lt > tip:
                    raise ValueError(f"Deposit transaction unlock block ({lt}) is ahead of current Bitcoin block ({tip})")
            elif lt > (unix_ts(now_ts) + AUTH_MAX_FUTURE_SKEW_SEC):
                raise ValueError(f"Deposit transaction unlock time ({lt}) is in the future")

        vo = parse_strict_int(dep_vout, "Deposit output number", 0, len(outs) - 1)
        sats_i, spk_b = int(outs[vo][0]), bytes(outs[vo][1])
        vault_spk = p2tr_spk(vault_pubkey32)
        if spk_b != vault_spk:
            raise ValueError("Deposit output does not pay this Station's Vault address")
        if sats_i < INTERNAL_CARRIER_SATS:
            raise ValueError(f"Deposit output BTC balance ({sats_i} sats) must be at least {INTERNAL_CARRIER_SATS} sats")

        res = allocate_runestone_nah_outputs(outs, input_nah=None)
        if res["status"] == "CENOTAPH":
            raise ValueError("Transaction contains a damaged nah token instruction that would permanently burn funds")
        if res["status"] == "NONE":
            if vo not in res["open_vouts"]:
                raise ValueError("This transaction sends nah only to its first output, not the selected output")
        elif vo in res["open_vouts"]:
            if (fixed := int(res["alloc"].get(vo, 0))) > amt:
                raise ValueError(f"Transaction sends more than {amt:,} nah to output #{vo}")
            if (cap_extra := res["open_caps"].get(vo)) is not None and (fixed + int(cap_extra)) < amt:
                raise ValueError(f"Transaction sends at most {fixed + int(cap_extra):,} nah to output #{vo}, expected {amt:,} nah")
        elif (fixed := int(res["alloc"].get(vo, 0))) != amt:
            raise ValueError(f"Transaction sends {fixed:,} nah to output #{vo}, expected {amt:,} nah")

        forbidden_spks = {BEACON_SPK, vault_spk} | ({p2tr_spk(station_pubkey32)} if station_pubkey32 is not None else set())
        target_spk, raw_parent_cache = p2tr_spk(pk_depositor32), {}
        undo_loader = self._make_undo_loader(parsed["txid"])

        def _load_parent(tl, bh_h):
            if tl not in raw_parent_cache:
                raw_parent_cache[tl] = parse_tx_hex_or_none(self.get_raw_tx_hex(tl, height_hint=bh_h))
            return raw_parent_cache[tl]

        full_ins, distinct_spks = [], set()
        for in_tx, in_vo, seq in ins:
            tx_l, vo_i = str(in_tx).strip().lower(), int(in_vo)
            in_op = f"{tx_l}:{vo_i}"
            hit = self.resolve_parent_output_sats_and_spk(
                tx_l, vo_i, parsed_tx_loader=_load_parent, allow_explorer_json=True, undo_loader=undo_loader
            )
            if hit is None:
                raise ValueError(
                    f"Could not verify deposit input coin {in_op} on Bitcoin — "
                    f"register your deposit before or immediately after broadcasting"
                )
            p_sats, p_spk = int(hit[0]), bytes(hit[1])
            if p_spk in forbidden_spks:
                raise ValueError(f"Deposit transaction input {in_op} belongs to the Station Vault or Station signing key")
            distinct_spks.add(p_spk)
            full_ins.append((tx_l, vo_i, p_sats, p_spk, int(seq)))

        mid = TapSighashMidstate(ver, full_ins, outs, lt)
        verified_hits, verified_idxs = [], set()
        for idx, (tx_l, vo_i, _, in_spk, _) in enumerate(full_ins):
            if in_spk != target_spk:
                continue
            wit = parsed["witnesses"][idx]
            if len(wit) != 1 or len(wit[0]) not in (64, 65):
                continue
            if len(wit[0]) == 64:
                sig64, ht = wit[0], 0x00
            elif wit[0][64] == 0x01:
                sig64, ht = wit[0][:64], 0x01
            else:
                continue
            sh32 = compute_taproot_keypath_sighash(ver, full_ins, outs, idx, lt, hash_type=ht, midstate=mid)
            if schnorr_verify(sh32, bytes(pk_depositor32), sig64):
                verified_hits.append((tx_l, vo_i))
                verified_idxs.add(idx)

        if not verified_hits:
            raise ValueError("Deposit transaction must spend at least one coin signed by your wallet address")

        is_multiparty = len(distinct_spks) > 1
        _, trace_tx = self._make_nah_tx_tracer(
            tip, parsed_tx_cache=raw_parent_cache, max_fetches=MAX_DEPOSIT_ANCESTOR_FETCHES, strict_backend=False
        )
        owner_nah = 0
        for idx, (tx_l, vo_i, _, _, _) in enumerate(full_ins):
            p_bh, _, is_3conf, in_nah, in_known = self._resolve_tx_input_3conf_nah(
                tx_l, vo_i, tip, undo_loader=undo_loader, parsed_tx_cache=raw_parent_cache
            )
            if idx in verified_idxs:
                if is_3conf:
                    if in_known:
                        owner_nah += in_nah
                else:
                    anc = trace_tx(tx_l, MAX_VAULT_MEMPOOL_DEPTH - 1, bh_hint=p_bh)
                    owner_nah += int(anc["total_alloc"].get(vo_i, 0))
            elif is_multiparty and (not is_3conf or not in_known or in_nah != 0):
                raise ValueError(
                    "Multi-party deposit non-depositor inputs must be confirmed plain-BTC fee coins (0 nah)"
                )

        owner_alloc = allocate_runestone_nah_outputs(outs, input_nah=owner_nah)
        backed_ok = owner_nah >= amt and int(owner_alloc["alloc"].get(vo, 0)) == amt
        if not backed_ok and not is_multiparty:
            dep_st = self.get_tx_status(parsed["txid"])
            if confirmed_utxo_confs(dep_st, tip) >= MIN_L1_CONFIRMATIONS:
                on_nah, on_known = self.resolve_confirmed_outpoint_nah(
                    parsed["txid"], vo, block_height=int(dep_st.get("block_height") or 0), parsed_tx=parsed
                )
                backed_ok = bool(on_known and int(on_nah) == amt)
        if not backed_ok:
            if is_multiparty:
                raise ValueError("Multi-party deposit must be registered by the wallet funding the deposited nah amount")
            raise ValueError("Deposit inputs do not carry enough confirmed nah to fund this deposit")

        owner_tx, owner_vo = verified_hits[0]
        return {
            "txid": parsed["txid"], "vout": vo, "amount_nah": amt,
            "sats_value": sats_i, "inputs": ins, "owner_op": f"{owner_tx}:{owner_vo}",
        }

    def inspect_funding_outpoint(self, txid, vout, expected_spk, expected_sats, expected_nah):
        tx_l, vo_i = str(txid or "").strip().lower(), int(vout)
        exp_spk_hex, exp_sats, exp_nah = bytes(expected_spk).hex(), int(expected_sats), int(expected_nah)

        if (eff_tip := self.get_consensus_tip()) < RUNE_BLOCK:
            return {"state": "UNAVAILABLE"}
        if (live := self.get_live_outpoint(tx_l, vo_i, include_mempool=True)) is None:
            return {"state": "UNAVAILABLE"}

        if not live.get("unspent"):
            if (sp := self.get_outpoint_spend(tx_l, vo_i)) is None:
                return {"state": "UNAVAILABLE"}
            if not sp.get("spent") and sp.get("parent_seen"):
                if (recheck := self.get_live_outpoint(tx_l, vo_i, include_mempool=True)) is None:
                    return {"state": "UNAVAILABLE"}
                if recheck.get("unspent"):
                    live = recheck
            if not live.get("unspent"):
                if sp.get("spent") or sp.get("parent_seen"):
                    return {
                        "state": "SPENT",
                        "spending_txid": str(sp.get("spending_txid") or ""),
                        "spend_confirmed": bool(sp.get("confirmed")),
                        "spend_confirmations": resolve_utxo_confs(sp, eff_tip)[1],
                    }
                return {"state": "MISSING"}

        bh, confs = resolve_utxo_confs(live, eff_tip)
        sats_v = int(live["sats_value"])
        spk_ok = str(live.get("spk_hex") or "").lower() == exp_spk_hex
        if not live.get("confirmed") or confs < MIN_L1_CONFIRMATIONS:
            return {
                "state": "CONFIRMING", "sats_value": sats_v,
                "spk_matches": spk_ok, "confirmations": confs, "block_height": bh,
            }

        n_amt, n_known = self.resolve_confirmed_outpoint_nah(
            tx_l, vo_i, block_height=bh, known_unspent_confirmed=True
        )
        if not n_known:
            return {"state": "UNAVAILABLE"}
        matches = bool(spk_ok and sats_v == exp_sats and int(n_amt) == exp_nah)
        return {
            "state": ("CONFIRMED_MATCH" if matches else "CONFIRMED_MISMATCH"),
            "sats_value": sats_v, "nah_amount": int(n_amt),
            "spk_matches": spk_ok, "confirmations": confs, "block_height": bh,
        }

    def verify_spent_deposit_confirmed(
        self, txid, vout, expected_nah, eff_tip, *, expected_sats=INTERNAL_CARRIER_SATS, max_confirmations=0
    ):
        tx_l = str(txid).strip().lower()
        if (tx_st := self.get_tx_status(tx_l)) is None:
            return "UNAVAILABLE"
        bh, confs = resolve_utxo_confs(tx_st, eff_tip)
        if confs < MIN_L1_CONFIRMATIONS:
            return "UNCONFIRMED"
        if int(max_confirmations or 0) > 0 and confs > int(max_confirmations):
            return "TOO_OLD"
        n_amt, n_known = self.resolve_confirmed_outpoint_nah(tx_l, int(vout), block_height=bh)
        if not n_known:
            return "UNKNOWN_NAH"
        return "VERIFIED" if (int(n_amt) == int(expected_nah) and int(expected_sats) >= INTERNAL_CARRIER_SATS) else "MISMATCH"

    def _probe_outpoint_l1_state(self, tx_l, vo_i, eff_tip, *, known_confirmed=False):
        if (live := self.get_live_outpoint(tx_l, vo_i, include_mempool=True)) is None:
            return "UNAVAILABLE", None
        if live.get("unspent"):
            return "UNSPENT", None
        if (sp := self.get_outpoint_spend(tx_l, vo_i)) is None:
            return "UNAVAILABLE", None
        if is_3conf_spend(sp, eff_tip):
            return "SPENT_3CONF", sp
        if known_confirmed and self._explorer is None and not sp.get("spent") and not sp.get("parent_seen"):
            if (conf_utx := self.get_live_outpoint(tx_l, vo_i, include_mempool=False)) is None:
                return "UNAVAILABLE", None
            if not conf_utx.get("unspent"):
                if self._local_rpc is not None:
                    nah_r = self._active_nah_reader()
                    ok_blk, indexed = self._call_rpc(
                        lambda r: r.has_recent_blocks_indexed(eff_tip, MIN_L1_CONFIRMATIONS, nah_reader=nah_r)
                    )
                    if not (ok_blk and indexed):
                        return "UNAVAILABLE", None
                return "SPENT_3CONF", sp
        return "SPENT_RECENT", sp

    def _probe_item_l1_state(self, it, tip, *, is_user_inputs=False):
        tl, vi = extract_utxo_txid_vout(it)
        if not tl or vi < 0:
            return "", -1, "INVALID", ""
        known_conf = True if is_user_inputs else (hasattr(it, "keys") and int(row_get(it, "confirmed_l1", 0)) == 1)
        st_op, sp = self._probe_outpoint_l1_state(tl, vi, tip, known_confirmed=known_conf)
        sp_tx = str(sp.get("spending_txid") or "").lower() if isinstance(sp, dict) else ""
        return tl, vi, st_op, sp_tx

    def classify_missing_tx_inputs(
        self, items, *, target_txid="", eff_tip=None,
        keep_raw_items=False, is_user_inputs=False,
        allow_unbroadcast_revert=False, origin_reverted_fn=None,
        check_all_3conf=False, only_3conf=False,
    ):
        tip = self.get_consensus_tip() if eff_tip is None else int(eff_tip)
        if tip < RUNE_BLOCK:
            return None
        want_tx = str(target_txid or "").strip().lower()
        track_3conf = bool(check_all_3conf or only_3conf)
        all_3conf, can_revert, checked = track_3conf, (not only_3conf), 0
        unspent, spent_elsewhere, has_3conf_spend, has_explicit_conflict = [], False, False, False

        for it in (items or ()):
            tl, vi, st_op, sp_tx = self._probe_item_l1_state(it, tip, is_user_inputs=is_user_inputs)
            if st_op in ("INVALID", "UNAVAILABLE"):
                return None
            checked += 1
            if all_3conf and (st_op != "SPENT_3CONF" or (bool(want_tx) and sp_tx != want_tx)):
                all_3conf = False
            if can_revert:
                if st_op == "UNSPENT":
                    unspent.append(it if keep_raw_items else f"{tl}:{vi}")
                elif want_tx and sp_tx == want_tx:
                    can_revert = False
                else:
                    spent_elsewhere = True
                    if st_op == "SPENT_3CONF":
                        has_3conf_spend = True
                        if sp_tx and (not want_tx or sp_tx != want_tx):
                            has_explicit_conflict = True
                    elif not is_user_inputs and origin_reverted_fn is not None and isinstance(it, dict) and origin_reverted_fn(it):
                        has_explicit_conflict = True
                    elif not (is_user_inputs and allow_unbroadcast_revert):
                        can_revert = False
            if not can_revert and not all_3conf:
                return None

        is_all_3conf = bool(all_3conf and checked > 0)
        if not can_revert and not is_all_3conf:
            return None
        return {
            "all_3conf_spent": is_all_3conf,
            "can_revert": can_revert,
            "unspent": unspent,
            "spent_elsewhere": spent_elsewhere,
            "has_3conf_spend": has_3conf_spend,
            "has_explicit_conflict": has_explicit_conflict,
        }

    def are_vault_inputs_3conf_spent(self, items, target_txid, eff_tip):
        res = self.classify_missing_tx_inputs(
            items, target_txid=target_txid, eff_tip=eff_tip, only_3conf=True
        )
        return bool(res and res["all_3conf_spent"])

    def scan_vault_l1_state(
        self, vault_address, known_vault_rows=(), known_sat_rows=(), inflight_spent_ops=()
    ):
        clean_v = normalize_p2tr_address(vault_address, "Vault address")
        self.pin_scan_cache_address(clean_v)
        if (eff_tip := self.get_consensus_tip()) < RUNE_BLOCK:
            return None
        sat_hints = [str(row_get(r, "outpoint")).lower() for r in (known_sat_rows or ()) if row_get(r, "outpoint")]
        if (scanned := self._scan_address_utxos_classified(clean_v, eff_tip, sat_hints=sat_hints, allow_chainstate_scan=True)) is None:
            return None

        inflight_set = {str(op).strip().lower() for op in (inflight_spent_ops or ())}
        live_by_op = scanned["live_by_op"]
        confirmed_nah, confirmed_sats, revived_vault_ops = [], [], []

        for item in scanned["resolved_3conf"]:
            op, n_amt = item["outpoint"], item["nah_amount"]
            if n_amt > 0:
                confirmed_nah.append((op, item["txid"], item["vout"], n_amt, item["sats_value"]))
            elif item["nah_known"]:
                confirmed_sats.append((op, item["txid"], item["vout"], item["sats_value"]))
            else:
                continue
            if op not in inflight_set:
                revived_vault_ops.append(op)

        def _check_known_spent(rows):
            return [
                op for r in (rows or ())
                for op in (str(r["outpoint"]).lower(),)
                if op not in live_by_op and op not in inflight_set
                and self._probe_item_l1_state(r, eff_tip)[2] == "SPENT_3CONF"
            ]

        return {
            "confirmed_nah": confirmed_nah,
            "confirmed_sats": confirmed_sats,
            "spent_nah_ops": _check_known_spent(known_vault_rows),
            "spent_sat_ops": _check_known_spent(known_sat_rows),
            "revived_vault_ops": revived_vault_ops,
        }

    def verify_peer_vault_bond(self, vault_address, bond_utxo_hints=()):
        clean_v = normalize_p2tr_address(vault_address, "Peer Vault address")
        if (eff_tip := self.get_consensus_tip()) < RUNE_BLOCK:
            raise SyncBackendError("Station is catching up with Bitcoin — cannot verify peer bond yet")
        v_spk_bytes = p2tr_spk(decode_p2tr_address(clean_v))
        v_spk_hex = v_spk_bytes.hex()

        hints = normalize_bond_utxo_hints(bond_utxo_hints, max_hints=MAX_BOND_UTXO_HINTS)
        if (raw_utxos := self.list_address_utxos_raw(clean_v, sat_hints=hints, allow_chainstate_scan=False)) is None:
            raise SyncBackendError(UNREACHABLE_NODE_ERR)

        candidates = {f"{str(u['txid']).lower()}:{int(u['vout'])}": dict(u) for u in raw_utxos}
        for op in hints:
            if op not in candidates:
                tl, vi = extract_utxo_txid_vout(op)
                if tl and vi >= 0:
                    candidates[op] = {"txid": tl, "vout": vi, "block_height": 0}

        parsed_tx_cache, trace_tx = self._make_nah_tx_tracer(
            eff_tip, target_spk=v_spk_bytes, target_addr=clean_v,
            max_fetches=MAX_PEER_BOND_TX_FETCHES, strict_backend=True,
        )
        direct_3conf_nahs = direct_3conf_sats = unconf_leaf_nahs = unconf_leaf_sats = verified_cnt = 0
        distinct_spent_root_nahs, distinct_spent_root_sats = {}, {}

        for u in candidates.values():
            tx_l, vo_i = str(u["txid"]).lower(), int(u["vout"])
            if (live := self.get_live_outpoint(tx_l, vo_i, include_mempool=True)) is None:
                raise SyncBackendError(UNREACHABLE_NODE_ERR)
            if not isinstance(live, dict) or not live.get("unspent") or str(live.get("spk_hex") or "").lower() != v_spk_hex:
                continue
            if (sats := int(live["sats_value"])) < INTERNAL_CARRIER_SATS:
                continue

            bh, confs = resolve_utxo_confs(live, eff_tip, fallback_bh=u.get("block_height"))
            if confs >= MIN_L1_CONFIRMATIONS:
                if u.get("nah_known"):
                    n_amt, n_known = int(u.get("nah_amount") or 0), True
                else:
                    n_amt, n_known = self.resolve_confirmed_outpoint_nah(
                        tx_l, vo_i, block_height=bh, parsed_tx=parsed_tx_cache.get(tx_l),
                        known_unspent_confirmed=bool(live.get("confirmed")),
                    )
                direct_3conf_sats += sats
                if n_known and n_amt > 0:
                    direct_3conf_nahs += int(n_amt)
                verified_cnt += 1
            else:
                traced = trace_tx(tx_l, MAX_VAULT_MEMPOOL_DEPTH, bh_hint=bh)
                traced_nah = int(traced["target_alloc"].get(vo_i, 0))
                traced_sats = min(sats, int(traced["target_sat_alloc"].get(vo_i, 0)))
                if traced_nah > 0 or traced_sats > 0:
                    if traced_nah > 0:
                        unconf_leaf_nahs += traced_nah
                        distinct_spent_root_nahs.update(traced["target_nah_roots"])
                    if traced_sats > 0:
                        unconf_leaf_sats += traced_sats
                        distinct_spent_root_sats.update(traced["target_sat_roots"])
                    verified_cnt += 1

        return {
            "vault_address": clean_v,
            "confirmed_bond_nahs": min(MAX_CIRCULATING_NAHS, direct_3conf_nahs + min(unconf_leaf_nahs, sum(distinct_spent_root_nahs.values()))),
            "confirmed_bond_sats": direct_3conf_sats + min(unconf_leaf_sats, sum(distinct_spent_root_sats.values())),
            "verified_utxo_count": verified_cnt,
        }

    # --- B. Peer HTTP Transport & L1 Beacon Scanner ---
    def fetch_peer_json(self, station_url, path, timeout=PEER_HTTP_TIMEOUT_SEC):
        return _peer_http_request_json(
            station_url, path, method="GET", timeout=timeout, allow_loopback_http=bool(self.cfg.allow_loopback_peers)
        )

    def post_peer_json(self, station_url, path, payload_dict, timeout=PEER_HTTP_TIMEOUT_SEC):
        require_json_dict(payload_dict, "Peer POST payload")
        return _peer_http_request_json(
            station_url, path, method="POST", payload_dict=payload_dict,
            timeout=timeout, allow_loopback_http=bool(self.cfg.allow_loopback_peers),
        )

    def scan_l1_directory_beacons(self, max_txs=64):
        cap, (btc_tip, eff_tip), now_m = max(1, int(max_txs)), self._tips(), time.monotonic()
        if not self.is_indexer_synced():
            eff_tip = 0
        with self._beacon_lock:
            c_res = self._beacon_cache["res"]
            if (
                c_res is not None
                and eff_tip >= RUNE_BLOCK
                and self._beacon_cache["tip"] == eff_tip
                and self._beacon_cache["max_txs"] >= cap
                and (now_m - self._beacon_cache["mono"]) < BEACON_CACHE_TTL_SEC
            ):
                return {"urls": list(c_res["urls"]), "complete": bool(c_res["complete"])}

        raw_txs = self.fetch_address_txs_raw(BEACON_ADDRESS) if eff_tip >= RUNE_BLOCK else None
        if raw_txs is None:
            return {"urls": [], "complete": False}

        allow_loop = bool(self.cfg.allow_loopback_peers)
        urls, conf_inspected = [], 0
        for item in raw_txs[: max(cap * 4, 256)]:
            if not isinstance(item, dict):
                continue
            if confirmed_depth(extract_json_block_height(item, btc_tip=btc_tip), eff_tip) < MIN_L1_CONFIRMATIONS:
                continue
            conf_inspected += 1
            spk_list = _extract_beacon_tx_spks(item)
            if BEACON_SPK in spk_list:
                append_unique_urls(
                    urls, (extract_l1_beacon_station_url(s, allow_loopback_http=allow_loop) for s in spk_list)
                )
            if conf_inspected >= cap:
                break
        res = {"urls": urls, "complete": True}
        with self._beacon_lock:
            self._beacon_cache.update(
                mono=time.monotonic(), tip=eff_tip, max_txs=cap,
                res={"urls": list(urls), "complete": True},
            )
        return res
