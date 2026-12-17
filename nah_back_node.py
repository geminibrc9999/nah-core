#!/usr/bin/env python3
"""nah_back_node.py (v8.0 — Sovereign Bitcoin RPC, nah_core SQLite, Explorer/Peer HTTP & Verifiers)
StationNodeClient: pruned Bitcoin Core RPC, nah_core v2.2 reader, pinned HTTP & L1/4-hop verifiers."""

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
    BEACON_ADDRESS, BEACON_SPK, INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS,
    MAX_CIRCULATING_NAHS, MAX_CONSENSUS_TX_HEX_BYTES, MAX_FUNDING_INPUTS,
    MAX_SATS_SUPPLY, MAX_USER_SAT_INPUTS_PER_WITHDRAW, MAX_VAULT_MEMPOOL_DEPTH,
    MIN_L1_CONFIRMATIONS, MIN_RELAY_FEERATE_SAT_VB, MIN_USER_SAT_UTXO,
    NAH_RUNE_SPACED_NAME, QUORUM_MAX_TIP_DELTA_BLOCKS, RUNE_BLOCK, RUNE_TX,
    STATION_VERSION, addr_to_p2tr_spk, allocate_runestone_nah_outputs,
    append_unique_urls, clean_hex64, close_quietly, compact_json,
    confirmed_depth, decode_p2tr_address, encode_outpoint_le,
    extract_l1_beacon_station_url, extract_utxo_txid_vout, extract_vout_idx,
    is_hex64, is_hex_str, is_loopback_peer, is_restricted_ip_address,
    json_loads_or, lru_put_bounded, normalize_bond_utxo_hints,
    normalize_p2tr_address, normalize_peer_station_url, outpoint_dict,
    p2tr_spk, parse_raw_segwit_tx, parse_tx_hex_or_none,
    parse_tx_wire_from_buf, parse_user_outpoint_list, read_varint,
    require_json_dict, resolve_safe_path, safe_nonneg_int, safe_pos_float,
    sanitize_log_str, scan_raw_tx_outspends, unix_ts,
    validate_http_endpoint_url,
)
from nah_back_rules import (
    ABANDONED_BLACKLIST_PRUNE_SECONDS, BLACKLIST_CHECK_BATCH_LIMIT,
    BLACKLIST_RECHECK_INTERVAL_SECONDS, ConfigHolderMixin, DEFAULT_BTC_RPC_URL,
    DEFAULT_EXPLORER_API, DEFAULT_FALLBACK_MEMPOOL_API, DEFAULT_NAH_CORE_DB,
    allocate_capped_runestone_outputs, cfg_or_default, clamp_feerate,
    clean_endpoint, confirmed_utxo_confs, parse_packed_sat_ops,
    parse_strict_json, resolve_utxo_confs,
    unpack_invalid_funding_blacklist_reason,
)
from nah_back_data import open_readonly_sqlite_conn, sql_int_ro

# ==============================================================================
# IMMUTABLE SYNC, CACHE & PEER TRANSPORT CONSTANTS
# ==============================================================================
MAX_HTTP_JSON_BYTES = 2_000_000
MAX_HTTP_HEX_BYTES = MAX_CONSENSUS_TX_HEX_BYTES + 4_096
MAX_RPC_RESP_BYTES = 16_777_216
HTTP_TIMEOUT_SEC = 10.0
RPC_TIMEOUT_SEC = 12.0
RPC_SCANTXOUTSET_TIMEOUT_SEC = 60.0

TIP_CACHE_TTL_SEC = 3.0
FEE_CACHE_TTL_SEC = 20.0
FEE_STALE_MAX_SEC = 600.0
SCANTXOUTSET_CACHE_TTL_SEC = 3_600.0
BEACON_CACHE_TTL_SEC = 900.0

LOCAL_NAH_RO_POOL_MAX = 4
NAH_CORE_UNDO_WINDOW_BLOCKS = 144
RECENT_BLOCK_CACHE_MAX = 48
MEMPOOL_SYNC_MIN_INTERVAL_SEC = 1.0
MEMPOOL_RPC_BATCH_SIZE = 250
MAX_TRACKED_MEMPOOL_TXS = 100_000

PEER_HTTP_TIMEOUT_SEC = 6.0
MAX_PEER_HTTP_BYTES = 262_144
MAX_PEER_BOND_TX_FETCHES = 24
PEER_ANNOUNCE_RATE_LIMIT_PER_MIN = 12

_NAH_RUNE_ID_STR = f"{RUNE_BLOCK}:{RUNE_TX}"
_NAH_RUNE_CLEAN = "NAHSOVEREIGNDIAMOND"
_INLINE_RUNE_KEYS = ("nah_amount", "amount_nah", "nah", "runes", "rune_id", "rune")
_NAH_STATUS_EXPLICIT_KEYS = (
    "nah_tip", "synced_height", "synced_block", "last_indexed_block", "sync_height", "indexer",
)
_PAGINATION_FLAG_KEYS = (
    "has_more", "truncated", "next_cursor", "next", "next_page", "next_offset",
)
_SATS_PER_BTC_DEC = Decimal("100000000")
_SAT_VB_PER_BTC_KVB_DEC = Decimal("100000")
_UNREACHABLE_NODE_ERR = (
    "Bitcoin node or explorer is temporarily unreachable — try again in a few seconds"
)
_BCAST_ALREADY_TOKENS = (
    "already in block chain", "txn-already-in-mempool", "txn-already-known",
    "transaction already exists", "already known", "outputs already in utxo set",
)
_BCAST_CONFLICT_TOKENS = (
    "txn-mempool-conflict", "missingorspent", "missing inputs",
    "bad-txns-spends-conflicting-tx", "insufficientfee, rejecting replacement",
    "replacement-adds-unconfirmed", "too many potential replacements",
)
_BCAST_FEELOW_TOKENS = (
    "min relay fee not met", "mempool min fee not met",
    "insufficient fee", "feerate", "fee too low",
)


class SyncBackendError(RuntimeError):
    """Raised when all configured Bitcoin / nah sync backends are unreachable."""


class PeerHttpError(RuntimeError):
    """Raised when a peer Station HTTP request fails validation, TLS, or network checks."""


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
    """Auto-detects local Bitcoin Core + nah_core.py v2.2 SQLite vs. Cloud Explorer mode."""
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
        "nah_core_db": "",
        "btc_rpc_url": "",
        "btc_rpc_cookie": "",
        "explorer_api": DEFAULT_EXPLORER_API,
        "fallback_mempool_api": DEFAULT_FALLBACK_MEMPOOL_API,
    }


def is_3conf_spend(sp_dict, eff_tip):
    return bool(
        isinstance(sp_dict, dict)
        and sp_dict.get("spent")
        and confirmed_utxo_confs(
            sp_dict, eff_tip, default_confirmed_confs=MIN_L1_CONFIRMATIONS
        ) >= MIN_L1_CONFIRMATIONS
    )


def tx_status_dict(seen=False, confirmed=False, block_height=0, confirmations=0, **extra):
    return {
        "seen": bool(seen),
        "confirmed": bool(confirmed),
        "block_height": int(block_height or 0),
        "confirmations": int(confirmations or 0),
        **extra,
    }


def normalize_fee_rates_dict(min_r, econ_r=None, hour_r=None, half_r=None, fast_r=None):
    m_min = clamp_feerate(min_r, default=MIN_RELAY_FEERATE_SAT_VB)
    econ = clamp_feerate(econ_r, m_min, default=m_min)
    hr = clamp_feerate(hour_r, econ, default=econ)
    half = clamp_feerate(half_r, hr, default=hr)
    fast = clamp_feerate(fast_r, half, default=half)
    return {
        "fastest_sat_vb": round(fast, 3),
        "half_hour_sat_vb": round(half, 3),
        "hour_sat_vb": round(hr, 3),
        "economy_sat_vb": round(econ, 3),
        "minimum_sat_vb": round(m_min, 3),
    }


def make_broadcast_result(
    txid, *, accepted=False, already_known=False,
    conflict=False, fee_too_low=False, transient=False, error="",
):
    return {
        "accepted": bool(accepted),
        "txid": str(txid),
        "already_known": bool(already_known),
        "conflict": bool(conflict),
        "fee_too_low": bool(fee_too_low),
        "transient": bool(transient),
        "error": str(error),
    }


def make_package_result(accepted, status="", error=""):
    ok = bool(accepted)
    return {
        "accepted": ok,
        "status": (str(status) if status else ("ACCEPTED" if ok else "REJECTED")),
        "error": str(error),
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
    if any_explicit:
        return None
    return outs_list[want] if (0 <= want < len(outs_list)) else None


def extract_json_block_height(obj, btc_tip=0):
    if not isinstance(obj, dict):
        return 0
    st_sub = obj.get("status") if isinstance(obj.get("status"), dict) else {}
    is_conf = st_sub.get("confirmed") if "confirmed" in st_sub else obj.get("confirmed")
    if is_conf is False:
        return 0
    for candidate in (
        obj.get("_resolved_bh"),
        st_sub.get("block_height"),
        obj.get("block_height"),
        obj.get("created_height"),
        obj.get("height"),
    ):
        bh = safe_nonneg_int(candidate)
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
    has_rune_tag = (obj.get("rune_id") is not None or obj.get("rune") is not None)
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
                raw_a = ent.get("amount") if ent.get("amount") is not None else ent.get("nah_amount")
                tot += safe_nonneg_int(raw_a) or 0
    return min(MAX_CIRCULATING_NAHS, tot)


def extract_node_tip_height(obj):
    if not isinstance(obj, dict):
        return int(v) if (v := safe_nonneg_int(obj)) is not None else 0
    keys = (
        "synced_height", "synced_block", "tip_height", "block_height",
        "height", "nah_tip", "btc_tip", "best_block_height",
        "last_indexed_block", "sync_height", "blocks", "chain_tip",
    )
    dicts = [obj] + [
        obj[sub_k] for sub_k in ("status", "data", "result", "indexer", "chain")
        if isinstance(obj.get(sub_k), dict)
    ]
    for d in dicts:
        for k in keys:
            v = safe_nonneg_int(d.get(k))
            if v is not None and v > 0:
                return int(v)
    return 0


def parse_package_broadcast_result(raw_json_str, expected_tx_count=2):
    obj = json_loads_or(str(raw_json_str or "").strip(), None)
    if obj is None:
        return ("UNKNOWN", sanitize_log_str(raw_json_str, 120))
    if not isinstance(obj, dict):
        return ("UNKNOWN", "Invalid priority fee-bump response")
    msg = str(obj.get("package_msg") or obj.get("status") or "").strip().lower()
    tx_res = obj.get("tx-results") if isinstance(obj.get("tx-results"), dict) else {}
    errs = [str(v.get("error")) for v in tx_res.values() if isinstance(v, dict) and v.get("error")]
    if not errs and (msg in ("success", "accepted", "ok") or (tx_res and len(tx_res) >= int(expected_tx_count))):
        return ("ACCEPTED", "")
    err_s = "; ".join(errs) if errs else str(obj.get("error") or obj.get("package_msg") or "")
    return ("REJECTED" if err_s else "UNKNOWN"), sanitize_log_str(err_s, 140)


def _decode_json_response(code, raw_bytes, *, err_cls, http_err_fn, parse_err_fn, strict_dict=True):
    if 300 <= code < 400:
        raise err_cls(http_err_fn(code, "Redirect rejected"))
    txt = raw_bytes.decode("utf-8", errors="replace")
    try:
        parsed = parse_strict_json(raw_bytes) if strict_dict else json.loads(txt)
    except ValueError as exc:
        if code >= 400:
            raise err_cls(http_err_fn(code, txt)) from exc
        raise err_cls(parse_err_fn(exc)) from exc
    if code >= 400:
        err_msg = parsed.get("error") if isinstance(parsed, dict) else txt
        raise err_cls(http_err_fn(code, err_msg))
    return parsed


def _drain_and_close_pool(owner, lock, pool_list):
    with lock:
        owner._closed = True
        items = list(pool_list)
        pool_list.clear()
    close_quietly(*items)


def _lru_get(lock, odict, key):
    with lock:
        hit = odict.get(key)
        if hit is not None:
            odict.move_to_end(key)
        return hit


def _clean_valid_raw_tx(raw_tx_hex):
    clean_h = str(raw_tx_hex or "").strip().lower()
    return clean_h, parse_raw_segwit_tx(clean_h, consensus_permissive=False)["txid"]


def _is_unspendable_or_missing_vout(raw_tx_hex, vo_i):
    parsed = parse_tx_hex_or_none(raw_tx_hex)
    if parsed is None:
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
    prod = _mul_decimal(val, _SATS_PER_BTC_DEC)
    if prod is None:
        return None
    sats = int(prod.to_integral_value())
    return sats if (0 <= sats <= MAX_SATS_SUPPLY) else None


def _btc_kvb_to_sat_vb(val):
    prod = _mul_decimal(val, _SAT_VB_PER_BTC_KVB_DEC)
    return safe_pos_float(float(prod), None) if prod is not None else None


def _has_inline_rune_fields(obj):
    return isinstance(obj, dict) and any(k in obj for k in _INLINE_RUNE_KEYS)


def _extract_vout_address(vo_obj):
    if not isinstance(vo_obj, dict):
        return ""
    return normalize_nah_core_address(
        vo_obj.get("scriptpubkey_address") or vo_obj.get("address") or ""
    )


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
        "spent": True,
        "parent_seen": True,
        "spending_txid": str(spending_txid or ""),
        "confirmed": bool(confirmed),
        "block_height": int(block_height or 0),
    }


def extract_tx_vout_list(tx_obj):
    if not isinstance(tx_obj, dict):
        return None
    for k in ("vout", "outputs"):
        if isinstance(tx_obj.get(k), list):
            return tx_obj[k]
    return None


def extract_vout_spk_hex(vo_obj):
    if not isinstance(vo_obj, dict):
        return ""
    spk_sub = vo_obj.get("scriptPubKey")
    raw = vo_obj.get("scriptpubkey") or (spk_sub.get("hex") if isinstance(spk_sub, dict) else "")
    return str(raw or "").strip().lower()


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
    tx_obj = hc.get_json(f"/tx/{tx_low}")
    if tx_obj is None:
        return None, None
    vouts = extract_tx_vout_list(tx_obj)
    if vouts is None:
        raise SyncBackendError("Invalid explorer /tx payload")
    return tx_obj, vouts


def _fetch_http_outspend(hc, tx_low, vo_i, btc_tip=0):
    sp_obj = hc.get_json(f"/tx/{tx_low}/outspend/{int(vo_i)}")
    if sp_obj is None:
        return None
    if not isinstance(sp_obj, dict) or "spent" not in sp_obj:
        raise SyncBackendError("Invalid explorer /outspend payload")
    if not bool(sp_obj.get("spent")):
        return _outspend_res(False, False)
    sp_tx = clean_hex64(sp_obj.get("txid"))
    sp_bh = extract_json_block_height(sp_obj, btc_tip=btc_tip)
    return _outspend_res(True, True, sp_tx, (sp_bh > 0), sp_bh)


def _classify_broadcast_error(raw_err):
    low = str(raw_err or "").strip().lower()
    already = any(tok in low for tok in _BCAST_ALREADY_TOKENS)
    conflict = (not already) and any(tok in low for tok in _BCAST_CONFLICT_TOKENS)
    fee_low = (not already) and any(tok in low for tok in _BCAST_FEELOW_TOKENS)
    return already, conflict, fee_low


def _broadcast_result_from_error(tx_low, raw_err):
    already, conflict, fee_low = _classify_broadcast_error(raw_err)
    if already:
        return make_broadcast_result(tx_low, accepted=True, already_known=True)
    return make_broadcast_result(
        tx_low, conflict=conflict, fee_too_low=fee_low,
        error=sanitize_log_str(raw_err, 140),
    )


def _package_accepted_or_status(raw_body, expected_tx_count=2):
    st, err_s = parse_package_broadcast_result(raw_body, expected_tx_count=expected_tx_count)
    if st == "ACCEPTED" or _classify_broadcast_error(err_s or raw_body)[0]:
        return make_package_result(True), st, err_s
    return None, st, err_s


def _tx_hex_spends_outpoint(raw_h, op36):
    scanned = scan_raw_tx_outspends(raw_h)
    return scanned is not None and op36 in scanned[1]


def _conf_fields(bh, eff_tip, confirmed=None):
    bh_i = int(bh or 0)
    is_conf = (bh_i > 0) if confirmed is None else bool(confirmed)
    return {
        "confirmed": is_conf,
        "block_height": bh_i,
        "confirmations": (confirmed_depth(bh_i, eff_tip) if (is_conf and bh_i > 0) else 0),
    }


def _make_raw_utxo_entry(
    tx_low, vo_i, sats_value, spk_hex, nah_amount, nah_known, confirmed, bh, eff_tip
):
    return outpoint_dict(
        tx_low, vo_i,
        sats_value=int(sats_value),
        spk_hex=str(spk_hex),
        nah_amount=int(nah_amount),
        nah_known=bool(nah_known),
        **_conf_fields(bh, eff_tip, confirmed),
    )


def _resolve_tx_height_hint(tx_low, height_hint=0, nah_reader=None):
    bh = int(height_hint or 0)
    if bh < RUNE_BLOCK and nah_reader is not None:
        with contextlib.suppress(SyncBackendError):
            bh = int(nah_reader.find_tx_block_height(tx_low) or 0)
    return bh if bh >= RUNE_BLOCK else 0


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
    headers = {
        "User-Agent": f"nah-station/{STATION_VERSION}",
        "Accept": accept,
        "Connection": "close",
    }
    if content_type:
        headers["Content-Type"] = content_type
    if body_bytes is not None:
        headers["Content-Length"] = str(len(body_bytes))
    return headers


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
    targets = _resolve_validated_targets(
        host, port, allow_loopback=allow_loopback, err_cls=err_cls, label=label
    )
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

    raise err_cls(
        f"{label} unreachable ({sanitize_log_str(host, 64)}): {sanitize_log_str(last_err, 96)}"
    )


def _peer_http_request_json(
    station_url, path, *, method="GET", payload_dict=None,
    timeout=PEER_HTTP_TIMEOUT_SEC, max_bytes=MAX_PEER_HTTP_BYTES,
    allow_loopback_http=False,
):
    norm_base = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    scheme, host, port, base_p = validate_http_endpoint_url(
        norm_base, allow_loopback=allow_loopback_http, allow_private=False, label="Peer Station"
    )
    _, full_path = _validate_rel_http_target(base_p, path, PeerHttpError, "peer Station")
    body_bytes = compact_json(payload_dict).encode("utf-8") if payload_dict is not None else None
    headers = _build_http_headers(
        "application/json",
        content_type=("application/json" if body_bytes is not None else ""),
        body_bytes=body_bytes,
    )

    code, _, raw, latency_ms = _pinned_http_exchange(
        scheme, host, port, full_path,
        method=method, body_bytes=body_bytes, headers=headers,
        timeout=timeout, max_bytes=max_bytes,
        allow_loopback=allow_loopback_http, err_cls=PeerHttpError,
        label="Peer Station",
    )
    parsed = _decode_json_response(
        code, raw,
        err_cls=PeerHttpError,
        http_err_fn=lambda c, m: sanitize_log_str(m or f"HTTP {c}", 120),
        parse_err_fn=lambda exc: f"Peer Station returned invalid JSON: {sanitize_log_str(exc, 80)}",
        strict_dict=True,
    )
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
    """DNS-pinned, bounded HTTP client for Esplora and nah-indexer REST APIs."""

    def __init__(self, base_url):
        self.base_url = clean_endpoint(base_url)
        if self.base_url:
            try:
                self._scheme, self._host, self._port, self._base_path = validate_http_endpoint_url(
                    self.base_url, allow_loopback=True, allow_private=False, label="Explorer"
                )
            except ValueError as exc:
                raise SyncBackendError(str(exc)) from exc
        else:
            self._scheme = self._host = self._base_path = ""
            self._port = 0
        self._cap_lock = threading.Lock()
        self._nah_utxo_route = None
        self._nah_outpoint_route = None
        self._nah_status_route = None

    def _probe_cached_json_route(
        self, attr, defaults, parse_fn, *,
        cache_none_on_miss=False, fail_if_cached_misses=False, fmt_kw=None,
    ):
        with self._cap_lock:
            cached = getattr(self, attr)
        if cached == "NONE":
            return None
        for tpl in ((cached,) if cached else defaults):
            obj = self.get_json(tpl.format(**fmt_kw) if fmt_kw else tpl)
            if obj is None:
                continue
            parsed = parse_fn(obj, tpl)
            if parsed is not None:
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
        rel, req_target = _validate_rel_http_target(
            self._base_path, path, SyncBackendError, "explorer"
        )
        cur_scheme, cur_host, cur_port = self._scheme, self._host, self._port
        headers = _build_http_headers(
            "application/json, text/plain;q=0.9, */*;q=0.5",
            content_type=content_type, body_bytes=body_bytes,
        )

        for hop in range(3):
            code, loc_hdr, raw, _ = _pinned_http_exchange(
                cur_scheme, cur_host, cur_port, req_target,
                method=method, body_bytes=body_bytes, headers=headers,
                timeout=timeout, max_bytes=max_bytes,
                allow_loopback=(hop == 0), err_cls=SyncBackendError,
                label="Explorer",
            )
            if 300 <= code < 400:
                if method != "GET" or not loc_hdr or hop == 2:
                    raise SyncBackendError("Explorer redirect rejected")
                cur_host_fmt = f"[{cur_host}]" if ":" in cur_host else cur_host
                next_full = urllib.parse.urljoin(
                    f"{cur_scheme}://{cur_host_fmt}:{cur_port}{req_target}", loc_hdr.strip()
                )
                if "\r" in next_full or "\n" in next_full:
                    raise SyncBackendError("Invalid explorer redirect URL")
                nu = urllib.parse.urlsplit(next_full)
                if nu.fragment:
                    raise SyncBackendError("Explorer redirect URL cannot contain #fragment")
                try:
                    cur_scheme, cur_host, cur_port, clean_p = validate_http_endpoint_url(
                        f"{nu.scheme}://{nu.netloc}{nu.path or '/'}",
                        allow_loopback=False, allow_private=False, label="Explorer redirect",
                    )
                except ValueError as exc:
                    raise SyncBackendError(str(exc)) from exc
                req_target = (clean_p or "/") + (f"?{nu.query}" if nu.query else "")
                continue

            if code == 404 or (400 <= code < 500 and method != "GET"):
                return code, raw
            if code >= 400:
                txt = raw.decode("utf-8", errors="replace")
                raise SyncBackendError(
                    f"Explorer HTTP {code} on {sanitize_log_str(rel, 64)}: {sanitize_log_str(txt, 96)}"
                )
            return code, raw
        raise SyncBackendError("Explorer redirect limit exceeded")

    def get_json(self, path, timeout=HTTP_TIMEOUT_SEC):
        code, raw = self._request_raw(path, method="GET", max_bytes=MAX_HTTP_JSON_BYTES, timeout=timeout)
        if code == 404:
            return None
        return _decode_json_response(
            200, raw,
            err_cls=SyncBackendError,
            http_err_fn=lambda c, m: f"Explorer HTTP {c}: {sanitize_log_str(m, 96)}",
            parse_err_fn=lambda _exc: f"Invalid JSON from explorer ({sanitize_log_str(path, 48)})",
            strict_dict=False,
        )

    def get_text(self, path, max_bytes=MAX_HTTP_HEX_BYTES, timeout=HTTP_TIMEOUT_SEC):
        code, raw = self._request_raw(path, method="GET", max_bytes=max_bytes, timeout=timeout)
        if code == 404:
            return None
        return raw.decode("utf-8", errors="replace").strip()

    def post_raw(self, path, payload_bytes, content_type="text/plain", timeout=HTTP_TIMEOUT_SEC):
        code, raw = self._request_raw(
            path, method="POST", body_bytes=payload_bytes,
            content_type=content_type, max_bytes=65_536, timeout=timeout,
        )
        return code, raw.decode("utf-8", errors="replace")

    def fetch_btc_tip(self):
        txt = self.get_text("/blocks/tip/height", max_bytes=256)
        if txt is not None:
            v = safe_nonneg_int(txt)
            if v is not None and v > 0:
                return int(v)
            with contextlib.suppress(ValueError):
                v2 = extract_node_tip_height(json.loads(txt))
                if v2 > 0:
                    return int(v2)
        st = self.get_json("/status")
        tip = extract_node_tip_height(st) if st is not None else 0
        if tip <= 0:
            raise SyncBackendError("Explorer did not return a valid Bitcoin tip height")
        return int(tip)

    def fetch_nah_tip(self):
        def _parse_status(obj, tpl):
            if tpl == "/status" and not (
                isinstance(obj, dict) and any(k in obj for k in _NAH_STATUS_EXPLICIT_KEYS)
            ):
                return None
            t = extract_node_tip_height(obj)
            return int(t) if t > 0 else None

        hit = self._probe_cached_json_route(
            "_nah_status_route", ("/nah/status", "/runes/status", "/status"),
            _parse_status, fail_if_cached_misses=True,
        )
        if hit is None:
            raise SyncBackendError("Explorer did not return a valid nah indexer tip height")
        return int(hit)

    def fetch_nah_address_state(self, clean_addr, btc_tip=0):
        def _parse_utxos(obj, _tpl):
            if isinstance(obj, list):
                arr = obj
            elif isinstance(obj, dict):
                arr = next(
                    (obj[k] for k in ("utxos", "outputs", "data") if isinstance(obj.get(k), list)),
                    None,
                )
            else:
                arr = None
            if not isinstance(arr, list):
                return None
            out = {}
            for it in arr:
                tl, vi = extract_utxo_txid_vout(it)
                amt = extract_nah_amount(it) if (tl and vi >= 0) else 0
                if amt:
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
            "_nah_utxo_route",
            ("/nah/utxos/{addr}", "/nah/address/{addr}/utxos", "/nah/address/{addr}"),
            _parse_utxos,
            cache_none_on_miss=True,
            fmt_kw={"addr": clean_addr},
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
    """Thread-safe pooled read-only binding to nah_core.py v2.2 (nah_utxos, indexed_blocks, nah_meta)."""

    def __init__(self, db_path):
        raw = clean_endpoint(db_path)
        self.db_path = resolve_safe_path(raw) if raw else ""
        self._pool_lock = threading.Lock()
        self._pool = []
        self._meta_checked = False
        self._closed = False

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
                    raise SyncBackendError(
                        f"Local nah_core SQLite read failed: {sanitize_log_str(exc, 96)}"
                    ) from exc
            finally:
                close_quietly(conn)
        raise SyncBackendError("Local nah_core SQLite read failed")

    def _query_one(self, sql, params=()):
        return self._run_query(lambda conn: conn.execute(sql, params).fetchone())

    def _query_int(self, sql, params=()):
        return self._run_query(lambda conn: sql_int_ro(conn, sql, params))

    def _verify_schema_once(self, conn):
        tbls = {
            str(r[0]) for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name IN ('nah_utxos', 'indexed_blocks', 'nah_meta')"
            ).fetchall()
        }
        if "nah_utxos" not in tbls or "indexed_blocks" not in tbls:
            raise SyncBackendError(
                "Local nah_core SQLite database is missing required v2.2 tables (nah_utxos, indexed_blocks)"
            )
        if "nah_meta" in tbls:
            meta = conn.execute(
                "SELECT rune_name, divisibility, mintable FROM nah_meta WHERE id = 1"
            ).fetchone()
            if meta is not None and (
                str(meta[0] or "") != NAH_RUNE_SPACED_NAME or int(meta[1] or 0) != 0 or int(meta[2] or 0) != 0
            ):
                raise SyncBackendError(
                    "Local nah_core SQLite nah_meta does not match fixed-supply NAH•SOVEREIGN•DIAMOND"
                )
        self._meta_checked = True

    def get_synced_tip(self):
        return self._query_int("SELECT MAX(height) FROM indexed_blocks")

    def get_block_hash(self, height):
        row = self._query_one("SELECT block_hash FROM indexed_blocks WHERE height = ?", (int(height),))
        return clean_hex64(row[0]) if (row is not None and row[0]) else ""

    def get_unspent_address_nah(self, address):
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
            return []

        def _q(conn):
            out = []
            for r in conn.execute(
                "SELECT outpoint, amount, created_height FROM nah_utxos "
                "WHERE address = ? AND spent_height IS NULL",
                (clean_a,),
            ).fetchall():
                tl, vi = extract_utxo_txid_vout(r[0])
                amt, bh = int(r[1] or 0), int(r[2] or 0)
                if tl and vi >= 0 and 0 < amt <= MAX_CIRCULATING_NAHS:
                    out.append(outpoint_dict(tl, vi, nah_amount=amt, block_height=bh))
            return out

        return self._run_query(_q)

    def get_outpoint_nah_record(self, txid, vout):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return None
        op = f"{tx_l}:{vo_i}"
        row = self._query_one(
            "SELECT address, amount, created_height, spent_height FROM nah_utxos WHERE outpoint = ?",
            (op,),
        )
        if row is None:
            return None
        return {
            "outpoint": op,
            "address": normalize_nah_core_address(row[0] or ""),
            "nah_amount": min(MAX_CIRCULATING_NAHS, max(0, int(row[1] or 0))),
            "block_height": int(row[2] or 0),
            "spent_height": (int(row[3]) if row[3] is not None else None),
        }

    def find_tx_block_height(self, txid):
        tx_l = clean_hex64(txid)
        if not tx_l:
            return 0
        bh = self._query_int(
            "SELECT MAX(created_height) FROM nah_utxos WHERE outpoint >= ? AND outpoint < ?",
            (f"{tx_l}:", f"{tx_l};"),
        )
        return bh if bh >= RUNE_BLOCK else 0


# === 4. PRUNED BITCOIN CORE KEEP-ALIVE RPC CLIENT & COMPACT BLOCK/MEMPOOL INDEX ===
def _index_raw_block_bytes(raw_hex):
    """Indexes txids and spent outpoints from a raw Bitcoin block into compact 32/36-byte keys."""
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
        self.code = int(code)
        self.rpc_message = str(message)


class _LocalBitcoinRpcClient:
    """Thread-safe keep-alive Bitcoin Core RPC client for pruned nodes (prune=550..10000, txindex=0)."""

    def __init__(self, rpc_url, rpc_cookie="", rpc_user="", rpc_pass=""):
        self.rpc_url = clean_endpoint(rpc_url)
        raw_ck = clean_endpoint(rpc_cookie)
        self.rpc_cookie = resolve_safe_path(raw_ck) if raw_ck else ""
        self.rpc_user = str(rpc_user or "").strip()
        self.rpc_pass = str(rpc_pass or "")

        parsed = urllib.parse.urlparse(self.rpc_url or DEFAULT_BTC_RPC_URL)
        self._scheme = (parsed.scheme or "http").lower()
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or (443 if self._scheme == "https" else 8332)
        self._path = parsed.path or "/"
        self._url_auth = f"{parsed.username}:{parsed.password or ''}" if parsed.username else ""
        if self.rpc_url and self._scheme == "http" and not is_loopback_peer(self._host):
            if is_restricted_ip_address(self._host, allow_private=True, allow_loopback=True):
                raise SyncBackendError("Invalid Bitcoin Core RPC host address")

        self._conn_pool_lock = threading.Lock()
        self._idle_conns = []
        self._hdr_lock = threading.Lock()
        self._bhash_heights = collections.OrderedDict()
        self._blk_idx_lock = threading.Lock()
        self._blk_idx_cache = collections.OrderedDict()
        self._scan_cache_lock = threading.Lock()
        self._scan_rpc_lock = threading.Lock()
        self._scan_cache = collections.OrderedDict()
        self._pinned_scan_key = ""
        self._mp_lock = threading.Lock()
        self._mp_last_sync_mono = 0.0
        self._mp_tx_ops = collections.OrderedDict()
        self._mp_outspends = {}
        self._submitpackage_supported = True
        self._batch_rpc_supported = True
        self._closed = False

    def close(self):
        _drain_and_close_pool(self, self._conn_pool_lock, self._idle_conns)

    def _eff_tip(self, tip_height):
        return int(tip_height) if int(tip_height or 0) > 0 else self.get_chain_info()["btc_tip"]

    def _remember_bhash_height(self, bhash, height):
        with self._hdr_lock:
            lru_put_bounded(self._bhash_heights, bhash, int(height), 512)

    def _resolve_auth_header(self):
        if self._url_auth:
            cred = self._url_auth
        elif self.rpc_user or self.rpc_pass:
            cred = f"{self.rpc_user or 'bitcoin'}:{self.rpc_pass}"
        else:
            cookie_p = self.rpc_cookie or os.path.expanduser("~/.bitcoin/.cookie")
            cred = ""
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
        payload_bytes = compact_json(payload_obj).encode("utf-8")
        eff_to = max(2.0, float(timeout))

        for attempt in range(2):
            with self._conn_pool_lock:
                conn = self._idle_conns.pop() if (self._idle_conns and eff_to == RPC_TIMEOUT_SEC) else None
            if conn is None:
                cls = http.client.HTTPSConnection if self._scheme == "https" else http.client.HTTPConnection
                conn = cls(self._host, self._port, timeout=eff_to)
            else:
                conn.timeout = eff_to

            headers = {
                "Content-Type": "text/plain",
                "Authorization": self._resolve_auth_header(),
                "Connection": "keep-alive",
            }
            try:
                conn.request("POST", self._path, body=payload_bytes, headers=headers)
                resp = conn.getresponse()
                raw_b = resp.read(MAX_RPC_RESP_BYTES + 1)
                if len(raw_b) > MAX_RPC_RESP_BYTES:
                    raise SyncBackendError(f"Bitcoin RPC response exceeded 16 MB safety limit ({method_label})")
                status_code = int(resp.status)
                txt = raw_b.decode("utf-8", errors="replace")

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
                    raise SyncBackendError(
                        f"Bitcoin Core RPC error ({method_label}): {sanitize_log_str(exc, 96)}"
                    ) from exc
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
        err = obj.get("error")
        if err is not None:
            if isinstance(err, dict):
                raise _RpcMethodError(int(err.get("code", -1)), str(err.get("message", "")))
            raise _RpcMethodError(-1, str(err))
        return obj.get("result")

    def call_raw_tx_batch(self, txid_list):
        """Fetches raw tx hexes for a batch of txids via JSON-RPC batching with single-call fallback."""
        txids = [clean_hex64(t) for t in (txid_list or ()) if clean_hex64(t)]
        if not txids:
            return {}
        if self._batch_rpc_supported and len(txids) > 1:
            try:
                reqs = [
                    {"jsonrpc": "1.0", "id": idx, "method": "getrawtransaction", "params": [tx_h, False]}
                    for idx, tx_h in enumerate(txids)
                ]
                res_list = self._http_post_rpc(reqs, "getrawtransaction_batch", RPC_TIMEOUT_SEC)
                if isinstance(res_list, list):
                    out = {}
                    for item in res_list:
                        if not isinstance(item, dict) or item.get("error") is not None:
                            continue
                        raw_v = item.get("result")
                        if isinstance(raw_v, str) and raw_v.strip():
                            sc = scan_raw_tx_outspends(raw_v)
                            if sc is not None:
                                out[sc[0]] = raw_v.strip().lower()
                    return out
                self._batch_rpc_supported = False
            except (_RpcMethodError, SyncBackendError):
                self._batch_rpc_supported = False

        out = {}
        for tx_h in txids:
            raw_v = self._get_raw_tx_rpc(tx_h, False)
            if isinstance(raw_v, str) and raw_v.strip():
                out[tx_h] = raw_v.strip().lower()
        return out

    def _call_opt(self, method, params=None):
        with contextlib.suppress(_RpcMethodError):
            return self.call(method, params)
        return None

    def _get_raw_tx_rpc(self, tx_low, verbose=False, block_hash=""):
        params = [tx_low, bool(verbose)] + ([block_hash] if block_hash else [])
        try:
            return self.call("getrawtransaction", params)
        except _RpcMethodError as exc:
            if block_hash or exc.code == -5:
                return None
            raise SyncBackendError(
                f"Bitcoin RPC getrawtransaction failed: {sanitize_log_str(exc, 96)}"
            ) from exc

    def _try_direct_or_hinted_raw_tx(self, tx_low, verbose, height_hint=0, nah_reader=None):
        hit = self._get_raw_tx_rpc(tx_low, verbose)
        if hit is not None and (not isinstance(hit, str) or hit.strip()):
            return hit, 0
        hint_h = _resolve_tx_height_hint(tx_low, height_hint, nah_reader)
        if hint_h >= RUNE_BLOCK:
            hint_bh = self.get_block_hash(hint_h, nah_reader=nah_reader)
            if hint_bh:
                hit = self._get_raw_tx_rpc(tx_low, verbose, hint_bh)
                if hit is not None and (not isinstance(hit, str) or hit.strip()):
                    return hit, hint_h
        return None, hint_h

    def get_chain_info(self):
        info = self.call("getblockchaininfo")
        if not isinstance(info, dict):
            return {"btc_tip": int(safe_nonneg_int(self.call("getblockcount")) or 0), "ibd": False}
        blocks = safe_nonneg_int(info.get("blocks")) or 0
        headers = safe_nonneg_int(info.get("headers")) or blocks
        ibd = bool(info.get("initialblockdownload", False)) or (headers > blocks + 6)
        return {"btc_tip": int(blocks), "ibd": ibd}

    def _resolve_block_height(self, block_hash):
        bh_low = clean_hex64(block_hash)
        if not bh_low:
            return 0
        hit = _lru_get(self._hdr_lock, self._bhash_heights, bh_low)
        if hit is not None:
            return int(hit)
        hdr = self._call_opt("getblockheader", [bh_low, True])
        h_i = safe_nonneg_int(hdr.get("height") if isinstance(hdr, dict) else None) or 0
        if h_i > 0:
            self._remember_bhash_height(bh_low, h_i)
        return int(h_i)

    def get_block_hash(self, height, nah_reader=None):
        h_i = int(height)
        if h_i <= 0:
            return ""
        if nah_reader is not None and h_i >= RUNE_BLOCK:
            with contextlib.suppress(SyncBackendError):
                nh = clean_hex64(nah_reader.get_block_hash(h_i))
                if nh:
                    return nh
        bhash = clean_hex64(self._call_opt("getblockhash", [h_i]))
        if bhash:
            self._remember_bhash_height(bhash, h_i)
        return bhash

    def _get_or_parse_block_index(self, height, tip_height, nah_reader=None):
        h_i = int(height)
        bhash = self.get_block_hash(h_i, nah_reader=nah_reader)
        if not bhash:
            return None
        cached = _lru_get(self._blk_idx_lock, self._blk_idx_cache, bhash)
        if cached is not None:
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
        eff_tip = self._eff_tip(tip_height)
        if eff_tip < RUNE_BLOCK:
            return False
        lo_h = max(RUNE_BLOCK, eff_tip - max(1, int(min_blocks)) + 1)
        return all(
            self._get_or_parse_block_index(h, eff_tip, nah_reader=nah_reader) is not None
            for h in range(eff_tip, lo_h - 1, -1)
        )

    def get_fee_estimates(self, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB):
        mem_min = clamp_feerate(min_relay_feerate, default=MIN_RELAY_FEERATE_SAT_VB)
        mp = self._call_opt("getmempoolinfo")
        if isinstance(mp, dict):
            for mk in ("mempoolminfee", "minrelaytxfee"):
                r = _btc_kvb_to_sat_vb(mp.get(mk))
                if r is not None:
                    mem_min = max(mem_min, r)

        rates = {}
        for key, blocks in (("fastest", 1), ("half_hour", 3), ("hour", 6), ("economy", 12)):
            est = self._call_opt("estimatesmartfee", [blocks])
            if isinstance(est, dict):
                r = _btc_kvb_to_sat_vb(est.get("feerate"))
                if r is not None:
                    rates[key] = r

        if not rates:
            return None
        econ_cand = rates.get("economy") or rates.get("hour") or rates.get("half_hour") or rates.get("fastest")
        return normalize_fee_rates_dict(
            mem_min, econ_cand, rates.get("hour"), rates.get("half_hour"), rates.get("fastest")
        )

    def get_txout(self, txid, vout, include_mempool=True, tip_height=0):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return {"unspent": False}
        res = self.call("gettxout", [tx_l, vo_i, bool(include_mempool)])
        if not isinstance(res, dict):
            return {"unspent": False}

        sats = _btc_to_sats(res.get("value"))
        spk_obj = res.get("scriptPubKey") if isinstance(res.get("scriptPubKey"), dict) else {}
        spk_hex = str(spk_obj.get("hex") or "").strip().lower()
        confs = safe_nonneg_int(res.get("confirmations")) or 0
        if sats is None or not spk_hex:
            return {"unspent": False}

        bh = 0
        if confs > 0:
            eff_tip = self._resolve_block_height(res.get("bestblock")) or int(tip_height or 0)
            if eff_tip >= confs:
                bh = eff_tip - confs + 1
        return {
            "unspent": True,
            "sats_value": sats,
            "spk_hex": spk_hex,
            "address": normalize_nah_core_address(spk_obj.get("address") or ""),
            "confirmed": bool(confs > 0),
            "confirmations": int(confs),
            "block_height": int(bh),
        }

    def _find_tx_block_in_window(self, tx_low, tip_height, height_hint=0, nah_reader=None):
        tx_be = bytes.fromhex(tx_low)
        tip_i = int(tip_height)
        hint_h = _resolve_tx_height_hint(tx_low, height_hint, nah_reader)
        lo_h = max(RUNE_BLOCK, tip_i - RECENT_BLOCK_CACHE_MAX + 1)
        seen_h = set()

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
        tx_l = clean_hex64(txid)
        if not tx_l:
            return ""
        raw, hint_h = self._try_direct_or_hinted_raw_tx(tx_l, False, height_hint, nah_reader)
        if isinstance(raw, str):
            return raw.strip().lower()

        eff_tip = self._eff_tip(tip_height)
        if 0 < hint_h < (eff_tip - RECENT_BLOCK_CACHE_MAX + 1):
            return ""
        _, bhash = self._find_tx_block_in_window(
            tx_l, eff_tip, height_hint=hint_h, nah_reader=nah_reader
        )
        if not bhash:
            return ""
        raw = self._get_raw_tx_rpc(tx_l, False, bhash)
        return raw.strip().lower() if isinstance(raw, str) else ""

    def get_tx_status(self, txid, tip_height=0, height_hint=0, nah_reader=None):
        tx_l = clean_hex64(txid)
        if not tx_l:
            return tx_status_dict(block_hash="")

        eff_tip = self._eff_tip(tip_height)
        verbose, hint_h = self._try_direct_or_hinted_raw_tx(tx_l, True, height_hint, nah_reader)
        if isinstance(verbose, dict):
            confs = safe_nonneg_int(verbose.get("confirmations")) or 0
            bhash = clean_hex64(verbose.get("blockhash"))
            bh = self._resolve_block_height(bhash) if (confs > 0 and bhash) else 0
            if bh <= 0 and confs > 0 and eff_tip >= confs:
                bh = eff_tip - confs + 1
            return tx_status_dict(True, (confs > 0), bh, confs, block_hash=bhash)

        for probe_vo in range(10):
            utx = self.get_txout(tx_l, probe_vo, include_mempool=False, tip_height=eff_tip)
            if utx.get("unspent") and utx.get("confirmed"):
                bh = int(utx["block_height"])
                bhash = self.get_block_hash(bh, nah_reader=nah_reader) if bh > 0 else ""
                return tx_status_dict(True, True, bh, utx["confirmations"], block_hash=bhash)

        if nah_reader is not None and RUNE_BLOCK <= hint_h <= eff_tip:
            with contextlib.suppress(SyncBackendError):
                nah_bh = clean_hex64(nah_reader.get_block_hash(hint_h))
                if nah_bh and nah_bh == clean_hex64(self._call_opt("getblockhash", [hint_h])):
                    return tx_status_dict(
                        True, True, hint_h, confirmed_depth(hint_h, eff_tip), block_hash=nah_bh
                    )
                if hint_h <= (eff_tip - NAH_CORE_UNDO_WINDOW_BLOCKS):
                    tip_nbh = clean_hex64(nah_reader.get_block_hash(eff_tip))
                    if tip_nbh and tip_nbh == clean_hex64(self._call_opt("getblockhash", [eff_tip])):
                        bhash = clean_hex64(self._call_opt("getblockhash", [hint_h]))
                        if bhash:
                            return tx_status_dict(
                                True, True, hint_h, confirmed_depth(hint_h, eff_tip), block_hash=bhash
                            )

        if 0 < hint_h < (eff_tip - RECENT_BLOCK_CACHE_MAX + 1):
            return tx_status_dict(block_hash="")
        bh, bhash = self._find_tx_block_in_window(
            tx_l, eff_tip, height_hint=hint_h, nah_reader=nah_reader
        )
        if bh > 0 and bhash:
            return tx_status_dict(True, True, bh, confirmed_depth(bh, eff_tip), block_hash=bhash)
        return tx_status_dict(block_hash="")

    def _evict_mempool_tx_locked(self, tx_low):
        old_ops = self._mp_tx_ops.pop(tx_low, None)
        if old_ops:
            for op36 in old_ops:
                if self._mp_outspends.get(op36) == tx_low:
                    self._mp_outspends.pop(op36, None)

    def _index_mempool_raw_tx_locked(self, raw_hex):
        scanned = scan_raw_tx_outspends(raw_hex)
        if scanned is None:
            return
        tx_l, spent_ops = scanned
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

        mp_txids = self._call_opt("getrawmempool", [False])
        if not isinstance(mp_txids, list):
            with self._mp_lock:
                return dict(self._mp_outspends)

        live_set = {clean_hex64(t) for t in mp_txids if clean_hex64(t)}
        new_txs = [t for t in live_set if t not in known_txs]
        departed_txs = [t for t in known_txs if t not in live_set]

        fetched_raws = {}
        for off in range(0, len(new_txs), MEMPOOL_RPC_BATCH_SIZE):
            chunk = new_txs[off : off + MEMPOOL_RPC_BATCH_SIZE]
            fetched_raws.update(self.call_raw_tx_batch(chunk))

        with self._mp_lock:
            for d_tx in departed_txs:
                self._evict_mempool_tx_locked(d_tx)
            for n_tx in new_txs:
                raw_h = fetched_raws.get(n_tx)
                if raw_h:
                    self._index_mempool_raw_tx_locked(raw_h)
            self._mp_last_sync_mono = time.monotonic()
            return dict(self._mp_outspends)

    def _is_live_mempool_spender(self, cand_tx, op36, parent_conf_unspent):
        if parent_conf_unspent:
            raw_h = self._get_raw_tx_rpc(cand_tx, False)
            if isinstance(raw_h, str) and _tx_hex_spends_outpoint(raw_h, op36):
                return True
        else:
            verbose = self._get_raw_tx_rpc(cand_tx, True)
            if isinstance(verbose, dict) and (safe_nonneg_int(verbose.get("confirmations")) or 0) == 0:
                raw_h = verbose.get("hex")
                if isinstance(raw_h, str) and _tx_hex_spends_outpoint(raw_h, op36):
                    return True
        with self._mp_lock:
            self._evict_mempool_tx_locked(cand_tx)
        return False

    def _find_mempool_spender(self, tx_low, op36, *, parent_conf_unspent=False):
        ent = self._call_opt("getmempoolentry", [tx_low])
        if isinstance(ent, dict) and isinstance(ent.get("spentby"), list):
            for child_tx in ent["spentby"]:
                c_low = clean_hex64(child_tx)
                if c_low:
                    raw_c = self._get_raw_tx_rpc(c_low, False)
                    if isinstance(raw_c, str) and _tx_hex_spends_outpoint(raw_c, op36):
                        with self._mp_lock:
                            self._index_mempool_raw_tx_locked(raw_c)
                        return c_low

        with self._mp_lock:
            hit = self._mp_outspends.get(op36, "")
        if hit and self._is_live_mempool_spender(hit, op36, parent_conf_unspent):
            return hit

        hit = self._sync_mempool_outspends(force_refresh=False).get(op36, "")
        if hit and self._is_live_mempool_spender(hit, op36, parent_conf_unspent):
            return hit

        if parent_conf_unspent or isinstance(ent, dict):
            hit = self._sync_mempool_outspends(force_refresh=True).get(op36, "")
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
        if isinstance(direct_raw, str) and direct_raw.strip() and _is_unspendable_or_missing_vout(direct_raw, vo_i):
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
                    if RUNE_BLOCK <= sp_h <= eff_tip:
                        nh = clean_hex64(nah_reader.get_block_hash(sp_h))
                        if not nh or nh == self.get_block_hash(sp_h):
                            idx_ent = self._get_or_parse_block_index(sp_h, eff_tip, nah_reader=nah_reader)
                            sp_tx = (
                                idx_ent["outspends"][op_key].hex()
                                if (idx_ent is not None and op_key in idx_ent["outspends"]) else ""
                            )
                            return _outspend_res(True, True, sp_tx, True, sp_h)

        lo_h = max(RUNE_BLOCK, int(height_hint or 0), eff_tip - RECENT_BLOCK_CACHE_MAX + 1)
        contiguous_floor = eff_tip + 1
        for h in range(eff_tip, lo_h - 1, -1):
            idx_ent = self._get_or_parse_block_index(h, eff_tip, nah_reader=nah_reader)
            if idx_ent is None:
                break
            sp_be = idx_ent["outspends"].get(op_key)
            if sp_be is not None:
                return _outspend_res(True, True, sp_be.hex(), True, h)
            contiguous_floor = h

        parent_st = self.get_tx_status(tx_l, tip_height=eff_tip, height_hint=height_hint, nah_reader=nah_reader)
        if not parent_st.get("seen"):
            return _outspend_res(False, False)

        parent_bh = int(parent_st.get("block_height") or height_hint or 0)
        raw_p = (
            direct_raw.strip().lower()
            if (isinstance(direct_raw, str) and direct_raw.strip())
            else self.get_raw_tx_hex(tx_l, tip_height=eff_tip, height_hint=parent_bh, nah_reader=nah_reader)
        )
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
        clean_a = normalize_nah_core_address(address)
        if clean_a:
            with self._scan_cache_lock:
                self._pinned_scan_key = clean_a

    def list_confirmed_address_utxos(self, address, tip_height=0, *, wait_for_scan=True):
        """Scans confirmed chainstate once per (tip_height, tip_bhash), re-checking live gettxout on hits."""
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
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
                        res = self.call(
                            "scantxoutset", ["start", [f"addr({clean_a})"]],
                            timeout=RPC_SCANTXOUTSET_TIMEOUT_SEC,
                        )
                    except _RpcMethodError as exc:
                        raise SyncBackendError(f"Bitcoin RPC scantxoutset busy/failed: {sanitize_log_str(exc, 80)}") from exc
                    if not isinstance(res, dict) or not res.get("success", False):
                        raise SyncBackendError("Bitcoin RPC scantxoutset did not complete")
                    raw_items = list(res.get("unspents") or ())
                    rec_bhash = clean_hex64(res.get("bestblock")) or tip_bhash
                    rec_tip = self._resolve_block_height(rec_bhash) or eff_tip
                    self._write_scan_cache(clean_a, rec_tip, rec_bhash, raw_items)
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
                bh = safe_nonneg_int(it.get("height")) or 0
                out.append(outpoint_dict(
                    tx_l, vo_i,
                    sats_value=int(live["sats_value"]),
                    spk_hex=live["spk_hex"],
                    confirmed=True,
                    block_height=int(bh or live["block_height"]),
                ))
        return out

    def broadcast_tx(self, raw_tx_hex, txid=""):
        clean_h, tx_l = str(raw_tx_hex or "").strip().lower(), clean_hex64(txid)
        if not tx_l:
            clean_h, tx_l = _clean_valid_raw_tx(clean_h)
        try:
            ret_tx = clean_hex64(self.call("sendrawtransaction", [clean_h])) or tx_l
            return make_broadcast_result(ret_tx, accepted=True)
        except _RpcMethodError as exc:
            return _broadcast_result_from_error(tx_l, exc.rpc_message)

    def broadcast_package(self, tx_hex_list):
        txs = [str(h or "").strip().lower() for h in (tx_hex_list or ()) if str(h or "").strip()]
        if len(txs) < 2:
            raise ValueError("Package broadcast requires at least 2 transactions")
        if self._submitpackage_supported:
            try:
                res = self.call("submitpackage", [txs])
                ok_pkg, st, err_s = _package_accepted_or_status(
                    compact_json(res or {}), expected_tx_count=len(txs)
                )
                return ok_pkg if ok_pkg is not None else make_package_result(False, status=st, error=err_s)
            except _RpcMethodError as exc:
                if exc.code == -32601:
                    self._submitpackage_supported = False
                elif _classify_broadcast_error(exc.rpc_message)[0]:
                    return make_package_result(True)
                else:
                    return make_package_result(False, error=sanitize_log_str(exc.rpc_message, 140))
        return None


# === 5. VAULT L1 STATE SCANNER & 4-HOP PEER VAULT BOND AUDITOR ===
def _extract_beacon_tx_spks(item):
    if isinstance(item.get("raw_hex"), str) and item["raw_hex"]:
        parsed = parse_tx_hex_or_none(item["raw_hex"])
        return [bytes(spk) for _, spk in parsed["outputs"]] if parsed is not None else ()
    vouts = extract_tx_vout_list(item)
    if not vouts:
        return ()
    return [
        bytes.fromhex(sh)
        for vo in vouts
        if (sh := extract_vout_spk_hex(vo)) and len(sh) <= 200 and (len(sh) % 2) == 0 and is_hex_str(sh)
    ]


def _scan_vault_l1_state_impl(
    node, vault_address, known_vault_rows=(), known_sat_rows=(),
    blacklist_rows=(), inflight_spent_ops=(), now_ts=0,
):
    clean_v = normalize_p2tr_address(vault_address, "Vault address")
    node.pin_scan_cache_address(clean_v)
    eff_tip = node.get_consensus_tip()
    if eff_tip < RUNE_BLOCK:
        return None
    sat_hints = [str(r["outpoint"]).lower() for r in (known_sat_rows or ()) if r.get("outpoint")]
    scanned = node._scan_address_utxos_classified(
        clean_v, eff_tip, sat_hints=sat_hints, allow_chainstate_scan=True
    )
    if scanned is None:
        return None

    ts = unix_ts(now_ts if now_ts else None)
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
        spent_ops = []
        for r in (rows or ()):
            op = str(r["outpoint"]).lower()
            if op in live_by_op or op in inflight_set:
                continue
            st_op, _ = node._probe_outpoint_l1_state(
                str(r["txid"]).lower(), int(r["vout"]), eff_tip,
                known_confirmed=(int(r.get("confirmed_l1", 0)) == 1),
            )
            if st_op == "SPENT_3CONF":
                spent_ops.append(op)
        return spent_ops

    def _can_prune_abandoned_blacklist(raw_reason, funding_txid):
        is_inv, v_ops = unpack_invalid_funding_blacklist_reason(raw_reason)
        if not is_inv:
            return True, False
        if not v_ops:
            return False, True
        saw_unavail = False
        for v_op in v_ops:
            if v_op in live_by_op:
                continue
            v_tx, v_vo = extract_utxo_txid_vout(v_op)
            if not v_tx or v_vo < 0:
                continue
            st_v, sp_v = node._probe_outpoint_l1_state(
                v_tx, v_vo, eff_tip, known_confirmed=True
            )
            if st_v == "UNAVAILABLE":
                saw_unavail = True
            elif st_v == "SPENT_3CONF":
                sp_v_tx = str((sp_v or {}).get("spending_txid") or "").lower()
                if sp_v_tx != funding_txid:
                    return True, False
        return False, (not saw_unavail)

    spent_nah_ops = _check_known_spent(known_vault_rows)
    spent_sat_ops = _check_known_spent(known_sat_rows)

    confirmed_spent_bl, checked_unspent_bl, missing_abandoned_bl = [], [], []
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
        st_op, sp = node._probe_outpoint_l1_state(tx_l, vo_i, eff_tip)
        if st_op == "UNSPENT":
            checked_unspent_bl.append(op)
        elif st_op == "SPENT_3CONF":
            confirmed_spent_bl.append(op)
        elif (
            st_op == "SPENT_RECENT"
            and isinstance(sp, dict)
            and not sp.get("parent_seen")
            and (ts - int(bl["created_at"] or 0)) >= ABANDONED_BLACKLIST_PRUNE_SECONDS
        ):
            raw_reason = bl["reason"] if "reason" in bl.keys() else ""
            can_prune, mark_checked = _can_prune_abandoned_blacklist(raw_reason, tx_l)
            if can_prune:
                missing_abandoned_bl.append(op)
            elif mark_checked:
                checked_unspent_bl.append(op)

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


def _audit_peer_vault_bond(node, vault_address, bond_utxo_hints=()):
    """Audits a peer Station's 3-conf Vault bond across <=4 Vault-owned internal mempool/1-2 conf hops."""
    clean_v = normalize_p2tr_address(vault_address, "Peer Vault address")
    eff_tip = node.get_consensus_tip()
    if eff_tip < RUNE_BLOCK:
        raise SyncBackendError("Station is catching up with Bitcoin — cannot verify peer bond yet")
    v_spk_bytes = p2tr_spk(decode_p2tr_address(clean_v))
    v_spk_hex = v_spk_bytes.hex()

    hints = normalize_bond_utxo_hints(bond_utxo_hints, max_hints=MAX_BOND_UTXO_HINTS)
    raw_utxos = node.list_address_utxos_raw(clean_v, sat_hints=hints, allow_chainstate_scan=False)
    if raw_utxos is None:
        raise SyncBackendError(_UNREACHABLE_NODE_ERR)

    candidates = {f"{str(u['txid']).lower()}:{int(u['vout'])}": dict(u) for u in raw_utxos}
    for op in hints:
        if op not in candidates:
            tl, vi = extract_utxo_txid_vout(op)
            if tl and vi >= 0:
                candidates[op] = {"txid": tl, "vout": vi, "block_height": 0}

    tx_memo, parsed_tx_cache = {}, {}
    fetch_budget = [MAX_PEER_BOND_TX_FETCHES]
    has_local_nah = (getattr(node, "_local_nah", None) is not None)

    def _get_parsed_tx(tx_low, bh_hint=0):
        if tx_low in parsed_tx_cache:
            return parsed_tx_cache[tx_low]
        if fetch_budget[0] <= 0:
            parsed_tx_cache[tx_low] = None
            return None
        fetch_budget[0] -= 1
        parsed_tx_cache[tx_low] = parse_tx_hex_or_none(node.get_raw_tx_hex(tx_low, height_hint=bh_hint))
        return parsed_tx_cache[tx_low]

    def _trace_tx_3conf_backing(tx_low, depth_left):
        if tx_low in tx_memo:
            return tx_memo[tx_low]
        empty = {
            "total_alloc": {}, "vault_alloc": {}, "exact": False,
            "vault_sat_roots": {}, "vault_nah_roots": {},
        }
        if depth_left <= 0:
            return empty

        parsed = _get_parsed_tx(tx_low)
        if parsed is None:
            tx_memo[tx_low] = empty
            return empty

        total_in_nah = vault_in_nah = 0
        exact_inputs = True
        vault_sat_roots, vault_nah_roots = {}, {}

        for in_tx, in_vo, _ in parsed["inputs"]:
            p_tx, p_vo = str(in_tx).lower(), int(in_vo)
            p_op = f"{p_tx}:{p_vo}"
            p_bh, nrec = node._lookup_input_height_and_nah_rec(p_tx, p_vo, strict_backend=True)

            if confirmed_depth(p_bh, eff_tip) >= MIN_L1_CONFIRMATIONS:
                in_nah = int(nrec["nah_amount"]) if nrec is not None else 0
                if nrec is not None:
                    total_in_nah += in_nah
                elif p_bh >= RUNE_BLOCK:
                    exact_inputs = False

                p_out = node.resolve_parent_output_sats_and_spk(
                    p_tx, p_vo, height_hint=p_bh, parsed_tx_loader=_get_parsed_tx
                )
                is_vault_parent = (
                    (p_out is not None and p_out[1] == v_spk_bytes)
                    or (
                        p_out is None and has_local_nah and nrec is not None
                        and in_nah > 0 and nrec.get("address") == clean_v
                    )
                )
                if is_vault_parent:
                    vault_sat_roots[p_op] = int(p_out[0]) if p_out is not None else INTERNAL_CARRIER_SATS
                    if in_nah > 0:
                        vault_in_nah += in_nah
                        vault_nah_roots[p_op] = in_nah
            elif depth_left > 1:
                anc = _trace_tx_3conf_backing(p_tx, depth_left - 1)
                total_in_nah += int(anc["total_alloc"].get(p_vo, 0))
                if not anc["exact"] and nrec is None:
                    exact_inputs = False
                p_parsed = parsed_tx_cache.get(p_tx)
                if (
                    p_parsed is not None
                    and 0 <= p_vo < len(p_parsed["outputs"])
                    and bytes(p_parsed["outputs"][p_vo][1]) == v_spk_bytes
                ):
                    v_hop_nah = int(anc["vault_alloc"].get(p_vo, 0))
                    vault_in_nah += v_hop_nah
                    vault_sat_roots.update(anc["vault_sat_roots"])
                    if v_hop_nah > 0:
                        vault_nah_roots.update(anc["vault_nah_roots"])
            else:
                exact_inputs = False

        rs = allocate_capped_runestone_outputs(
            parsed["outputs"], total_in_nah,
            exact_input_nah=exact_inputs, taint_open_when_zero=False,
        )
        vault_alloc, rem_v_nah = {}, vault_in_nah
        for vo_idx, amt in sorted(rs["alloc"].items()):
            if rem_v_nah <= 0:
                break
            if 0 <= vo_idx < len(parsed["outputs"]) and bytes(parsed["outputs"][vo_idx][1]) == v_spk_bytes:
                credit = min(int(amt), rem_v_nah)
                if credit > 0:
                    vault_alloc[vo_idx] = credit
                    rem_v_nah -= credit

        res = {
            "total_alloc": rs["alloc"],
            "vault_alloc": vault_alloc,
            "exact": bool(exact_inputs and rs["status"] != "CENOTAPH"),
            "vault_sat_roots": vault_sat_roots,
            "vault_nah_roots": vault_nah_roots,
        }
        tx_memo[tx_low] = res
        return res

    direct_3conf_nahs = direct_3conf_sats = 0
    unconf_leaf_nahs = unconf_leaf_sats = verified_cnt = 0
    distinct_spent_root_nahs, distinct_spent_root_sats = {}, {}

    for u in candidates.values():
        tx_l, vo_i = str(u["txid"]).lower(), int(u["vout"])
        live = node.get_live_outpoint(tx_l, vo_i, include_mempool=True)
        if live is None:
            raise SyncBackendError(_UNREACHABLE_NODE_ERR)
        if not isinstance(live, dict) or not live.get("unspent"):
            continue
        if str(live.get("spk_hex") or "").lower() != v_spk_hex:
            continue
        sats = int(live["sats_value"])
        if sats < INTERNAL_CARRIER_SATS:
            continue

        bh, confs = resolve_utxo_confs(live, eff_tip, fallback_bh=u.get("block_height"))
        if confs >= MIN_L1_CONFIRMATIONS:
            if u.get("nah_known"):
                n_amt, n_known = int(u.get("nah_amount") or 0), True
            else:
                n_amt, n_known = node.resolve_confirmed_outpoint_nah(
                    tx_l, vo_i, block_height=bh, parsed_tx=parsed_tx_cache.get(tx_l)
                )
            direct_3conf_sats += sats
            if n_known and n_amt > 0:
                direct_3conf_nahs += int(n_amt)
            verified_cnt += 1
        else:
            traced = _trace_tx_3conf_backing(tx_l, MAX_VAULT_MEMPOOL_DEPTH)
            traced_nah = int(traced["vault_alloc"].get(vo_i, 0))
            has_vault_sat_root = bool(traced["vault_sat_roots"])
            if traced_nah > 0 or has_vault_sat_root:
                if traced_nah > 0:
                    unconf_leaf_nahs += traced_nah
                    distinct_spent_root_nahs.update(traced["vault_nah_roots"])
                if has_vault_sat_root:
                    unconf_leaf_sats += sats
                    distinct_spent_root_sats.update(traced["vault_sat_roots"])
                verified_cnt += 1

    capped_unconf_nahs = min(unconf_leaf_nahs, sum(distinct_spent_root_nahs.values()))
    capped_unconf_sats = min(unconf_leaf_sats, sum(distinct_spent_root_sats.values()))
    return {
        "vault_address": clean_v,
        "confirmed_bond_nahs": min(MAX_CIRCULATING_NAHS, direct_3conf_nahs + capped_unconf_nahs),
        "confirmed_bond_sats": direct_3conf_sats + capped_unconf_sats,
        "verified_utxo_count": verified_cnt,
    }


# === 6. UNIFIED STATION NODE CLIENT (TIMECHAIN, L1 VERIFIERS, BONDS & PEER HTTP) ===
class StationNodeClient(ConfigHolderMixin):
    """Unified Sovereign local-node + Explorer failover client, L1 verifier & 4-hop bond auditor."""

    def __init__(self, cfg=None):
        self._init_config_holder(cfg)

        c = cfg_or_default(cfg)
        nah_db = clean_endpoint(c.nah_core_db)
        rpc_url = clean_endpoint(c.btc_rpc_url)
        exp_url = clean_endpoint(c.explorer_api) if cfg is not None else ""
        mem_url = clean_endpoint(c.fallback_mempool_api) if cfg is not None else ""

        self._local_nah = _LocalNahSqliteReader(nah_db) if nah_db else None
        self._local_rpc = (
            _LocalBitcoinRpcClient(
                rpc_url,
                rpc_cookie=c.btc_rpc_cookie,
                rpc_user=c.btc_rpc_user,
                rpc_pass=c.btc_rpc_pass,
            )
            if rpc_url else None
        )
        self._explorer = _ExplorerHttpClient(exp_url) if exp_url else None
        self._mempool = _ExplorerHttpClient(mem_url) if (mem_url and mem_url != exp_url) else None

        self._tip_lock = threading.Lock()
        self._tip_cache = {"mono": 0.0, "state": None}
        self._fee_lock = threading.Lock()
        self._fee_cache = {"mono": 0.0, "rates": None}
        self._beacon_lock = threading.Lock()
        self._beacon_cache = {"mono": 0.0, "tip": 0, "max_txs": 0, "res": None}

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
            cache["mono"] = time.monotonic()
            cache[key] = val
        return dict(val)

    def _allow_loopback_peers(self):
        return bool(self._get_cfg().allow_loopback_peers)

    def _min_relay_floor(self):
        return clamp_feerate(self._get_cfg().min_relay_feerate)

    def _call_rpc(self, fn):
        if self._local_rpc is not None:
            with contextlib.suppress(SyncBackendError):
                return True, fn(self._local_rpc)
        return False, None

    def _call_nah(self, fn, default=None):
        if self._local_nah is not None:
            with contextlib.suppress(SyncBackendError):
                return fn(self._local_nah)
        return default

    @property
    def sync_mode(self):
        has_local = bool(self._local_nah is not None and self._local_rpc is not None)
        has_exp = bool(self._explorer is not None)
        if has_local and not has_exp:
            return "SOVEREIGN_NODE"
        return "HYBRID_NODE" if (has_local and has_exp) else "CLOUD_EXPLORER"

    def close(self):
        close_quietly(self._local_nah, self._local_rpc)

    def _tips(self):
        st = self.get_sync_state()
        btc_tip = int(st["btc_tip"])
        return btc_tip, int(st["effective_tip"] or btc_tip)

    def _btc_http_clients(self):
        return [hc for hc in (self._explorer, self._mempool) if hc is not None]

    def _fee_http_clients(self):
        return [hc for hc in (self._mempool, self._explorer) if hc is not None]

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
        if (http_ok or local_ok) and not http_err:
            return healthy_default
        return None

    def get_sync_state(self, force_refresh=False):
        now_m = time.monotonic()
        if not force_refresh:
            hit = self._get_cached_dict(self._tip_lock, self._tip_cache, "state", now_m, TIP_CACHE_TTL_SEC)
            if hit is not None:
                return hit

        ok_rpc, ci = self._call_rpc(lambda r: r.get_chain_info())
        btc_tip, ibd = (int(ci["btc_tip"]), bool(ci["ibd"])) if ok_rpc else (0, False)
        rpc_has_tip = bool(ok_rpc and btc_tip > 0 and not ibd)

        if not rpc_has_tip:
            t_http = self._query_btc_http(lambda hc: (t if (t := hc.fetch_btc_tip()) > 0 else None))
            if t_http is not None:
                btc_tip, ibd = int(t_http), False

        local_nah_tip = self._call_nah(lambda n: int(n.get_synced_tip()), default=0)
        nah_tip = local_nah_tip
        if nah_tip <= 0 and self._explorer is not None:
            with contextlib.suppress(SyncBackendError):
                nah_tip = int(self._explorer.fetch_nah_tip())

        eff_tip = min(btc_tip, nah_tip) if (btc_tip > 0 and nah_tip > 0) else 0
        fork_locked = True
        if rpc_has_tip and local_nah_tip >= RUNE_BLOCK and eff_tip >= RUNE_BLOCK:
            nah_bh = self._call_nah(lambda n: clean_hex64(n.get_block_hash(eff_tip)), default="")
            ok_bh, rpc_bh = self._call_rpc(lambda r: r.get_block_hash(eff_tip, nah_reader=None))
            fork_locked = bool(ok_bh and nah_bh and rpc_bh == nah_bh)

        synced = bool(
            not ibd
            and fork_locked
            and btc_tip >= RUNE_BLOCK
            and nah_tip >= RUNE_BLOCK
            and abs(btc_tip - nah_tip) <= QUORUM_MAX_TIP_DELTA_BLOCKS
        )
        state = {
            "synced": synced,
            "btc_tip": btc_tip,
            "nah_tip": nah_tip,
            "effective_tip": eff_tip,
            "sync_mode": self.sync_mode,
        }
        return self._set_cached_dict(self._tip_lock, self._tip_cache, "state", state)

    def is_indexer_synced(self):
        return bool(self.get_sync_state()["synced"])

    def get_consensus_tip(self):
        st = self.get_sync_state()
        return int(st["effective_tip"]) if st["synced"] else 0

    def require_synced_tip(self):
        eff_tip = self.get_consensus_tip()
        if eff_tip < RUNE_BLOCK:
            raise ValueError("Station is catching up with the latest Bitcoin block — try again in a few seconds")
        return eff_tip

    def get_fee_estimates(self, force_refresh=False):
        now_m = time.monotonic()
        floor_r = self._min_relay_floor()
        if not force_refresh:
            hit = self._get_cached_dict(self._fee_lock, self._fee_cache, "rates", now_m, FEE_CACHE_TTL_SEC)
            if hit is not None:
                return hit

        _, parsed = self._call_rpc(lambda r: r.get_fee_estimates(min_relay_feerate=floor_r))
        if parsed is None:
            for hc in self._fee_http_clients():
                parsed = self._fetch_http_fees(hc, floor_r)
                if parsed is not None:
                    break

        if parsed is None:
            stale = self._get_cached_dict(self._fee_lock, self._fee_cache, "rates", now_m, FEE_STALE_MAX_SEC)
            if stale is not None:
                return stale
            def_base = max(floor_r, 1.5)
            parsed = normalize_fee_rates_dict(
                floor_r, max(floor_r, 1.0), def_base, def_base, max(def_base, 2.0)
            )

        return self._set_cached_dict(
            self._fee_lock, self._fee_cache, "rates", {**parsed, "updated_at": unix_ts()}
        )

    @staticmethod
    def _fetch_http_fees(hc, floor_r):
        def _opt_json(path):
            with contextlib.suppress(SyncBackendError):
                obj = hc.get_json(path)
                return obj if isinstance(obj, dict) else None
            return None

        rec = _opt_json("/v1/fees/recommended")
        if rec is not None and rec.get("halfHourFee") is not None:
            return normalize_fee_rates_dict(
                max(floor_r, safe_pos_float(rec.get("minimumFee"), floor_r)),
                rec.get("economyFee"), rec.get("hourFee"),
                rec.get("halfHourFee"), rec.get("fastestFee"),
            )
        est = _opt_json("/fee-estimates")
        if est:
            return normalize_fee_rates_dict(
                max(floor_r, safe_pos_float(est.get("144") or est.get("504"), floor_r)),
                est.get("12") or est.get("25"), est.get("6"),
                est.get("3") or est.get("2"), est.get("1"),
            )
        return None

    def get_raw_tx_hex(self, txid, height_hint=0):
        tx_l = clean_hex64(txid)
        if not tx_l:
            return ""
        tip, _ = self._tips()
        any_healthy, raw_h = self._call_rpc(
            lambda r: r.get_raw_tx_hex(tx_l, tip_height=tip, height_hint=height_hint, nah_reader=self._local_nah)
        )
        if raw_h:
            return raw_h

        def _from_http(hc):
            txt = hc.get_text(f"/tx/{tx_l}/hex", max_bytes=MAX_HTTP_HEX_BYTES)
            return txt.lower() if (txt and len(txt) >= 20 and (len(txt) % 2) == 0 and is_hex_str(txt)) else None

        return self._query_btc_http(_from_http, local_ok=any_healthy, healthy_default="") or ""

    def get_tx_status(self, txid, height_hint=0):
        tx_l = clean_hex64(txid)
        if not tx_l:
            return tx_status_dict()
        btc_tip, eff_tip = self._tips()
        any_healthy, res = self._call_rpc(
            lambda r: r.get_tx_status(tx_l, tip_height=btc_tip, height_hint=height_hint, nah_reader=self._local_nah)
        )
        if any_healthy and res["seen"]:
            bh, confs = resolve_utxo_confs(res, eff_tip)
            return tx_status_dict(True, res["confirmed"], bh, confs)

        def _from_http(hc):
            obj = hc.get_json(f"/tx/{tx_l}")
            if not isinstance(obj, dict):
                return None
            cf = _conf_fields(extract_json_block_height(obj, btc_tip=btc_tip), eff_tip)
            return tx_status_dict(True, cf["confirmed"], cf["block_height"], cf["confirmations"])

        return self._query_btc_http(_from_http, local_ok=any_healthy, healthy_default=tx_status_dict())

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return {"unspent": False}
        btc_tip, eff_tip = self._tips()

        ok_rpc, utx = self._call_rpc(
            lambda r: r.get_txout(tx_l, vo_i, include_mempool=include_mempool, tip_height=btc_tip)
        )
        if ok_rpc:
            if utx.get("unspent"):
                utx.update(_conf_fields(utx["block_height"], eff_tip, utx["confirmed"]))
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
            cf = _conf_fields(extract_json_block_height(tx_obj, btc_tip=btc_tip), eff_tip)
            if not include_mempool and not cf["confirmed"]:
                return {"unspent": False}
            sp = _fetch_http_outspend(hc, tx_l, vo_i, btc_tip=btc_tip)
            if sp is None:
                raise SyncBackendError("Explorer /outspend endpoint unavailable")
            if sp["spent"] and (include_mempool or sp["confirmed"]):
                return {"unspent": False}
            return {
                "unspent": True,
                "sats_value": int(sats),
                "spk_hex": spk_hex,
                "address": _extract_vout_address(vo_obj),
                **cf,
            }

        return self._query_btc_http(_from_http, healthy_default={"unspent": False})

    def get_outpoint_spend(self, txid, vout, height_hint=0):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return _outspend_res(False, False)
        btc_tip, _ = self._tips()

        ok_rpc, res = self._call_rpc(
            lambda r: r.get_outpoint_spend(
                tx_l, vo_i, tip_height=btc_tip, height_hint=height_hint, nah_reader=self._local_nah
            )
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
            _from_http,
            local_ok=ok_rpc,
            healthy_default=(res if ok_rpc else _outspend_res(False, False)),
        )
        return http_res if http_res is not None else (res if ok_rpc else None)

    def _is_within_local_nah_undo_window(self, bh, nah_tip):
        """Checks whether absence from nah_utxos proves 0 nah for a spent tx inside the 144-block undo window."""
        return (
            self.is_indexer_synced()
            and max(RUNE_BLOCK, int(nah_tip or 0) - NAH_CORE_UNDO_WINDOW_BLOCKS + 1) <= int(bh or 0) <= int(nah_tip or 0)
        )

    def _fetch_explorer_nah_outpoint(self, tx_l, vo_i):
        if self._explorer is not None:
            with contextlib.suppress(SyncBackendError):
                btc_tip, _ = self._tips()
                return self._explorer.fetch_nah_outpoint(tx_l, vo_i, btc_tip=btc_tip)
        return None

    def _resolve_nah_for_outpoint(
        self, tl, vi, is_conf, bh, *, local_fork_synced=False, local_nah_tip=0, allow_exp_fallback=True
    ):
        if is_conf and 0 < int(bh or 0) < RUNE_BLOCK:
            return 0, True
        nrec = self._call_nah(lambda n: n.get_outpoint_nah_record(tl, vi))
        if nrec is not None:
            return int(nrec["nah_amount"]), True
        if is_conf and local_fork_synced and RUNE_BLOCK <= int(bh or 0) <= int(local_nah_tip or 0):
            return 0, True
        if allow_exp_fallback and self._explorer is not None:
            erec = self._fetch_explorer_nah_outpoint(tl, vi)
            if erec is not None:
                return int(erec["nah_amount"]), True
        return 0, False

    def lookup_nah_outpoint_raw(self, txid, vout):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return None

        def _from_local_nah(nah):
            rec = nah.get_outpoint_nah_record(tx_l, vo_i)
            if rec is not None:
                return rec
            if not self.is_indexer_synced():
                return None
            nah_tip = int(nah.get_synced_tip())
            utx = self.get_live_outpoint(tx_l, vo_i, include_mempool=False)
            if (
                isinstance(utx, dict) and utx.get("unspent") and utx.get("confirmed")
                and RUNE_BLOCK <= int(utx["block_height"]) <= nah_tip
            ):
                return {
                    "outpoint": f"{tx_l}:{vo_i}",
                    "address": normalize_nah_core_address(utx.get("address") or ""),
                    "nah_amount": 0,
                    "block_height": int(utx["block_height"]),
                    "spent_height": None,
                }
            return None

        hit = self._call_nah(_from_local_nah)
        return hit if hit is not None else self._fetch_explorer_nah_outpoint(tx_l, vo_i)

    def _lookup_input_height_and_nah_rec(self, tx_low, vo_i, *, strict_backend=False):
        st = self.get_tx_status(tx_low)
        if st is None and strict_backend:
            raise SyncBackendError(_UNREACHABLE_NODE_ERR)
        nrec = self.lookup_nah_outpoint_raw(tx_low, vo_i)
        bh = int(st["block_height"]) if (isinstance(st, dict) and st.get("confirmed")) else 0
        if bh <= 0 and nrec is not None and int(nrec.get("block_height") or 0) >= RUNE_BLOCK:
            bh = int(nrec["block_height"])
        return bh, nrec

    def pin_scan_cache_address(self, address):
        if self._local_rpc is not None:
            self._local_rpc.pin_scan_cache_address(address)

    def list_address_utxos_raw(self, address, sat_hints=(), allow_chainstate_scan=True):
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
            return None
        st_sync = self.get_sync_state()
        btc_tip = int(st_sync["btc_tip"])
        eff_tip = int(st_sync["effective_tip"] or btc_tip)
        merged, any_source_ok = {}, False
        local_fork_synced = bool(st_sync["synced"] and self._local_nah is not None and self._local_rpc is not None)
        local_nah_tip = int(st_sync["nah_tip"]) if local_fork_synced else 0

        def _record_rpc_utxo(tl, vi, sats_val, spk_h, is_conf, bh, known_nah=None):
            if known_nah is not None:
                n_amt, n_known = int(known_nah), True
            else:
                n_amt, n_known = self._resolve_nah_for_outpoint(
                    tl, vi, is_conf, bh,
                    local_fork_synced=local_fork_synced,
                    local_nah_tip=local_nah_tip,
                    allow_exp_fallback=(self._explorer is not None),
                )
                if not is_conf:
                    n_known = False
            merged[f"{tl}:{vi}"] = _make_raw_utxo_entry(
                tl, vi, sats_val, spk_h, n_amt, n_known, is_conf, bh, eff_tip
            )

        if self._local_nah is not None and self._local_rpc is not None:
            try:
                nah_rows = self._local_nah.get_unspent_address_nah(clean_a)
                rpc_probed = False
                for nr in nah_rows:
                    rpc_probed = True
                    live = self._local_rpc.get_txout(
                        nr["txid"], nr["vout"], include_mempool=True, tip_height=btc_tip
                    )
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
                    live = self._local_rpc.get_txout(
                        tl, vi, include_mempool=True, tip_height=btc_tip
                    )
                    if live.get("unspent") and (not live["address"] or live["address"] == clean_a):
                        _record_rpc_utxo(
                            tl, vi, live["sats_value"], live["spk_hex"],
                            live["confirmed"], live["block_height"],
                        )

                if allow_chainstate_scan and self._explorer is None:
                    wait_scan = (allow_chainstate_scan != "NONBLOCKING")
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
                    rpc_probed = True
                    for sc in scanned:
                        if sc["outpoint"] not in merged:
                            _record_rpc_utxo(
                                sc["txid"], sc["vout"], sc["sats_value"],
                                sc["spk_hex"], True, sc["block_height"],
                            )
                elif not rpc_probed:
                    ci = self._local_rpc.get_chain_info()
                    if ci.get("ibd") or int(ci.get("btc_tip", 0)) < RUNE_BLOCK:
                        raise SyncBackendError("Bitcoin Core RPC is not synced")

                any_source_ok = True
            except SyncBackendError:
                merged.clear()

        if self._explorer is not None:
            with contextlib.suppress(SyncBackendError):
                exp_utxos = self._explorer.get_json(f"/address/{clean_a}/utxo")
                nah_state = self._explorer.fetch_nah_address_state(clean_a, btc_tip=btc_tip)
                nah_map = nah_state["map"]
                exp_nah_tip = int(st_sync["nah_tip"])
                if int(nah_state["synced_height"]) > 0:
                    exp_nah_tip = min(exp_nah_tip, int(nah_state["synced_height"])) if exp_nah_tip > 0 else int(nah_state["synced_height"])

                if isinstance(exp_utxos, list):
                    any_source_ok = True
                    for it in exp_utxos:
                        tl, vi = extract_utxo_txid_vout(it)
                        op = f"{tl}:{vi}" if (tl and vi >= 0) else ""
                        if not op or op in merged:
                            continue
                        sats = safe_nonneg_int(
                            it.get("value") if it.get("value") is not None else it.get("sats_value")
                        )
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
                        elif self._local_nah is not None and bh >= RUNE_BLOCK:
                            nrec = self.lookup_nah_outpoint_raw(tl, vi)
                            n_amt, n_known = (int(nrec["nah_amount"]), True) if nrec is not None else (0, False)
                        else:
                            n_amt = 0
                            n_known = bool(
                                nah_state["authoritative"]
                                and st_sync["synced"]
                                and exp_nah_tip >= RUNE_BLOCK
                                and RUNE_BLOCK <= bh <= (exp_nah_tip - MIN_L1_CONFIRMATIONS + 1)
                            )

                        merged[op] = _make_raw_utxo_entry(
                            tl, vi, sats, str(it.get("scriptpubkey") or "").strip().lower(),
                            n_amt, n_known, (bh > 0), bh, eff_tip,
                        )

        return list(merged.values()) if any_source_ok else None

    def fetch_address_txs_raw(self, address):
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
            return []
        arr = self._query_btc_http(
            lambda hc: (a if isinstance(a := hc.get_json(f"/address/{clean_a}/txs"), list) else None)
        )
        if arr is not None:
            return arr

        def _from_rpc(rpc):
            btc_tip, _ = self._tips()
            txs, seen = [], set()
            for u in rpc.list_confirmed_address_utxos(clean_a, tip_height=btc_tip)[:64]:
                tl = u["txid"]
                if tl not in seen:
                    seen.add(tl)
                    raw_h = rpc.get_raw_tx_hex(
                        tl, tip_height=btc_tip, height_hint=u["block_height"], nah_reader=self._local_nah
                    )
                    if raw_h:
                        txs.append({"txid": tl, "raw_hex": raw_h, "block_height": int(u["block_height"])})
            return txs

        ok, txs = self._call_rpc(_from_rpc)
        return txs if ok else []

    def broadcast_raw_tx(self, raw_tx_hex):
        clean_h, tx_l = _clean_valid_raw_tx(raw_tx_hex)
        last_err = "No Bitcoin broadcast backend is reachable"
        any_responded = False

        if self._local_rpc is not None:
            try:
                res = self._local_rpc.broadcast_tx(clean_h, txid=tx_l)
                any_responded = True
                if res["accepted"] or res["conflict"] or res["fee_too_low"]:
                    return res
                last_err = res["error"] or last_err
            except SyncBackendError as exc:
                last_err = sanitize_log_str(exc, 140)

        for hc in self._btc_http_clients():
            try:
                code, body = hc.post_raw("/tx", clean_h.encode("ascii"), content_type="text/plain")
                any_responded = True
                clean_b = body.strip().strip('"').lower()
                if 200 <= code < 300 and (not clean_b or is_hex64(clean_b)):
                    return make_broadcast_result((clean_b if is_hex64(clean_b) else tx_l), accepted=True)
                return _broadcast_result_from_error(tx_l, body)
            except SyncBackendError as exc:
                last_err = sanitize_log_str(exc, 140)

        return make_broadcast_result(tx_l, transient=(not any_responded), error=last_err)

    def broadcast_1p1c_package(self, parent_hex, child_hex):
        p_hex, _ = _clean_valid_raw_tx(parent_hex)
        c_hex, _ = _clean_valid_raw_tx(child_hex)

        _, pkg_res = self._call_rpc(lambda r: r.broadcast_package([p_hex, c_hex]))
        if pkg_res is not None:
            return pkg_res

        payload = compact_json([p_hex, c_hex]).encode("ascii")
        for hc in self._fee_http_clients():
            for path in ("/txs/package", "/v1/txs/package"):
                with contextlib.suppress(SyncBackendError):
                    code, body = hc.post_raw(path, payload, content_type="application/json")
                    if code in (404, 405):
                        continue
                    ok_pkg, _, err_s = _package_accepted_or_status(body, expected_tx_count=2)
                    if ok_pkg is not None:
                        return ok_pkg
                    if code >= 400:
                        return make_package_result(False, error=sanitize_log_str(err_s or body, 140))

        r_parent = self.broadcast_raw_tx(p_hex)
        if not r_parent["accepted"]:
            return make_package_result(False, error=r_parent["error"])
        r_child = self.broadcast_raw_tx(c_hex)
        return make_package_result(r_child["accepted"], error=r_child["error"])

    # --- A. Burn-Guarded Coin Verifiers, Deposit/Eviction Inspectors & Vault L1 Scanner ---
    def resolve_confirmed_outpoint_nah(self, txid, vout, block_height=0, parsed_tx=None):
        tx_l, vo_i, bh = str(txid or "").strip().lower(), int(vout), int(block_height or 0)
        if 0 < bh < RUNE_BLOCK:
            return 0, True

        rec = self.lookup_nah_outpoint_raw(tx_l, vo_i)
        if rec is not None:
            return int(rec["nah_amount"]), True
        if bh >= RUNE_BLOCK and self._local_nah is not None:
            nah_tip = self._call_nah(lambda n: int(n.get_synced_tip()), default=0)
            if self._is_within_local_nah_undo_window(bh, nah_tip):
                return 0, True

        parsed = parsed_tx if parsed_tx is not None else parse_tx_hex_or_none(
            self.get_raw_tx_hex(tx_l, height_hint=bh)
        )
        if parsed is not None:
            rs_open = allocate_runestone_nah_outputs(parsed["outputs"], input_nah=None)
            if rs_open["status"] == "CENOTAPH" or (
                vo_i not in rs_open["open_vouts"] and int(rs_open["alloc"].get(vo_i, 0)) == 0
            ):
                return 0, True
        return 0, False

    def _resolve_utxo_confirmed_nah(self, u, tx_l, vo_i, bh, parsed_cache):
        n_amt, n_known = int(u.get("nah_amount") or 0), bool(u.get("nah_known"))
        if not n_known:
            if tx_l not in parsed_cache:
                parsed_cache[tx_l] = parse_tx_hex_or_none(self.get_raw_tx_hex(tx_l, height_hint=bh))
            r_amt, r_known = self.resolve_confirmed_outpoint_nah(
                tx_l, vo_i, block_height=bh, parsed_tx=parsed_cache[tx_l]
            )
            if r_known:
                n_amt, n_known = r_amt, True
        return n_amt, n_known

    def _scan_address_utxos_classified(
        self, clean_addr, eff_tip, sat_hints=(), allow_chainstate_scan=True
    ):
        exp_spk_hex = addr_to_p2tr_spk(clean_addr).hex()
        raw_list = self.list_address_utxos_raw(
            clean_addr, sat_hints=sat_hints, allow_chainstate_scan=allow_chainstate_scan
        )
        if raw_list is None:
            return None

        live_by_op, confirming, resolved_3conf, parsed_cache = {}, [], [], {}
        for u in raw_list:
            tx_l, vo_i = str(u["txid"]).lower(), int(u["vout"])
            sats = int(u["sats_value"])
            spk_h = str(u.get("spk_hex") or exp_spk_hex).lower()
            if spk_h and spk_h != exp_spk_hex:
                continue
            live_by_op[f"{tx_l}:{vo_i}"] = u

            bh, confs = resolve_utxo_confs(u, eff_tip)
            if not u.get("confirmed", bh > 0) or confs < MIN_L1_CONFIRMATIONS:
                confirming.append(outpoint_dict(
                    tx_l, vo_i, sats_value=sats,
                    nah_amount=int(u.get("nah_amount") or 0), confirmations=confs,
                ))
                continue
            if sats < INTERNAL_CARRIER_SATS:
                continue

            n_amt, n_known = self._resolve_utxo_confirmed_nah(u, tx_l, vo_i, bh, parsed_cache)
            resolved_3conf.append(outpoint_dict(
                tx_l, vo_i, sats_value=sats,
                nah_amount=n_amt, nah_known=n_known,
                block_height=bh, confirmations=confs,
            ))

        return {"live_by_op": live_by_op, "confirming": confirming, "resolved_3conf": resolved_3conf}

    def list_verified_wallet_coins(self, address, sat_hints=()):
        clean_a = normalize_p2tr_address(address, "Wallet address")
        eff_tip = self.require_synced_tip()
        scan_mode = False if sat_hints else "NONBLOCKING"
        scanned = self._scan_address_utxos_classified(
            clean_a, eff_tip, sat_hints=sat_hints, allow_chainstate_scan=scan_mode
        )
        if scanned is None:
            raise ValueError(_UNREACHABLE_NODE_ERR)

        nah_coins, btc_fee_coins = [], []
        confirming_coins = scanned["confirming"]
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
            "address": clean_a,
            "synced_tip": eff_tip,
            "nah_coins": nah_coins,
            "btc_fee_coins": btc_fee_coins,
            "confirming_coins": confirming_coins,
        }

    def verify_confirmed_outpoint_for_spk(
        self, txid, vout, expected_spk, *, eff_tip=None,
        coin_label="Selected wallet coin", owner_desc="your wallet address",
    ):
        tip = self.require_synced_tip() if eff_tip is None else int(eff_tip)
        tx_low, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_low:
            raise ValueError(f"Invalid {coin_label.lower()} reference (expected transaction_id:output_number)")
        exp_spk_hex = (
            bytes(expected_spk).hex()
            if isinstance(expected_spk, (bytes, bytearray, memoryview))
            else str(expected_spk or "").strip().lower()
        )
        op = f"{tx_low}:{vo_i}"
        live = self.get_live_outpoint(tx_low, vo_i, include_mempool=True)
        if live is None:
            raise ValueError(_UNREACHABLE_NODE_ERR)
        if not live.get("unspent"):
            raise ValueError(f"{coin_label} {op} is already spent or missing on Bitcoin")
        if str(live.get("spk_hex") or "").lower() != exp_spk_hex:
            raise ValueError(f"{coin_label} {op} does not belong to {owner_desc}")

        bh, confs = resolve_utxo_confs(live, tip)
        if not live.get("confirmed") or confs < MIN_L1_CONFIRMATIONS:
            raise ValueError(
                f"{coin_label} {op} needs {MIN_L1_CONFIRMATIONS} Bitcoin confirmations "
                f"(currently {confs}/{MIN_L1_CONFIRMATIONS})"
            )

        n_amt, n_known = self.resolve_confirmed_outpoint_nah(tx_low, vo_i, block_height=bh)
        if not n_known:
            raise ValueError(
                f"Station is still verifying nah token state for {coin_label.lower()} {op} — retry in a few seconds"
            )
        return outpoint_dict(
            tx_low, vo_i,
            sats_value=int(live["sats_value"]),
            nah_amount=int(n_amt),
            block_height=bh, confirmations=confs,
        )

    def _collect_verified_user_inputs(
        self, user_address, raw_outpoints, max_inputs, item_label, check_fn
    ):
        clean_u = normalize_p2tr_address(user_address, "Wallet address")
        eff_tip = self.require_synced_tip()
        exp_spk_hex = addr_to_p2tr_spk(clean_u).hex()
        out = []
        for tx_low, vo_i in parse_user_outpoint_list(
            raw_outpoints, max_inputs=max_inputs, item_label=item_label
        ):
            coin = self.verify_confirmed_outpoint_for_spk(tx_low, vo_i, exp_spk_hex, eff_tip=eff_tip)
            check_fn(coin)
            out.append(coin)
        return out

    def verify_user_funding_inputs(self, user_address, raw_outpoints, allow_plain_btc=True):
        def _check(coin):
            if not allow_plain_btc and coin["nah_amount"] == 0:
                raise ValueError(f"Funding coin {coin['outpoint']} carries 0 nah")

        return self._collect_verified_user_inputs(
            user_address, raw_outpoints, MAX_FUNDING_INPUTS, "funding coin", _check
        )

    def verify_user_pure_btc_inputs(self, user_address, raw_outpoints, min_sats=MIN_USER_SAT_UTXO):
        floor_s = max(INTERNAL_CARRIER_SATS, int(min_sats))

        def _check(coin):
            op = coin["outpoint"]
            if coin["nah_amount"] > 0:
                raise ValueError(
                    f"BTC fee coin {op} carries {coin['nah_amount']:,} nah — "
                    f"select a plain-BTC fee coin so your nah is never burned"
                )
            if int(coin["sats_value"]) < floor_s:
                raise ValueError(f"BTC fee coin {op} ({coin['sats_value']} sats) must be at least {floor_s} sats")

        return self._collect_verified_user_inputs(
            user_address, raw_outpoints, MAX_USER_SAT_INPUTS_PER_WITHDRAW, "BTC fee coin", _check
        )

    def resolve_parent_output_sats_and_spk(
        self, txid, vout, *, height_hint=0, parsed_cache=None,
        parsed_tx_loader=None, allow_explorer_json=False,
    ):
        tx_l, vo_i = extract_utxo_txid_vout((txid, vout))
        if not tx_l:
            return None
        utx = self.get_live_outpoint(tx_l, vo_i, include_mempool=False)
        if isinstance(utx, dict) and utx.get("unspent") and utx.get("spk_hex"):
            with contextlib.suppress(ValueError):
                return int(utx["sats_value"]), bytes.fromhex(str(utx["spk_hex"]))

        bh_hint = int(height_hint or 0)
        if parsed_tx_loader is not None:
            p_parent = parsed_tx_loader(tx_l, bh_hint)
        else:
            cache = parsed_cache if isinstance(parsed_cache, dict) else {}
            if tx_l not in cache:
                if bh_hint <= 0:
                    nrec = self.lookup_nah_outpoint_raw(tx_l, vo_i)
                    bh_hint = int(nrec["block_height"]) if nrec is not None else 0
                cache[tx_l] = parse_tx_hex_or_none(self.get_raw_tx_hex(tx_l, height_hint=bh_hint))
            p_parent = cache[tx_l]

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

            return self._query_btc_http(_from_http)
        return None

    def resolve_tx_input_prevouts(self, parsed_tx):
        ins = parsed_tx.get("inputs") if isinstance(parsed_tx, dict) else None
        if not ins:
            raise ValueError("Deposit transaction has no inputs")

        prevouts, raw_parent_cache = [], {}
        for in_tx, in_vo, _ in ins:
            tx_l, vo_i = str(in_tx).strip().lower(), int(in_vo)
            hit = self.resolve_parent_output_sats_and_spk(
                tx_l, vo_i, parsed_cache=raw_parent_cache, allow_explorer_json=True
            )
            if hit is None:
                raise ValueError(
                    f"Could not verify deposit input coin {tx_l}:{vo_i} on Bitcoin — "
                    f"register your deposit before or immediately after broadcasting"
                )
            prevouts.append(hit)
        return prevouts

    def resolve_tx_input_confirmed_nahs(self, parsed_tx, eff_tip=None):
        """Resolves 3-conf verified nah input amounts for multi-party PSBT deposit anti-hijacking."""
        ins = parsed_tx.get("inputs") if isinstance(parsed_tx, dict) else None
        if not ins:
            return []
        tip = self.get_consensus_tip() if eff_tip is None else int(eff_tip)
        out = []
        for in_tx, in_vo, _ in ins:
            tx_l, vo_i = str(in_tx).strip().lower(), int(in_vo)
            bh, nrec = self._lookup_input_height_and_nah_rec(tx_l, vo_i)
            if confirmed_depth(bh, tip) < MIN_L1_CONFIRMATIONS:
                out.append(0)
            elif nrec is not None:
                out.append(int(nrec["nah_amount"]))
            else:
                amt, known = self.resolve_confirmed_outpoint_nah(tx_l, vo_i, block_height=bh)
                out.append(int(amt) if known else 0)
        return out

    def inspect_funding_outpoint(self, txid, vout, expected_spk, expected_sats, expected_nah):
        tx_l, vo_i = str(txid or "").strip().lower(), int(vout)
        exp_spk_hex = bytes(expected_spk).hex()
        exp_sats, exp_nah = int(expected_sats), int(expected_nah)

        eff_tip = self.get_consensus_tip()
        if eff_tip < RUNE_BLOCK:
            return {"state": "UNAVAILABLE"}

        live = self.get_live_outpoint(tx_l, vo_i, include_mempool=True)
        if live is None:
            return {"state": "UNAVAILABLE"}

        if not live.get("unspent"):
            sp = self.get_outpoint_spend(tx_l, vo_i)
            if sp is None:
                return {"state": "UNAVAILABLE"}
            if sp.get("spent") or sp.get("parent_seen"):
                _, sp_confs = resolve_utxo_confs(sp, eff_tip)
                return {
                    "state": "SPENT",
                    "spending_txid": str(sp.get("spending_txid") or ""),
                    "spend_confirmed": bool(sp.get("confirmed")),
                    "spend_confirmations": sp_confs,
                }
            return {"state": "MISSING"}

        bh, confs = resolve_utxo_confs(live, eff_tip)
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

        n_amt, n_known = self.resolve_confirmed_outpoint_nah(tx_l, vo_i, block_height=bh)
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

    def verify_spent_deposit_confirmed(
        self, txid, vout, expected_nah, eff_tip, *,
        expected_sats=INTERNAL_CARRIER_SATS, max_confirmations=0,
    ):
        """Audits a spent L1 Vault deposit output for 3-conf finality, optional age cap & exact nah."""
        tx_l = str(txid).strip().lower()
        tx_st = self.get_tx_status(tx_l)
        if tx_st is None:
            return "UNAVAILABLE"
        bh, confs = resolve_utxo_confs(tx_st, eff_tip)
        if confs < MIN_L1_CONFIRMATIONS:
            return "UNCONFIRMED"
        if int(max_confirmations or 0) > 0 and confs > int(max_confirmations):
            return "TOO_OLD"
        n_amt, n_known = self.resolve_confirmed_outpoint_nah(tx_l, int(vout), block_height=bh)
        if not n_known:
            return "UNKNOWN_NAH"
        if int(n_amt) == int(expected_nah) and int(expected_sats) >= INTERNAL_CARRIER_SATS:
            return "VERIFIED"
        return "MISMATCH"

    def inspect_evicted_inputs(
        self, items, *, target_txid="", keep_raw_items=False, allow_unknown_spender=True
    ):
        """Checks whether inputs of an evicted/rejected L1 tx remain unspent or were spent elsewhere."""
        want_tx = str(target_txid or "").strip().lower()
        unspent, spent_elsewhere = [], False
        for it in (items or ()):
            tl, vi = extract_utxo_txid_vout(it)
            if not tl or vi < 0:
                continue
            live = self.get_live_outpoint(tl, vi, include_mempool=True)
            if live is None:
                return None, False
            if live.get("unspent"):
                unspent.append(it if keep_raw_items else f"{tl}:{vi}")
            else:
                if want_tx or not allow_unknown_spender:
                    sp = self.get_outpoint_spend(tl, vi)
                    if sp is None:
                        return None, False
                    sp_tx = str(sp.get("spending_txid") or "").lower()
                    if want_tx and sp_tx == want_tx:
                        return None, False
                    if not allow_unknown_spender and not sp_tx:
                        is_conf_coin = isinstance(it, dict) and int(it.get("confirmed_l1", 0)) == 1
                        if sp.get("spent") or is_conf_coin:
                            return None, False
                spent_elsewhere = True
        return unspent, spent_elsewhere

    def are_vault_inputs_3conf_spent(self, items, target_txid, eff_tip):
        """Verifies all provided Vault inputs were spent on L1 at >=3 confirmations (not by a different tx)."""
        want_tx = str(target_txid or "").strip().lower()
        checked = 0
        for it in (items or ()):
            tl, vi = extract_utxo_txid_vout(it)
            if not tl or vi < 0:
                continue
            known_conf = isinstance(it, dict) and int(it.get("confirmed_l1", 0)) == 1
            st_op, sp = self._probe_outpoint_l1_state(
                tl, vi, eff_tip, known_confirmed=known_conf
            )
            sp_tx = str(sp.get("spending_txid") or "").lower() if isinstance(sp, dict) else ""
            if st_op != "SPENT_3CONF" or (sp_tx and want_tx and sp_tx != want_tx):
                return False
            checked += 1
        return checked > 0

    def collect_unspent_packed_sats(self, raw_packed, *, fail_on_unavailable=False):
        out = []
        for s_tx, s_vo, s_val in parse_packed_sat_ops(raw_packed):
            live = self.get_live_outpoint(s_tx, s_vo, include_mempool=True)
            if live is None:
                if fail_on_unavailable:
                    return None
                continue
            if isinstance(live, dict) and live.get("unspent"):
                out.append((s_tx, s_vo, int(live["sats_value"] or s_val)))
        return out

    def _probe_outpoint_l1_state(self, tx_l, vo_i, eff_tip, *, known_confirmed=False):
        live = self.get_live_outpoint(tx_l, vo_i, include_mempool=True)
        if live is None:
            return "UNAVAILABLE", None
        if live.get("unspent"):
            return "UNSPENT", None
        sp = self.get_outpoint_spend(tx_l, vo_i)
        if sp is None:
            return "UNAVAILABLE", None
        if is_3conf_spend(sp, eff_tip):
            return "SPENT_3CONF", sp
        if known_confirmed and self._explorer is None and not sp.get("spent") and not sp.get("parent_seen"):
            conf_utx = self.get_live_outpoint(tx_l, vo_i, include_mempool=False)
            if conf_utx is None:
                return "UNAVAILABLE", None
            if not conf_utx.get("unspent"):
                if self._local_rpc is not None:
                    ok_blk, indexed = self._call_rpc(
                        lambda r: r.has_recent_blocks_indexed(
                            eff_tip, MIN_L1_CONFIRMATIONS, nah_reader=self._local_nah
                        )
                    )
                    if not (ok_blk and indexed):
                        return "UNAVAILABLE", None
                return "SPENT_3CONF", sp
        return "SPENT_RECENT", sp

    scan_vault_l1_state = _scan_vault_l1_state_impl
    verify_peer_vault_bond = _audit_peer_vault_bond

    # --- B. Peer HTTP Transport & L1 Beacon Scanner ---
    def fetch_peer_json(self, station_url, path, timeout=PEER_HTTP_TIMEOUT_SEC):
        return _peer_http_request_json(
            station_url, path, method="GET", timeout=timeout,
            allow_loopback_http=self._allow_loopback_peers(),
        )

    def post_peer_json(self, station_url, path, payload_dict, timeout=PEER_HTTP_TIMEOUT_SEC):
        require_json_dict(payload_dict, "Peer POST payload")
        return _peer_http_request_json(
            station_url, path, method="POST", payload_dict=payload_dict,
            timeout=timeout, allow_loopback_http=self._allow_loopback_peers(),
        )

    def scan_l1_directory_beacons(self, max_txs=64):
        cap = max(1, int(max_txs))
        eff_tip = self.get_consensus_tip()
        now_m = time.monotonic()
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

        allow_loop = self._allow_loopback_peers()
        raw_txs = self.fetch_address_txs_raw(BEACON_ADDRESS)
        if not raw_txs:
            res = {"urls": [], "complete": bool(eff_tip >= RUNE_BLOCK)}
        else:
            urls = []
            for item in raw_txs[:cap]:
                if isinstance(item, dict):
                    spk_list = _extract_beacon_tx_spks(item)
                    if any(s == BEACON_SPK for s in spk_list):
                        append_unique_urls(
                            urls,
                            (extract_l1_beacon_station_url(s, allow_loopback_http=allow_loop) for s in spk_list),
                        )
            res = {"urls": urls, "complete": True}

        if res["complete"] and eff_tip >= RUNE_BLOCK:
            with self._beacon_lock:
                self._beacon_cache.update(
                    mono=time.monotonic(), tip=eff_tip, max_txs=cap,
                    res={"urls": list(res["urls"]), "complete": True},
                )
        return res


if __name__ == "__main__":
    print(f"nah_back_node.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
