#!/usr/bin/env python3
"""nah_back_network.py (v8.0 — Sovereign RPC, nah_core SQLite, Peer Transport, Bonds & Mesh Gossip)
Unified StationNodeClient (Bitcoin RPC, nah_core v2.2, Explorer, 4-hop bonds, beacons) & StationPeersMixin."""

import base64
import collections
import contextlib
from decimal import Decimal, InvalidOperation
import http.client
import json
import math
import os
import socket
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from nah_back_keys import (
    BEACON_ADDRESS, BEACON_SPK, DEFAULT_BTC_RPC_URL, DEFAULT_EXPLORER_API,
    DEFAULT_NAH_CORE_DB, INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS,
    MAX_CIRCULATING_NAHS, MAX_CONSENSUS_TX_HEX_BYTES, MAX_FUNDING_INPUTS,
    MAX_SATS_SUPPLY, MAX_USER_SAT_INPUTS_PER_WITHDRAW, MAX_VAULT_MEMPOOL_DEPTH,
    MIN_L1_CONFIRMATIONS, MIN_RELAY_FEERATE_SAT_VB, MIN_USER_SAT_UTXO,
    NAH_RUNE_SPACED_NAME, PROTOCOL_TAG_V, QUORUM_MAX_TIP_DELTA_BLOCKS,
    RUNE_BLOCK, STATION_VERSION, addr_to_p2tr_spk,
    allocate_runestone_nah_outputs, confirmed_depth, decode_p2tr_address,
    encode_bech32m_p2tr, is_hex64, is_hex_str, lru_put_bounded,
    normalize_p2tr_address, p2tr_spk, parse_raw_segwit_tx, parse_strict_hex,
    parse_strict_int, parse_tx_hex_or_none, read_varint, resolve_safe_path,
    sha256d, unix_ts,
)
from nah_back_rules import (
    ABANDONED_BLACKLIST_PRUNE_SECONDS, BLACKLIST_CHECK_BATCH_LIMIT,
    BLACKLIST_RECHECK_INTERVAL_SECONDS, DEFAULT_FALLBACK_MEMPOOL_API,
    PEER_MAX_CONSEC_FAILS, allocate_capped_runestone_outputs,
    append_unique_urls, cfg_default, cfg_val, check_rate_limit, clamp_feerate,
    clean_endpoint, compact_json, effective_dual_open_fee_sats,
    effective_min_channel_htlc_nah, effective_pocket_exit_fee_sats,
    evaluate_bridge_quote_window, extract_json_block_height,
    extract_l1_beacon_station_url, extract_nah_amount,
    extract_node_tip_height, extract_utxo_txid_vout, is_loopback_peer,
    is_restricted_ip_address, match_vout_entry, meets_peer_directory_bond,
    normalize_bond_utxo_hints, normalize_nah_core_address,
    normalize_optional_peer_url, normalize_peer_station_url,
    normalize_rate_limit_ip, parse_opt_p2tr, parse_package_broadcast_result,
    parse_packed_sat_ops, parse_peers_filter_amount_nah,
    parse_peers_page_params, parse_strict_json, parse_user_outpoint_list,
    resolve_utxo_confs, safe_nonneg_int, safe_pos_float, sanitize_log_str,
    sign_peer_announcement, validate_lock_ack_cltv_lead,
    validate_peer_info_payload, verify_bridge_quote, verify_htlc_lock_ack,
    verify_peer_announcement,
)
from nah_back_storage import open_readonly_sqlite_conn, sql_int_ro

# ==============================================================================
# IMMUTABLE SYNC, CACHE, PEER TRANSPORT & MESH GOSSIP CONSTANTS
# ==============================================================================
MAX_HTTP_JSON_BYTES = 2_000_000
MAX_HTTP_HEX_BYTES = MAX_CONSENSUS_TX_HEX_BYTES + 4_096
HTTP_TIMEOUT_SEC = 10.0
RPC_TIMEOUT_SEC = 12.0
RPC_SCANTXOUTSET_TIMEOUT_SEC = 60.0

TIP_CACHE_TTL_SEC = 3.0
FEE_CACHE_TTL_SEC = 20.0
FEE_STALE_MAX_SEC = 600.0
SCANTXOUTSET_CACHE_TTL_SEC = 30.0

LOCAL_NAH_RO_POOL_MAX = 4
RECENT_BLOCK_CACHE_MAX = 48
MAX_MEMPOOL_SCAN_TXIDS = 1_500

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

_INLINE_RUNE_KEYS = ("nah_amount", "amount_nah", "nah", "runes", "rune_id", "rune")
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
    """Raised when a peer Station HTTP request fails validation, TLS, or SSRF checks."""


def public_url_str(cfg):
    return cfg_val(cfg, "public_url", "").strip()


def peer_gossip_interval_sec(cfg):
    return max(15.0, float(cfg_default(cfg, "peer_gossip_interval_sec")))


def is_3conf_spend(sp_dict, eff_tip):
    if not (isinstance(sp_dict, dict) and sp_dict.get("spent") and sp_dict.get("confirmed")):
        return False
    return resolve_utxo_confs(
        sp_dict, eff_tip, default_confirmed_confs=MIN_L1_CONFIRMATIONS
    )[1] >= MIN_L1_CONFIRMATIONS


def outpoint_dict(txid, vout, **extra):
    tx_s, vo_i = str(txid).strip().lower(), int(vout)
    return {"outpoint": f"{tx_s}:{vo_i}", "txid": tx_s, "vout": vo_i, **extra}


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


def _close_quietly(obj):
    if obj is not None:
        with contextlib.suppress(Exception):
            obj.close()


def _drain_and_close_pool(owner, lock, pool_list):
    with lock:
        owner._closed = True
        items = list(pool_list)
        pool_list.clear()
    for item in items:
        _close_quietly(item)


def _lru_get(lock, odict, key):
    with lock:
        hit = odict.get(key)
        if hit is not None:
            odict.move_to_end(key)
        return hit


def _norm_outpoint_args(txid, vout):
    return extract_utxo_txid_vout((txid, vout))


def _clean_valid_raw_tx(raw_tx_hex):
    clean_h = str(raw_tx_hex or "").strip().lower()
    return clean_h, parse_raw_segwit_tx(clean_h, consensus_permissive=False)["txid"]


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
    vouts = tx_obj.get("vout")
    if isinstance(vouts, list):
        return vouts
    outs = tx_obj.get("outputs")
    return outs if isinstance(outs, list) else None


def extract_vout_spk_hex(vo_obj):
    if not isinstance(vo_obj, dict):
        return ""
    spk_sub = vo_obj.get("scriptPubKey")
    raw = vo_obj.get("scriptpubkey") or (
        spk_sub.get("hex") if isinstance(spk_sub, dict) else ""
    )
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


def _fetch_http_outspend(hc, tx_low, vo_i, btc_tip=0):
    sp_obj = hc.get_json(f"/tx/{tx_low}/outspend/{int(vo_i)}")
    if sp_obj is None:
        return None
    if not (isinstance(sp_obj, dict) and bool(sp_obj.get("spent"))):
        return _outspend_res(False, False)
    sp_tx = str(sp_obj.get("txid") or "").strip().lower()
    sp_bh = extract_json_block_height(sp_obj, btc_tip=btc_tip)
    return _outspend_res(
        True, True, (sp_tx if is_hex64(sp_tx) else ""), (sp_bh > 0), sp_bh
    )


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


def _tx_hex_spends_outpoint(raw_h, tx_low, vo_i):
    parsed = parse_tx_hex_or_none(raw_h)
    return parsed is not None and any(
        it == tx_low and int(iv) == int(vo_i) for it, iv, _ in parsed["inputs"]
    )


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


# === 1. METADATA-SSRF-SAFE EXPLORER HTTP CLIENT ===
def _validate_explorer_url(url, allow_loopback=True):
    parts = urllib.parse.urlsplit(str(url or "").strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not host or scheme not in ("https", "http"):
        raise SyncBackendError("Invalid explorer endpoint URL")
    if scheme == "http" and not (is_loopback_peer(host) and allow_loopback):
        raise SyncBackendError("Non-loopback explorer endpoints must use https://")
    if is_restricted_ip_address(host, allow_private=False, allow_loopback=allow_loopback):
        raise SyncBackendError("Explorer endpoint cannot target a private or link-local IP")
    return True


class _SafeExplorerRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_explorer_url(urllib.parse.urljoin(req.full_url, newurl), allow_loopback=False)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _ExplorerHttpClient:
    """Bounded HTTP client for Esplora and nah-indexer REST APIs."""

    def __init__(self, base_url):
        self.base_url = clean_endpoint(base_url)
        if self.base_url:
            _validate_explorer_url(self.base_url, allow_loopback=True)
        self._opener = urllib.request.build_opener(_SafeExplorerRedirectHandler())
        self._cap_lock = threading.Lock()
        self._nah_utxo_route = None
        self._nah_outpoint_route = None
        self._nah_status_route = None

    def _probe_cached_json_route(
        self, attr, defaults, parse_fn, *, cache_none_on_miss=False, fmt_kw=None
    ):
        with self._cap_lock:
            cached = getattr(self, attr)
        if cached == "NONE":
            return None
        for tpl in ((cached,) if cached else defaults):
            obj = self.get_json(tpl.format(**fmt_kw) if fmt_kw else tpl)
            if obj is None:
                continue
            parsed = parse_fn(obj)
            if parsed is not None:
                with self._cap_lock:
                    setattr(self, attr, tpl)
                return parsed
        if cache_none_on_miss:
            with self._cap_lock:
                setattr(self, attr, "NONE")
        return None

    def _request_raw(
        self, path, *, method="GET", body_bytes=None, content_type="",
        max_bytes=MAX_HTTP_JSON_BYTES, timeout=HTTP_TIMEOUT_SEC,
    ):
        if not self.base_url:
            raise SyncBackendError("Explorer API is disabled")
        rel = path if str(path).startswith("/") else f"/{path}"
        headers = {
            "User-Agent": f"nah-station/{STATION_VERSION}",
            "Accept": "application/json, text/plain;q=0.9, */*;q=0.5",
        }
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(f"{self.base_url}{rel}", data=body_bytes, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=max(1.0, float(timeout))) as resp:
                data = resp.read(int(max_bytes) + 1)
                if len(data) > int(max_bytes):
                    raise SyncBackendError("Explorer response exceeded safety size limit")
                return int(resp.status), data.decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            err_body = ""
            with contextlib.suppress(Exception):
                err_body = exc.read(4_096).decode("utf-8", errors="replace")
            if exc.code == 404 or (400 <= exc.code < 500 and method != "GET"):
                return int(exc.code), err_body
            raise SyncBackendError(
                f"Explorer HTTP {exc.code} on {sanitize_log_str(rel, 64)}: {sanitize_log_str(err_body, 96)}"
            ) from exc
        except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError) as exc:
            raise SyncBackendError(
                f"Explorer connection error ({sanitize_log_str(rel, 64)}): {sanitize_log_str(exc, 96)}"
            ) from exc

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
            path, method="POST", body_bytes=payload_bytes,
            content_type=content_type, max_bytes=65_536, timeout=timeout,
        )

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
        hit = self._probe_cached_json_route(
            "_nah_status_route", ("/nah/status", "/runes/status", "/status"),
            lambda obj: (int(t) if (t := extract_node_tip_height(obj)) > 0 else None),
        )
        return hit if hit is not None else self.fetch_btc_tip()

    def fetch_nah_address_map(self, clean_addr, btc_tip=0):
        def _parse_utxos(obj):
            arr = (
                obj if isinstance(obj, list)
                else (obj.get("utxos") or obj.get("outputs") or obj.get("data"))
                if isinstance(obj, dict) else None
            )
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
            return out

        return self._probe_cached_json_route(
            "_nah_utxo_route",
            ("/nah/utxos/{addr}", "/nah/address/{addr}/utxos", "/nah/address/{addr}"),
            _parse_utxos,
            cache_none_on_miss=True,
            fmt_kw={"addr": clean_addr},
        ) or {}

    def fetch_nah_outpoint(self, tx_low, vo_i, btc_tip=0):
        hit = self._probe_cached_json_route(
            "_nah_outpoint_route", ("/nah/outpoint/{op}", "/nah/utxo/{op}"),
            lambda obj: (_nah_op_dict(obj, obj, obj.get("address"), btc_tip) if isinstance(obj, dict) else None),
            cache_none_on_miss=True, fmt_kw={"op": f"{tx_low}:{int(vo_i)}"},
        )
        if hit is not None:
            return hit

        tx_obj = self.get_json(f"/tx/{tx_low}")
        vo_obj, _, _ = extract_tx_vout_sats_and_spk(tx_obj, vo_i)
        if vo_obj is None or not _has_inline_rune_fields(vo_obj):
            return None
        return _nah_op_dict(vo_obj, tx_obj, _extract_vout_address(vo_obj), btc_tip)


# === 2. DIRECT nah_core.py v2.2 READ-ONLY SQLITE ADAPTER ===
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
                _close_quietly(conn)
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
        return str(row[0]).strip().lower() if (row is not None and row[0]) else ""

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
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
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
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return 0
        bh = self._query_int(
            "SELECT MAX(created_height) FROM nah_utxos WHERE outpoint >= ? AND outpoint < ?",
            (f"{tx_l}:", f"{tx_l};"),
        )
        return bh if bh >= RUNE_BLOCK else 0


# === 3. PRUNED BITCOIN CORE KEEP-ALIVE RPC CLIENT & COMPACT BLOCK INDEX ===
def _index_raw_block_bytes(raw_hex):
    """Indexes txids and spent outpoints from a raw Bitcoin block into compact 32/36-byte keys."""
    raw = bytes.fromhex(raw_hex)
    if len(raw) <= 80:
        raise ValueError("Truncated raw block")
    n_tx, pos = read_varint(raw, 80)
    txids32, outspends = set(), {}

    for _ in range(n_tx):
        tx_start = pos
        pos += 4
        is_segwit = (raw[pos] == 0x00)
        if is_segwit:
            if raw[pos + 1] != 0x01:
                raise ValueError("Invalid SegWit marker")
            pos += 2
        vin_start = pos
        n_vin, pos = read_varint(raw, pos)
        spent_keys = []
        for _ in range(n_vin):
            prev_tx_be = raw[pos : pos + 32][::-1]
            prev_vo_le = raw[pos + 32 : pos + 36]
            prev_vo = int.from_bytes(prev_vo_le, "little")
            pos += 36
            slen, pos = read_varint(raw, pos)
            pos += slen + 4
            if prev_vo != 0xFFFFFFFF:
                spent_keys.append(prev_tx_be + prev_vo_le)

        n_vout, pos = read_varint(raw, pos)
        for _ in range(n_vout):
            pos += 8
            pklen, pos = read_varint(raw, pos)
            pos += pklen
        vin_vout_end = pos

        if is_segwit:
            for _ in range(n_vin):
                n_w, pos = read_varint(raw, pos)
                for _ in range(n_w):
                    wlen, pos = read_varint(raw, pos)
                    pos += wlen

        lt_b = raw[pos : pos + 4]
        pos += 4
        base_b = (raw[tx_start : tx_start + 4] + raw[vin_start:vin_vout_end] + lt_b) if is_segwit else raw[tx_start:pos]
        txid_be = sha256d(base_b)[::-1]
        txids32.add(txid_be)
        for sk in spent_keys:
            outspends[sk] = txid_be

    return txids32, outspends


class _RpcMethodError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(str(message))
        self.code = int(code)
        self.rpc_message = str(message)


class _LocalBitcoinRpcClient:
    """Thread-safe keep-alive Bitcoin Core RPC client for pruned nodes (prune=550, txindex=0)."""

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
        self._scan_lock = threading.Lock()
        self._scan_cache = collections.OrderedDict()
        self._submitpackage_supported = True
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

    def call(self, method, params=None, timeout=RPC_TIMEOUT_SEC):
        if not self.rpc_url or self._closed:
            raise SyncBackendError("Local Bitcoin Core RPC is not configured")
        payload = compact_json({
            "jsonrpc": "1.0",
            "id": "nah-station",
            "method": str(method),
            "params": list(params or ()),
        }).encode("utf-8")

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
                conn.request("POST", self._path, body=payload, headers=headers)
                resp = conn.getresponse()
                raw_b = resp.read(MAX_HTTP_HEX_BYTES * 4)
                status_code = int(resp.status)
                txt = raw_b.decode("utf-8", errors="replace")

                if status_code == 401 and attempt == 0:
                    continue
                if status_code >= 400 and not txt.strip().startswith("{"):
                    raise SyncBackendError(f"Bitcoin RPC HTTP {status_code} ({method})")

                obj = json.loads(txt)
                with self._conn_pool_lock:
                    if not self._closed and eff_to == RPC_TIMEOUT_SEC and len(self._idle_conns) < 6:
                        self._idle_conns.append(conn)
                        conn = None

                err = obj.get("error")
                if err is not None:
                    if isinstance(err, dict):
                        raise _RpcMethodError(int(err.get("code", -1)), str(err.get("message", "")))
                    raise _RpcMethodError(-1, str(err))
                return obj.get("result")
            except (_RpcMethodError, SyncBackendError):
                raise
            except (http.client.HTTPException, OSError, ConnectionError, ValueError) as exc:
                if attempt == 1:
                    raise SyncBackendError(
                        f"Bitcoin Core RPC error ({method}): {sanitize_log_str(exc, 96)}"
                    ) from exc
            finally:
                _close_quietly(conn)
        raise SyncBackendError(f"Bitcoin Core RPC error ({method})")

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

    def get_chain_info(self):
        info = self.call("getblockchaininfo")
        if not isinstance(info, dict):
            return {"btc_tip": int(safe_nonneg_int(self.call("getblockcount")) or 0), "ibd": False}
        blocks = safe_nonneg_int(info.get("blocks")) or 0
        headers = safe_nonneg_int(info.get("headers")) or blocks
        ibd = bool(info.get("initialblockdownload", False)) or (headers > blocks + 6)
        return {"btc_tip": int(blocks), "ibd": ibd}

    def _resolve_block_height(self, block_hash):
        bh_low = str(block_hash or "").strip().lower()
        if not is_hex64(bh_low):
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
                nh = nah_reader.get_block_hash(h_i)
                if is_hex64(nh):
                    return nh
        bhash = str(self._call_opt("getblockhash", [h_i]) or "").strip().lower()
        if is_hex64(bhash):
            self._remember_bhash_height(bhash, h_i)
            return bhash
        return ""

    def _get_or_parse_block_index(self, height, tip_height, nah_reader=None):
        h_i = int(height)
        bhash = self.get_block_hash(h_i, nah_reader=nah_reader)
        if not is_hex64(bhash):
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

    def _iter_window_block_indices(
        self, tip_height, priority_heights=(), min_window_height=0, nah_reader=None
    ):
        tip_i, seen_h = int(tip_height), set()
        lo_h = max(RUNE_BLOCK, int(min_window_height or 0), tip_i - RECENT_BLOCK_CACHE_MAX + 1)
        for raw_h in (*priority_heights, *range(tip_i, lo_h - 1, -1)):
            h = int(raw_h or 0)
            if RUNE_BLOCK <= h <= tip_i and h not in seen_h:
                seen_h.add(h)
                idx_ent = self._get_or_parse_block_index(h, tip_i, nah_reader=nah_reader)
                if idx_ent is not None:
                    yield idx_ent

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
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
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
        priority = [int(height_hint)] if int(height_hint) >= RUNE_BLOCK else []
        if nah_reader is not None:
            with contextlib.suppress(SyncBackendError):
                nh = nah_reader.find_tx_block_height(tx_low)
                if nh >= RUNE_BLOCK:
                    priority.append(nh)

        for idx_ent in self._iter_window_block_indices(tip_height, priority, nah_reader=nah_reader):
            if tx_be in idx_ent["txids32"]:
                return int(idx_ent["height"]), str(idx_ent["block_hash"])
        return 0, ""

    def get_raw_tx_hex(self, txid, tip_height=0, height_hint=0, nah_reader=None):
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return ""
        raw = self._get_raw_tx_rpc(tx_l, False)
        if isinstance(raw, str) and raw.strip():
            return raw.strip().lower()

        _, bhash = self._find_tx_block_in_window(
            tx_l, self._eff_tip(tip_height), height_hint=height_hint, nah_reader=nah_reader
        )
        if not bhash:
            return ""
        raw = self._get_raw_tx_rpc(tx_l, False, bhash)
        return raw.strip().lower() if isinstance(raw, str) else ""

    def get_tx_status(self, txid, tip_height=0, height_hint=0, nah_reader=None):
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return tx_status_dict(block_hash="")

        eff_tip = self._eff_tip(tip_height)
        verbose = self._get_raw_tx_rpc(tx_l, True)
        if isinstance(verbose, dict):
            confs = safe_nonneg_int(verbose.get("confirmations")) or 0
            bhash = str(verbose.get("blockhash") or "").strip().lower()
            bh = self._resolve_block_height(bhash) if (confs > 0 and bhash) else 0
            if bh <= 0 and confs > 0 and eff_tip >= confs:
                bh = eff_tip - confs + 1
            return tx_status_dict(True, (confs > 0), bh, confs, block_hash=bhash)

        for probe_vo in (0, 1, 2):
            utx = self.get_txout(tx_l, probe_vo, include_mempool=False, tip_height=eff_tip)
            if utx.get("unspent") and utx.get("confirmed"):
                bh = int(utx["block_height"])
                bhash = self.get_block_hash(bh, nah_reader=nah_reader) if bh > 0 else ""
                return tx_status_dict(True, True, bh, utx["confirmations"], block_hash=bhash)

        bh, bhash = self._find_tx_block_in_window(
            tx_l, eff_tip, height_hint=height_hint, nah_reader=nah_reader
        )
        if bh > 0 and bhash:
            return tx_status_dict(True, True, bh, confirmed_depth(bh, eff_tip), block_hash=bhash)
        return tx_status_dict(block_hash="")

    def _find_mempool_spender(self, tx_low, vo_i):
        ent = self._call_opt("getmempoolentry", [tx_low])
        if isinstance(ent, dict) and isinstance(ent.get("spentby"), list):
            for child_tx in ent["spentby"]:
                c_low = str(child_tx or "").strip().lower()
                if is_hex64(c_low) and _tx_hex_spends_outpoint(self.get_raw_tx_hex(c_low), tx_low, vo_i):
                    return c_low

        mp_txids = self._call_opt("getrawmempool", [False])
        if not isinstance(mp_txids, list) or len(mp_txids) > MAX_MEMPOOL_SCAN_TXIDS:
            return ""
        for cand in mp_txids:
            c_low = str(cand or "").strip().lower()
            if is_hex64(c_low) and c_low != tx_low:
                if _tx_hex_spends_outpoint(self._call_opt("getrawtransaction", [c_low, False]), tx_low, vo_i):
                    return c_low
        return ""

    def get_outpoint_spend(self, txid, vout, tip_height=0, height_hint=0, nah_reader=None):
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
        if not tx_l:
            return _outspend_res(False, False)

        eff_tip = self._eff_tip(tip_height)
        if self.get_txout(tx_l, vo_i, include_mempool=True, tip_height=eff_tip).get("unspent"):
            return _outspend_res(False, True)

        conf_unspent = bool(self.get_txout(tx_l, vo_i, include_mempool=False, tip_height=eff_tip).get("unspent"))
        sp_mem = self._find_mempool_spender(tx_l, vo_i)
        if conf_unspent or sp_mem:
            return _outspend_res(True, True, sp_mem, False, 0)

        op_key = bytes.fromhex(tx_l) + vo_i.to_bytes(4, "little")
        priority = []
        if nah_reader is not None:
            with contextlib.suppress(SyncBackendError):
                nrec = nah_reader.get_outpoint_nah_record(tx_l, vo_i)
                if nrec is not None and nrec.get("spent_height") is not None:
                    priority.append(int(nrec["spent_height"]))

        min_win_h = int(height_hint) if int(height_hint) >= RUNE_BLOCK else 0
        for idx_ent in self._iter_window_block_indices(
            eff_tip, priority, min_window_height=min_win_h, nah_reader=nah_reader
        ):
            sp_be = idx_ent["outspends"].get(op_key)
            if sp_be is not None:
                return _outspend_res(True, True, sp_be.hex(), True, idx_ent["height"])

        parent_st = self.get_tx_status(tx_l, tip_height=eff_tip, height_hint=height_hint, nah_reader=nah_reader)
        if parent_st.get("seen"):
            return _outspend_res(True, True, "", parent_st.get("confirmed"), parent_st.get("block_height"))
        return _outspend_res(False, False)

    def list_confirmed_address_utxos(self, address, tip_height=0):
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
            return []
        now_m, eff_tip = time.monotonic(), self._eff_tip(tip_height)

        with self._scan_lock:
            cached = self._scan_cache.get(clean_a)
            if cached is not None and (now_m - cached[0]) < SCANTXOUTSET_CACHE_TTL_SEC and cached[1] == eff_tip:
                self._scan_cache.move_to_end(clean_a)
                raw_items = list(cached[2])
            else:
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
                lru_put_bounded(self._scan_cache, clean_a, (time.monotonic(), eff_tip, raw_items), 64)

        out = []
        for it in raw_items:
            if not isinstance(it, dict):
                continue
            tx_l, vo_i = _norm_outpoint_args(it.get("txid"), it.get("vout"))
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
        clean_h = str(raw_tx_hex or "").strip().lower()
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            clean_h, tx_l = _clean_valid_raw_tx(clean_h)
        try:
            res = self.call("sendrawtransaction", [clean_h])
            ret_tx = str(res or tx_l).strip().lower()
            return make_broadcast_result((ret_tx if is_hex64(ret_tx) else tx_l), accepted=True)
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


# === 4. DNS-PINNED, REDIRECT-FREE, SSRF-SAFE PEER STATION HTTP CLIENT ===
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
        body_bytes = compact_json(payload_dict).encode("utf-8")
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
            _close_quietly(conn)

    raise PeerHttpError(
        f"Peer Station unreachable ({sanitize_log_str(norm_base, 64)}): {sanitize_log_str(last_err, 96)}"
    )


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
        if sh and len(sh) <= 200 and is_hex_str(sh) and (len(sh) % 2) == 0:
            spk_list.append(bytes.fromhex(sh))
    return spk_list


# === 5. UNIFIED STATION NODE CLIENT (TIMECHAIN, L1 VERIFIERS, BONDS & PEER HTTP) ===
class StationNodeClient:
    """Unified Sovereign local-node + Explorer failover client, L1 verifier & 4-hop bond auditor."""

    def __init__(self, cfg=None):
        self._cfg_lock = threading.RLock()
        self.cfg = cfg

        has_cfg = cfg is not None
        nah_db = clean_endpoint(cfg_val(cfg, "nah_core_db", DEFAULT_NAH_CORE_DB if has_cfg else ""))
        rpc_url = clean_endpoint(cfg_val(cfg, "btc_rpc_url", DEFAULT_BTC_RPC_URL if has_cfg else ""))
        exp_url = clean_endpoint(cfg_val(cfg, "explorer_api", DEFAULT_EXPLORER_API))
        mem_url = clean_endpoint(cfg_val(cfg, "fallback_mempool_api", DEFAULT_FALLBACK_MEMPOOL_API))

        self._local_nah = _LocalNahSqliteReader(nah_db) if nah_db else None
        self._local_rpc = (
            _LocalBitcoinRpcClient(
                rpc_url,
                rpc_cookie=cfg_val(cfg, "btc_rpc_cookie", ""),
                rpc_user=cfg_val(cfg, "btc_rpc_user", ""),
                rpc_pass=cfg_val(cfg, "btc_rpc_pass", ""),
            )
            if rpc_url else None
        )
        self._explorer = _ExplorerHttpClient(exp_url) if exp_url else None
        self._mempool = _ExplorerHttpClient(mem_url) if (mem_url and mem_url != exp_url) else None

        self._tip_lock = threading.Lock()
        self._tip_cache = {"mono": 0.0, "state": None}
        self._fee_lock = threading.Lock()
        self._fee_cache = {"mono": 0.0, "rates": None}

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

    def _get_cfg(self):
        with self._cfg_lock:
            return self.cfg

    def _allow_loopback_peers(self):
        return cfg_val(self._get_cfg(), "allow_loopback_peers", False)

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

    def update_config(self, new_cfg):
        with self._cfg_lock:
            self.cfg = new_cfg

    def close(self):
        _close_quietly(self._local_nah)
        _close_quietly(self._local_rpc)

    def _min_relay_floor(self):
        c = self._get_cfg()
        if c is not None and hasattr(c, "relay_feerate_floor"):
            return clamp_feerate(c.relay_feerate_floor())
        return clamp_feerate(
            cfg_val(c, "min_relay_feerate", MIN_RELAY_FEERATE_SAT_VB),
            default=MIN_RELAY_FEERATE_SAT_VB,
        )

    def _tips(self):
        st = self.get_sync_state()
        btc_tip = int(st["btc_tip"])
        return btc_tip, int(st["effective_tip"] or btc_tip)

    def _btc_http_clients(self):
        return [hc for hc in (self._explorer, self._mempool) if hc is not None]

    def _fee_http_clients(self):
        return [hc for hc in (self._mempool, self._explorer) if hc is not None]

    def _query_btc_http(self, fn, *, any_healthy=False, healthy_default=None):
        for hc in self._btc_http_clients():
            with contextlib.suppress(SyncBackendError):
                res = fn(hc)
                any_healthy = True
                if res is not None:
                    return res
        return healthy_default if any_healthy else None

    def get_sync_state(self, force_refresh=False):
        now_m = time.monotonic()
        if not force_refresh:
            hit = self._get_cached_dict(self._tip_lock, self._tip_cache, "state", now_m, TIP_CACHE_TTL_SEC)
            if hit is not None:
                return hit

        ok_rpc, ci = self._call_rpc(lambda r: r.get_chain_info())
        btc_tip, ibd = (int(ci["btc_tip"]), bool(ci["ibd"])) if ok_rpc else (0, False)

        if btc_tip <= 0 or ibd:
            t_http = self._query_btc_http(lambda hc: (t if (t := hc.fetch_btc_tip()) > 0 else None))
            if t_http is not None:
                btc_tip, ibd = int(t_http), False

        nah_tip = self._call_nah(lambda n: int(n.get_synced_tip()), default=0)
        if nah_tip <= 0 and self._explorer is not None:
            with contextlib.suppress(SyncBackendError):
                nah_tip = int(self._explorer.fetch_nah_tip())

        synced = bool(
            not ibd
            and btc_tip >= RUNE_BLOCK
            and nah_tip >= RUNE_BLOCK
            and abs(btc_tip - nah_tip) <= QUORUM_MAX_TIP_DELTA_BLOCKS
        )
        eff_tip = min(btc_tip, nah_tip) if (btc_tip > 0 and nah_tip > 0) else 0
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
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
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

        return self._query_btc_http(_from_http, any_healthy=any_healthy, healthy_default="")

    def get_tx_status(self, txid, height_hint=0):
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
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

        return self._query_btc_http(_from_http, any_healthy=any_healthy, healthy_default=tx_status_dict())

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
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
            tx_obj = hc.get_json(f"/tx/{tx_l}")
            vo_obj, sats, spk_hex = extract_tx_vout_sats_and_spk(tx_obj, vo_i)
            if vo_obj is None or sats is None or not spk_hex:
                return {"unspent": False}
            sp = _fetch_http_outspend(hc, tx_l, vo_i, btc_tip=btc_tip)
            if sp is not None and sp["spent"] and (include_mempool or sp["confirmed"]):
                return {"unspent": False}
            return {
                "unspent": True,
                "sats_value": int(sats),
                "spk_hex": spk_hex,
                "address": _extract_vout_address(vo_obj),
                **_conf_fields(extract_json_block_height(tx_obj, btc_tip=btc_tip), eff_tip),
            }

        return self._query_btc_http(_from_http)

    def get_outpoint_spend(self, txid, vout, height_hint=0):
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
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
            if sp is None:
                return _outspend_res(False, False)
            return sp if sp["spent"] else _outspend_res(False, isinstance(hc.get_json(f"/tx/{tx_l}"), dict))

        return self._query_btc_http(_from_http)

    def lookup_nah_outpoint_raw(self, txid, vout):
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
        if not tx_l:
            return None

        def _from_local_nah(nah):
            rec = nah.get_outpoint_nah_record(tx_l, vo_i)
            if rec is not None:
                return rec
            st = self.get_tx_status(tx_l)
            if (
                st is not None and st.get("confirmed")
                and RUNE_BLOCK <= int(st["block_height"]) <= int(nah.get_synced_tip())
            ):
                return {
                    "outpoint": f"{tx_l}:{vo_i}", "address": "",
                    "nah_amount": 0, "block_height": int(st["block_height"]),
                    "spent_height": None,
                }
            return None

        hit = self._call_nah(_from_local_nah)
        if hit is not None:
            return hit

        if self._explorer is not None:
            with contextlib.suppress(SyncBackendError):
                btc_tip, _ = self._tips()
                return self._explorer.fetch_nah_outpoint(tx_l, vo_i, btc_tip=btc_tip)
        return None

    def list_address_utxos_raw(self, address, sat_hints=(), allow_chainstate_scan=True):
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
            return None
        btc_tip, eff_tip = self._tips()
        merged, any_source_ok = {}, False

        def _merge_rpc_coin(tl, vi, sats_val, spk_h, is_conf, bh):
            nrec = self.lookup_nah_outpoint_raw(tl, vi)
            merged[f"{tl}:{vi}"] = _make_raw_utxo_entry(
                tl, vi, sats_val, spk_h,
                (int(nrec["nah_amount"]) if nrec is not None else 0),
                bool(nrec is not None and is_conf),
                is_conf, bh, eff_tip,
            )

        if self._local_nah is not None and self._local_rpc is not None:
            nah_rows = self._call_nah(lambda n: n.get_unspent_address_nah(clean_a))
            if nah_rows is not None:
                any_source_ok = True
                for nr in nah_rows:
                    ok, live = self._call_rpc(
                        lambda r, nr=nr: r.get_txout(nr["txid"], nr["vout"], include_mempool=True, tip_height=btc_tip)
                    )
                    if not ok:
                        break
                    if live.get("unspent"):
                        bh = int(nr["block_height"] or live["block_height"])
                        merged[nr["outpoint"]] = _make_raw_utxo_entry(
                            nr["txid"], nr["vout"], live["sats_value"], live["spk_hex"],
                            nr["nah_amount"], True, (bh >= RUNE_BLOCK), bh, eff_tip,
                        )

            for hint in (sat_hints or ()):
                tl, vi = extract_utxo_txid_vout(hint)
                op = f"{tl}:{vi}" if (tl and vi >= 0) else ""
                if not op or op in merged:
                    continue
                ok, live = self._call_rpc(
                    lambda r, tl=tl, vi=vi: r.get_txout(tl, vi, include_mempool=True, tip_height=btc_tip)
                )
                if not ok:
                    continue
                any_source_ok = True
                if live.get("unspent") and (not live["address"] or live["address"] == clean_a):
                    _merge_rpc_coin(
                        tl, vi, live["sats_value"], live["spk_hex"],
                        live["confirmed"], live["block_height"],
                    )

            if allow_chainstate_scan and self._explorer is None and not sat_hints:
                ok, scanned = self._call_rpc(
                    lambda r: r.list_confirmed_address_utxos(clean_a, tip_height=btc_tip)
                )
                if ok:
                    any_source_ok = True
                    for sc in scanned:
                        if sc["outpoint"] not in merged:
                            _merge_rpc_coin(
                                sc["txid"], sc["vout"], sc["sats_value"],
                                sc["spk_hex"], True, sc["block_height"],
                            )

        if self._explorer is not None:
            with contextlib.suppress(SyncBackendError):
                exp_utxos = self._explorer.get_json(f"/address/{clean_a}/utxo")
                nah_map = self._explorer.fetch_nah_address_map(clean_a, btc_tip=btc_tip)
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
                        elif self._local_nah is not None and bh >= RUNE_BLOCK:
                            nrec = self.lookup_nah_outpoint_raw(tl, vi)
                            n_amt, n_known = (int(nrec["nah_amount"]), True) if nrec is not None else (0, False)
                        else:
                            n_amt = 0
                            n_known = bool(nah_map or self._explorer._nah_utxo_route not in (None, "NONE"))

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

    def broadcast_or_raise(self, raw_tx_hex, label="Transaction"):
        res = self.broadcast_raw_tx(raw_tx_hex)
        if not res["accepted"]:
            raise ValueError(
                f"{label} broadcast was rejected by the Bitcoin network: {res['error'] or 'unknown error'}"
            )
        return res["txid"]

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
            nah_amt, nah_known = 0, True
        else:
            rec = self.lookup_nah_outpoint_raw(tx_l, vo_i)
            nah_amt, nah_known = (int(rec["nah_amount"]), True) if rec is not None else (0, False)

        parsed = parsed_tx
        if parsed is None and (not nah_known or nah_amt == 0):
            parsed = parse_tx_hex_or_none(self.get_raw_tx_hex(tx_l, height_hint=bh))

        non_nah_tainted = False
        if parsed is not None:
            rs_open = allocate_runestone_nah_outputs(parsed["outputs"], input_nah=None)
            non_nah_tainted = (vo_i in rs_open["non_nah_vouts"])
            if not nah_known and (
                rs_open["status"] == "CENOTAPH"
                or (vo_i not in rs_open["open_vouts"] and int(rs_open["alloc"].get(vo_i, 0)) == 0)
            ):
                nah_amt, nah_known = 0, True

        return nah_amt, nah_known, non_nah_tainted

    def _resolve_utxo_confirmed_nah(self, u, tx_l, vo_i, bh, parsed_cache):
        n_amt, n_known, non_nah_tainted = int(u.get("nah_amount") or 0), bool(u.get("nah_known")), False
        if not n_known or n_amt == 0:
            if tx_l not in parsed_cache:
                parsed_cache[tx_l] = parse_tx_hex_or_none(self.get_raw_tx_hex(tx_l, height_hint=bh))
            r_amt, r_known, non_nah_tainted = self.resolve_confirmed_outpoint_nah(
                tx_l, vo_i, block_height=bh, parsed_tx=parsed_cache[tx_l]
            )
            if r_known:
                n_amt, n_known = r_amt, True
        return n_amt, n_known, non_nah_tainted

    def _scan_address_utxos_classified(self, clean_addr, eff_tip, sat_hints=()):
        exp_spk_hex = addr_to_p2tr_spk(clean_addr).hex()
        raw_list = self.list_address_utxos_raw(clean_addr, sat_hints=sat_hints, allow_chainstate_scan=True)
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

            n_amt, n_known, non_nah_tainted = self._resolve_utxo_confirmed_nah(
                u, tx_l, vo_i, bh, parsed_cache
            )
            resolved_3conf.append(outpoint_dict(
                tx_l, vo_i, sats_value=sats,
                nah_amount=n_amt, nah_known=n_known,
                non_nah_tainted=non_nah_tainted,
                block_height=bh, confirmations=confs,
            ))

        return {"live_by_op": live_by_op, "confirming": confirming, "resolved_3conf": resolved_3conf}

    def list_verified_wallet_coins(self, address, sat_hints=()):
        clean_a = normalize_p2tr_address(address, "Wallet address")
        eff_tip = self.require_synced_tip()
        scanned = self._scan_address_utxos_classified(clean_a, eff_tip, sat_hints=sat_hints)
        if scanned is None:
            raise ValueError(_UNREACHABLE_NODE_ERR)

        nah_coins, btc_fee_coins = [], []
        confirming_coins = scanned["confirming"]
        coin_keys = ("outpoint", "txid", "vout", "sats_value", "nah_amount", "block_height", "confirmations")

        for item in scanned["resolved_3conf"]:
            entry = {k: item[k] for k in coin_keys}
            if item["nah_amount"] > 0:
                nah_coins.append(entry)
            elif item["nah_known"] and not item["non_nah_tainted"] and item["sats_value"] >= MIN_USER_SAT_UTXO:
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
        tx_low, vo_i = _norm_outpoint_args(txid, vout)
        if not tx_low:
            raise ValueError(
                f"Invalid {coin_label.lower()} reference (expected transaction_id:output_number)"
            )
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

        n_amt, n_known, non_nah_tainted = self.resolve_confirmed_outpoint_nah(
            tx_low, vo_i, block_height=bh
        )
        if not n_known:
            raise ValueError(
                f"Station is still verifying nah token state for {coin_label.lower()} {op} — retry in a few seconds"
            )
        return outpoint_dict(
            tx_low, vo_i,
            sats_value=int(live["sats_value"]),
            nah_amount=int(n_amt),
            non_nah_tainted=bool(non_nah_tainted),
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
            coin = self.verify_confirmed_outpoint_for_spk(
                tx_low, vo_i, exp_spk_hex, eff_tip=eff_tip
            )
            check_fn(coin, bool(coin.pop("non_nah_tainted", False)))
            out.append(coin)
        return out

    def verify_user_funding_inputs(self, user_address, raw_outpoints, allow_plain_btc=True):
        def _check(coin, tainted):
            op = coin["outpoint"]
            if coin["nah_amount"] == 0:
                if not allow_plain_btc:
                    raise ValueError(f"Funding coin {op} carries 0 nah")
                if tainted:
                    raise ValueError(
                        f"Wallet coin {op} carries another Rune output and cannot be used as BTC gas"
                    )
            elif tainted:
                raise ValueError(
                    f"Wallet coin {op} mixes nah with another Rune and cannot be safely spent here"
                )

        return self._collect_verified_user_inputs(
            user_address, raw_outpoints, MAX_FUNDING_INPUTS, "funding coin", _check
        )

    def verify_user_pure_btc_inputs(self, user_address, raw_outpoints, min_sats=MIN_USER_SAT_UTXO):
        floor_s = max(INTERNAL_CARRIER_SATS, int(min_sats))

        def _check(coin, tainted):
            op = coin["outpoint"]
            if coin["nah_amount"] > 0:
                raise ValueError(
                    f"BTC fee coin {op} carries {coin['nah_amount']:,} nah — "
                    f"select a plain-BTC fee coin so your nah is never burned"
                )
            if tainted:
                raise ValueError(
                    f"BTC fee coin {op} is targeted by another Rune instruction — select a plain-BTC fee coin"
                )
            if int(coin["sats_value"]) < floor_s:
                raise ValueError(
                    f"BTC fee coin {op} ({coin['sats_value']} sats) must be at least {floor_s} sats"
                )

        return self._collect_verified_user_inputs(
            user_address, raw_outpoints, MAX_USER_SAT_INPUTS_PER_WITHDRAW, "BTC fee coin", _check
        )

    def resolve_parent_output_sats_and_spk(
        self, txid, vout, *, height_hint=0, parsed_cache=None,
        parsed_tx_loader=None, allow_explorer_json=False,
    ):
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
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

    def verify_spent_deposit_confirmed(
        self, txid, vout, expected_nah, eff_tip, expected_sats=INTERNAL_CARRIER_SATS
    ):
        """Audits a spent L1 Vault deposit output for 3-conf finality and exact nah amount."""
        tx_l = str(txid).strip().lower()
        tx_st = self.get_tx_status(tx_l)
        if tx_st is None:
            return "UNAVAILABLE"
        bh, confs = resolve_utxo_confs(tx_st, eff_tip)
        if confs < MIN_L1_CONFIRMATIONS:
            return "UNCONFIRMED"
        n_amt, n_known, _ = self.resolve_confirmed_outpoint_nah(tx_l, int(vout), block_height=bh)
        if not n_known:
            return "UNKNOWN_NAH"
        if int(n_amt) == int(expected_nah) and int(expected_sats) >= INTERNAL_CARRIER_SATS:
            return "VERIFIED"
        return "MISMATCH"

    def inspect_evicted_inputs(self, items, *, target_txid="", keep_raw_items=False):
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
                if want_tx:
                    sp = self.get_outpoint_spend(tl, vi)
                    if sp is None or str(sp.get("spending_txid") or "").lower() == want_tx:
                        return None, False
                spent_elsewhere = True
        return unspent, spent_elsewhere

    def collect_unspent_packed_sats(self, raw_packed):
        out = []
        for s_tx, s_vo, s_val in parse_packed_sat_ops(raw_packed):
            live = self.get_live_outpoint(s_tx, s_vo, include_mempool=True)
            if isinstance(live, dict) and live.get("unspent"):
                out.append((s_tx, s_vo, int(live["sats_value"] or s_val)))
        return out

    def _probe_outpoint_l1_state(self, tx_l, vo_i, eff_tip):
        live = self.get_live_outpoint(tx_l, vo_i, include_mempool=True)
        if live is None:
            return "UNAVAILABLE", None
        if live.get("unspent"):
            return "UNSPENT", None
        sp = self.get_outpoint_spend(tx_l, vo_i)
        if sp is None:
            return "UNAVAILABLE", None
        return ("SPENT_3CONF" if is_3conf_spend(sp, eff_tip) else "SPENT_RECENT"), sp

    def scan_vault_l1_state(
        self, vault_address, known_vault_rows=(), known_sat_rows=(),
        blacklist_rows=(), inflight_spent_ops=(), now_ts=0,
    ):
        clean_v = normalize_p2tr_address(vault_address, "Vault address")
        eff_tip = self.get_consensus_tip()
        if eff_tip < RUNE_BLOCK:
            return None
        sat_hints = [str(r["outpoint"]).lower() for r in (known_sat_rows or ()) if r.get("outpoint")]
        scanned = self._scan_address_utxos_classified(clean_v, eff_tip, sat_hints=sat_hints)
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
            elif item["nah_known"] and not item["non_nah_tainted"]:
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
                tx_l, vo_i = str(r["txid"]).lower(), int(r["vout"])
                st_op, sp = self._probe_outpoint_l1_state(tx_l, vo_i, eff_tip)
                if st_op == "SPENT_3CONF":
                    spent_ops.append(op)
                elif st_op == "SPENT_RECENT" and int(r.get("confirmed_l1", 0)) == 1 and sp.get("confirmed"):
                    conf_utx = self.get_live_outpoint(tx_l, vo_i, include_mempool=False)
                    if isinstance(conf_utx, dict) and not conf_utx.get("unspent"):
                        spent_ops.append(op)
            return spent_ops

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
            st_op, sp = self._probe_outpoint_l1_state(tx_l, vo_i, eff_tip)
            if st_op == "UNSPENT":
                checked_unspent_bl.append(op)
            elif st_op == "SPENT_3CONF":
                confirmed_spent_bl.append(op)
            elif (
                st_op == "SPENT_RECENT"
                and not sp.get("parent_seen")
                and (ts - int(bl["created_at"] or 0)) >= ABANDONED_BLACKLIST_PRUNE_SECONDS
            ):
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

    # --- B. Peer HTTP Transport, 4-Hop Vault Bond Auditor & L1 Beacon Scanner ---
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

        candidates = {f"{str(u['txid']).lower()}:{int(u['vout'])}": dict(u) for u in raw_utxos}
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
                p_st = self.get_tx_status(p_tx)
                p_bh = int(p_st["block_height"]) if (p_st and p_st.get("confirmed")) else 0
                nrec = self.lookup_nah_outpoint_raw(p_tx, p_vo)
                if p_bh == 0 and nrec is not None and int(nrec["block_height"]) >= RUNE_BLOCK:
                    p_bh = int(nrec["block_height"])

                if confirmed_depth(p_bh, eff_tip) >= MIN_L1_CONFIRMATIONS:
                    if nrec is not None:
                        known_in_nah += int(nrec["nah_amount"])
                    elif p_bh >= RUNE_BLOCK:
                        exact_inputs = False

                    p_out = self.resolve_parent_output_sats_and_spk(
                        p_tx, p_vo, height_hint=p_bh, parsed_tx_loader=_get_parsed_tx
                    )
                    if p_out is not None and p_out[1] == v_spk_bytes:
                        vault_roots[f"{p_tx}:{p_vo}"] = int(p_out[0])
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

        direct_3conf_nahs = direct_3conf_sats = 0
        unconf_3conf_nahs = unconf_leaf_sats = verified_cnt = 0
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
        allow_loop = self._allow_loopback_peers()
        raw_txs = self.fetch_address_txs_raw(BEACON_ADDRESS)
        if not raw_txs:
            return {"urls": [], "complete": bool(self.is_indexer_synced())}

        urls = []
        for item in raw_txs[: max(1, int(max_txs))]:
            if isinstance(item, dict):
                spk_list = _extract_beacon_tx_spks(item)
                if any(s == BEACON_SPK for s in spk_list):
                    append_unique_urls(
                        urls,
                        (extract_l1_beacon_station_url(s, allow_loopback_http=allow_loop) for s in spk_list),
                    )
        return {"urls": urls, "complete": True}


StationSyncBase = StationNodeClient


# === 6. PEER DIRECTORY, MESH CRAWLER & CROSS-STATION CONNECTORS MIXIN ===
def init_peer_gossip_state(target):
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


def _self_fee_triplet(cfg):
    return (
        int(cfg_default(cfg, "send_fee_ppm")),
        int(effective_dual_open_fee_sats(cfg)),
        int(effective_pocket_exit_fee_sats(cfg)),
    )


def _norm_opt_peer_url(raw_val, cfg, default=""):
    return (
        normalize_optional_peer_url(raw_val, allow_loopback_http=cfg.allow_loopback_peers)
        or str(default or "")
    )


class StationPeersMixin:
    """Peer directory, starvation-proof mesh crawler, L1 beacon sync & cross-Station connectors."""

    def _peer_rate_buckets(self):
        return getattr(self, "_peer_buckets", self._addr_buckets)

    def require_verified_dest_peer_ro(self, cur, dest_url, cfg, now_ts):
        peer = self.db.get_verified_peer_ro(cur, dest_url, cfg, now_ts)
        if peer is None:
            raise ValueError(
                "Destination Station is not a verified healthy peer in this Station's directory"
            )
        return peer

    def _fetch_peer_info_dict(self, norm_url):
        info, latency_ms = self.node.fetch_peer_json(norm_url, "/station/v1/info")
        if not isinstance(info, dict):
            raise ValueError("Peer Station /station/v1/info did not return a JSON object")
        return info, latency_ms

    def _guard_and_workers_healthy(self):
        return tuple(
            bool(svc.is_healthy())
            if (svc := getattr(self, attr, None)) is not None and hasattr(svc, "is_healthy")
            else True
            for attr in ("guard", "worker")
        )

    def _query_self_bond_metrics_ro(self, rcur, now_ts, cfg):
        eff_v, tot_l = self.db.vault_backing_totals_ro(rcur, now_ts, cfg)
        trusted_n = self.db.trusted_vault_nah_ro(rcur)
        bond_s = self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=True)
        return eff_v, tot_l, trusted_n, bond_s, max(0, min(eff_v, trusted_n) - tot_l)

    def scan_and_sync_l1_beacons(self, pub_u="", max_txs=64):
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
        cfg = self.cfg
        pub_u = public_url_str(cfg)
        if not pub_u:
            return None

        eff_v, tot_l, trusted_n, bond_s, free_n = self._query_self_bond_metrics_ro(rcur, now_ts, cfg)
        s_ppm, d_sats, e_sats = _self_fee_triplet(cfg)
        guard_ok, workers_ok = self._guard_and_workers_healthy()
        ch_addr = getattr(self, "channel_station_address", "") or encode_bech32m_p2tr(self.channel_pubkey32)

        return {
            "station_url": pub_u,
            "channel_pubkey_hex": self.channel_pubkey32.hex(),
            "channel_station_address": ch_addr,
            "vault_address": self.vault_address,
            "send_fee_ppm": s_ppm,
            "dual_open_fee_sats": d_sats,
            "l1_exit_fee_sats": e_sats,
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
        cfg = self.cfg
        pub_u = public_url_str(cfg)
        if not pub_u or not self.node.is_indexer_synced() or not all(self._guard_and_workers_healthy()):
            return None

        ts = unix_ts(now_ts)
        with self.db.read_cursor() as rcur:
            eff_v, tot_l, trusted_n, bond_s, free_n = self._query_self_bond_metrics_ro(rcur, ts, cfg)
            if eff_v < tot_l or not meets_peer_directory_bond(
                trusted_n, bond_s, tot_l, cfg.min_peer_bond_nahs, cfg.min_peer_bond_sats
            ):
                return None
            u_sats = self.db.usable_vault_sats(rcur, ts)
            hints = self.db.query_bond_utxo_hints(rcur)

        s_ppm, d_sats, e_sats = _self_fee_triplet(cfg)
        return sign_peer_announcement(
            pub_u, self._channel_priv32, self._vault_priv32,
            s_ppm, e_sats, free_n, usable_sats=u_sats,
            dual_open_fee_sats=d_sats,
            timestamp=ts, bond_utxo_hints=hints,
            allow_loopback_http=cfg.allow_loopback_peers,
        )

    def verify_self_public_info_reachable(self):
        cfg = self.cfg
        pub_u = public_url_str(cfg)
        if not pub_u:
            return False, "STATION_PUBLIC_URL is empty"
        try:
            norm_u = normalize_peer_station_url(pub_u, allow_loopback_http=cfg.allow_loopback_peers)
            info, _ = self._fetch_peer_info_dict(norm_u)
        except (ValueError, PeerHttpError) as exc:
            return False, sanitize_log_str(exc, 120)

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
        norm_u = normalize_peer_station_url(station_url, allow_loopback_http=cfg.allow_loopback_peers)
        pub_u = public_url_str(cfg)
        if pub_u and norm_u == pub_u:
            if raise_on_error:
                raise ValueError("Station cannot register itself as a remote peer")
            return {"verified": False, "station_url": norm_u, "error": "self"}

        now_ts = unix_ts()
        obs_bond_n = obs_bond_s = None
        mark_insolvent = False

        try:
            info, latency_ms = self._fetch_peer_info_dict(norm_u)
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
            err_s = sanitize_log_str(exc, 140)
            with self.db.write_tx() as cur:
                self.db.record_peer_probe_failure_db(
                    cur, norm_u, unix_ts(),
                    mark_insolvent=mark_insolvent,
                    confirmed_bond_nahs=obs_bond_n,
                    confirmed_bond_sats=obs_bond_s,
                )
            if raise_on_error:
                raise ValueError(err_s) from exc
            return {"verified": False, "station_url": norm_u, "error": err_s}

    def list_peers(self, query_params=None):
        cfg = self.cfg
        lim, off = parse_peers_page_params(query_params)
        req_amt = parse_peers_filter_amount_nah(query_params)
        now_ts = unix_ts()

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
        now_ts = unix_ts()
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
        pub_u = public_url_str(cfg)
        if pub_u and ann["station_url"] == pub_u:
            raise ValueError("Station cannot announce to itself")
        forbidden = self.forbidden_user_addresses()
        if ann["vault_address"] in forbidden or ann["channel_station_address"] in forbidden:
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
        append_unique_urls(sources, cfg_val(cfg, "seed_peers", ()), exclude_url=pub_u)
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
        next_off = (
            0
            if (
                len(raw_peers) < _CRAWL_PAGE_LIMIT
                or (total is not None and (off + len(raw_peers)) >= int(total))
                or (off + _CRAWL_PAGE_LIMIT) > 1_000_000
            )
            else (off + _CRAWL_PAGE_LIMIT)
        )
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
            rep_bs = safe_nonneg_int(item.get("confirmed_bond_sats"))
            if (rep_bn is not None and rep_bn < min_bn) or (rep_bs is not None and rep_bs < min_bs):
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
                with contextlib.suppress(Exception):
                    unspent_nah = sum(
                        int(r["nah_amount"]) for r in local_nah.get_unspent_address_nah(raw_v)
                    )
                    if unspent_nah < min_bn:
                        continue
            out.append(cand_u)
        return out

    def _build_gossip_probe_queue(self, gstate, cfg, pub_u, beacon_urls, crawled_urls, now_ts):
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
                return append_unique_urls(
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
        append_unique_urls(probe_queue, fresh_seeds, exclude_url=pub_u, max_total=min(cycle_limit, 2))
        refresh_cap = (
            max(min(cycle_limit, MAX_GOSSIP_PROBES_PER_CYCLE // 2), cycle_limit - _GOSSIP_DISCOVERY_RESERVE_SLOTS)
            if fresh_discovery else cycle_limit
        )
        append_unique_urls(probe_queue, refresh_db_urls, exclude_url=pub_u, max_total=refresh_cap)
        for batch in (fresh_discovery, refresh_db_urls, fresh_seeds):
            append_unique_urls(probe_queue, batch, exclude_url=pub_u, max_total=cycle_limit)
        if len(probe_queue) < cycle_limit and cooldown_retries:
            retry_cap = (
                cycle_limit
                if tracked_cnt == 0
                else min(cycle_limit, len(probe_queue) + _MAX_COOLDOWN_RETRIES_PER_CYCLE)
            )
            append_unique_urls(probe_queue, cooldown_retries, exclude_url=pub_u, max_total=retry_cap)
        return probe_queue

    def _select_announce_targets(self, gstate, cfg, pub_u):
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
        return append_unique_urls(
            [], (*sticky_pick, *rot_extra, *seed_sticky),
            exclude_url=pub_u, max_total=MAX_GOSSIP_PROBES_PER_CYCLE,
        )

    def execute_peer_gossip_pass(self, gstate, *, now_ts=None, stop_evt=None):
        ts = unix_ts(now_ts)
        cfg = self.cfg
        pub_u = public_url_str(cfg)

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
            ann = self.build_signed_self_announcement(now_ts=unix_ts())
            if ann is not None:
                for tgt_u in self._select_announce_targets(gstate, cfg, pub_u):
                    if stop_evt is not None and stop_evt.is_set():
                        break
                    with contextlib.suppress(PeerHttpError, ValueError):
                        self.node.post_peer_json(tgt_u, "/station/v1/peers/announce", ann)
                        pushed_cnt += 1

        return {
            "skipped": False,
            "probed": len(probe_queue),
            "verified": verified_cnt,
            "announced": pushed_cnt,
        }

    # --- Cross-Station Connector Registry & Lock-Receipt Acceptance ---
    def list_bridges(self, query_params=None):
        cfg = self.cfg
        q = query_params if isinstance(query_params, dict) else {}
        lim, _ = parse_peers_page_params(q)
        req_amt = parse_peers_filter_amount_nah(q)
        dst_u = _norm_opt_peer_url(q.get("dest_station_url") or q.get("dest_url"), cfg)
        src_u = _norm_opt_peer_url(
            q.get("source_station_url") or q.get("source_url"), cfg, default=public_url_str(cfg)
        )
        b_addr = parse_opt_p2tr(q.get("bridge_address"), "Connector address")

        with self.db.read_cursor() as rcur:
            items = self.db.list_active_bridges_ro(
                rcur, unix_ts(),
                source_url=src_u, dest_url=dst_u,
                amount_nah=req_amt, cfg=cfg,
                bridge_address=b_addr, limit=lim,
            )
        return {"bridges": items, "count": len(items)}

    def register_bridge_quote(self, body):
        cfg = self._require_req_cfg(body)
        pub_u = public_url_str(cfg)
        if not pub_u:
            raise ValueError("This Station does not have a public URL configured for cross-Station connectors")

        now_ts = unix_ts()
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
            self.require_verified_dest_peer_ro(cur, q_info["dest_station_url"], cfg, now_ts)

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

            avail_nah = int(win["max_deliver_nah"])
            bid = self.db.upsert_bridge_quote_db(
                cur, q_info, avail_nah, now_ts,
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
            "available_nah": avail_nah,
            "expires_at": int(q_info["expires_at"]),
        }

    def accept_bridge_htlc(self, body):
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


__all__ = [
    "DEFAULT_FALLBACK_MEMPOOL_API", "FEE_CACHE_TTL_SEC", "FEE_STALE_MAX_SEC",
    "HTTP_TIMEOUT_SEC", "LOCAL_NAH_RO_POOL_MAX", "MAX_FUNDING_INPUTS",
    "MAX_GOSSIP_PROBES_PER_CYCLE", "MAX_HTTP_HEX_BYTES", "MAX_HTTP_JSON_BYTES",
    "MAX_MEMPOOL_SCAN_TXIDS", "MAX_PEER_BOND_TX_FETCHES",
    "MAX_PEER_HTTP_BYTES", "NAH_RUNE_SPACED_NAME",
    "PEER_ANNOUNCE_RATE_LIMIT_PER_MIN", "PEER_HTTP_TIMEOUT_SEC",
    "PeerHttpError", "RECENT_BLOCK_CACHE_MAX", "RPC_SCANTXOUTSET_TIMEOUT_SEC",
    "RPC_TIMEOUT_SEC", "SCANTXOUTSET_CACHE_TTL_SEC", "StationNodeClient",
    "StationPeersMixin", "StationSyncBase", "SyncBackendError",
    "TIP_CACHE_TTL_SEC", "clean_endpoint", "clear_peer_gossip_state",
    "extract_tx_vout_list", "extract_tx_vout_sats_and_spk",
    "extract_vout_spk_hex", "init_peer_gossip_state", "is_3conf_spend",
    "make_broadcast_result", "make_package_result", "normalize_fee_rates_dict",
    "outpoint_dict", "peer_gossip_interval_sec", "public_url_str",
    "tx_status_dict",
]


if __name__ == "__main__":
    print(f"nah_back_network.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
