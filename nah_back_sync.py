#!/usr/bin/env python3
"""
nah_back_sync.py (v8.0 — Sovereign RPC, nah_core SQLite, Explorer & L1 Verifiers)
Sovereign-first timechain synchronization and L1 coin-verification foundation
(StationSyncBase) for the nah Micro-Bank Station:
  1. Direct read-only SQLite binding (_LocalNahSqliteReader) to nah_core.py v2.2
     (nah_utxos, indexed_blocks, nah_meta) with O(1) tip lookup, O(log N) txid
     prefix scans, and 144-block spent undo-window resolution.
  2. Persistent keep-alive Bitcoin Core JSON-RPC client (_LocalBitcoinRpcClient)
     supporting .cookie and user/pass auth on pruned nodes (prune=550, txindex=0)
     with exact Decimal BTC->satoshi conversion, compact recent-block tx/outspend
     indexing, mutex-throttled scantxoutset discovery, and BIP-431 submitpackage.
  3. Bounded, metadata-SSRF-guarded Esplora/Explorer HTTP client (_ExplorerHttpClient)
     for zero-hardware Cloud VM mode and automatic hybrid failover.
  4. 3-confirmation user nah and Runestone-burn-guarded plain-BTC fee-coin
     verifiers, 0-conf/confirmed deposit prevout resolution, funding outpoint
     inspection, and Vault L1 reconciliation/blacklist scanning.
Requires Files 1, 2, 4, and 5 (keys, rules, pockets, storage).
"""

import base64
import collections
from decimal import Decimal, InvalidOperation
import http.client
import json
import os
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from nah_back_keys import (
    DEFAULT_BTC_RPC_URL, DEFAULT_EXPLORER_API, DEFAULT_NAH_CORE_DB,
    INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS, MAX_CONSENSUS_TX_HEX_BYTES,
    MAX_SATS_SUPPLY, MAX_USER_SAT_INPUTS_PER_WITHDRAW, MIN_L1_CONFIRMATIONS,
    MIN_RELAY_FEERATE_SAT_VB, MIN_USER_SAT_UTXO, QUORUM_MAX_TIP_DELTA_BLOCKS,
    RUNE_BLOCK, STATION_VERSION, allocate_runestone_nah_outputs,
    assert_not_symlink, confirmed_depth, decode_p2tr_address, is_hex64,
    normalize_p2tr_address, p2tr_spk, parse_raw_segwit_tx, sha256d,
)
from nah_back_rules import (
    cfg_val, clamp_feerate, extract_json_block_height, extract_nah_amount,
    extract_node_tip_height, extract_utxo_txid_vout, is_loopback_peer,
    is_restricted_ip_address, lru_put_bounded, match_vout_entry,
    normalize_nah_core_address, parse_package_broadcast_result,
    parse_user_outpoint_list, resolve_utxo_confs, safe_nonneg_int,
    safe_pos_float, sanitize_log_str,
)
from nah_back_pockets import (
    ABANDONED_BLACKLIST_PRUNE_SECONDS, BLACKLIST_CHECK_BATCH_LIMIT,
    BLACKLIST_RECHECK_INTERVAL_SECONDS,
)
from nah_back_storage import open_readonly_sqlite_conn

# ==============================================================================
# IMMUTABLE SYNC, CACHE, TRANSPORT & VERIFIER CONSTANTS
# ==============================================================================
NAH_RUNE_SPACED_NAME = "NAH•SOVEREIGN•DIAMOND"
DEFAULT_FALLBACK_MEMPOOL_API = "https://mempool.space/api"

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
MAX_FUNDING_INPUTS = 12

_DISABLED_TOKENS = frozenset(("", "none", "off", "false", "disabled", "0"))
_INLINE_RUNE_KEYS = ("nah_amount", "amount_nah", "nah", "runes", "rune_id", "rune")
_SATS_PER_BTC_DEC = Decimal("100000000")
_SAT_VB_PER_BTC_KVB_DEC = Decimal("100000")
_UNREACHABLE_NODE_ERR = (
    "Bitcoin node or explorer is temporarily unreachable — try again in a few seconds"
)


class SyncBackendError(RuntimeError):
    """Raised when all configured Bitcoin / nah sync backends are unreachable."""


def clean_endpoint(raw_val):
    s = str(raw_val or "").strip()
    return "" if s.lower() in _DISABLED_TOKENS else s.rstrip("/")


def is_3conf_spend(sp_dict, eff_tip):
    if not (isinstance(sp_dict, dict) and sp_dict.get("spent") and sp_dict.get("confirmed")):
        return False
    _, confs = resolve_utxo_confs(
        sp_dict, eff_tip, default_confirmed_confs=MIN_L1_CONFIRMATIONS
    )
    return confs >= MIN_L1_CONFIRMATIONS


def parse_tx_hex_or_none(raw_hex):
    if not isinstance(raw_hex, str) or not raw_hex:
        return None
    try:
        return parse_raw_segwit_tx(raw_hex, consensus_permissive=True)
    except ValueError:
        return None


def _close_quietly(obj):
    if obj is not None:
        try:
            obj.close()
        except Exception:
            pass


def _drain_and_close_pool(owner, lock, pool_list):
    with lock:
        owner._closed = True
        items = list(pool_list)
        pool_list.clear()
    for item in items:
        _close_quietly(item)


def _norm_outpoint_args(txid, vout):
    tx_l = str(txid or "").strip().lower()
    vo_i = safe_nonneg_int(vout)
    return (tx_l, int(vo_i)) if (is_hex64(tx_l) and vo_i is not None) else ("", -1)


def _clean_valid_raw_tx(raw_tx_hex):
    clean_h = str(raw_tx_hex or "").strip().lower()
    return clean_h, parse_raw_segwit_tx(clean_h, consensus_permissive=False)["txid"]


def _to_decimal(val):
    if val is None or isinstance(val, bool):
        return None
    try:
        return Decimal(str(val))
    except (InvalidOperation, ValueError):
        return None


def _btc_to_sats(val):
    dec = _to_decimal(val)
    if dec is None:
        return None
    try:
        sats = int((dec * _SATS_PER_BTC_DEC).to_integral_value())
    except (InvalidOperation, ValueError):
        return None
    return sats if (0 <= sats <= MAX_SATS_SUPPLY) else None


def _btc_kvb_to_sat_vb(val):
    dec = _to_decimal(val)
    if dec is None:
        return None
    try:
        rate = float(dec * _SAT_VB_PER_BTC_KVB_DEC)
    except (InvalidOperation, ValueError):
        return None
    return safe_pos_float(rate, None)


def _has_inline_rune_fields(obj):
    return isinstance(obj, dict) and any(k in obj for k in _INLINE_RUNE_KEYS)


def _extract_vout_address(vo_obj):
    if not isinstance(vo_obj, dict):
        return ""
    return normalize_nah_core_address(
        vo_obj.get("scriptpubkey_address") or vo_obj.get("address") or ""
    )


def extract_tx_vout_list(tx_obj):
    """Extracts the output list ('vout' or 'outputs') from an Explorer or RPC tx JSON dict."""
    if not isinstance(tx_obj, dict):
        return None
    vouts = tx_obj.get("vout")
    if isinstance(vouts, list):
        return vouts
    outs = tx_obj.get("outputs")
    return outs if isinstance(outs, list) else None


def extract_vout_spk_hex(vo_obj):
    """Extracts lowercase hex scriptPubKey from an Explorer or Bitcoin Core vout JSON dict."""
    if not isinstance(vo_obj, dict):
        return ""
    spk_sub = vo_obj.get("scriptPubKey")
    raw = vo_obj.get("scriptpubkey") or (
        spk_sub.get("hex") if isinstance(spk_sub, dict) else ""
    )
    return str(raw or "").strip().lower()


def extract_tx_vout_sats_and_spk(tx_obj, vout_index):
    """Extracts (vo_obj, sats_value_or_None, spk_hex) for vout_index from a tx JSON dict."""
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
        return {"spent": False}
    sp_tx = str(sp_obj.get("txid") or "").strip().lower()
    sp_bh = extract_json_block_height(sp_obj, btc_tip=btc_tip)
    return {
        "spent": True,
        "parent_seen": True,
        "spending_txid": (sp_tx if is_hex64(sp_tx) else ""),
        "confirmed": bool(sp_bh > 0),
        "block_height": int(sp_bh),
    }


def _normalize_fee_rates_dict(min_r, econ_r=None, hour_r=None, half_r=None, fast_r=None):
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


def _classify_broadcast_error(raw_err):
    low = str(raw_err or "").strip().lower()
    already = any(
        tok in low for tok in (
            "already in block chain",
            "txn-already-in-mempool",
            "txn-already-known",
            "transaction already exists",
            "already known",
            "outputs already in utxo set",
        )
    )
    conflict = (not already) and any(
        tok in low for tok in (
            "txn-mempool-conflict",
            "missingorspent",
            "missing inputs",
            "bad-txns-spends-conflicting-tx",
            "insufficientfee, rejecting replacement",
            "replacement-adds-unconfirmed",
            "too many potential replacements",
        )
    )
    fee_low = (not already) and any(
        tok in low for tok in (
            "min relay fee not met",
            "mempool min fee not met",
            "insufficient fee",
            "feerate",
            "fee too low",
        )
    )
    return already, conflict, fee_low


def _make_broadcast_result(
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


def _broadcast_result_from_error(tx_low, raw_err):
    already, conflict, fee_low = _classify_broadcast_error(raw_err)
    if already:
        return _make_broadcast_result(tx_low, accepted=True, already_known=True)
    return _make_broadcast_result(
        tx_low,
        conflict=conflict,
        fee_too_low=fee_low,
        error=sanitize_log_str(raw_err, 140),
    )


def _make_package_result(accepted, status="", error=""):
    ok = bool(accepted)
    return {
        "accepted": ok,
        "status": (str(status) if status else ("ACCEPTED" if ok else "REJECTED")),
        "error": str(error),
    }


def _package_accepted_or_status(raw_body, expected_tx_count=2):
    st, err_s = parse_package_broadcast_result(raw_body, expected_tx_count=expected_tx_count)
    if st == "ACCEPTED" or _classify_broadcast_error(err_s or raw_body)[0]:
        return _make_package_result(True), st, err_s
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
    tx_s, v_i = str(tx_low), int(vo_i)
    return {
        "outpoint": f"{tx_s}:{v_i}",
        "txid": tx_s,
        "vout": v_i,
        "sats_value": int(sats_value),
        "spk_hex": str(spk_hex),
        "nah_amount": int(nah_amount),
        "nah_known": bool(nah_known),
        **_conf_fields(bh, eff_tip, confirmed),
    }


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
    """Blocks redirects to cloud metadata, private LAN, or downgraded HTTP URLs."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_new = urllib.parse.urljoin(req.full_url, newurl)
        _validate_explorer_url(abs_new, allow_loopback=False)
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

    def _candidate_routes(self, attr, defaults):
        with self._cap_lock:
            cached = getattr(self, attr)
        if cached == "NONE":
            return ()
        return (cached,) if cached else defaults

    def _set_route(self, attr, value):
        with self._cap_lock:
            setattr(self, attr, value)

    def _request_raw(
        self, path, *, method="GET", body_bytes=None, content_type="",
        max_bytes=MAX_HTTP_JSON_BYTES, timeout=HTTP_TIMEOUT_SEC,
    ):
        if not self.base_url:
            raise SyncBackendError("Explorer API is disabled")
        rel = path if str(path).startswith("/") else f"/{path}"
        url = f"{self.base_url}{rel}"
        headers = {
            "User-Agent": f"nah-station/{STATION_VERSION}",
            "Accept": "application/json, text/plain;q=0.9, */*;q=0.5",
        }
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=max(1.0, float(timeout))) as resp:
                data = resp.read(int(max_bytes) + 1)
                if len(data) > int(max_bytes):
                    raise SyncBackendError("Explorer response exceeded safety size limit")
                return int(resp.status), data.decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read(4_096).decode("utf-8", errors="replace")
            except Exception:
                pass
            if exc.code == 404:
                return 404, err_body
            if 400 <= exc.code < 500 and method != "GET":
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
            try:
                v2 = extract_node_tip_height(json.loads(txt))
                if v2 > 0:
                    return int(v2)
            except ValueError:
                pass
        st = self.get_json("/status")
        tip = extract_node_tip_height(st) if st is not None else 0
        if tip <= 0:
            raise SyncBackendError("Explorer did not return a valid Bitcoin tip height")
        return int(tip)

    def fetch_nah_tip(self):
        for rt in self._candidate_routes("_nah_status_route", ("/nah/status", "/runes/status", "/status")):
            obj = self.get_json(rt)
            if obj is not None:
                tip = extract_node_tip_height(obj)
                if tip > 0:
                    self._set_route("_nah_status_route", rt)
                    return int(tip)
        return self.fetch_btc_tip()

    def fetch_nah_address_map(self, clean_addr, btc_tip=0):
        """Fetches optional dedicated /nah/... UTXO records when exposed by the explorer."""
        routes = self._candidate_routes(
            "_nah_utxo_route",
            ("/nah/utxos/{addr}", "/nah/address/{addr}/utxos", "/nah/address/{addr}"),
        )
        if not routes:
            return {}
        for tpl in routes:
            obj = self.get_json(tpl.format(addr=clean_addr))
            if obj is None:
                continue
            arr = (
                obj if isinstance(obj, list)
                else (obj.get("utxos") or obj.get("outputs") or obj.get("data"))
                if isinstance(obj, dict) else None
            )
            if isinstance(arr, list):
                self._set_route("_nah_utxo_route", tpl)
                out = {}
                for it in arr:
                    tl, vi = extract_utxo_txid_vout(it)
                    if tl and vi >= 0:
                        amt = extract_nah_amount(it)
                        bh = extract_json_block_height(it, btc_tip=btc_tip)
                        if amt is not None and amt > 0:
                            out[f"{tl}:{vi}"] = {"nah_amount": int(amt), "block_height": bh}
                return out
        self._set_route("_nah_utxo_route", "NONE")
        return {}

    def fetch_nah_outpoint(self, tx_low, vo_i, btc_tip=0):
        op = f"{tx_low}:{int(vo_i)}"
        routes = self._candidate_routes("_nah_outpoint_route", ("/nah/outpoint/{op}", "/nah/utxo/{op}"))
        if routes:
            for tpl in routes:
                obj = self.get_json(tpl.format(op=op))
                if isinstance(obj, dict):
                    self._set_route("_nah_outpoint_route", tpl)
                    amt = extract_nah_amount(obj)
                    return {
                        "nah_amount": int(amt or 0),
                        "block_height": extract_json_block_height(obj, btc_tip=btc_tip),
                        "address": normalize_nah_core_address(obj.get("address") or ""),
                    }
            self._set_route("_nah_outpoint_route", "NONE")

        tx_obj = self.get_json(f"/tx/{tx_low}")
        vo_obj, _, _ = extract_tx_vout_sats_and_spk(tx_obj, vo_i)
        if vo_obj is None or not _has_inline_rune_fields(vo_obj):
            return None
        return {
            "nah_amount": int(extract_nah_amount(vo_obj) or 0),
            "block_height": extract_json_block_height(tx_obj, btc_tip=btc_tip),
            "address": _extract_vout_address(vo_obj),
        }


# === 2. DIRECT nah_core.py v2.2 READ-ONLY SQLITE ADAPTER ===
class _LocalNahSqliteReader:
    """Thread-safe pooled read-only binding to nah_core.py v2.2 (nah_utxos, indexed_blocks, nah_meta)."""

    def __init__(self, db_path):
        raw = clean_endpoint(db_path)
        self.db_path = os.path.abspath(os.path.expanduser(raw)) if raw else ""
        if self.db_path:
            assert_not_symlink(self.db_path)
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
            conn = None
            with self._pool_lock:
                if self._pool:
                    conn = self._pool.pop()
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
            if meta is not None:
                if str(meta[0] or "") != NAH_RUNE_SPACED_NAME or int(meta[1] or 0) != 0 or int(meta[2] or 0) != 0:
                    raise SyncBackendError(
                        "Local nah_core SQLite nah_meta does not match fixed-supply NAH•SOVEREIGN•DIAMOND"
                    )
        self._meta_checked = True

    def get_synced_tip(self):
        return self._run_query(
            lambda conn: (lambda r: int(r[0]) if (r is not None and r[0] is not None) else 0)(
                conn.execute("SELECT MAX(height) FROM indexed_blocks").fetchone()
            )
        )

    def get_block_hash(self, height):
        h_i = int(height)
        return self._run_query(
            lambda conn: (lambda r: str(r[0]).strip().lower() if (r is not None and r[0]) else "")(
                conn.execute("SELECT block_hash FROM indexed_blocks WHERE height = ?", (h_i,)).fetchone()
            )
        )

    def get_unspent_address_nah(self, address):
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
            return []

        def _q(conn):
            rows = conn.execute(
                "SELECT outpoint, amount, created_height FROM nah_utxos "
                "WHERE address = ? AND spent_height IS NULL",
                (clean_a,),
            ).fetchall()
            out = []
            for r in rows:
                tl, vi = extract_utxo_txid_vout(r[0])
                amt, bh = int(r[1] or 0), int(r[2] or 0)
                if tl and vi >= 0 and 0 < amt <= MAX_CIRCULATING_NAHS:
                    out.append({
                        "outpoint": f"{tl}:{vi}",
                        "txid": tl,
                        "vout": vi,
                        "nah_amount": amt,
                        "block_height": bh,
                    })
            return out

        return self._run_query(_q)

    def get_outpoint_nah_record(self, txid, vout):
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
        if not tx_l:
            return None
        op = f"{tx_l}:{vo_i}"

        def _q(conn):
            row = conn.execute(
                "SELECT address, amount, created_height, spent_height "
                "FROM nah_utxos WHERE outpoint = ?",
                (op,),
            ).fetchone()
            if row is None:
                return None
            return {
                "outpoint": op,
                "address": normalize_nah_core_address(row[0] or ""),
                "nah_amount": min(MAX_CIRCULATING_NAHS, max(0, int(row[1] or 0))),
                "block_height": int(row[2] or 0),
                "spent_height": (int(row[3]) if row[3] is not None else None),
            }

        return self._run_query(_q)

    def find_tx_block_height(self, txid):
        """O(log N) primary-key prefix range scan returning created_height for txid (or 0)."""
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return 0
        lo_key, hi_key = f"{tx_l}:", f"{tx_l};"

        def _q(conn):
            row = conn.execute(
                "SELECT MAX(created_height) FROM nah_utxos WHERE outpoint >= ? AND outpoint < ?",
                (lo_key, hi_key),
            ).fetchone()
            bh = int(row[0] or 0) if row is not None else 0
            return bh if bh >= RUNE_BLOCK else 0

        return self._run_query(_q)


# === 3. PRUNED BITCOIN CORE KEEP-ALIVE RPC CLIENT & COMPACT BLOCK INDEX ===
def _read_raw_varint(buf, pos):
    b = buf[pos]
    if b < 0xFD:
        return b, pos + 1
    if b == 0xFD:
        return int.from_bytes(buf[pos + 1 : pos + 3], "little"), pos + 3
    if b == 0xFE:
        return int.from_bytes(buf[pos + 1 : pos + 5], "little"), pos + 5
    return int.from_bytes(buf[pos + 1 : pos + 9], "little"), pos + 9


def _index_raw_block_bytes(raw_hex):
    """Indexes txids and spent outpoints from a raw Bitcoin block into compact 32/36-byte keys."""
    raw = bytes.fromhex(raw_hex)
    if len(raw) <= 80:
        raise ValueError("Truncated raw block")
    n_tx, pos = _read_raw_varint(raw, 80)
    txids32 = set()
    outspends = {}

    for _ in range(n_tx):
        tx_start = pos
        pos += 4
        is_segwit = (raw[pos] == 0x00)
        if is_segwit:
            if raw[pos + 1] != 0x01:
                raise ValueError("Invalid SegWit marker")
            pos += 2
        vin_start = pos
        n_vin, pos = _read_raw_varint(raw, pos)
        spent_keys = []
        for _ in range(n_vin):
            prev_tx_be = raw[pos : pos + 32][::-1]
            prev_vo_le = raw[pos + 32 : pos + 36]
            prev_vo = int.from_bytes(prev_vo_le, "little")
            pos += 36
            slen, pos = _read_raw_varint(raw, pos)
            pos += slen + 4
            if prev_vo != 0xFFFFFFFF:
                spent_keys.append(prev_tx_be + prev_vo_le)

        n_vout, pos = _read_raw_varint(raw, pos)
        for _ in range(n_vout):
            pos += 8
            pklen, pos = _read_raw_varint(raw, pos)
            pos += pklen
        vin_vout_end = pos

        if is_segwit:
            for _ in range(n_vin):
                n_w, pos = _read_raw_varint(raw, pos)
                for _ in range(n_w):
                    wlen, pos = _read_raw_varint(raw, pos)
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
        self.rpc_cookie = os.path.expanduser(str(rpc_cookie or "").strip())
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
                assert_not_symlink(cookie_p)
                try:
                    with open(cookie_p, "r", encoding="utf-8") as f:
                        cred = f.read().strip()
                except OSError:
                    cred = ""
            if not cred:
                cred = "bitcoin:password"
        return f"Basic {base64.b64encode(cred.encode('utf-8')).decode('ascii')}"

    def call(self, method, params=None, timeout=RPC_TIMEOUT_SEC):
        if not self.rpc_url or self._closed:
            raise SyncBackendError("Local Bitcoin Core RPC is not configured")
        payload = json.dumps({
            "jsonrpc": "1.0",
            "id": "nah-station",
            "method": str(method),
            "params": list(params or ()),
        }).encode("utf-8")

        eff_to = max(2.0, float(timeout))
        for attempt in range(2):
            conn = None
            with self._conn_pool_lock:
                if self._idle_conns and eff_to == RPC_TIMEOUT_SEC:
                    conn = self._idle_conns.pop()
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

    def get_chain_info(self):
        info = self.call("getblockchaininfo")
        if not isinstance(info, dict):
            tip = safe_nonneg_int(self.call("getblockcount")) or 0
            return {"btc_tip": int(tip), "ibd": False}
        blocks = safe_nonneg_int(info.get("blocks")) or 0
        headers = safe_nonneg_int(info.get("headers")) or blocks
        ibd = bool(info.get("initialblockdownload", False)) or (headers > blocks + 6)
        return {"btc_tip": int(blocks), "ibd": ibd}

    def _resolve_block_height(self, block_hash):
        bh_low = str(block_hash or "").strip().lower()
        if not is_hex64(bh_low):
            return 0
        with self._hdr_lock:
            hit = self._bhash_heights.get(bh_low)
            if hit is not None:
                self._bhash_heights.move_to_end(bh_low)
                return int(hit)
        try:
            hdr = self.call("getblockheader", [bh_low, True])
        except _RpcMethodError:
            return 0
        h_i = safe_nonneg_int(hdr.get("height") if isinstance(hdr, dict) else None) or 0
        if h_i > 0:
            self._remember_bhash_height(bh_low, h_i)
        return int(h_i)

    def get_block_hash(self, height, nah_reader=None):
        h_i = int(height)
        if h_i <= 0:
            return ""
        if nah_reader is not None and h_i >= RUNE_BLOCK:
            try:
                nh = nah_reader.get_block_hash(h_i)
                if is_hex64(nh):
                    return nh
            except SyncBackendError:
                pass
        try:
            bhash = str(self.call("getblockhash", [h_i]) or "").strip().lower()
        except _RpcMethodError:
            return ""
        if is_hex64(bhash):
            self._remember_bhash_height(bhash, h_i)
            return bhash
        return ""

    def _get_or_parse_block_index(self, height, tip_height, nah_reader=None):
        h_i = int(height)
        bhash = self.get_block_hash(h_i, nah_reader=nah_reader)
        if not is_hex64(bhash):
            return None
        with self._blk_idx_lock:
            cached = self._blk_idx_cache.get(bhash)
            if cached is not None:
                self._blk_idx_cache.move_to_end(bhash)
                return cached

        try:
            raw_blk = self.call("getblock", [bhash, 0])
        except _RpcMethodError:
            return None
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
        tip_i = int(tip_height)
        seen_h = set()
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
        try:
            mp = self.call("getmempoolinfo")
            if isinstance(mp, dict):
                for mk in ("mempoolminfee", "minrelaytxfee"):
                    r = _btc_kvb_to_sat_vb(mp.get(mk))
                    if r is not None:
                        mem_min = max(mem_min, r)
        except _RpcMethodError:
            pass

        rates = {}
        for key, blocks in (("fastest", 1), ("half_hour", 3), ("hour", 6), ("economy", 12)):
            try:
                est = self.call("estimatesmartfee", [blocks])
                if isinstance(est, dict):
                    r = _btc_kvb_to_sat_vb(est.get("feerate"))
                    if r is not None:
                        rates[key] = r
            except _RpcMethodError:
                continue

        if not rates:
            return None
        econ_cand = rates.get("economy") or rates.get("hour") or rates.get("half_hour") or rates.get("fastest")
        return _normalize_fee_rates_dict(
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
            best_h = self._resolve_block_height(res.get("bestblock"))
            eff_tip = best_h if best_h > 0 else int(tip_height or 0)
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
            try:
                nh = nah_reader.find_tx_block_height(tx_low)
                if nh >= RUNE_BLOCK:
                    priority.append(nh)
            except SyncBackendError:
                pass

        for idx_ent in self._iter_window_block_indices(tip_height, priority, nah_reader=nah_reader):
            if tx_be in idx_ent["txids32"]:
                return int(idx_ent["height"]), str(idx_ent["block_hash"])
        return 0, ""

    def get_raw_tx_hex(self, txid, tip_height=0, height_hint=0, nah_reader=None):
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return ""
        try:
            raw = self.call("getrawtransaction", [tx_l, False])
            if isinstance(raw, str) and raw.strip():
                return raw.strip().lower()
        except _RpcMethodError as exc:
            if exc.code != -5:
                raise SyncBackendError(f"Bitcoin RPC getrawtransaction failed: {sanitize_log_str(exc, 96)}") from exc

        eff_tip = self._eff_tip(tip_height)
        _, bhash = self._find_tx_block_in_window(
            tx_l, eff_tip, height_hint=height_hint, nah_reader=nah_reader
        )
        if not bhash:
            return ""
        try:
            raw = self.call("getrawtransaction", [tx_l, False, bhash])
            return raw.strip().lower() if isinstance(raw, str) else ""
        except _RpcMethodError:
            return ""

    def get_tx_status(self, txid, tip_height=0, height_hint=0, nah_reader=None):
        unseen = {"seen": False, "confirmed": False, "block_height": 0, "confirmations": 0, "block_hash": ""}
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return unseen

        eff_tip = self._eff_tip(tip_height)
        try:
            verbose = self.call("getrawtransaction", [tx_l, True])
            if isinstance(verbose, dict):
                confs = safe_nonneg_int(verbose.get("confirmations")) or 0
                bhash = str(verbose.get("blockhash") or "").strip().lower()
                bh = self._resolve_block_height(bhash) if (confs > 0 and bhash) else 0
                if bh <= 0 and confs > 0 and eff_tip >= confs:
                    bh = eff_tip - confs + 1
                return {
                    "seen": True,
                    "confirmed": bool(confs > 0),
                    "block_height": int(bh),
                    "confirmations": int(confs),
                    "block_hash": bhash,
                }
        except _RpcMethodError as exc:
            if exc.code != -5:
                raise SyncBackendError(f"Bitcoin RPC getrawtransaction failed: {sanitize_log_str(exc, 96)}") from exc

        for probe_vo in (0, 1, 2):
            utx = self.get_txout(tx_l, probe_vo, include_mempool=False, tip_height=eff_tip)
            if utx.get("unspent") and utx.get("confirmed"):
                bh = int(utx["block_height"])
                bhash = self.get_block_hash(bh, nah_reader=nah_reader) if bh > 0 else ""
                return {
                    "seen": True,
                    "confirmed": True,
                    "block_height": bh,
                    "confirmations": int(utx["confirmations"]),
                    "block_hash": bhash,
                }

        bh, bhash = self._find_tx_block_in_window(
            tx_l, eff_tip, height_hint=height_hint, nah_reader=nah_reader
        )
        if bh > 0 and bhash:
            return {"seen": True, **_conf_fields(bh, eff_tip, True), "block_hash": bhash}
        return unseen

    def _find_mempool_spender(self, tx_low, vo_i):
        try:
            ent = self.call("getmempoolentry", [tx_low])
            if isinstance(ent, dict) and isinstance(ent.get("spentby"), list):
                for child_tx in ent["spentby"]:
                    c_low = str(child_tx or "").strip().lower()
                    if is_hex64(c_low) and _tx_hex_spends_outpoint(self.get_raw_tx_hex(c_low), tx_low, vo_i):
                        return c_low
        except _RpcMethodError:
            pass

        try:
            mp_txids = self.call("getrawmempool", [False])
        except _RpcMethodError:
            return ""
        if not isinstance(mp_txids, list) or len(mp_txids) > MAX_MEMPOOL_SCAN_TXIDS:
            return ""
        for cand in mp_txids:
            c_low = str(cand or "").strip().lower()
            if not is_hex64(c_low) or c_low == tx_low:
                continue
            try:
                raw_h = self.call("getrawtransaction", [c_low, False])
            except _RpcMethodError:
                continue
            if _tx_hex_spends_outpoint(raw_h, tx_low, vo_i):
                return c_low
        return ""

    def get_outpoint_spend(self, txid, vout, tip_height=0, height_hint=0, nah_reader=None):
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
        if not tx_l:
            return {"spent": False, "parent_seen": False}

        eff_tip = self._eff_tip(tip_height)
        if self.get_txout(tx_l, vo_i, include_mempool=True, tip_height=eff_tip).get("unspent"):
            return {"spent": False, "parent_seen": True}

        conf_unspent = bool(self.get_txout(tx_l, vo_i, include_mempool=False, tip_height=eff_tip).get("unspent"))
        sp_mem = self._find_mempool_spender(tx_l, vo_i)
        if conf_unspent or sp_mem:
            return {
                "spent": True,
                "parent_seen": True,
                "spending_txid": sp_mem,
                "confirmed": False,
                "block_height": 0,
            }

        op_key = bytes.fromhex(tx_l) + vo_i.to_bytes(4, "little")
        priority = []
        if nah_reader is not None:
            try:
                nrec = nah_reader.get_outpoint_nah_record(tx_l, vo_i)
                if nrec is not None and nrec.get("spent_height") is not None:
                    priority.append(int(nrec["spent_height"]))
            except SyncBackendError:
                pass

        min_win_h = int(height_hint) if int(height_hint) >= RUNE_BLOCK else 0
        for idx_ent in self._iter_window_block_indices(
            eff_tip, priority, min_window_height=min_win_h, nah_reader=nah_reader
        ):
            sp_be = idx_ent["outspends"].get(op_key)
            if sp_be is not None:
                return {
                    "spent": True,
                    "parent_seen": True,
                    "spending_txid": sp_be.hex(),
                    "confirmed": True,
                    "block_height": int(idx_ent["height"]),
                }

        parent_st = self.get_tx_status(tx_l, tip_height=eff_tip, height_hint=height_hint, nah_reader=nah_reader)
        if parent_st.get("seen"):
            return {
                "spent": True,
                "parent_seen": True,
                "spending_txid": "",
                "confirmed": bool(parent_st.get("confirmed")),
                "block_height": int(parent_st.get("block_height") or 0),
            }
        return {"spent": False, "parent_seen": False}

    def list_confirmed_address_utxos(self, address, tip_height=0):
        """Scans chainstate for confirmed UTXOs at address (serialized & cached for 30s)."""
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
            return []
        now_m = time.monotonic()
        eff_tip = self._eff_tip(tip_height)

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
            sats = _btc_to_sats(it.get("amount"))
            bh = safe_nonneg_int(it.get("height")) or 0
            if not tx_l or sats is None:
                continue
            live = self.get_txout(tx_l, vo_i, include_mempool=True, tip_height=eff_tip)
            if not live.get("unspent"):
                continue
            out.append({
                "outpoint": f"{tx_l}:{vo_i}",
                "txid": tx_l,
                "vout": vo_i,
                "sats_value": int(live["sats_value"]),
                "spk_hex": live["spk_hex"],
                "confirmed": True,
                "block_height": int(bh or live["block_height"]),
            })
        return out

    def broadcast_tx(self, raw_tx_hex, txid=""):
        clean_h = str(raw_tx_hex or "").strip().lower()
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            clean_h, tx_l = _clean_valid_raw_tx(clean_h)
        try:
            res = self.call("sendrawtransaction", [clean_h])
            ret_tx = str(res or tx_l).strip().lower()
            return _make_broadcast_result((ret_tx if is_hex64(ret_tx) else tx_l), accepted=True)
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
                    json.dumps(res or {}), expected_tx_count=len(txs)
                )
                return ok_pkg if ok_pkg is not None else _make_package_result(False, status=st, error=err_s)
            except _RpcMethodError as exc:
                if exc.code == -32601:
                    self._submitpackage_supported = False
                else:
                    if _classify_broadcast_error(exc.rpc_message)[0]:
                        return _make_package_result(True)
                    return _make_package_result(False, error=sanitize_log_str(exc.rpc_message, 140))
        return None


# === 4. UNIFIED SOVEREIGN-FIRST / CLOUD-FAILOVER SYNC & L1 VERIFIER ENGINE ===
class StationSyncBase:
    """Unified Sovereign local-node + Explorer failover transport & L1 coin verifier."""

    def __init__(self, cfg=None):
        self._cfg_lock = threading.RLock()
        self.cfg = cfg

        has_cfg = cfg is not None
        nah_db = clean_endpoint(cfg_val(cfg, "nah_core_db", DEFAULT_NAH_CORE_DB if has_cfg else ""))
        rpc_url = clean_endpoint(cfg_val(cfg, "btc_rpc_url", DEFAULT_BTC_RPC_URL if has_cfg else ""))
        rpc_cookie = cfg_val(cfg, "btc_rpc_cookie", "")
        rpc_user = cfg_val(cfg, "btc_rpc_user", "")
        rpc_pass = cfg_val(cfg, "btc_rpc_pass", "")
        exp_url = clean_endpoint(cfg_val(cfg, "explorer_api", DEFAULT_EXPLORER_API))
        mem_url = clean_endpoint(cfg_val(cfg, "fallback_mempool_api", DEFAULT_FALLBACK_MEMPOOL_API))

        self._local_nah = _LocalNahSqliteReader(nah_db) if nah_db else None
        self._local_rpc = (
            _LocalBitcoinRpcClient(rpc_url, rpc_cookie=rpc_cookie, rpc_user=rpc_user, rpc_pass=rpc_pass)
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

    @property
    def sync_mode(self):
        has_local = bool(self._local_nah is not None and self._local_rpc is not None)
        has_exp = bool(self._explorer is not None)
        if has_local and not has_exp:
            return "SOVEREIGN_NODE"
        if has_local and has_exp:
            return "HYBRID_NODE"
        return "CLOUD_EXPLORER"

    def update_config(self, new_cfg):
        with self._cfg_lock:
            self.cfg = new_cfg

    def close(self):
        _close_quietly(self._local_nah)
        _close_quietly(self._local_rpc)

    def _min_relay_floor(self):
        with self._cfg_lock:
            c = self.cfg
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

    def get_sync_state(self, force_refresh=False):
        now_m = time.monotonic()
        if not force_refresh:
            hit = self._get_cached_dict(self._tip_lock, self._tip_cache, "state", now_m, TIP_CACHE_TTL_SEC)
            if hit is not None:
                return hit

        btc_tip, ibd = 0, False
        if self._local_rpc is not None:
            try:
                ci = self._local_rpc.get_chain_info()
                btc_tip, ibd = int(ci["btc_tip"]), bool(ci["ibd"])
            except SyncBackendError:
                btc_tip = 0

        if btc_tip <= 0 or ibd:
            for hc in self._btc_http_clients():
                try:
                    t = hc.fetch_btc_tip()
                    if t > 0:
                        btc_tip, ibd = t, False
                        break
                except SyncBackendError:
                    continue

        nah_tip = 0
        if self._local_nah is not None:
            try:
                nah_tip = int(self._local_nah.get_synced_tip())
            except SyncBackendError:
                nah_tip = 0
        if nah_tip <= 0 and self._explorer is not None:
            try:
                nah_tip = int(self._explorer.fetch_nah_tip())
            except SyncBackendError:
                nah_tip = 0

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
        st = self.get_sync_state()
        if not st["synced"] or int(st["effective_tip"]) < RUNE_BLOCK:
            raise ValueError("Station is catching up with the latest Bitcoin block — try again in a few seconds")
        return int(st["effective_tip"])

    def get_fee_estimates(self, force_refresh=False):
        now_m = time.monotonic()
        floor_r = self._min_relay_floor()
        if not force_refresh:
            hit = self._get_cached_dict(self._fee_lock, self._fee_cache, "rates", now_m, FEE_CACHE_TTL_SEC)
            if hit is not None:
                return hit

        parsed = None
        if self._local_rpc is not None:
            try:
                parsed = self._local_rpc.get_fee_estimates(min_relay_feerate=floor_r)
            except SyncBackendError:
                parsed = None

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
            parsed = _normalize_fee_rates_dict(
                floor_r, max(floor_r, 1.0), def_base, def_base, max(def_base, 2.0)
            )

        return self._set_cached_dict(
            self._fee_lock, self._fee_cache, "rates", {**parsed, "updated_at": int(time.time())}
        )

    @staticmethod
    def _fetch_http_fees(hc, floor_r):
        try:
            rec = hc.get_json("/v1/fees/recommended")
            if isinstance(rec, dict) and rec.get("halfHourFee") is not None:
                m_min = max(floor_r, safe_pos_float(rec.get("minimumFee"), floor_r))
                return _normalize_fee_rates_dict(
                    m_min, rec.get("economyFee"), rec.get("hourFee"),
                    rec.get("halfHourFee"), rec.get("fastestFee"),
                )
        except SyncBackendError:
            pass

        try:
            est = hc.get_json("/fee-estimates")
            if isinstance(est, dict) and est:
                m_min = max(floor_r, safe_pos_float(est.get("144") or est.get("504"), floor_r))
                return _normalize_fee_rates_dict(
                    m_min, est.get("12") or est.get("25"), est.get("6"),
                    est.get("3") or est.get("2"), est.get("1"),
                )
        except SyncBackendError:
            pass
        return None

    def get_raw_tx_hex(self, txid, height_hint=0):
        """Returns raw tx hex, '' if authoritatively missing, or None if all backends failed."""
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return ""
        tip, _ = self._tips()
        any_healthy = False

        if self._local_rpc is not None:
            try:
                raw_h = self._local_rpc.get_raw_tx_hex(
                    tx_l, tip_height=tip, height_hint=height_hint, nah_reader=self._local_nah
                )
                any_healthy = True
                if raw_h:
                    return raw_h
            except SyncBackendError:
                pass

        for hc in self._btc_http_clients():
            try:
                txt = hc.get_text(f"/tx/{tx_l}/hex", max_bytes=MAX_HTTP_HEX_BYTES)
                any_healthy = True
                if txt and len(txt) >= 20 and all(c in "0123456789abcdefABCDEF" for c in txt):
                    return txt.lower()
            except SyncBackendError:
                continue

        return "" if any_healthy else None

    def get_tx_status(self, txid, height_hint=0):
        """Returns {'seen', 'confirmed', 'block_height', 'confirmations'} or None on backend outage."""
        unseen = {"seen": False, "confirmed": False, "block_height": 0, "confirmations": 0}
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return unseen
        btc_tip, eff_tip = self._tips()
        any_healthy = False

        if self._local_rpc is not None:
            try:
                res = self._local_rpc.get_tx_status(
                    tx_l, tip_height=btc_tip, height_hint=height_hint, nah_reader=self._local_nah
                )
                any_healthy = True
                if res["seen"]:
                    bh, confs = resolve_utxo_confs(res, eff_tip)
                    return {
                        "seen": True,
                        "confirmed": bool(res["confirmed"]),
                        "block_height": bh,
                        "confirmations": confs,
                    }
            except SyncBackendError:
                pass

        for hc in self._btc_http_clients():
            try:
                obj = hc.get_json(f"/tx/{tx_l}")
                any_healthy = True
                if isinstance(obj, dict):
                    bh = extract_json_block_height(obj, btc_tip=btc_tip)
                    return {"seen": True, **_conf_fields(bh, eff_tip)}
            except SyncBackendError:
                continue

        return unseen if any_healthy else None

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        """Returns live unspent coin info {'unspent': bool, ...}, or None on backend outage."""
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
        if not tx_l:
            return {"unspent": False}
        btc_tip, eff_tip = self._tips()

        if self._local_rpc is not None:
            try:
                utx = self._local_rpc.get_txout(
                    tx_l, vo_i, include_mempool=include_mempool, tip_height=btc_tip
                )
                if utx.get("unspent"):
                    utx.update(_conf_fields(utx["block_height"], eff_tip, utx["confirmed"]))
                return utx
            except SyncBackendError:
                pass

        for hc in self._btc_http_clients():
            try:
                tx_obj = hc.get_json(f"/tx/{tx_l}")
                vo_obj, sats, spk_hex = extract_tx_vout_sats_and_spk(tx_obj, vo_i)
                if vo_obj is None or sats is None or not spk_hex:
                    return {"unspent": False}

                sp = _fetch_http_outspend(hc, tx_l, vo_i, btc_tip=btc_tip)
                if sp is not None and sp["spent"] and (include_mempool or sp["confirmed"]):
                    return {"unspent": False}

                bh = extract_json_block_height(tx_obj, btc_tip=btc_tip)
                return {
                    "unspent": True,
                    "sats_value": int(sats),
                    "spk_hex": spk_hex,
                    "address": _extract_vout_address(vo_obj),
                    **_conf_fields(bh, eff_tip),
                }
            except SyncBackendError:
                continue
        return None

    def get_outpoint_spend(self, txid, vout, height_hint=0):
        """Returns {'spent': bool, 'parent_seen': bool, 'spending_txid': str, ...} or None on outage."""
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
        if not tx_l:
            return {"spent": False, "parent_seen": False}
        btc_tip, _ = self._tips()

        if self._local_rpc is not None:
            try:
                res = self._local_rpc.get_outpoint_spend(
                    tx_l, vo_i, tip_height=btc_tip,
                    height_hint=height_hint, nah_reader=self._local_nah,
                )
                if not res.get("spent") or res.get("spending_txid") or not self._btc_http_clients():
                    return res
            except SyncBackendError:
                pass

        for hc in self._btc_http_clients():
            try:
                sp = _fetch_http_outspend(hc, tx_l, vo_i, btc_tip=btc_tip)
                if sp is None:
                    return {"spent": False, "parent_seen": False}
                if sp["spent"]:
                    return sp
                tx_obj = hc.get_json(f"/tx/{tx_l}")
                return {"spent": False, "parent_seen": isinstance(tx_obj, dict)}
            except SyncBackendError:
                continue
        return None

    def lookup_nah_outpoint_raw(self, txid, vout):
        """Returns authoritative nah_core / indexer record {'nah_amount', 'block_height', ...} or None."""
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
        if not tx_l:
            return None
        if self._local_nah is not None:
            try:
                rec = self._local_nah.get_outpoint_nah_record(tx_l, vo_i)
                if rec is not None:
                    return rec
                st = self.get_tx_status(tx_l)
                if (
                    st is not None
                    and st.get("confirmed")
                    and int(st["block_height"]) >= RUNE_BLOCK
                    and int(st["block_height"]) <= int(self._local_nah.get_synced_tip())
                ):
                    return {
                        "outpoint": f"{tx_l}:{vo_i}",
                        "address": "",
                        "nah_amount": 0,
                        "block_height": int(st["block_height"]),
                        "spent_height": None,
                    }
            except SyncBackendError:
                pass

        if self._explorer is not None:
            try:
                btc_tip, _ = self._tips()
                return self._explorer.fetch_nah_outpoint(tx_l, vo_i, btc_tip=btc_tip)
            except SyncBackendError:
                return None
        return None

    def list_address_utxos_raw(self, address, sat_hints=(), allow_chainstate_scan=True):
        """Lists unspent nah and plain-BTC UTXOs at address across Sovereign or Explorer backends."""
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
            return None
        btc_tip, eff_tip = self._tips()
        merged = {}
        any_source_ok = False

        def _merge_rpc_coin(tl, vi, sats_val, spk_h, is_conf, bh):
            nrec = self.lookup_nah_outpoint_raw(tl, vi)
            merged[f"{tl}:{vi}"] = _make_raw_utxo_entry(
                tl, vi, sats_val, spk_h,
                (int(nrec["nah_amount"]) if nrec is not None else 0),
                bool(nrec is not None and is_conf),
                is_conf, bh, eff_tip,
            )

        if self._local_nah is not None and self._local_rpc is not None:
            try:
                nah_rows = self._local_nah.get_unspent_address_nah(clean_a)
                any_source_ok = True
                for nr in nah_rows:
                    live = self._local_rpc.get_txout(
                        nr["txid"], nr["vout"], include_mempool=True, tip_height=btc_tip
                    )
                    if not live.get("unspent"):
                        continue
                    bh = int(nr["block_height"] or live["block_height"])
                    merged[nr["outpoint"]] = _make_raw_utxo_entry(
                        nr["txid"], nr["vout"], live["sats_value"], live["spk_hex"],
                        nr["nah_amount"], True, (bh >= RUNE_BLOCK), bh, eff_tip,
                    )
            except SyncBackendError:
                pass

            for hint in (sat_hints or ()):
                tl, vi = extract_utxo_txid_vout(hint)
                op = f"{tl}:{vi}" if (tl and vi >= 0) else ""
                if not op or op in merged:
                    continue
                try:
                    live = self._local_rpc.get_txout(tl, vi, include_mempool=True, tip_height=btc_tip)
                    any_source_ok = True
                except SyncBackendError:
                    continue
                if not live.get("unspent") or (live["address"] and live["address"] != clean_a):
                    continue
                _merge_rpc_coin(
                    tl, vi, live["sats_value"], live["spk_hex"],
                    live["confirmed"], live["block_height"],
                )

            if allow_chainstate_scan and self._explorer is None and not sat_hints:
                try:
                    scanned = self._local_rpc.list_confirmed_address_utxos(clean_a, tip_height=btc_tip)
                    any_source_ok = True
                    for sc in scanned:
                        if sc["outpoint"] not in merged:
                            _merge_rpc_coin(
                                sc["txid"], sc["vout"], sc["sats_value"],
                                sc["spk_hex"], True, sc["block_height"],
                            )
                except SyncBackendError:
                    pass

        if self._explorer is not None:
            try:
                exp_utxos = self._explorer.get_json(f"/address/{clean_a}/utxo")
                nah_map = self._explorer.fetch_nah_address_map(clean_a, btc_tip=btc_tip)
                if isinstance(exp_utxos, list):
                    any_source_ok = True
                    for it in exp_utxos:
                        tl, vi = extract_utxo_txid_vout(it)
                        if not tl or vi < 0:
                            continue
                        op = f"{tl}:{vi}"
                        if op in merged:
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
                            n_amt = int(nrec["nah_amount"]) if nrec is not None else 0
                            n_known = bool(nrec is not None)
                        else:
                            n_amt = 0
                            n_known = bool(nah_map or self._explorer._nah_utxo_route not in (None, "NONE"))

                        merged[op] = _make_raw_utxo_entry(
                            tl, vi, sats, str(it.get("scriptpubkey") or "").strip().lower(),
                            n_amt, n_known, (bh > 0), bh, eff_tip,
                        )
            except SyncBackendError:
                pass

        return list(merged.values()) if any_source_ok else None

    def fetch_address_txs_raw(self, address):
        """Fetches recent full transaction JSON records for address (used by L1 beacon scanner)."""
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
            return []
        for hc in self._btc_http_clients():
            try:
                arr = hc.get_json(f"/address/{clean_a}/txs")
                if isinstance(arr, list):
                    return arr
            except SyncBackendError:
                continue

        if self._local_rpc is not None:
            try:
                btc_tip, _ = self._tips()
                utxos = self._local_rpc.list_confirmed_address_utxos(clean_a, tip_height=btc_tip)
                txs, seen = [], set()
                for u in utxos[:64]:
                    tl = u["txid"]
                    if tl in seen:
                        continue
                    seen.add(tl)
                    raw_h = self._local_rpc.get_raw_tx_hex(
                        tl, tip_height=btc_tip, height_hint=u["block_height"], nah_reader=self._local_nah
                    )
                    if raw_h:
                        txs.append({"txid": tl, "raw_hex": raw_h, "block_height": int(u["block_height"])})
                return txs
            except SyncBackendError:
                return []
        return []

    def broadcast_raw_tx(self, raw_tx_hex):
        """Broadcasts a signed SegWit transaction via Sovereign RPC and/or Explorer failover."""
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
                    return _make_broadcast_result((clean_b if is_hex64(clean_b) else tx_l), accepted=True)
                return _broadcast_result_from_error(tx_l, body)
            except SyncBackendError as exc:
                last_err = sanitize_log_str(exc, 140)

        return _make_broadcast_result(tx_l, transient=(not any_responded), error=last_err)

    def broadcast_or_raise(self, raw_tx_hex, label="Transaction"):
        res = self.broadcast_raw_tx(raw_tx_hex)
        if not res["accepted"]:
            raise ValueError(
                f"{label} broadcast was rejected by the Bitcoin network: {res['error'] or 'unknown error'}"
            )
        return res["txid"]

    def broadcast_1p1c_package(self, parent_hex, child_hex):
        """Broadcasts a BIP-431 v3 1-parent-1-child package via submitpackage or /txs/package."""
        p_hex, _ = _clean_valid_raw_tx(parent_hex)
        c_hex, _ = _clean_valid_raw_tx(child_hex)

        if self._local_rpc is not None:
            try:
                pkg_res = self._local_rpc.broadcast_package([p_hex, c_hex])
                if pkg_res is not None:
                    return pkg_res
            except SyncBackendError:
                pass

        payload = json.dumps([p_hex, c_hex], separators=(",", ":")).encode("ascii")
        for hc in self._fee_http_clients():
            for path in ("/txs/package", "/v1/txs/package"):
                try:
                    code, body = hc.post_raw(path, payload, content_type="application/json")
                    if code in (404, 405):
                        continue
                    ok_pkg, _, err_s = _package_accepted_or_status(body, expected_tx_count=2)
                    if ok_pkg is not None:
                        return ok_pkg
                    if code >= 400:
                        return _make_package_result(False, error=sanitize_log_str(err_s or body, 140))
                except SyncBackendError:
                    continue

        r_parent = self.broadcast_raw_tx(p_hex)
        if not r_parent["accepted"]:
            return _make_package_result(False, error=r_parent["error"])
        r_child = self.broadcast_raw_tx(c_hex)
        return _make_package_result(r_child["accepted"], error=r_child["error"])

    # === 5. AUTHORITATIVE NAH BURN-GUARD, WALLET COINS & VAULT L1 SCANNER ===
    def resolve_confirmed_outpoint_nah(self, txid, vout, block_height=0, parsed_tx=None):
        """Returns (nah_amount, nah_known, non_nah_tainted) for a confirmed output."""
        tx_l, vo_i, bh = str(txid or "").strip().lower(), int(vout), int(block_height or 0)

        if 0 < bh < RUNE_BLOCK:
            nah_amt, nah_known = 0, True
        else:
            rec = self.lookup_nah_outpoint_raw(tx_l, vo_i)
            nah_amt = int(rec["nah_amount"]) if rec is not None else 0
            nah_known = (rec is not None)

        parsed = parsed_tx
        if parsed is None and (not nah_known or nah_amt == 0):
            parsed = parse_tx_hex_or_none(self.get_raw_tx_hex(tx_l, height_hint=bh))

        non_nah_tainted = False
        if parsed is not None:
            rs_open = allocate_runestone_nah_outputs(parsed["outputs"], input_nah=None)
            non_nah_tainted = (vo_i in rs_open["non_nah_vouts"])
            if not nah_known:
                if rs_open["status"] == "CENOTAPH" or (
                    vo_i not in rs_open["open_vouts"] and int(rs_open["alloc"].get(vo_i, 0)) == 0
                ):
                    nah_amt, nah_known = 0, True

        return nah_amt, nah_known, non_nah_tainted

    def _resolve_utxo_confirmed_nah(self, u, tx_l, vo_i, bh, parsed_cache):
        n_amt = int(u.get("nah_amount") or 0)
        n_known = bool(u.get("nah_known"))
        non_nah_tainted = False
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
        """Fetches address UTXOs and classifies them into live map, confirming list & 3-conf nah/BTC items."""
        exp_spk_hex = p2tr_spk(decode_p2tr_address(clean_addr)).hex()
        raw_list = self.list_address_utxos_raw(clean_addr, sat_hints=sat_hints, allow_chainstate_scan=True)
        if raw_list is None:
            return None

        live_by_op, confirming, resolved_3conf, parsed_cache = {}, [], [], {}
        for u in raw_list:
            tx_l, vo_i = str(u["txid"]).lower(), int(u["vout"])
            op = f"{tx_l}:{vo_i}"
            sats = int(u["sats_value"])
            spk_h = str(u.get("spk_hex") or exp_spk_hex).lower()
            if spk_h and spk_h != exp_spk_hex:
                continue
            live_by_op[op] = u

            bh, confs = resolve_utxo_confs(u, eff_tip)
            if not u.get("confirmed", bh > 0) or confs < MIN_L1_CONFIRMATIONS:
                confirming.append({
                    "outpoint": op, "txid": tx_l, "vout": vo_i,
                    "sats_value": sats, "nah_amount": int(u.get("nah_amount") or 0),
                    "confirmations": confs,
                })
                continue
            if sats < INTERNAL_CARRIER_SATS:
                continue

            n_amt, n_known, non_nah_tainted = self._resolve_utxo_confirmed_nah(
                u, tx_l, vo_i, bh, parsed_cache
            )
            resolved_3conf.append({
                "outpoint": op, "txid": tx_l, "vout": vo_i, "sats_value": sats,
                "nah_amount": n_amt, "nah_known": n_known,
                "non_nah_tainted": non_nah_tainted,
                "block_height": bh, "confirmations": confs,
            })

        return {"live_by_op": live_by_op, "confirming": confirming, "resolved_3conf": resolved_3conf}

    def list_verified_wallet_coins(self, address, sat_hints=()):
        """Lists 3-conf nah coins, burn-guarded plain-BTC fee coins & confirming coins for a wallet."""
        clean_a = normalize_p2tr_address(address, "Wallet address")
        eff_tip = self.require_synced_tip()
        scanned = self._scan_address_utxos_classified(clean_a, eff_tip, sat_hints=sat_hints)
        if scanned is None:
            raise ValueError(_UNREACHABLE_NODE_ERR)

        nah_coins, btc_fee_coins = [], []
        confirming_coins = scanned["confirming"]
        coin_keys = ("outpoint", "txid", "vout", "sats_value", "nah_amount", "block_height", "confirmations")

        for item in scanned["resolved_3conf"]:
            n_amt = item["nah_amount"]
            entry = {k: item[k] for k in coin_keys}
            if n_amt > 0:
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
        """Verifies a live 3-conf UTXO matching expected_spk (bytes or hex) and resolves its nah state."""
        tip = self.require_synced_tip() if eff_tip is None else int(eff_tip)
        tx_low, vo_i = _norm_outpoint_args(txid, vout)
        if not tx_low or vo_i > 65535:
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
        return {
            "outpoint": op, "txid": tx_low, "vout": vo_i,
            "sats_value": int(live["sats_value"]), "nah_amount": int(n_amt),
            "non_nah_tainted": bool(non_nah_tainted),
            "block_height": bh, "confirmations": confs,
        }

    def _collect_verified_user_inputs(
        self, user_address, raw_outpoints, max_inputs, item_label, check_fn
    ):
        clean_u = normalize_p2tr_address(user_address, "Wallet address")
        eff_tip = self.require_synced_tip()
        exp_spk_hex = p2tr_spk(decode_p2tr_address(clean_u)).hex()
        out = []
        for tx_low, vo_i in parse_user_outpoint_list(
            raw_outpoints, max_inputs=max_inputs, item_label=item_label
        ):
            coin = self.verify_confirmed_outpoint_for_spk(
                tx_low, vo_i, exp_spk_hex, eff_tip=eff_tip
            )
            tainted = bool(coin.pop("non_nah_tainted", False))
            check_fn(coin, tainted)
            out.append(coin)
        return out

    def verify_user_funding_inputs(self, user_address, raw_outpoints, allow_plain_btc=True):
        """Verifies 1..12 3-conf user coins for shared 2-of-2 opens (blocking non-nah Rune burns)."""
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
        """Verifies 1..4 3-conf 0-nah burn-guarded plain-BTC fee coins for Pocket withdrawals."""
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
        """Resolves (sats_value, spk_bytes) for a parent output via chainstate, raw tx, or Explorer JSON."""
        tx_l, vo_i = _norm_outpoint_args(txid, vout)
        if not tx_l:
            return None
        utx = self.get_live_outpoint(tx_l, vo_i, include_mempool=False)
        if isinstance(utx, dict) and utx.get("unspent") and utx.get("spk_hex"):
            try:
                return int(utx["sats_value"]), bytes.fromhex(str(utx["spk_hex"]))
            except ValueError:
                pass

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
            for hc in self._btc_http_clients():
                try:
                    tx_obj = hc.get_json(f"/tx/{tx_l}")
                except SyncBackendError:
                    continue
                _, sats, spk_h = extract_tx_vout_sats_and_spk(tx_obj, vo_i)
                if sats is not None and spk_h:
                    try:
                        return int(sats), bytes.fromhex(spk_h)
                    except ValueError:
                        continue
        return None

    def resolve_tx_input_prevouts(self, parsed_tx):
        """Resolves [(sats_value, spk_bytes), ...] for all inputs of a 0-conf or confirmed deposit tx."""
        ins = parsed_tx.get("inputs") if isinstance(parsed_tx, dict) else None
        if not ins:
            raise ValueError("Deposit transaction has no inputs")

        prevouts, raw_parent_cache = [], {}
        for in_tx, in_vo, _ in ins:
            tx_l, vo_i = str(in_tx).strip().lower(), int(in_vo)
            hit = self.resolve_parent_output_sats_and_spk(
                tx_l, vo_i,
                parsed_cache=raw_parent_cache,
                allow_explorer_json=True,
            )
            if hit is None:
                raise ValueError(
                    f"Could not verify deposit input coin {tx_l}:{vo_i} on Bitcoin — "
                    f"register your deposit before or immediately after broadcasting"
                )
            prevouts.append(hit)
        return prevouts

    def inspect_funding_outpoint(self, txid, vout, expected_spk, expected_sats, expected_nah):
        """Inspects a 2-of-2 funding or Pocket deposit outpoint for 3-conf activation or refund."""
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

    def scan_vault_l1_state(
        self, vault_address, known_vault_rows=(), known_sat_rows=(),
        blacklist_rows=(), inflight_spent_ops=(), now_ts=0,
    ):
        """Reconciles 3-conf Vault nah & BTC coins on L1 for db.prune_and_reconcile_l1()."""
        clean_v = normalize_p2tr_address(vault_address, "Vault address")
        eff_tip = self.get_consensus_tip()
        if eff_tip < RUNE_BLOCK:
            return None
        sat_hints = [str(r["outpoint"]).lower() for r in (known_sat_rows or ()) if r.get("outpoint")]
        scanned = self._scan_address_utxos_classified(clean_v, eff_tip, sat_hints=sat_hints)
        if scanned is None:
            return None

        ts = int(now_ts or time.time())
        inflight_set = {str(op).strip().lower() for op in (inflight_spent_ops or ())}
        live_by_op = scanned["live_by_op"]
        confirmed_nah, confirmed_sats, revived_vault_ops = [], [], []

        for item in scanned["resolved_3conf"]:
            op, n_amt = item["outpoint"], item["nah_amount"]
            if n_amt > 0:
                confirmed_nah.append((op, item["txid"], item["vout"], n_amt, item["sats_value"]))
                if op not in inflight_set:
                    revived_vault_ops.append(op)
            elif item["nah_known"] and not item["non_nah_tainted"]:
                confirmed_sats.append((op, item["txid"], item["vout"], item["sats_value"]))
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
                if is_3conf_spend(sp, eff_tip):
                    spent_ops.append(op)
                elif int(r.get("confirmed_l1", 0)) == 1:
                    conf_utx = self.get_live_outpoint(tx_l, vo_i, include_mempool=False)
                    if isinstance(conf_utx, dict) and not conf_utx.get("unspent") and sp.get("confirmed"):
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
            live = self.get_live_outpoint(tx_l, vo_i, include_mempool=True)
            if live is None:
                continue
            if live.get("unspent"):
                checked_unspent_bl.append(op)
                continue
            sp = self.get_outpoint_spend(tx_l, vo_i)
            if sp is None:
                continue
            if is_3conf_spend(sp, eff_tip):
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


__all__ = [
    "DEFAULT_FALLBACK_MEMPOOL_API", "FEE_CACHE_TTL_SEC", "FEE_STALE_MAX_SEC",
    "HTTP_TIMEOUT_SEC", "LOCAL_NAH_RO_POOL_MAX", "MAX_FUNDING_INPUTS",
    "MAX_HTTP_HEX_BYTES", "MAX_HTTP_JSON_BYTES", "MAX_MEMPOOL_SCAN_TXIDS",
    "NAH_RUNE_SPACED_NAME", "RECENT_BLOCK_CACHE_MAX",
    "RPC_SCANTXOUTSET_TIMEOUT_SEC", "RPC_TIMEOUT_SEC",
    "SCANTXOUTSET_CACHE_TTL_SEC", "StationSyncBase", "SyncBackendError",
    "TIP_CACHE_TTL_SEC", "clean_endpoint", "extract_tx_vout_list",
    "extract_tx_vout_sats_and_spk", "extract_vout_spk_hex", "is_3conf_spend",
    "parse_tx_hex_or_none",
]


if __name__ == "__main__":
    print(f"nah_back_sync.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
