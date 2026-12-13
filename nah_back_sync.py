#!/usr/bin/env python3
"""
nah_back_sync.py (v8.0 — Pruned Bitcoin Core RPC, nah_core v2.2 SQLite & Explorer Sync)
Sovereign-first timechain synchronization foundation (StationSyncBase) for the
nah Micro-Bank Station:
  1. Direct read-only SQLite binding (_LocalNahSqliteReader) to nah_core.py v2.2
     (nah_utxos, indexed_blocks, nah_meta) with O(1) tip lookup, O(log N) txid
     prefix scans, and 144-block spent undo-window resolution.
  2. Persistent keep-alive Bitcoin Core JSON-RPC client (_LocalBitcoinRpcClient)
     supporting .cookie and user/pass auth on pruned nodes (prune=550, txindex=0)
     with exact Decimal BTC->satoshi conversion, compact recent-block tx/outspend
     indexing, mutex-throttled scantxoutset discovery, and BIP-431 submitpackage.
  3. Bounded, metadata-SSRF-guarded Esplora/Explorer HTTP client (_ExplorerHttpClient)
     for zero-hardware Cloud VM mode and automatic hybrid failover.
Requires Files 1, 2, and 6 (nah_back_keys, nah_back_rules, nah_back_storage).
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
    MAX_CIRCULATING_NAHS, MAX_CONSENSUS_TX_HEX_BYTES, MAX_FEERATE_SAT_VB,
    MAX_SATS_SUPPLY, MIN_L1_CONFIRMATIONS, MIN_RELAY_FEERATE_SAT_VB,
    QUORUM_MAX_TIP_DELTA_BLOCKS, RUNE_BLOCK, STATION_VERSION,
    assert_not_symlink, confirmed_depth, is_hex64, parse_raw_segwit_tx,
    sha256d,
)
from nah_back_rules import (
    extract_json_block_height, extract_nah_amount, extract_node_tip_height,
    extract_utxo_txid_vout, is_loopback_peer, is_restricted_ip_address,
    match_vout_entry, normalize_nah_core_address,
    parse_package_broadcast_result, safe_nonneg_int, safe_pos_float,
    sanitize_log_str,
)
from nah_back_storage import open_readonly_sqlite_conn

# ==============================================================================
# IMMUTABLE SYNC, CACHE & TRANSPORT CONSTANTS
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

_DISABLED_TOKENS = frozenset(("", "none", "off", "false", "disabled", "0"))
_SATS_PER_BTC_DEC = Decimal("100000000")
_SAT_VB_PER_BTC_KVB_DEC = Decimal("100000")


class SyncBackendError(RuntimeError):
    """Raised when all configured Bitcoin / nah sync backends are unreachable."""


def _clean_endpoint(raw_val):
    s = str(raw_val or "").strip()
    if s.lower() in _DISABLED_TOKENS:
        return ""
    return s.rstrip("/")


def _btc_to_sats(val):
    if val is None or isinstance(val, bool):
        return None
    try:
        sats = int((Decimal(str(val)) * _SATS_PER_BTC_DEC).to_integral_value())
    except (InvalidOperation, ValueError):
        return None
    if sats < 0 or sats > MAX_SATS_SUPPLY:
        return None
    return sats


def _btc_kvb_to_sat_vb(val):
    if val is None or isinstance(val, bool):
        return None
    try:
        rate = float(Decimal(str(val)) * _SAT_VB_PER_BTC_KVB_DEC)
    except (InvalidOperation, ValueError):
        return None
    return safe_pos_float(rate, None)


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


# === 1. METADATA-SSRF-SAFE EXPLORER HTTP CLIENT ===
def _validate_explorer_url(url, allow_loopback=True):
    parts = urllib.parse.urlsplit(str(url or "").strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not host or scheme not in ("https", "http"):
        raise SyncBackendError("Invalid explorer endpoint URL")
    is_loop = is_loopback_peer(host)
    if scheme == "http" and not (is_loop and allow_loopback):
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
        self.base_url = _clean_endpoint(base_url)
        if self.base_url:
            _validate_explorer_url(self.base_url, allow_loopback=True)
        self._opener = urllib.request.build_opener(_SafeExplorerRedirectHandler())
        self._cap_lock = threading.Lock()
        self._nah_utxo_route = None
        self._nah_outpoint_route = None
        self._nah_status_route = None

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
        if code == 404:
            return None
        return txt.strip()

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
        with self._cap_lock:
            cached_route = self._nah_status_route
        routes = [cached_route] if cached_route else ["/nah/status", "/runes/status", "/status"]
        for rt in routes:
            obj = self.get_json(rt)
            if obj is not None:
                tip = extract_node_tip_height(obj)
                if tip > 0:
                    with self._cap_lock:
                        self._nah_status_route = rt
                    return int(tip)
        return self.fetch_btc_tip()

    def fetch_nah_address_map(self, clean_addr, btc_tip=0):
        """Fetches optional dedicated /nah/... UTXO records when exposed by the explorer."""
        with self._cap_lock:
            route_tpl = self._nah_utxo_route
        if route_tpl == "NONE":
            return {}
        candidates = (
            [route_tpl]
            if route_tpl
            else ["/nah/utxos/{addr}", "/nah/address/{addr}/utxos", "/nah/address/{addr}"]
        )
        for tpl in candidates:
            obj = self.get_json(tpl.format(addr=clean_addr))
            if obj is None:
                continue
            arr = (
                obj if isinstance(obj, list)
                else (obj.get("utxos") or obj.get("outputs") or obj.get("data"))
                if isinstance(obj, dict) else None
            )
            if isinstance(arr, list):
                with self._cap_lock:
                    self._nah_utxo_route = tpl
                out = {}
                for it in arr:
                    tl, vi = extract_utxo_txid_vout(it)
                    if tl and vi >= 0:
                        amt = extract_nah_amount(it)
                        bh = extract_json_block_height(it, btc_tip=btc_tip)
                        if amt is not None and amt > 0:
                            out[f"{tl}:{vi}"] = {"nah_amount": int(amt), "block_height": bh}
                return out
        with self._cap_lock:
            self._nah_utxo_route = "NONE"
        return {}

    def fetch_nah_outpoint(self, tx_low, vo_i, btc_tip=0):
        op = f"{tx_low}:{int(vo_i)}"
        with self._cap_lock:
            route_tpl = self._nah_outpoint_route
        if route_tpl != "NONE":
            candidates = (
                [route_tpl]
                if route_tpl
                else ["/nah/outpoint/{op}", "/nah/utxo/{op}"]
            )
            for tpl in candidates:
                obj = self.get_json(tpl.format(op=op))
                if isinstance(obj, dict):
                    with self._cap_lock:
                        self._nah_outpoint_route = tpl
                    amt = extract_nah_amount(obj)
                    return {
                        "nah_amount": int(amt or 0),
                        "block_height": extract_json_block_height(obj, btc_tip=btc_tip),
                        "address": normalize_nah_core_address(obj.get("address") or ""),
                    }
            with self._cap_lock:
                self._nah_outpoint_route = "NONE"

        tx_obj = self.get_json(f"/tx/{tx_low}")
        if not isinstance(tx_obj, dict):
            return None
        vouts = tx_obj.get("vout") if isinstance(tx_obj.get("vout"), list) else tx_obj.get("outputs")
        vo_obj = match_vout_entry(vouts, int(vo_i))
        if not isinstance(vo_obj, dict):
            return None
        has_rune_field = any(
            k in vo_obj for k in ("nah_amount", "amount_nah", "nah", "runes", "rune_id", "rune")
        )
        if not has_rune_field:
            return None
        return {
            "nah_amount": int(extract_nah_amount(vo_obj) or 0),
            "block_height": extract_json_block_height(tx_obj, btc_tip=btc_tip),
            "address": normalize_nah_core_address(
                vo_obj.get("scriptpubkey_address") or vo_obj.get("address") or ""
            ),
        }


# === 2. DIRECT nah_core.py v2.2 READ-ONLY SQLITE ADAPTER ===
class _LocalNahSqliteReader:
    """Thread-safe pooled read-only binding to nah_core.py v2.2 (nah_utxos, indexed_blocks, nah_meta)."""

    def __init__(self, db_path):
        raw = _clean_endpoint(db_path)
        self.db_path = os.path.abspath(os.path.expanduser(raw)) if raw else ""
        if self.db_path:
            assert_not_symlink(self.db_path)
        self._pool_lock = threading.Lock()
        self._pool = []
        self._meta_checked = False
        self._closed = False

    def close(self):
        with self._pool_lock:
            self._closed = True
            conns = list(self._pool)
            self._pool.clear()
        for c in conns:
            try:
                c.close()
            except sqlite3.Error:
                pass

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
                if conn is not None:
                    try:
                        conn.close()
                    except sqlite3.Error:
                        pass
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
        def _q(conn):
            row = conn.execute("SELECT MAX(height) FROM indexed_blocks").fetchone()
            return int(row[0]) if (row is not None and row[0] is not None) else 0

        return self._run_query(_q)

    def get_block_hash(self, height):
        h_i = int(height)

        def _q(conn):
            row = conn.execute(
                "SELECT block_hash FROM indexed_blocks WHERE height = ?", (h_i,)
            ).fetchone()
            return str(row[0]).strip().lower() if (row is not None and row[0]) else ""

        return self._run_query(_q)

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
                amt = int(r[1] or 0)
                bh = int(r[2] or 0)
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
        tx_l = str(txid or "").strip().lower()
        vo_i = int(vout)
        if not is_hex64(tx_l) or vo_i < 0:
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

    def find_tx_nah_records(self, txid):
        """O(log N) primary-key prefix range scan returning all nah_utxos rows for txid."""
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return []
        lo_key = f"{tx_l}:"
        hi_key = f"{tx_l};"

        def _q(conn):
            rows = conn.execute(
                "SELECT outpoint, address, amount, created_height, spent_height "
                "FROM nah_utxos WHERE outpoint >= ? AND outpoint < ?",
                (lo_key, hi_key),
            ).fetchall()
            out = []
            for r in rows:
                _, vi = extract_utxo_txid_vout(r[0])
                if vi >= 0:
                    out.append({
                        "outpoint": f"{tx_l}:{vi}",
                        "vout": vi,
                        "address": normalize_nah_core_address(r[1] or ""),
                        "nah_amount": min(MAX_CIRCULATING_NAHS, max(0, int(r[2] or 0))),
                        "block_height": int(r[3] or 0),
                        "spent_height": (int(r[4]) if r[4] is not None else None),
                    })
            return out

        return self._run_query(_q)

    def find_tx_block_height(self, txid):
        recs = self.find_tx_nah_records(txid)
        for r in recs:
            if int(r["block_height"]) >= RUNE_BLOCK:
                return int(r["block_height"])
        return 0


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
        self.rpc_url = _clean_endpoint(rpc_url)
        self.rpc_cookie = os.path.expanduser(str(rpc_cookie or "").strip())
        self.rpc_user = str(rpc_user or "").strip()
        self.rpc_pass = str(rpc_pass or "")

        parsed = urllib.parse.urlparse(self.rpc_url or DEFAULT_BTC_RPC_URL)
        self._scheme = (parsed.scheme or "http").lower()
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or (443 if self._scheme == "https" else 8332)
        self._path = parsed.path or "/"
        self._url_auth = (
            f"{parsed.username}:{parsed.password or ''}" if parsed.username else ""
        )
        if self.rpc_url and self._scheme == "http" and not is_loopback_peer(self._host):
            if is_restricted_ip_address(self._host, allow_private=True, allow_loopback=True):
                raise SyncBackendError("Invalid Bitcoin Core RPC host address")

        self._conn_pool_lock = threading.Lock()
        self._idle_conns = []
        self._hdr_lock = threading.Lock()
        self._bhash_heights = collections.OrderedDict()
        self._height_bhashes = collections.OrderedDict()
        self._blk_idx_lock = threading.Lock()
        self._blk_idx_cache = collections.OrderedDict()
        self._scan_lock = threading.Lock()
        self._scan_cache = collections.OrderedDict()
        self._submitpackage_supported = True
        self._closed = False

    def close(self):
        with self._conn_pool_lock:
            self._closed = True
            conns = list(self._idle_conns)
            self._idle_conns.clear()
        for c in conns:
            try:
                c.close()
            except Exception:
                pass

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
        b64 = base64.b64encode(cred.encode("utf-8")).decode("ascii")
        return f"Basic {b64}"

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
                    conn.close()
                    continue
                if status_code >= 400 and not txt.strip().startswith("{"):
                    conn.close()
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
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                raise
            except (http.client.HTTPException, OSError, ConnectionError, ValueError) as exc:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                if attempt == 1:
                    raise SyncBackendError(
                        f"Bitcoin Core RPC error ({method}): {sanitize_log_str(exc, 96)}"
                    ) from exc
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
            with self._hdr_lock:
                self._bhash_heights[bh_low] = int(h_i)
                while len(self._bhash_heights) > 512:
                    self._bhash_heights.popitem(last=False)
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
            with self._hdr_lock:
                self._bhash_heights[bhash] = h_i
                self._height_bhashes[h_i] = bhash
                while len(self._height_bhashes) > 256:
                    self._height_bhashes.popitem(last=False)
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

        entry = {
            "height": h_i,
            "block_hash": bhash,
            "txids32": txids32,
            "outspends": outspends,
        }
        # Only cache blocks near the live tip so historical height_hint lookups don't evict recent blocks
        if (int(tip_height) - h_i) <= RECENT_BLOCK_CACHE_MAX:
            with self._blk_idx_lock:
                self._blk_idx_cache[bhash] = entry
                while len(self._blk_idx_cache) > RECENT_BLOCK_CACHE_MAX:
                    self._blk_idx_cache.popitem(last=False)
        return entry

    def get_fee_estimates(self, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB):
        floor_r = max(MIN_RELAY_FEERATE_SAT_VB, float(min_relay_feerate))
        mem_min = floor_r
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
        econ = max(mem_min, rates.get("economy") or rates.get("hour") or rates.get("half_hour") or rates.get("fastest") or mem_min)
        hr = max(econ, rates.get("hour") or econ)
        half = max(hr, rates.get("half_hour") or hr)
        fast = max(half, rates.get("fastest") or half)
        return {
            "fastest_sat_vb": round(min(MAX_FEERATE_SAT_VB, fast), 3),
            "half_hour_sat_vb": round(min(MAX_FEERATE_SAT_VB, half), 3),
            "hour_sat_vb": round(min(MAX_FEERATE_SAT_VB, hr), 3),
            "economy_sat_vb": round(min(MAX_FEERATE_SAT_VB, econ), 3),
            "minimum_sat_vb": round(min(MAX_FEERATE_SAT_VB, mem_min), 3),
        }

    def get_txout(self, txid, vout, include_mempool=True, tip_height=0):
        tx_l = str(txid or "").strip().lower()
        vo_i = int(vout)
        if not is_hex64(tx_l) or vo_i < 0:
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
        candidates = []
        if int(height_hint) >= RUNE_BLOCK:
            candidates.append(int(height_hint))
        if nah_reader is not None:
            try:
                nh = nah_reader.find_tx_block_height(tx_low)
                if nh >= RUNE_BLOCK and nh not in candidates:
                    candidates.append(nh)
            except SyncBackendError:
                pass
        lo_h = max(RUNE_BLOCK, int(tip_height) - RECENT_BLOCK_CACHE_MAX + 1)
        for h in range(int(tip_height), lo_h - 1, -1):
            if h not in candidates:
                candidates.append(h)

        for h in candidates:
            if h > int(tip_height):
                continue
            idx_ent = self._get_or_parse_block_index(h, tip_height, nah_reader=nah_reader)
            if idx_ent is not None and tx_be in idx_ent["txids32"]:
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

        eff_tip = int(tip_height) if int(tip_height) > 0 else self.get_chain_info()["btc_tip"]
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
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return {"seen": False, "confirmed": False, "block_height": 0, "confirmations": 0, "block_hash": ""}

        eff_tip = int(tip_height) if int(tip_height) > 0 else self.get_chain_info()["btc_tip"]
        try:
            verbose = self.call("getrawtransaction", [tx_l, True])
            if isinstance(verbose, dict):
                confs = safe_nonneg_int(verbose.get("confirmations")) or 0
                bhash = str(verbose.get("blockhash") or "").strip().lower()
                bh = self._resolve_block_height(bhash) if (confs > 0 and bhash) else (
                    (eff_tip - confs + 1) if (confs > 0 and eff_tip >= confs) else 0
                )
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

        # Fast path on txindex=0: probe chainstate outputs 0..2 via O(1) gettxout(..., include_mempool=False)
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
            confs = confirmed_depth(bh, eff_tip)
            return {
                "seen": True,
                "confirmed": True,
                "block_height": bh,
                "confirmations": confs,
                "block_hash": bhash,
            }
        return {"seen": False, "confirmed": False, "block_height": 0, "confirmations": 0, "block_hash": ""}

    def _find_mempool_spender(self, tx_low, vo_i):
        try:
            ent = self.call("getmempoolentry", [tx_low])
            if isinstance(ent, dict) and isinstance(ent.get("spentby"), list):
                for child_tx in ent["spentby"]:
                    c_low = str(child_tx or "").strip().lower()
                    if not is_hex64(c_low):
                        continue
                    c_hex = self.get_raw_tx_hex(c_low)
                    if not c_hex:
                        continue
                    try:
                        parsed = parse_raw_segwit_tx(c_hex, consensus_permissive=True)
                    except ValueError:
                        continue
                    if any(it == tx_low and int(iv) == int(vo_i) for it, iv, _ in parsed["inputs"]):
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
            if not isinstance(raw_h, str) or not raw_h:
                continue
            try:
                parsed = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            except ValueError:
                continue
            if any(it == tx_low and int(iv) == int(vo_i) for it, iv, _ in parsed["inputs"]):
                return c_low
        return ""

    def get_outpoint_spend(self, txid, vout, tip_height=0, height_hint=0, nah_reader=None):
        tx_l = str(txid or "").strip().lower()
        vo_i = int(vout)
        if not is_hex64(tx_l) or vo_i < 0:
            return {"spent": False, "parent_seen": False}

        eff_tip = int(tip_height) if int(tip_height) > 0 else self.get_chain_info()["btc_tip"]
        live = self.get_txout(tx_l, vo_i, include_mempool=True, tip_height=eff_tip)
        if live.get("unspent"):
            return {"spent": False, "parent_seen": True}

        # Confirmed on chainstate but missing when mempool is overlaid -> 100% spent in 0-conf mempool
        conf_only = self.get_txout(tx_l, vo_i, include_mempool=False, tip_height=eff_tip)
        if conf_only.get("unspent"):
            sp_tx = self._find_mempool_spender(tx_l, vo_i)
            return {
                "spent": True,
                "parent_seen": True,
                "spending_txid": sp_tx,
                "confirmed": False,
                "block_height": 0,
            }

        # Check if parent is unconfirmed in mempool and spent in mempool
        sp_mem = self._find_mempool_spender(tx_l, vo_i)
        if sp_mem:
            return {
                "spent": True,
                "parent_seen": True,
                "spending_txid": sp_mem,
                "confirmed": False,
                "block_height": 0,
            }

        op_key = bytes.fromhex(tx_l) + vo_i.to_bytes(4, "little")
        candidates = []
        if nah_reader is not None:
            try:
                nrec = nah_reader.get_outpoint_nah_record(tx_l, vo_i)
                if nrec is not None and nrec.get("spent_height") is not None:
                    candidates.append(int(nrec["spent_height"]))
            except SyncBackendError:
                pass

        lo_h = max(
            RUNE_BLOCK,
            int(height_hint) if int(height_hint) >= RUNE_BLOCK else (eff_tip - RECENT_BLOCK_CACHE_MAX + 1),
            eff_tip - RECENT_BLOCK_CACHE_MAX + 1,
        )
        for h in range(eff_tip, lo_h - 1, -1):
            if h not in candidates:
                candidates.append(h)

        for h in candidates:
            if h > eff_tip:
                continue
            idx_ent = self._get_or_parse_block_index(h, eff_tip, nah_reader=nah_reader)
            if idx_ent is not None:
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
        eff_tip = int(tip_height) if int(tip_height) > 0 else self.get_chain_info()["btc_tip"]

        with self._scan_lock:
            cached = self._scan_cache.get(clean_a)
            if cached is not None and (now_m - cached[0]) < SCANTXOUTSET_CACHE_TTL_SEC and cached[1] == eff_tip:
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
                self._scan_cache[clean_a] = (time.monotonic(), eff_tip, raw_items)
                while len(self._scan_cache) > 64:
                    self._scan_cache.popitem(last=False)

        out = []
        for it in raw_items:
            if not isinstance(it, dict):
                continue
            tx_l = str(it.get("txid") or "").strip().lower()
            vo_i = safe_nonneg_int(it.get("vout"))
            sats = _btc_to_sats(it.get("amount"))
            bh = safe_nonneg_int(it.get("height")) or 0
            if not is_hex64(tx_l) or vo_i is None or sats is None:
                continue
            # Filter out coins spent in 0-conf mempool since chainstate scan
            live = self.get_txout(tx_l, int(vo_i), include_mempool=True, tip_height=eff_tip)
            if not live.get("unspent"):
                continue
            out.append({
                "outpoint": f"{tx_l}:{int(vo_i)}",
                "txid": tx_l,
                "vout": int(vo_i),
                "sats_value": int(live["sats_value"]),
                "spk_hex": live["spk_hex"],
                "confirmed": True,
                "block_height": int(bh or live["block_height"]),
            })
        return out

    def broadcast_tx(self, raw_tx_hex):
        clean_h = str(raw_tx_hex or "").strip().lower()
        parsed = parse_raw_segwit_tx(clean_h, consensus_permissive=False)
        tx_l = parsed["txid"]
        try:
            res = self.call("sendrawtransaction", [clean_h])
            ret_tx = str(res or tx_l).strip().lower()
            return {
                "accepted": True,
                "txid": (ret_tx if is_hex64(ret_tx) else tx_l),
                "already_known": False,
                "conflict": False,
                "fee_too_low": False,
                "transient": False,
                "error": "",
            }
        except _RpcMethodError as exc:
            already, conflict, fee_low = _classify_broadcast_error(exc.rpc_message)
            if already:
                return {
                    "accepted": True,
                    "txid": tx_l,
                    "already_known": True,
                    "conflict": False,
                    "fee_too_low": False,
                    "transient": False,
                    "error": "",
                }
            return {
                "accepted": False,
                "txid": tx_l,
                "already_known": False,
                "conflict": conflict,
                "fee_too_low": fee_low,
                "transient": False,
                "error": sanitize_log_str(exc.rpc_message, 140),
            }

    def broadcast_package(self, tx_hex_list):
        txs = [str(h or "").strip().lower() for h in (tx_hex_list or ()) if str(h or "").strip()]
        if len(txs) < 2:
            raise ValueError("Package broadcast requires at least 2 transactions")
        if self._submitpackage_supported:
            try:
                res = self.call("submitpackage", [txs])
                st, err_s = parse_package_broadcast_result(
                    json.dumps(res or {}), expected_tx_count=len(txs)
                )
                if st == "ACCEPTED":
                    return {"accepted": True, "status": "ACCEPTED", "error": ""}
                already, _, _ = _classify_broadcast_error(err_s)
                if already:
                    return {"accepted": True, "status": "ACCEPTED", "error": ""}
                return {"accepted": False, "status": st, "error": err_s}
            except _RpcMethodError as exc:
                if exc.code == -32601:
                    self._submitpackage_supported = False
                else:
                    already, _, _ = _classify_broadcast_error(exc.rpc_message)
                    if already:
                        return {"accepted": True, "status": "ACCEPTED", "error": ""}
                    return {
                        "accepted": False,
                        "status": "REJECTED",
                        "error": sanitize_log_str(exc.rpc_message, 140),
                    }
        return None


# === 4. UNIFIED SOVEREIGN-FIRST / CLOUD-FAILOVER SYNC ENGINE ===
class StationSyncBase:
    """Unified Sovereign local-node + Explorer failover transport for StationNodeClient."""

    def __init__(self, cfg=None):
        self._cfg_lock = threading.RLock()
        self.cfg = cfg

        nah_db = _clean_endpoint(getattr(cfg, "nah_core_db", DEFAULT_NAH_CORE_DB) if cfg is not None else "")
        rpc_url = _clean_endpoint(getattr(cfg, "btc_rpc_url", DEFAULT_BTC_RPC_URL) if cfg is not None else "")
        rpc_cookie = getattr(cfg, "btc_rpc_cookie", "") if cfg is not None else ""
        rpc_user = getattr(cfg, "btc_rpc_user", "") if cfg is not None else ""
        rpc_pass = getattr(cfg, "btc_rpc_pass", "") if cfg is not None else ""
        exp_url = _clean_endpoint(getattr(cfg, "explorer_api", DEFAULT_EXPLORER_API) if cfg is not None else DEFAULT_EXPLORER_API)
        mem_url = _clean_endpoint(
            getattr(cfg, "fallback_mempool_api", DEFAULT_FALLBACK_MEMPOOL_API) if cfg is not None else DEFAULT_FALLBACK_MEMPOOL_API
        )

        self._local_nah = _LocalNahSqliteReader(nah_db) if nah_db else None
        self._local_rpc = (
            _LocalBitcoinRpcClient(rpc_url, rpc_cookie=rpc_cookie, rpc_user=rpc_user, rpc_pass=rpc_pass)
            if rpc_url else None
        )
        self._explorer = _ExplorerHttpClient(exp_url) if exp_url else None
        self._mempool = (
            _ExplorerHttpClient(mem_url)
            if (mem_url and mem_url != exp_url) else None
        )

        self._tip_lock = threading.Lock()
        self._tip_cache = {"mono": 0.0, "state": None}
        self._fee_lock = threading.Lock()
        self._fee_cache = {"mono": 0.0, "rates": None}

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
        if self._local_nah is not None:
            self._local_nah.close()
        if self._local_rpc is not None:
            self._local_rpc.close()

    def _min_relay_floor(self):
        with self._cfg_lock:
            c = self.cfg
        if c is not None and hasattr(c, "relay_feerate_floor"):
            return max(MIN_RELAY_FEERATE_SAT_VB, float(c.relay_feerate_floor()))
        raw = getattr(c, "min_relay_feerate", MIN_RELAY_FEERATE_SAT_VB) if c is not None else MIN_RELAY_FEERATE_SAT_VB
        return max(MIN_RELAY_FEERATE_SAT_VB, float(raw or MIN_RELAY_FEERATE_SAT_VB))

    def _btc_http_clients(self):
        out = []
        if self._explorer is not None:
            out.append(self._explorer)
        if self._mempool is not None:
            out.append(self._mempool)
        return out

    def get_sync_state(self, force_refresh=False):
        now_m = time.monotonic()
        if not force_refresh:
            with self._tip_lock:
                st = self._tip_cache["state"]
                if st is not None and (now_m - self._tip_cache["mono"]) < TIP_CACHE_TTL_SEC:
                    return dict(st)

        btc_tip, ibd = 0, False
        if self._local_rpc is not None:
            try:
                ci = self._local_rpc.get_chain_info()
                btc_tip = int(ci["btc_tip"])
                ibd = bool(ci["ibd"])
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
        with self._tip_lock:
            self._tip_cache = {"mono": time.monotonic(), "state": state}
        return dict(state)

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
            with self._fee_lock:
                cached = self._fee_cache["rates"]
                if cached is not None and (now_m - self._fee_cache["mono"]) < FEE_CACHE_TTL_SEC:
                    return dict(cached)

        parsed = None
        if self._local_rpc is not None:
            try:
                parsed = self._local_rpc.get_fee_estimates(min_relay_feerate=floor_r)
            except SyncBackendError:
                parsed = None

        if parsed is None:
            for hc in (
                [self._mempool, self._explorer]
                if self._mempool is not None else [self._explorer]
            ):
                if hc is None:
                    continue
                parsed = self._fetch_http_fees(hc, floor_r)
                if parsed is not None:
                    break

        if parsed is None:
            with self._fee_lock:
                stale = self._fee_cache["rates"]
                if stale is not None and (now_m - self._fee_cache["mono"]) < FEE_STALE_MAX_SEC:
                    return dict(stale)
            def_base = max(floor_r, 1.5)
            parsed = {
                "fastest_sat_vb": round(max(def_base, 2.0), 3),
                "half_hour_sat_vb": round(def_base, 3),
                "hour_sat_vb": round(def_base, 3),
                "economy_sat_vb": round(max(floor_r, 1.0), 3),
                "minimum_sat_vb": round(floor_r, 3),
            }

        snap = {**parsed, "updated_at": int(time.time())}
        with self._fee_lock:
            self._fee_cache = {"mono": time.monotonic(), "rates": snap}
        return dict(snap)

    @staticmethod
    def _fetch_http_fees(hc, floor_r):
        try:
            rec = hc.get_json("/v1/fees/recommended")
            if isinstance(rec, dict) and rec.get("halfHourFee") is not None:
                m_min = max(floor_r, safe_pos_float(rec.get("minimumFee"), floor_r))
                econ = max(m_min, safe_pos_float(rec.get("economyFee"), m_min))
                hr = max(econ, safe_pos_float(rec.get("hourFee"), econ))
                half = max(hr, safe_pos_float(rec.get("halfHourFee"), hr))
                fast = max(half, safe_pos_float(rec.get("fastestFee"), half))
                return {
                    "fastest_sat_vb": round(min(MAX_FEERATE_SAT_VB, fast), 3),
                    "half_hour_sat_vb": round(min(MAX_FEERATE_SAT_VB, half), 3),
                    "hour_sat_vb": round(min(MAX_FEERATE_SAT_VB, hr), 3),
                    "economy_sat_vb": round(min(MAX_FEERATE_SAT_VB, econ), 3),
                    "minimum_sat_vb": round(min(MAX_FEERATE_SAT_VB, m_min), 3),
                }
        except SyncBackendError:
            pass

        try:
            est = hc.get_json("/fee-estimates")
            if isinstance(est, dict) and est:
                m_min = max(floor_r, safe_pos_float(est.get("144") or est.get("504"), floor_r))
                econ = max(m_min, safe_pos_float(est.get("12") or est.get("25"), m_min))
                hr = max(econ, safe_pos_float(est.get("6"), econ))
                half = max(hr, safe_pos_float(est.get("3") or est.get("2"), hr))
                fast = max(half, safe_pos_float(est.get("1"), half))
                return {
                    "fastest_sat_vb": round(min(MAX_FEERATE_SAT_VB, fast), 3),
                    "half_hour_sat_vb": round(min(MAX_FEERATE_SAT_VB, half), 3),
                    "hour_sat_vb": round(min(MAX_FEERATE_SAT_VB, hr), 3),
                    "economy_sat_vb": round(min(MAX_FEERATE_SAT_VB, econ), 3),
                    "minimum_sat_vb": round(min(MAX_FEERATE_SAT_VB, m_min), 3),
                }
        except SyncBackendError:
            pass
        return None

    def get_raw_tx_hex(self, txid, height_hint=0):
        """Returns raw tx hex, '' if authoritatively missing, or None if all backends failed."""
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return ""
        tip = self.get_sync_state()["btc_tip"]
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
        tx_l = str(txid or "").strip().lower()
        if not is_hex64(tx_l):
            return {"seen": False, "confirmed": False, "block_height": 0, "confirmations": 0}
        st_sync = self.get_sync_state()
        btc_tip = int(st_sync["btc_tip"])
        eff_tip = int(st_sync["effective_tip"] or btc_tip)
        any_healthy = False

        if self._local_rpc is not None:
            try:
                res = self._local_rpc.get_tx_status(
                    tx_l, tip_height=btc_tip, height_hint=height_hint, nah_reader=self._local_nah
                )
                any_healthy = True
                if res["seen"]:
                    bh = int(res["block_height"])
                    confs = confirmed_depth(bh, eff_tip) if (res["confirmed"] and bh > 0) else int(res["confirmations"])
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
                    is_conf = bool(bh > 0)
                    confs = confirmed_depth(bh, eff_tip) if is_conf else 0
                    return {
                        "seen": True,
                        "confirmed": is_conf,
                        "block_height": bh,
                        "confirmations": confs,
                    }
            except SyncBackendError:
                continue

        if not any_healthy:
            return None
        return {"seen": False, "confirmed": False, "block_height": 0, "confirmations": 0}

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        """Returns live unspent coin info {'unspent': bool, ...}, or None on backend outage."""
        tx_l = str(txid or "").strip().lower()
        vo_i = safe_nonneg_int(vout)
        if not is_hex64(tx_l) or vo_i is None:
            return {"unspent": False}
        st_sync = self.get_sync_state()
        btc_tip = int(st_sync["btc_tip"])
        eff_tip = int(st_sync["effective_tip"] or btc_tip)

        if self._local_rpc is not None:
            try:
                utx = self._local_rpc.get_txout(
                    tx_l, int(vo_i), include_mempool=include_mempool, tip_height=btc_tip
                )
                if utx.get("unspent"):
                    bh = int(utx["block_height"])
                    utx["confirmations"] = (
                        confirmed_depth(bh, eff_tip) if (utx["confirmed"] and bh > 0) else 0
                    )
                return utx
            except SyncBackendError:
                pass

        for hc in self._btc_http_clients():
            try:
                tx_obj = hc.get_json(f"/tx/{tx_l}")
                if tx_obj is None:
                    return {"unspent": False}
                vouts = tx_obj.get("vout") if isinstance(tx_obj.get("vout"), list) else tx_obj.get("outputs")
                vo_obj = match_vout_entry(vouts, int(vo_i))
                if not isinstance(vo_obj, dict):
                    return {"unspent": False}

                sp_obj = hc.get_json(f"/tx/{tx_l}/outspend/{int(vo_i)}")
                if isinstance(sp_obj, dict) and bool(sp_obj.get("spent")):
                    sp_bh = extract_json_block_height(sp_obj, btc_tip=btc_tip)
                    if include_mempool or sp_bh > 0:
                        return {"unspent": False}

                sats = safe_nonneg_int(
                    vo_obj.get("value") if vo_obj.get("value") is not None else vo_obj.get("sats_value")
                )
                if sats is None and vo_obj.get("value") is not None:
                    sats = _btc_to_sats(vo_obj.get("value"))
                spk_hex = str(
                    vo_obj.get("scriptpubkey")
                    or (vo_obj.get("scriptPubKey", {}).get("hex") if isinstance(vo_obj.get("scriptPubKey"), dict) else "")
                    or ""
                ).strip().lower()
                if sats is None or not spk_hex:
                    return {"unspent": False}
                bh = extract_json_block_height(tx_obj, btc_tip=btc_tip)
                is_conf = bool(bh > 0)
                return {
                    "unspent": True,
                    "sats_value": int(sats),
                    "spk_hex": spk_hex,
                    "address": normalize_nah_core_address(
                        vo_obj.get("scriptpubkey_address") or vo_obj.get("address") or ""
                    ),
                    "confirmed": is_conf,
                    "block_height": bh,
                    "confirmations": (confirmed_depth(bh, eff_tip) if is_conf else 0),
                }
            except SyncBackendError:
                continue
        return None

    def get_outpoint_spend(self, txid, vout, height_hint=0):
        """Returns {'spent': bool, 'parent_seen': bool, 'spending_txid': str, ...} or None on outage."""
        tx_l = str(txid or "").strip().lower()
        vo_i = safe_nonneg_int(vout)
        if not is_hex64(tx_l) or vo_i is None:
            return {"spent": False, "parent_seen": False}
        btc_tip = int(self.get_sync_state()["btc_tip"])

        if self._local_rpc is not None:
            try:
                res = self._local_rpc.get_outpoint_spend(
                    tx_l, int(vo_i), tip_height=btc_tip,
                    height_hint=height_hint, nah_reader=self._local_nah,
                )
                if not res.get("spent") or res.get("spending_txid") or not self._btc_http_clients():
                    return res
            except SyncBackendError:
                pass

        for hc in self._btc_http_clients():
            try:
                sp_obj = hc.get_json(f"/tx/{tx_l}/outspend/{int(vo_i)}")
                if sp_obj is None:
                    return {"spent": False, "parent_seen": False}
                if isinstance(sp_obj, dict) and bool(sp_obj.get("spent")):
                    sp_tx = str(sp_obj.get("txid") or "").strip().lower()
                    sp_bh = extract_json_block_height(sp_obj, btc_tip=btc_tip)
                    return {
                        "spent": True,
                        "parent_seen": True,
                        "spending_txid": (sp_tx if is_hex64(sp_tx) else ""),
                        "confirmed": bool(sp_bh > 0),
                        "block_height": int(sp_bh),
                    }
                tx_obj = hc.get_json(f"/tx/{tx_l}")
                return {"spent": False, "parent_seen": bool(isinstance(tx_obj, dict))}
            except SyncBackendError:
                continue
        return None

    def lookup_nah_outpoint_raw(self, txid, vout):
        """Returns authoritative nah_core / indexer record {'nah_amount', 'block_height', ...} or None."""
        tx_l = str(txid or "").strip().lower()
        vo_i = safe_nonneg_int(vout)
        if not is_hex64(tx_l) or vo_i is None:
            return None
        if self._local_nah is not None:
            try:
                rec = self._local_nah.get_outpoint_nah_record(tx_l, int(vo_i))
                if rec is not None:
                    return rec
                # Authoritatively 0 nah if the block is already indexed by local nah_core
                st = self.get_tx_status(tx_l)
                if (
                    st is not None
                    and st.get("confirmed")
                    and int(st["block_height"]) >= RUNE_BLOCK
                    and int(st["block_height"]) <= int(self._local_nah.get_synced_tip())
                ):
                    return {
                        "outpoint": f"{tx_l}:{int(vo_i)}",
                        "address": "",
                        "nah_amount": 0,
                        "block_height": int(st["block_height"]),
                        "spent_height": None,
                    }
            except SyncBackendError:
                pass

        if self._explorer is not None:
            try:
                btc_tip = int(self.get_sync_state()["btc_tip"])
                return self._explorer.fetch_nah_outpoint(tx_l, int(vo_i), btc_tip=btc_tip)
            except SyncBackendError:
                return None
        return None

    def list_address_utxos_raw(self, address, sat_hints=(), allow_chainstate_scan=True):
        """Lists unspent nah and plain-BTC UTXOs at address across Sovereign or Explorer backends."""
        clean_a = normalize_nah_core_address(address)
        if not clean_a:
            return None
        st_sync = self.get_sync_state()
        btc_tip = int(st_sync["btc_tip"])
        eff_tip = int(st_sync["effective_tip"] or btc_tip)
        merged = {}
        any_source_ok = False

        # 1. Sovereign path: O(1) nah_core SQLite query + gettxout verification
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
                    merged[nr["outpoint"]] = {
                        "outpoint": nr["outpoint"],
                        "txid": nr["txid"],
                        "vout": int(nr["vout"]),
                        "sats_value": int(live["sats_value"]),
                        "spk_hex": live["spk_hex"],
                        "nah_amount": int(nr["nah_amount"]),
                        "nah_known": True,
                        "confirmed": bool(bh >= RUNE_BLOCK),
                        "block_height": bh,
                        "confirmations": (confirmed_depth(bh, eff_tip) if bh >= RUNE_BLOCK else 0),
                    }
            except SyncBackendError:
                pass

            # Verify any explicit plain-BTC sat_hints via O(1) gettxout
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
                nrec = self.lookup_nah_outpoint_raw(tl, vi)
                bh = int(live["block_height"])
                merged[op] = {
                    "outpoint": op,
                    "txid": tl,
                    "vout": vi,
                    "sats_value": int(live["sats_value"]),
                    "spk_hex": live["spk_hex"],
                    "nah_amount": (int(nrec["nah_amount"]) if nrec is not None else 0),
                    "nah_known": bool(nrec is not None and live["confirmed"]),
                    "confirmed": bool(live["confirmed"]),
                    "block_height": bh,
                    "confirmations": (confirmed_depth(bh, eff_tip) if (live["confirmed"] and bh > 0) else 0),
                }

            # Fallback to throttled scantxoutset when no Explorer API and no sat_hints were supplied
            if allow_chainstate_scan and self._explorer is None and not sat_hints:
                try:
                    scanned = self._local_rpc.list_confirmed_address_utxos(clean_a, tip_height=btc_tip)
                    any_source_ok = True
                    for sc in scanned:
                        op = sc["outpoint"]
                        if op in merged:
                            continue
                        nrec = self.lookup_nah_outpoint_raw(sc["txid"], sc["vout"])
                        bh = int(sc["block_height"])
                        merged[op] = {
                            "outpoint": op,
                            "txid": sc["txid"],
                            "vout": int(sc["vout"]),
                            "sats_value": int(sc["sats_value"]),
                            "spk_hex": sc["spk_hex"],
                            "nah_amount": (int(nrec["nah_amount"]) if nrec is not None else 0),
                            "nah_known": bool(nrec is not None),
                            "confirmed": True,
                            "block_height": bh,
                            "confirmations": (confirmed_depth(bh, eff_tip) if bh > 0 else 0),
                        }
                except SyncBackendError:
                    pass

        # 2. Explorer / Cloud VM path (or hybrid plain-BTC discovery supplement)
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
                        has_inline_rune = any(
                            k in it for k in ("nah_amount", "amount_nah", "nah", "runes", "rune_id", "rune")
                        )
                        if op in nah_map:
                            n_amt = int(nah_map[op]["nah_amount"])
                            n_known = True
                            bh = bh or int(nah_map[op]["block_height"])
                        elif has_inline_rune:
                            n_amt = int(extract_nah_amount(it) or 0)
                            n_known = True
                        elif self._local_nah is not None and bh >= RUNE_BLOCK:
                            nrec = self.lookup_nah_outpoint_raw(tl, vi)
                            n_amt = int(nrec["nah_amount"]) if nrec is not None else 0
                            n_known = bool(nrec is not None)
                        else:
                            n_amt = 0
                            n_known = bool(nah_map or self._explorer._nah_utxo_route not in (None, "NONE"))

                        merged[op] = {
                            "outpoint": op,
                            "txid": tl,
                            "vout": vi,
                            "sats_value": int(sats),
                            "spk_hex": str(it.get("scriptpubkey") or "").strip().lower(),
                            "nah_amount": n_amt,
                            "nah_known": n_known,
                            "confirmed": bool(bh > 0),
                            "block_height": bh,
                            "confirmations": (confirmed_depth(bh, eff_tip) if bh > 0 else 0),
                        }
            except SyncBackendError:
                pass

        if not any_source_ok:
            return None
        return list(merged.values())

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
                btc_tip = int(self.get_sync_state()["btc_tip"])
                utxos = self._local_rpc.list_confirmed_address_utxos(clean_a, tip_height=btc_tip)
                txs = []
                seen = set()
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
        clean_h = str(raw_tx_hex or "").strip().lower()
        parsed = parse_raw_segwit_tx(clean_h, consensus_permissive=False)
        tx_l = parsed["txid"]
        last_err = "No Bitcoin broadcast backend is reachable"
        any_responded = False

        if self._local_rpc is not None:
            try:
                res = self._local_rpc.broadcast_tx(clean_h)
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
                    return {
                        "accepted": True,
                        "txid": (clean_b if is_hex64(clean_b) else tx_l),
                        "already_known": False,
                        "conflict": False,
                        "fee_too_low": False,
                        "transient": False,
                        "error": "",
                    }
                already, conflict, fee_low = _classify_broadcast_error(body)
                if already:
                    return {
                        "accepted": True,
                        "txid": tx_l,
                        "already_known": True,
                        "conflict": False,
                        "fee_too_low": False,
                        "transient": False,
                        "error": "",
                    }
                return {
                    "accepted": False,
                    "txid": tx_l,
                    "already_known": False,
                    "conflict": conflict,
                    "fee_too_low": fee_low,
                    "transient": False,
                    "error": sanitize_log_str(body, 140),
                }
            except SyncBackendError as exc:
                last_err = sanitize_log_str(exc, 140)

        return {
            "accepted": False,
            "txid": tx_l,
            "already_known": False,
            "conflict": False,
            "fee_too_low": False,
            "transient": (not any_responded),
            "error": last_err,
        }

    def broadcast_or_raise(self, raw_tx_hex, label="Transaction"):
        res = self.broadcast_raw_tx(raw_tx_hex)
        if not res["accepted"]:
            raise ValueError(
                f"{label} broadcast was rejected by the Bitcoin network: {res['error'] or 'unknown error'}"
            )
        return res["txid"]

    def broadcast_1p1c_package(self, parent_hex, child_hex):
        """Broadcasts a BIP-431 v3 1-parent-1-child package via submitpackage or /txs/package."""
        p_hex = str(parent_hex or "").strip().lower()
        c_hex = str(child_hex or "").strip().lower()
        parse_raw_segwit_tx(p_hex, consensus_permissive=False)
        parse_raw_segwit_tx(c_hex, consensus_permissive=False)

        if self._local_rpc is not None:
            try:
                pkg_res = self._local_rpc.broadcast_package([p_hex, c_hex])
                if pkg_res is not None:
                    return pkg_res
            except SyncBackendError:
                pass

        payload = json.dumps([p_hex, c_hex], separators=(",", ":")).encode("ascii")
        for hc in (
            [self._mempool, self._explorer]
            if self._mempool is not None else [self._explorer]
        ):
            if hc is None:
                continue
            for path in ("/txs/package", "/v1/txs/package"):
                try:
                    code, body = hc.post_raw(path, payload, content_type="application/json")
                    if code in (404, 405):
                        continue
                    st, err_s = parse_package_broadcast_result(body, expected_tx_count=2)
                    if st == "ACCEPTED":
                        return {"accepted": True, "status": "ACCEPTED", "error": ""}
                    already, _, _ = _classify_broadcast_error(err_s or body)
                    if already:
                        return {"accepted": True, "status": "ACCEPTED", "error": ""}
                    if code >= 400:
                        return {"accepted": False, "status": "REJECTED", "error": sanitize_log_str(err_s or body, 140)}
                except SyncBackendError:
                    continue

        # Sequential fallback if package relay RPC/REST is unavailable
        r_parent = self.broadcast_raw_tx(p_hex)
        if not r_parent["accepted"]:
            return {"accepted": False, "status": "REJECTED", "error": r_parent["error"]}
        r_child = self.broadcast_raw_tx(c_hex)
        return {
            "accepted": bool(r_child["accepted"]),
            "status": ("ACCEPTED" if r_child["accepted"] else "REJECTED"),
            "error": r_child["error"],
        }


__all__ = [
    "DEFAULT_FALLBACK_MEMPOOL_API", "FEE_CACHE_TTL_SEC", "FEE_STALE_MAX_SEC",
    "HTTP_TIMEOUT_SEC", "LOCAL_NAH_RO_POOL_MAX", "MAX_HTTP_HEX_BYTES",
    "MAX_HTTP_JSON_BYTES", "MAX_MEMPOOL_SCAN_TXIDS", "NAH_RUNE_SPACED_NAME",
    "RECENT_BLOCK_CACHE_MAX", "RPC_SCANTXOUTSET_TIMEOUT_SEC",
    "RPC_TIMEOUT_SEC", "SCANTXOUTSET_CACHE_TTL_SEC", "StationSyncBase",
    "SyncBackendError", "TIP_CACHE_TTL_SEC",
]


if __name__ == "__main__":
    print(f"nah_back_sync.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
