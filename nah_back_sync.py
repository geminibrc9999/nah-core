#!/usr/bin/env python3
"""
nah_back_sync.py (v8.0 — Timechain Explorer/RPC Sync, Quorum Tips & Mempool Watcher)
Low-level Bitcoin timechain and nah explorer synchronization layer for the nah
Micro-Bank Station: redirect-blocking HTTP transport, role-namespaced
circuit-breaker health tracking with full fallback ordering across all Bitcoin
HTTP queries, strict nah-indexer verification with echoed address validation
and route caching, locked-prefix api.nahkahmotors.com + HTML-safe archival
mempool.space/api and blockstream.info/api failover (including non-definitive
HTTP 400/405/501 broadcast and package failover), sub-sat and Esplora
/fee-estimates feerate detection, spender block-height resolution on compact
outspend responses, 0-nah-safe lightweight UTXO polling, quiet-block-safe
index-preserving local nah-core SQLite queries, and IBD-gated pruned Bitcoin
Core JSON-RPC with verbosity-2 undo-prevout recovery, single-batch 12-output
chainstate confirmation lookups, active-chain-verified retained-block
spender/preimage recovery, and throttled 131k-tx LRU mempool spend indexing.
Requires Files 1, 2, and 7 (nah_back_keys, nah_back_rules, nah_back_storage).
"""

import base64
import collections
import json
import os
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from nah_back_keys import (
    DEFAULT_EXPLORER_API, MAX_CIRCULATING_NAHS, MAX_CONSENSUS_TX_HEX_BYTES,
    MAX_FEERATE_SAT_VB, MIN_RELAY_FEERATE_SAT_VB, QUORUM_MAX_TIP_DELTA_BLOCKS,
    RUNE_BLOCK, STATION_VERSION, assert_not_symlink, confirmed_depth,
    decode_p2tr_address, is_hex64, parse_raw_segwit_tx, zero_wipe_bytes,
)
from nah_back_rules import (
    extract_nah_amount, extract_node_tip_height, extract_utxo_txid_vout,
    is_loopback_peer, is_restricted_ip_address, normalize_nah_core_address,
    parse_ip_literal, parse_package_broadcast_result, safe_nonneg_int,
    safe_pos_float, sanitize_log_str,
)
from nah_back_storage import open_readonly_sqlite_conn

# ==============================================================================
# IMMUTABLE & TRANSPORT CONSTANTS
# ==============================================================================
INDEXER_UTXO_PAGE_CAP = 500
MAX_EXPLORER_JSON_BYTES = 4_194_304
MAX_RPC_BLOCK_JSON_BYTES = 33_554_432
TIP_CACHE_TTL_SEC = 4.0
FEERATE_CACHE_TTL_SEC = 20.0
CHAINSTATE_SCAN_CACHE_TTL_SEC = 6.0
CHAINSTATE_SCAN_LOCK_TIMEOUT_SEC = 8.0
RAW_TX_CACHE_MAX = 512
TX_CONF_CACHE_MAX = 512
MEMPOOL_BATCH_PARSE_LIMIT = 256
MEMPOOL_DELTA_SCAN_MIN_INTERVAL_SEC = 2.0
MEMPOOL_SEEN_CACHE_MAX = 131_072
MEMPOOL_SPENDS_CACHE_MAX = 262_144
PRUNED_RECENT_BLOCK_SCAN_MAX = 288
PRUNED_BLIND_BLOCK_SCAN_MAX = 36
PRUNED_BLOCK_SCAN_CACHE_MAX = 288
PRUNED_BLOCK_SPENDS_CACHE_MAX = 262_144
RPC_BATCH_CHUNK = 64
PRUNED_VOUT_PROBE_LIMIT = 12

_DISABLED_URL_TOKENS = frozenset(("none", "off", "false", "disabled"))
_DEFINITIVE_REJECT_MARKERS = (
    "bad-txns-inputs-missingorspent", "missing inputs", "inputs-missingorspent",
    "txn-mempool-conflict", "insufficient fee", "min relay fee not met",
    "mempool min fee not met", "non-final", "non-bip68-final",
    "mandatory-script-verify-flag-failed", "non-mandatory-script-verify-flag",
    "dust", "bad-txns-", "version", "package-too-large", "truc",
    "child-too-large", "too-long-mempool-chain",
)
_ALREADY_KNOWN_MARKERS = (
    "transaction already in block chain", "txn-already-known",
    "txn-already-in-mempool", "already in mempool", "already exists",
)
_API_PREFIXED_EXPLORER_HOSTS = frozenset((
    "mempool.space", "www.mempool.space",
    "mempool.guide", "www.mempool.guide",
    "blockstream.info", "www.blockstream.info",
))
_NAH_STATUS_PATHS = (
    "/api/v1/status",
    "/status",
    "/nah/status",
    "/info",
)
_NAH_ADDRESS_TEMPLATES = (
    "/address/{addr}/utxos",
    "/api/v1/address/{addr}/utxos",
    "/nah/address/{addr}/utxos",
    "/api/v1/address/{addr}",
    "/address/{addr}",
)


def _is_safe_sql_ident(name):
    s = str(name or "")
    return bool(s) and (s[0].isalpha() or s[0] == "_") and all(c.isalnum() or c == "_" for c in s)


def _is_html_payload(resp, txt):
    hdrs = getattr(resp, "headers", None)
    ctype = str(hdrs.get("Content-Type") or "").lower() if hasattr(hdrs, "get") else ""
    if "text/html" in ctype or "application/xhtml" in ctype:
        return True
    head = str(txt or "")[:128].lstrip().lower()
    return head.startswith(("<!doctype html", "<html", "<head", "<body", "<!--"))


# === 1. REDIRECT-BLOCKING HTTP TRANSPORT & UPSTREAM URL VALIDATORS ===
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _ = (req, fp, headers, newurl)
        raise urllib.error.HTTPError(
            req.full_url, code, f"HTTP redirects are blocked ({sanitize_log_str(msg, 48)})", headers, fp
        )


_DIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirectHandler()
)
_ENV_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _open_url_no_redirect(req, timeout=8.0, bypass_proxy=None):
    if isinstance(req, str):
        req = urllib.request.Request(req)
    if not req.has_header("User-Agent"):
        req.add_header("User-Agent", f"nah-station/{STATION_VERSION}")
    host = urllib.parse.urlsplit(req.full_url).hostname or ""
    use_direct = is_loopback_peer(host) if bypass_proxy is None else bool(bypass_proxy)
    opener = _DIRECT_OPENER if use_direct else _ENV_OPENER
    return opener.open(req, timeout=max(1.0, float(timeout)))


def _read_bounded_http_bytes(resp, max_bytes=MAX_EXPLORER_JSON_BYTES):
    cap = max(1024, int(max_bytes))
    data = resp.read(cap + 1)
    if len(data) > cap:
        raise ValueError(f"Explorer response exceeded {cap:,}-byte safety limit")
    return data


def _validate_http_upstream_url(raw_url, label="Explorer URL"):
    clean = str(raw_url or "").strip().rstrip("/")
    if not clean or len(clean) > 256 or any(ord(c) <= 32 or ord(c) >= 127 for c in clean):
        raise ValueError(f"{label} must be a valid HTTP or HTTPS URL")
    parts = urllib.parse.urlsplit(clean)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"{label} must start with https:// or http://")
    host_low = (parts.hostname or "").lower()
    if not host_low or "%" in host_low:
        raise ValueError(f"{label} hostname is invalid")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{label} cannot embed login credentials in the URL")
    if parts.query or parts.fragment:
        raise ValueError(f"{label} cannot contain ?query or #fragment parameters")
    try:
        port_v = parts.port
    except ValueError:
        raise ValueError(f"Invalid port number in {label}")
    if port_v is not None and not (1 <= port_v <= 65535):
        raise ValueError(f"{label} port must be between 1 and 65535")

    is_loop = is_loopback_peer(host_low)
    ip_obj = parse_ip_literal(host_low)
    if scheme == "http" and not is_loop:
        if ip_obj is None or not ip_obj.is_private:
            raise ValueError(f"Remote {label} over the public internet must use https://")
    if is_restricted_ip_address(host_low, allow_private=True, allow_loopback=True) or (
        ip_obj is not None and ip_obj.is_reserved and not ip_obj.is_loopback and not ip_obj.is_private
    ):
        raise ValueError(f"{label} points to a restricted network address ({host_low})")

    clean_path = (parts.path or "").rstrip("/")
    if ".." in clean_path.split("/"):
        raise ValueError(f"{label} path cannot contain '..'")
    def_port = 443 if scheme == "https" else 80
    port_s = f":{port_v}" if (port_v is not None and port_v != def_port) else ""
    host_fmt = f"[{host_low}]" if ":" in host_low else host_low
    return f"{scheme}://{host_fmt}{port_s}{clean_path}"


def validate_upstream_base_url(raw_url, allow_empty=False):
    clean = str(raw_url or "").strip()
    if not clean or (allow_empty and clean.lower() in _DISABLED_URL_TOKENS):
        if allow_empty:
            return ""
        raise ValueError("Explorer or Bitcoin node URL cannot be empty")
    return _validate_http_upstream_url(clean, label="Explorer or Bitcoin node URL")


def validate_indexer_base_url(raw_url):
    clean = str(raw_url or "").strip()
    if not clean:
        raise ValueError("Balance explorer URL cannot be empty")
    if clean.lower().startswith("sqlite://"):
        raw_p = clean[9:].strip()
        if not raw_p:
            raise ValueError("Local nah-core database path cannot be empty")
        abs_p = os.path.abspath(os.path.expanduser(raw_p))
        assert_not_symlink(abs_p)
        return f"sqlite://{abs_p}"
    return _validate_http_upstream_url(clean, label="Balance explorer URL")


# === 2. ROLE-NAMESPACED CIRCUIT BREAKER HEALTH TRACKER ===
class UpstreamHealthTracker:
    """Role-namespaced circuit breaker so unified NODE_API == MEMPOOL_API URLs never collide."""

    def __init__(self, trip_threshold=3, base_cooldown_sec=15.0, max_cooldown_sec=90.0):
        self._trip = max(2, int(trip_threshold))
        self._base_cd = max(3.0, float(base_cooldown_sec))
        self._max_cd = max(self._base_cd, float(max_cooldown_sec))
        self._lock = threading.Lock()
        self._entries = {}

    @staticmethod
    def _key(role, url):
        return f"{str(role or 'gen').strip().lower()}:{str(url or '').strip()}"

    def is_available(self, role, url):
        if not url:
            return False
        k = self._key(role, url)
        now_m = time.monotonic()
        with self._lock:
            ent = self._entries.get(k)
            return True if ent is None else (now_m >= float(ent["open_until_mono"]))

    def record_success(self, role, url, latency_ms=0.0):
        if not url:
            return
        k = self._key(role, url)
        now_ts = int(time.time())
        with self._lock:
            self._entries[k] = {
                "role": str(role),
                "url": str(url),
                "consec_failures": 0,
                "open_until_mono": 0.0,
                "latency_ms": round(max(0.1, float(latency_ms)), 2),
                "last_ok_at": now_ts,
                "last_error": "",
            }

    def record_failure(self, role, url, err_msg=""):
        if not url:
            return
        k = self._key(role, url)
        now_m = time.monotonic()
        clean_err = sanitize_log_str(err_msg, 120)
        with self._lock:
            prev = self._entries.get(k)
            fails = (int(prev["consec_failures"]) if prev is not None else 0) + 1
            open_until = 0.0
            if fails >= self._trip:
                mult = min(8, 1 << min(3, fails - self._trip))
                open_until = now_m + min(self._max_cd, self._base_cd * mult)
            self._entries[k] = {
                "role": str(role),
                "url": str(url),
                "consec_failures": fails,
                "open_until_mono": open_until,
                "latency_ms": float(prev["latency_ms"]) if prev is not None else 0.0,
                "last_ok_at": int(prev["last_ok_at"]) if prev is not None else 0,
                "last_error": clean_err,
            }

    def snapshot(self, role=None):
        want = str(role).strip().lower() if role else ""
        now_m = time.monotonic()
        out = {}
        with self._lock:
            for ent in self._entries.values():
                if want and ent["role"] != want:
                    continue
                rem = max(0.0, float(ent["open_until_mono"]) - now_m)
                out[ent["url"]] = {
                    "healthy": rem == 0.0 and int(ent["consec_failures"]) < self._trip,
                    "consec_failures": int(ent["consec_failures"]),
                    "cooldown_remaining_sec": round(rem, 1),
                    "latency_ms": float(ent["latency_ms"]),
                    "last_ok_at": int(ent["last_ok_at"]),
                    "last_error": ent["last_error"],
                }
        return out


# === 3. INDEX-PRESERVING LOCAL NAH_CORE SQLITE READER ===
class _LocalNahSqliteReader:
    """Compact B-tree-indexed read-only pool for local nah-core SQLite databases."""

    def __init__(self, db_path, max_pool=4):
        self.db_path = os.path.abspath(os.path.expanduser(str(db_path).strip()))
        assert_not_symlink(self.db_path)
        self._max_pool = max(1, int(max_pool))
        self._lock = threading.Lock()
        self._pool = []
        self._meta = None

    def close(self):
        with self._lock:
            conns = list(self._pool)
            self._pool.clear()
        for c in conns:
            try:
                c.close()
            except sqlite3.Error:
                pass

    def _checkout(self):
        with self._lock:
            if self._pool:
                return self._pool.pop()
        return open_readonly_sqlite_conn(self.db_path, timeout=4.0)

    def _checkin(self, conn, broken=False):
        if conn is None:
            return
        if broken:
            try:
                conn.close()
            except sqlite3.Error:
                pass
            return
        with self._lock:
            if len(self._pool) < self._max_pool:
                self._pool.append(conn)
                return
        try:
            conn.close()
        except sqlite3.Error:
            pass

    def _ensure_meta(self, conn):
        if self._meta is not None:
            return self._meta
        tables = {
            str(r[0]) for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
            if _is_safe_sql_ident(r[0])
        }
        utxo_tbl = next(
            (t for t in ("nah_utxos", "rune_utxos", "utxos", "outputs") if t in tables),
            "",
        )
        if not utxo_tbl:
            raise ValueError("Local nah-core database does not contain a coin table")

        cols = {
            str(r[1]) for r in conn.execute(f"PRAGMA table_info({utxo_tbl})").fetchall()
            if _is_safe_sql_ident(r[1])
        }
        tx_col = "txid" if "txid" in cols else ("tx_hash" if "tx_hash" in cols else "")
        vo_col = "vout" if "vout" in cols else ("output_index" if "output_index" in cols else "")
        op_col = "outpoint" if "outpoint" in cols else ("satpoint" if "satpoint" in cols else "")
        addr_col = "address" if "address" in cols else ("script_address" if "script_address" in cols else "")
        amt_col = next((c for c in ("nah_amount", "amount_nah", "amount", "nah") if c in cols), "")
        sats_col = next((c for c in ("sats_value", "sats", "value") if c in cols), "")
        bh_col = next((c for c in ("block_height", "created_height", "height") if c in cols), "")
        rune_col = next((c for c in ("rune_id", "rune") if c in cols), "")
        if not amt_col or (not op_col and not (tx_col and vo_col)):
            raise ValueError("Local nah-core coin table is missing required columns")

        unspent_sql = ""
        retains_spent = False
        if "spent" in cols:
            unspent_sql = " AND (spent = 0 OR spent IS NULL)"
            retains_spent = True
        elif "is_spent" in cols:
            unspent_sql = " AND (is_spent = 0 OR is_spent IS NULL)"
            retains_spent = True
        elif "spent_txid" in cols:
            unspent_sql = " AND (spent_txid = '' OR spent_txid IS NULL)"
            retains_spent = True

        state_tbl_order = list(dict.fromkeys([
            "sync_state", "chain_state", "verifier_state", "indexer_state",
            "nah_state", "checkpoints", "checkpoint", "meta", "metadata", "state",
            *sorted(
                t for t in tables
                if t != utxo_tbl and (t.endswith("_state") or t.endswith("_meta"))
            ),
        ]))
        tip_height_cols = (
            "synced_height", "synced_block", "best_height", "tip_height",
            "chain_tip", "last_indexed_height", "last_indexed_block",
            "verified_height", "block_height", "height", "last_height", "tip",
        )
        kv_tip_keys_sql = (
            "('synced_height', 'synced_block', 'best_height', 'tip_height', "
            "'chain_tip', 'last_indexed_height', 'last_indexed_block', "
            "'verified_height', 'block_height', 'height', 'last_height', 'last_block', 'tip')"
        )

        tip_queries = []
        for st_tbl in state_tbl_order:
            if st_tbl not in tables:
                continue
            scols = {
                str(r[1]) for r in conn.execute(f"PRAGMA table_info({st_tbl})").fetchall()
                if _is_safe_sql_ident(r[1])
            }
            for hcol in tip_height_cols:
                if hcol in scols:
                    tip_queries.append(f"SELECT MAX({hcol}) FROM {st_tbl}")
            key_c = next((c for c in ("key", "name", "k") if c in scols), "")
            val_c = next((c for c in ("value", "val", "v") if c in scols), "")
            if key_c and val_c:
                tip_queries.append(
                    f"SELECT {val_c} FROM {st_tbl} WHERE {key_c} IN {kv_tip_keys_sql} LIMIT 1"
                )

        for blk_tbl in ("blocks", "block_headers", "headers", "processed_blocks"):
            if blk_tbl in tables:
                bcols = {
                    str(r[1]) for r in conn.execute(f"PRAGMA table_info({blk_tbl})").fetchall()
                    if _is_safe_sql_ident(r[1])
                }
                for b_hcol in ("height", "block_height"):
                    if b_hcol in bcols:
                        tip_queries.append(f"SELECT MAX({b_hcol}) FROM {blk_tbl}")

        if bh_col:
            tip_queries.append(f"SELECT MAX({bh_col}) FROM {utxo_tbl}")

        meta = {
            "utxo_tbl": utxo_tbl, "tx_col": tx_col, "vo_col": vo_col,
            "op_col": op_col, "addr_col": addr_col, "amt_col": amt_col,
            "sats_col": sats_col, "bh_col": bh_col, "rune_col": rune_col,
            "unspent_sql": unspent_sql, "retains_spent": retains_spent,
            "tip_queries": tuple(dict.fromkeys(tip_queries)),
        }
        self._meta = meta
        return meta

    def _read_tip_on_conn(self, conn, meta):
        for q in meta["tip_queries"]:
            try:
                r = conn.execute(q).fetchone()
                if r is not None and r[0] is not None:
                    v = safe_nonneg_int(str(r[0]))
                    if v is not None and v > 0:
                        return int(v)
            except sqlite3.Error:
                continue
        return 0

    def query_tip_height(self):
        conn = self._checkout()
        broken = False
        try:
            meta = self._ensure_meta(conn)
            return self._read_tip_on_conn(conn, meta)
        except sqlite3.Error:
            broken = True
            raise
        finally:
            self._checkin(conn, broken=broken)

    def query_tx_vout_nah(self, tx_low, vo_i, unspent_verified=True):
        """Uses B-tree-indexed IN (?, ?) lookups instead of full-scan LOWER(txid)."""
        conn = self._checkout()
        broken = False
        try:
            meta = self._ensure_meta(conn)
            tip_h = self._read_tip_on_conn(conn, meta)
            if tip_h < RUNE_BLOCK:
                return ("DEFERRED", 0, 0)

            sel_rune = f", {meta['rune_col']}" if meta["rune_col"] else ""
            if meta["tx_col"] and meta["vo_col"]:
                rows = conn.execute(
                    f"SELECT {meta['amt_col']}{sel_rune} FROM {meta['utxo_tbl']} "
                    f"WHERE {meta['tx_col']} IN (?, ?) AND {meta['vo_col']} = ?",
                    (tx_low, tx_low.upper(), int(vo_i)),
                ).fetchall()
            else:
                op_l = f"{tx_low}:{int(vo_i)}"
                op_u = f"{tx_low.upper()}:{int(vo_i)}"
                rows = conn.execute(
                    f"SELECT {meta['amt_col']}{sel_rune} FROM {meta['utxo_tbl']} "
                    f"WHERE {meta['op_col']} IN (?, ?)",
                    (op_l, op_u),
                ).fetchall()

            tot = 0
            for r in rows:
                d = (
                    {"amount": r[0], "rune_id": r[1]}
                    if (meta["rune_col"] and len(r) > 1)
                    else {"nah_amount": r[0]}
                )
                amt = extract_nah_amount(d)
                if amt is not None:
                    tot += int(amt)
            if tot > 0:
                return ("OK", tot, tip_h)
            if unspent_verified or meta["retains_spent"]:
                return ("NOT_INDEXED", 0, tip_h)
            return ("DEFERRED", 0, 0)
        except sqlite3.Error:
            broken = True
            raise
        finally:
            self._checkin(conn, broken=broken)

    def query_address_nah_utxos(self, clean_addr):
        """Uses B-tree-indexed WHERE address IN (?, ?) and returns {} cleanly for 0-nah wallets."""
        conn = self._checkout()
        broken = False
        try:
            meta = self._ensure_meta(conn)
            if not meta["addr_col"]:
                raise ValueError("Local nah-core coin table lacks an address column")
            tip_h = self._read_tip_on_conn(conn, meta)
            if tip_h < RUNE_BLOCK:
                return 0, {}, False

            sats_expr = meta["sats_col"] if meta["sats_col"] else "0"
            bh_expr = meta["bh_col"] if meta["bh_col"] else str(tip_h)
            rune_expr = meta["rune_col"] if meta["rune_col"] else "NULL"
            id_expr = (
                f"{meta['tx_col']}, {meta['vo_col']}"
                if (meta["tx_col"] and meta["vo_col"])
                else f"{meta['op_col']}, -1"
            )

            rows = conn.execute(
                f"SELECT {id_expr}, {meta['amt_col']}, {sats_expr}, {bh_expr}, {rune_expr} "
                f"FROM {meta['utxo_tbl']} WHERE {meta['addr_col']} IN (?, ?){meta['unspent_sql']}",
                (clean_addr, clean_addr.upper()),
            ).fetchall()

            out = {}
            for r in rows:
                if int(r[1]) >= 0:
                    tx_l, vo_i = str(r[0]).strip().lower(), int(r[1])
                else:
                    tx_l, vo_i = extract_utxo_txid_vout(r[0])
                if not is_hex64(tx_l) or vo_i < 0:
                    continue
                d = {"amount": r[2], "rune_id": r[5]} if r[5] is not None else {"nah_amount": r[2]}
                amt = extract_nah_amount(d)
                if amt is None or amt <= 0:
                    continue
                op = f"{tx_l}:{vo_i}"
                prev = out.get(op)
                sats_i = safe_nonneg_int(r[3]) or 0
                bh_i = safe_nonneg_int(r[4]) or 0
                out[op] = {
                    "outpoint": op,
                    "txid": tx_l,
                    "vout": vo_i,
                    "nah_amount": (int(prev["nah_amount"]) if prev else 0) + int(amt),
                    "sats_value": max(sats_i, int(prev["sats_value"]) if prev else 0),
                    "block_height": bh_i,
                }
            return tip_h, out, True
        except sqlite3.Error:
            broken = True
            raise
        finally:
            self._checkin(conn, broken=broken)


# === 4. OPTIONAL SOVEREIGN PRUNED BITCOIN CORE JSON-RPC CLIENT ===
class _BtcJsonRpcClient:
    """IBD-gated Bitcoin Core JSON-RPC client with batched pruned lookups, active-chain-verified retained-block spender scan & 131k LRU mempool index."""

    def __init__(self, rpc_url, rpc_user="", rpc_pass="", cookie_path=""):
        self.rpc_url = validate_upstream_base_url(rpc_url)
        self._user = str(rpc_user or "")
        self._pass_buf = bytearray(str(rpc_pass or "").encode("utf-8"))
        self.cookie_path = os.path.abspath(os.path.expanduser(str(cookie_path).strip())) if cookie_path else ""
        if self.cookie_path:
            assert_not_symlink(self.cookie_path)

        self._auth_lock = threading.Lock()
        self._cached_cookie_mtime = -1.0
        self._cached_auth_hdr = ""

        self._scan_lock = threading.Lock()
        self._scan_cache_lock = threading.Lock()
        self._scan_cache = {}

        self._mp_lock = threading.Lock()
        self._seen_mempool = collections.OrderedDict()
        self._mempool_spends = collections.OrderedDict()
        self._last_mp_scan_mono = 0.0

        self._blk_lock = threading.Lock()
        self._scanned_blocks = collections.OrderedDict()
        self._block_spends = collections.OrderedDict()

    def close(self):
        zero_wipe_bytes(self._pass_buf)
        with self._auth_lock:
            self._cached_auth_hdr = ""
        self.clear_caches()

    def clear_caches(self):
        with self._scan_cache_lock:
            self._scan_cache.clear()
        with self._mp_lock:
            self._seen_mempool.clear()
            self._mempool_spends.clear()
            self._last_mp_scan_mono = 0.0
        with self._blk_lock:
            self._scanned_blocks.clear()
            self._block_spends.clear()

    def _auth_header(self):
        with self._auth_lock:
            if self.cookie_path and os.path.exists(self.cookie_path):
                assert_not_symlink(self.cookie_path)
                st = os.stat(self.cookie_path)
                if st.st_mtime != self._cached_cookie_mtime or not self._cached_auth_hdr:
                    with open(self.cookie_path, "rb") as f:
                        raw_ck = bytearray(f.read(512).strip())
                    try:
                        b64 = base64.b64encode(raw_ck).decode("ascii")
                        self._cached_auth_hdr = f"Basic {b64}"
                        self._cached_cookie_mtime = st.st_mtime
                    finally:
                        zero_wipe_bytes(raw_ck)
                return self._cached_auth_hdr

            if not self._cached_auth_hdr and (self._user or len(self._pass_buf) > 0):
                raw_cred = bytearray(self._user.encode("utf-8") + b":")
                raw_cred.extend(self._pass_buf)
                try:
                    self._cached_auth_hdr = "Basic " + base64.b64encode(raw_cred).decode("ascii")
                finally:
                    zero_wipe_bytes(raw_cred)
            return self._cached_auth_hdr

    def call(self, method, params=(), timeout=6.0, max_bytes=MAX_EXPLORER_JSON_BYTES):
        payload = json.dumps({
            "jsonrpc": "1.0", "id": "nah", "method": str(method), "params": list(params),
        }).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        auth_h = self._auth_header()
        if auth_h:
            headers["Authorization"] = auth_h
        req = urllib.request.Request(self.rpc_url, data=payload, headers=headers, method="POST")
        try:
            with _open_url_no_redirect(req, timeout=timeout) as resp:
                obj = json.loads(_read_bounded_http_bytes(resp, max_bytes).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw_e = ""
            try:
                raw_e = exc.read(65536).decode("utf-8", errors="replace")
            finally:
                exc.close()
            try:
                err_obj = json.loads(raw_e).get("error") or {}
                raise RuntimeError(f"Bitcoin node {err_obj.get('code')}: {err_obj.get('message')}")
            except ValueError:
                raise RuntimeError(f"Bitcoin node HTTP {exc.code}")
        if isinstance(obj, dict) and obj.get("error"):
            err = obj["error"]
            raise RuntimeError(f"Bitcoin node {err.get('code')}: {err.get('message')}")
        return obj.get("result") if isinstance(obj, dict) else None

    def batch_call(self, calls, timeout=8.0):
        if not calls:
            return []
        payload = json.dumps([
            {"jsonrpc": "1.0", "id": idx, "method": str(m), "params": list(p)}
            for idx, (m, p) in enumerate(calls)
        ]).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        auth_h = self._auth_header()
        if auth_h:
            headers["Authorization"] = auth_h
        req = urllib.request.Request(self.rpc_url, data=payload, headers=headers, method="POST")
        with _open_url_no_redirect(req, timeout=timeout) as resp:
            arr = json.loads(_read_bounded_http_bytes(resp, MAX_EXPLORER_JSON_BYTES * 2).decode("utf-8"))
        if not isinstance(arr, list):
            return [None] * len(calls)
        by_id = {
            int(it["id"]): (None if it.get("error") else it.get("result"))
            for it in arr if isinstance(it, dict) and isinstance(it.get("id"), int)
        }
        return [by_id.get(i) for i in range(len(calls))]

    def get_best_block_info(self):
        """Returns (0, '') while bitcoind is in initialblockdownload or behind headers."""
        info = self.call("getblockchaininfo", (), timeout=4.0)
        if not isinstance(info, dict) or bool(info.get("initialblockdownload")):
            return 0, ""
        blocks = safe_nonneg_int(info.get("blocks")) or 0
        headers = safe_nonneg_int(info.get("headers")) or 0
        if blocks < RUNE_BLOCK or (headers > 0 and headers > (blocks + QUORUM_MAX_TIP_DELTA_BLOCKS)):
            return 0, ""
        bhash = str(info.get("bestblockhash") or "").strip().lower()
        return int(blocks), (bhash if is_hex64(bhash) else "")

    def estimate_feerates(self, relay_floor=MIN_RELAY_FEERATE_SAT_VB):
        """Preserves native sub-sat Bitcoin Core relay floors (0.1+ sat/vB), defaulting to 1.0 only if omitted."""
        fl = max(0.1, float(relay_floor))
        res = self.batch_call([
            ("estimatesmartfee", [1]),
            ("estimatesmartfee", [3]),
            ("getmempoolinfo", []),
        ], timeout=4.0)
        r1 = res[0] if len(res) > 0 and isinstance(res[0], dict) else {}
        r3 = res[1] if len(res) > 1 and isinstance(res[1], dict) else {}
        mp = res[2] if len(res) > 2 and isinstance(res[2], dict) else {}

        def _btc_kvb_to_sat_vb(val):
            f = safe_pos_float(val)
            return round(f * 100_000.0, 4) if f is not None else None

        mp_min = _btc_kvb_to_sat_vb(mp.get("mempoolminfee"))
        mp_rel = _btc_kvb_to_sat_vb(mp.get("minrelaytxfee"))
        if mp_min is not None or mp_rel is not None:
            min_mp = max(fl, mp_min or fl, mp_rel or fl)
        else:
            min_mp = max(fl, 1.0)
        half_hr = max(min_mp, _btc_kvb_to_sat_vb(r3.get("feerate")) or min_mp)
        fast = max(half_hr, _btc_kvb_to_sat_vb(r1.get("feerate")) or half_hr)
        return (
            min(MAX_FEERATE_SAT_VB, round(fast, 3)),
            min(MAX_FEERATE_SAT_VB, round(half_hr, 3)),
            min(MAX_FEERATE_SAT_VB, round(min_mp, 3)),
        )

    def get_txout(self, tx_low, vo_i, include_mempool=True):
        return self.call("gettxout", [str(tx_low).lower(), int(vo_i), bool(include_mempool)], timeout=4.0)

    def scan_address_utxos_chainstate(self, clean_addr):
        """Waits on a bounded _scan_lock & returns None (never []) if bitcoind scan is busy."""
        pk32 = decode_p2tr_address(clean_addr)
        if pk32 is None:
            return []
        now_m = time.monotonic()
        with self._scan_cache_lock:
            hit = self._scan_cache.get(clean_addr)
            if hit is not None and hit[0] > now_m:
                return list(hit[1])

        if not self._scan_lock.acquire(timeout=CHAINSTATE_SCAN_LOCK_TIMEOUT_SEC):
            return None
        try:
            now_m2 = time.monotonic()
            with self._scan_cache_lock:
                hit2 = self._scan_cache.get(clean_addr)
                if hit2 is not None and hit2[0] > now_m2:
                    return list(hit2[1])

            desc = f"rawtr({pk32.hex()})"
            res = None
            for attempt in range(3):
                try:
                    res = self.call("scantxoutset", ["start", [{"desc": desc}]], timeout=12.0)
                    break
                except RuntimeError as exc:
                    if "-8" in str(exc) or "already in progress" in str(exc).lower():
                        if attempt < 2:
                            time.sleep(0.4)
                            continue
                        return None
                    raise

            if not isinstance(res, dict) or not res.get("success", True):
                return None
            unspents = res.get("unspents")
            if not isinstance(unspents, list):
                return None

            out = []
            for u in unspents:
                if not isinstance(u, dict):
                    continue
                tx_l = str(u.get("txid") or "").strip().lower()
                vo_i = safe_nonneg_int(u.get("vout"))
                amt_btc = safe_pos_float(u.get("amount"), 0.0)
                sats_i = int(round(amt_btc * 100_000_000))
                bh_i = safe_nonneg_int(u.get("height")) or 0
                if is_hex64(tx_l) and vo_i is not None and sats_i > 0:
                    out.append({
                        "txid": tx_l, "vout": int(vo_i),
                        "sats_value": sats_i, "block_height": int(bh_i),
                    })
            with self._scan_cache_lock:
                self._scan_cache[clean_addr] = (time.monotonic() + CHAINSTATE_SCAN_CACHE_TTL_SEC, tuple(out))
            return out
        finally:
            self._scan_lock.release()

    def _probe_chainstate_tx_confs(self, tx_low, max_vout=PRUNED_VOUT_PROBE_LIMIT):
        cap = max(1, min(64, int(max_vout)))
        try:
            results = self.batch_call(
                [("gettxout", [tx_low, probe_vo, False]) for probe_vo in range(cap)],
                timeout=4.0,
            )
        except Exception:
            return 0
        for utxo in results:
            if isinstance(utxo, dict):
                confs = safe_nonneg_int(utxo.get("confirmations")) or 0
                if confs > 0:
                    return int(confs)
        return 0

    def get_tx_confirmations_any_vout(self, tx_low, max_vout=PRUNED_VOUT_PROBE_LIMIT):
        """Reads confirmation count directly from LevelDB chainstate across vouts 0..max_vout-1 in one batch RPC."""
        tl = str(tx_low or "").strip().lower()
        if not is_hex64(tl):
            return 0
        try:
            raw_v = self.call("getrawtransaction", [tl, True], timeout=3.0)
            if isinstance(raw_v, dict):
                return safe_nonneg_int(raw_v.get("confirmations")) or 0
        except Exception:
            pass
        return self._probe_chainstate_tx_confs(tl, max_vout=max_vout)

    def _call_getrawtx_verbose(self, tl, bhash=""):
        """Requests verbosity=2 (populating vin[].prevout from rev*.dat undo data), falling back to True if legacy."""
        params_v2 = [tl, 2, bhash] if bhash else [tl, 2]
        try:
            raw_v = self.call("getrawtransaction", params_v2, timeout=3.5)
            return raw_v if isinstance(raw_v, dict) else None
        except RuntimeError as exc:
            msg_low = str(exc).lower()
            if any(k in msg_low for k in ("bool", "type", "verbosity", "-1:", "-3:")):
                params_v1 = [tl, True, bhash] if bhash else [tl, True]
                raw_v = self.call("getrawtransaction", params_v1, timeout=3.5)
                return raw_v if isinstance(raw_v, dict) else None
            raise

    def get_verbose_tx_pruned_safe(self, tx_low, max_vout=PRUNED_VOUT_PROBE_LIMIT):
        """Fetches verbose tx JSON (with vin[].prevout) across mempool, txindex=1, or batched 12-output pruned chainstate."""
        tl = str(tx_low or "").strip().lower()
        if not is_hex64(tl):
            return None
        try:
            raw_v = self._call_getrawtx_verbose(tl)
            if isinstance(raw_v, dict):
                confs = safe_nonneg_int(raw_v.get("confirmations")) or 0
                if confs > 0:
                    bhash = str(raw_v.get("blockhash") or "").strip().lower()
                    if is_hex64(bhash):
                        try:
                            hdr = self.call("getblockheader", [bhash, True], timeout=3.0)
                            bh = safe_nonneg_int((hdr or {}).get("height")) or 0
                            if bh > 0:
                                raw_v["_resolved_bh"] = bh
                        except Exception:
                            pass
                return raw_v
        except Exception:
            pass

        try:
            best_h, _ = self.get_best_block_info()
        except Exception:
            return None
        if best_h < RUNE_BLOCK:
            return None

        confs = self._probe_chainstate_tx_confs(tl, max_vout=max_vout)
        if confs <= 0:
            return None
        bh_est = max(1, best_h - confs + 1)
        cand_heights = (bh_est, bh_est - 1) if bh_est > RUNE_BLOCK else (bh_est,)
        for bh in cand_heights:
            try:
                bhash = self.call("getblockhash", [bh], timeout=3.0)
                if isinstance(bhash, str) and is_hex64(bhash):
                    raw_v = self._call_getrawtx_verbose(tl, bhash.strip())
                    if isinstance(raw_v, dict):
                        raw_c = raw_v.get("confirmations")
                        if raw_c is not None and (isinstance(raw_c, bool) or int(raw_c) <= 0):
                            continue
                        raw_v["_resolved_bh"] = bh
                        return raw_v
            except Exception:
                continue
        return None

    def probe_candidate_spender(self, target_op, candidate_txids):
        """O(1) direct spender & confirmation-height check for known Station txids (pruned-RPC safe)."""
        cands = [str(t).strip().lower() for t in (candidate_txids or ()) if is_hex64(t)]
        if not cands:
            return None
        for cand_tx in dict.fromkeys(cands):
            raw_v = self.get_verbose_tx_pruned_safe(cand_tx)
            if not isinstance(raw_v, dict):
                continue
            for vin in (raw_v.get("vin") or ()):
                if isinstance(vin, dict) and f"{str(vin.get('txid') or '').lower()}:{vin.get('vout')}" == target_op:
                    confs = safe_nonneg_int(raw_v.get("confirmations")) or 0
                    if confs > 0:
                        bh = safe_nonneg_int(raw_v.get("_resolved_bh")) or 0
                        return ("SPENT_CONFIRMED", cand_tx, int(bh))
                    return ("SPENT_MEMPOOL", cand_tx, 0)
        return None

    def confirm_tx_output_spent_rpc(self, tx_low, vo_i):
        """Confirms a missing chainstate output is genuinely spent when air-gapped without HTTP explorers."""
        raw_v = self.get_verbose_tx_pruned_safe(tx_low)
        if not isinstance(raw_v, dict):
            return None
        vouts = raw_v.get("vout")
        if not isinstance(vouts, list):
            return None
        if not (0 <= int(vo_i) < len(vouts)):
            return ("TX_MISSING", "", 0)
        confs = safe_nonneg_int(raw_v.get("confirmations")) or 0
        parent_bh = safe_nonneg_int(raw_v.get("_resolved_bh")) or 0
        return ("SPENT_CONFIRMED", "", int(parent_bh)) if confs > 0 else ("SPENT_MEMPOOL", "", 0)

    def _evict_cached_block(self, bad_bhash):
        bh_clean = str(bad_bhash or "").strip().lower()
        if not bh_clean:
            return
        with self._blk_lock:
            ent = self._scanned_blocks.pop(bh_clean, None)
            if ent is not None:
                _, _, old_ops = ent
                for old_op in old_ops:
                    cur_ent = self._block_spends.get(old_op)
                    if cur_ent is not None and cur_ent[2] == bh_clean:
                        self._block_spends.pop(old_op, None)
            else:
                for op_k in [k for k, v in self._block_spends.items() if v[2] == bh_clean]:
                    self._block_spends.pop(op_k, None)

    def _is_block_on_active_chain(self, bhash, expected_bh=0):
        """Verifies bhash is still on the active Bitcoin chain (confirmations > 0, never -1 orphaned)."""
        bh_clean = str(bhash or "").strip().lower()
        if not is_hex64(bh_clean):
            return False
        try:
            hdr = self.call("getblockheader", [bh_clean, True], timeout=3.0)
        except Exception:
            return False
        if not isinstance(hdr, dict):
            return False
        raw_confs = hdr.get("confirmations")
        if raw_confs is not None and not isinstance(raw_confs, bool):
            try:
                return int(raw_confs) > 0
            except (TypeError, ValueError):
                return False
        bh = safe_nonneg_int(hdr.get("height")) or int(expected_bh or 0)
        if bh >= RUNE_BLOCK:
            try:
                act_h = self.call("getblockhash", [int(bh)], timeout=3.0)
                if isinstance(act_h, str) and is_hex64(act_h):
                    return act_h.strip().lower() == bh_clean
            except Exception:
                return False
        return True

    def _resolve_verified_cached_block_spend(self, sp_tx, sp_bh, sp_bhash):
        if not sp_tx or not is_hex64(sp_bhash):
            return None
        if not self._is_block_on_active_chain(sp_bhash, expected_bh=sp_bh):
            self._evict_cached_block(sp_bhash)
            return None
        raw_h = ""
        try:
            res_h = self.call("getrawtransaction", [sp_tx, False, sp_bhash], timeout=4.0)
            if isinstance(res_h, str) and len(res_h) >= 20:
                raw_h = res_h.strip()
        except Exception:
            raw_h = ""
        return (sp_tx, int(sp_bh), raw_h)

    def find_recent_block_spender(
        self, target_op, min_height=0, max_blocks=PRUNED_RECENT_BLOCK_SCAN_MAX
    ):
        """Scans retained active-chain blocks via getblock(..., 2) once per block to recover anonymous spenders & HTLC preimages."""
        op_key = str(target_op or "").strip().lower()
        if ":" not in op_key:
            return None

        with self._blk_lock:
            hit = self._block_spends.get(op_key)
            if hit is not None:
                self._block_spends.move_to_end(op_key)
                sp_tx, sp_bh, sp_bhash = hit
            else:
                sp_tx, sp_bh, sp_bhash = "", 0, ""

        if sp_tx:
            verified_hit = self._resolve_verified_cached_block_spend(sp_tx, sp_bh, sp_bhash)
            if verified_hit is not None:
                return verified_hit

        try:
            best_h, cur_bhash = self.get_best_block_info()
        except Exception:
            return None
        if best_h < RUNE_BLOCK or not is_hex64(cur_bhash):
            return None

        floor_h = max(RUNE_BLOCK, int(min_height or 0))
        cap = max(1, min(PRUNED_RECENT_BLOCK_SCAN_MAX, int(max_blocks)))
        bhash = cur_bhash
        cur_h = int(best_h)
        steps = 0

        while steps < cap and is_hex64(bhash) and cur_h >= floor_h:
            with self._blk_lock:
                hit_now = self._block_spends.get(op_key)
                if hit_now is not None:
                    self._block_spends.move_to_end(op_key)
                    sp_tx_now, sp_bh_now, sp_bhash_now = hit_now
                else:
                    sp_tx_now, sp_bh_now, sp_bhash_now = "", 0, ""
                cached_blk = self._scanned_blocks.get(bhash) if not sp_tx_now else None

            if sp_tx_now:
                verified_now = self._resolve_verified_cached_block_spend(
                    sp_tx_now, sp_bh_now, sp_bhash_now
                )
                if verified_now is not None:
                    return verified_now
                with self._blk_lock:
                    cached_blk = self._scanned_blocks.get(bhash)

            if cached_blk is not None:
                cached_h, prev_bhash, _ = cached_blk
                bhash = prev_bhash
                cur_h = int(cached_h) - 1
                steps += 1
                continue

            try:
                blk = self.call(
                    "getblock", [bhash, 2],
                    timeout=10.0, max_bytes=MAX_RPC_BLOCK_JSON_BYTES,
                )
            except Exception:
                break
            if not isinstance(blk, dict):
                break

            raw_blk_confs = blk.get("confirmations")
            if raw_blk_confs is not None and not isinstance(raw_blk_confs, bool):
                try:
                    if int(raw_blk_confs) <= 0:
                        self._evict_cached_block(bhash)
                        break
                except (TypeError, ValueError):
                    break

            bh = safe_nonneg_int(blk.get("height")) or cur_h
            prev_bhash = str(blk.get("previousblockhash") or "").strip().lower()
            tx_list = blk.get("tx")
            if not isinstance(tx_list, list):
                break

            blk_spends = []
            matched_hit = None
            matched_hex = ""
            for tx_obj in tx_list:
                if not isinstance(tx_obj, dict):
                    continue
                cand_tx = str(tx_obj.get("txid") or "").strip().lower()
                raw_h = str(tx_obj.get("hex") or "").strip()
                if not is_hex64(cand_tx) and raw_h:
                    try:
                        cand_tx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)["txid"]
                    except ValueError:
                        continue
                if not is_hex64(cand_tx):
                    continue

                vins = tx_obj.get("vin")
                if isinstance(vins, list):
                    for vin in vins:
                        if not isinstance(vin, dict) or "coinbase" in vin:
                            continue
                        in_tx = str(vin.get("txid") or "").strip().lower()
                        in_vo = safe_nonneg_int(vin.get("vout"))
                        if is_hex64(in_tx) and in_vo is not None:
                            iop = f"{in_tx}:{int(in_vo)}"
                            blk_spends.append((iop, cand_tx))
                            if iop == op_key:
                                matched_hit = (cand_tx, int(bh), bhash)
                                matched_hex = raw_h
                elif raw_h:
                    try:
                        ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
                    except ValueError:
                        continue
                    for in_tx, in_vo, _ in ptx["inputs"]:
                        iop = f"{in_tx}:{int(in_vo)}"
                        blk_spends.append((iop, cand_tx))
                        if iop == op_key:
                            matched_hit = (cand_tx, int(bh), bhash)
                            matched_hex = raw_h

            op_keys = tuple(iop for iop, _ in blk_spends)
            with self._blk_lock:
                self._scanned_blocks[bhash] = (int(bh), prev_bhash, op_keys)
                self._scanned_blocks.move_to_end(bhash)
                for iop, s_tx in blk_spends:
                    self._block_spends[iop] = (s_tx, int(bh), bhash)
                    self._block_spends.move_to_end(iop)
                while (
                    len(self._scanned_blocks) > PRUNED_BLOCK_SCAN_CACHE_MAX
                    or (len(self._block_spends) > PRUNED_BLOCK_SPENDS_CACHE_MAX and len(self._scanned_blocks) > 1)
                ):
                    old_bhash, (_, _, old_ops) = self._scanned_blocks.popitem(last=False)
                    for old_op in old_ops:
                        cur_ent = self._block_spends.get(old_op)
                        if cur_ent is not None and cur_ent[2] == old_bhash:
                            self._block_spends.pop(old_op, None)

            if matched_hit is not None:
                if not matched_hex:
                    try:
                        res_h = self.call("getrawtransaction", [matched_hit[0], False, bhash], timeout=4.0)
                        if isinstance(res_h, str) and len(res_h) >= 20:
                            matched_hex = res_h.strip()
                    except Exception:
                        matched_hex = ""
                return (matched_hit[0], matched_hit[1], matched_hex)

            bhash = prev_bhash
            cur_h = int(bh) - 1
            steps += 1
        return None

    def find_mempool_spender(self, target_ops_set):
        """Delta-indexes newly arrived mempool txs at most every 2s with a 131k-tx LRU cache so 100k-tx spikes never thrash."""
        targets = {str(op).lower() for op in (target_ops_set or ()) if ":" in str(op)}
        if not targets:
            return {}

        now_m = time.monotonic()
        with self._mp_lock:
            hits = {}
            for op in targets:
                sp_tx = self._mempool_spends.get(op)
                if sp_tx and sp_tx in self._seen_mempool:
                    self._mempool_spends.move_to_end(op)
                    hits[op] = sp_tx
            if len(hits) == len(targets) or (
                self._last_mp_scan_mono > 0.0
                and (now_m - self._last_mp_scan_mono) < MEMPOOL_DELTA_SCAN_MIN_INTERVAL_SEC
            ):
                return hits
            self._last_mp_scan_mono = now_m

        try:
            mp_list = self.call("getrawmempool", [False], timeout=5.0)
        except Exception:
            return hits
        if not isinstance(mp_list, list):
            return hits

        cur_mp = {str(t).strip().lower() for t in mp_list if is_hex64(t)}
        with self._mp_lock:
            for k in [tx for tx in self._seen_mempool if tx not in cur_mp]:
                self._seen_mempool.pop(k, None)
            for op in [op_k for op_k, sp_tx in self._mempool_spends.items() if sp_tx not in cur_mp]:
                self._mempool_spends.pop(op, None)

            hits = {}
            for op in targets:
                sp_tx = self._mempool_spends.get(op)
                if sp_tx and sp_tx in cur_mp:
                    self._mempool_spends.move_to_end(op)
                    hits[op] = sp_tx
            if len(hits) == len(targets):
                return hits
            new_txids = [tx for tx in cur_mp if tx not in self._seen_mempool][:MEMPOOL_BATCH_PARSE_LIMIT]

        for off in range(0, len(new_txids), RPC_BATCH_CHUNK):
            chunk = new_txids[off : off + RPC_BATCH_CHUNK]
            try:
                raws = self.batch_call([("getrawtransaction", [tx, False]) for tx in chunk], timeout=6.0)
            except Exception:
                break
            parsed_spends = []
            seen_ok = []
            for tx_id, raw_h in zip(chunk, raws):
                if not isinstance(raw_h, str) or not raw_h:
                    continue
                try:
                    ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
                except ValueError:
                    continue
                seen_ok.append(tx_id)
                for in_tx, in_vo, _ in ptx["inputs"]:
                    parsed_spends.append((f"{in_tx}:{int(in_vo)}", tx_id))

            with self._mp_lock:
                for tx_id in seen_ok:
                    self._seen_mempool[tx_id] = True
                    self._seen_mempool.move_to_end(tx_id)
                while len(self._seen_mempool) > MEMPOOL_SEEN_CACHE_MAX:
                    self._seen_mempool.popitem(last=False)

                for op_k, tx_id in parsed_spends:
                    self._mempool_spends[op_k] = tx_id
                    self._mempool_spends.move_to_end(op_k)
                while len(self._mempool_spends) > MEMPOOL_SPENDS_CACHE_MAX:
                    self._mempool_spends.popitem(last=False)

                for op in targets:
                    sp_tx = self._mempool_spends.get(op)
                    if sp_tx and sp_tx in cur_mp:
                        hits[op] = sp_tx
            if len(hits) == len(targets):
                break
        return hits


# === 5. UNIFIED EXPLORER / RPC NODE SYNC MIXIN ===
def _extract_output_explicit_vout(out_obj):
    if not isinstance(out_obj, dict):
        return None
    raw_idx = (
        out_obj.get("vout") if out_obj.get("vout") is not None
        else (out_obj.get("n") if out_obj.get("n") is not None else out_obj.get("output_index"))
    )
    idx_i = safe_nonneg_int(raw_idx)
    if idx_i is not None:
        return int(idx_i)
    if ":" in str(out_obj.get("outpoint") or ""):
        _, parsed_vi = extract_utxo_txid_vout(out_obj["outpoint"])
        if parsed_vi >= 0:
            return int(parsed_vi)
    return None


def _extract_tx_nah_from_json(obj, vo_i):
    """Extracts (is_nah_authoritative, nah_amount) matching explicit output vout/n indices when present."""
    if not isinstance(obj, dict):
        return False, 0
    want_vo = int(vo_i)

    for map_k in ("nah_outputs", "rune_outputs"):
        sub = obj.get(map_k)
        if isinstance(sub, dict):
            ent = sub.get(str(want_vo)) if str(want_vo) in sub else sub.get(want_vo)
            if ent is None:
                return True, 0
            amt = extract_nah_amount(ent) if isinstance(ent, dict) else safe_nonneg_int(ent)
            return True, (int(amt) if amt is not None else 0)
        if isinstance(sub, list):
            tot = 0
            for ent in sub:
                if isinstance(ent, dict) and _extract_output_explicit_vout(ent) == want_vo:
                    amt = extract_nah_amount(ent)
                    if amt is not None:
                        tot += int(amt)
            return True, tot

    outs = obj.get("outputs") if isinstance(obj.get("outputs"), list) else (
        obj.get("vout") if isinstance(obj.get("vout"), list) else None
    )
    if not isinstance(outs, list):
        return False, 0

    has_nah_schema = bool(
        obj.get("nah_indexed") is True
        or "runes" in obj
        or any(
            isinstance(o, dict) and any(k in o for k in ("nah", "nah_amount", "amount_nah", "runes", "rune_id", "rune"))
            for o in outs
        )
    )
    if not has_nah_schema:
        return False, 0

    indexed_outs = {}
    any_explicit_idx = False
    for o in outs:
        idx_i = _extract_output_explicit_vout(o)
        if idx_i is not None:
            any_explicit_idx = True
            indexed_outs[idx_i] = o

    if any_explicit_idx:
        target_o = indexed_outs.get(want_vo)
        if target_o is None:
            if set(indexed_outs.keys()) == set(range(len(outs))) and want_vo >= len(outs):
                return True, 0
            return False, 0
        amt = extract_nah_amount(target_o)
        return True, (int(amt) if amt is not None else 0)

    decl_cnt = safe_nonneg_int(
        obj.get("vout_count") if obj.get("vout_count") is not None else obj.get("output_count")
    )
    if decl_cnt is not None and int(decl_cnt) != len(outs):
        return False, 0
    if not (0 <= want_vo < len(outs)):
        return True, 0
    target_o = outs[want_vo]
    amt = extract_nah_amount(target_o) if isinstance(target_o, dict) else 0
    return True, (int(amt) if amt is not None else 0)


class NodeSyncMixin:
    """Shared quorum tip, sub-sat feerate, outspend, broadcast & nah explorer sync methods."""

    def _init_sync_state(self, cfg, mocks):
        self.cfg = cfg
        self._mocks = dict(mocks or {})
        self._health = UpstreamHealthTracker()
        self._prefix_lock = threading.Lock()
        self._prefix_cache = {}
        self._verified_nah_lock = threading.Lock()
        self._verified_nah_bases = set()
        self._nah_route_lock = threading.Lock()
        self._nah_status_route_cache = {}
        self._nah_addr_route_cache = {}

        self._tip_lock = threading.Lock()
        self._cached_tips = (0, 0)
        self._tips_updated_mono = 0.0
        self._tips_updated_unix = 0
        self._last_btc_tip_height = 0
        self._last_btc_tip_hash = ""
        self._last_nah_tip_height = 0
        self._reorg_count = 0

        self._fee_lock = threading.Lock()
        self._cached_feerates = None
        self._fees_updated_mono = 0.0

        self._raw_tx_lock = threading.Lock()
        self._raw_tx_cache = collections.OrderedDict()
        self._tx_conf_lock = threading.Lock()
        self._tx_conf_cache = collections.OrderedDict()

        raw_node = getattr(cfg, "node_api", DEFAULT_EXPLORER_API)
        fb_nodes = tuple(getattr(cfg, "fallback_node_apis", ()) or ())
        idx_candidates = [u for u in (raw_node, *fb_nodes) if str(u or "").strip()]
        if not idx_candidates and not self._mocks:
            self._close_sync_resources()
            raise ValueError(
                "Set NAH_CORE_DB and BTC_RPC_URL in nah_station.env when EXPLORER_API is set to none (or configure EXPLORER_API)"
            )
        self._indexer_bases = tuple(
            dict.fromkeys(validate_indexer_base_url(u) for u in idx_candidates)
        )
        self._indexer_quorum = max(1, min(max(1, len(self._indexer_bases)), int(getattr(cfg, "indexer_quorum", 1))))

        self._sqlite_readers = {}
        for b in self._indexer_bases:
            if b.startswith("sqlite://"):
                self._sqlite_readers[b] = _LocalNahSqliteReader(b[9:])

        mp_main = validate_upstream_base_url(getattr(cfg, "mempool_api", DEFAULT_EXPLORER_API), allow_empty=True)
        mp_fb = validate_upstream_base_url(getattr(cfg, "fallback_mempool_api", ""), allow_empty=True)
        self._btc_http_bases = tuple(dict.fromkeys(u for u in (mp_main, mp_fb) if u))

        rpc_u = validate_upstream_base_url(getattr(cfg, "btc_rpc_url", ""), allow_empty=True)
        self._btc_rpc = (
            _BtcJsonRpcClient(
                rpc_u,
                rpc_user=getattr(cfg, "btc_rpc_user", ""),
                rpc_pass=getattr(cfg, "btc_rpc_pass", ""),
                cookie_path=getattr(cfg, "btc_rpc_cookie", ""),
            )
            if rpc_u else None
        )
        if self._btc_rpc is None and not self._btc_http_bases and not self._mocks:
            self._close_sync_resources()
            raise ValueError("Configure at least one Bitcoin explorer URL or local Bitcoin Core node URL")

        self.has_local_rpc = (self._btc_rpc is not None)
        self.is_pruned_rpc_only = bool(self._btc_rpc is not None and not self._btc_http_bases)

    def _close_sync_resources(self):
        if getattr(self, "_btc_rpc", None) is not None:
            self._btc_rpc.close()
        for rdr in getattr(self, "_sqlite_readers", {}).values():
            rdr.close()

    def _ordered_btc_bases(self):
        """Prioritizes healthy BTC explorer bases first while retaining cooldown bases as last-resort fallbacks."""
        avail = [b for b in self._btc_http_bases if self._health.is_available("btc", b)]
        return avail + [b for b in self._btc_http_bases if b not in avail]

    def _candidate_prefixed_urls(self, role, base, rel_path, probe_both=False):
        """Uses only the locked `/` or `/api` prefix once discovered so 404s never double-probe."""
        clean_rel = "/" + str(rel_path or "").lstrip("/")
        if clean_rel.startswith("/api/"):
            if base.endswith("/api"):
                return [(base[:-4] + clean_rel, None), (base + clean_rel, None)]
            return [(base + clean_rel, None)]

        k = (role, base)
        with self._prefix_lock:
            pref = self._prefix_cache.get(k)

        if pref in ("root", "api") and not probe_both:
            if base.endswith("/api"):
                target_b = base if pref == "api" else base[:-4]
            else:
                target_b = (base + "/api") if pref == "api" else base
            return [(target_b + clean_rel, pref)]

        if base.endswith("/api"):
            root_b = base[:-4]
            prefer_api = (pref != "root")
            order = [base, root_b] if prefer_api else [root_b, base]
            tags = ["api", "root"] if prefer_api else ["root", "api"]
        else:
            api_b = base + "/api"
            host_low = (urllib.parse.urlsplit(base).hostname or "").lower()
            prefer_api = (pref == "api") or (pref is None and host_low in _API_PREFIXED_EXPLORER_HOSTS)
            order = [api_b, base] if prefer_api else [base, api_b]
            tags = ["api", "root"] if prefer_api else ["root", "api"]
        return [(b + clean_rel, t) for b, t in zip(order, tags)]

    def _remember_prefix(self, role, base, tag):
        if tag not in ("root", "api"):
            return
        with self._prefix_lock:
            self._prefix_cache[(role, base)] = tag

    def _http_fetch_base(self, role, base, rel_paths, timeout=6.0, expect_json=True, probe_both=False):
        """Fetches from one upstream base with locked `/` vs `/api` routing; 400/404/405/422/501 try fallbacks without tripping breaker."""
        t0 = time.monotonic()
        saw_404 = False
        saw_bad = False
        last_err = ""
        paths = (rel_paths,) if isinstance(rel_paths, str) else tuple(rel_paths)

        for rel_p in paths:
            candidates = self._candidate_prefixed_urls(role, base, rel_p, probe_both=probe_both)
            for idx, (full_u, ptag) in enumerate(candidates):
                req = urllib.request.Request(
                    full_u,
                    headers={"Accept": "application/json" if expect_json else "text/plain, application/json"},
                )
                try:
                    with _open_url_no_redirect(req, timeout=timeout) as resp:
                        raw = _read_bounded_http_bytes(resp, MAX_EXPLORER_JSON_BYTES)
                        lat = (time.monotonic() - t0) * 1000.0
                        txt = raw.decode("utf-8").strip()
                        if _is_html_payload(resp, txt):
                            saw_404 = True
                            continue
                        val = json.loads(txt) if expect_json else txt
                        self._remember_prefix(role, base, ptag)
                        self._health.record_success(role, base, lat)
                        return "OK", val
                except urllib.error.HTTPError as exc:
                    code = exc.code
                    exc.close()
                    if code == 404:
                        saw_404 = True
                        continue
                    if code in (400, 405, 422, 501):
                        saw_bad = True
                        continue
                    last_err = f"HTTP {code}"
                    break
                except json.JSONDecodeError as exc:
                    last_err = sanitize_log_str(exc, 100)
                    if idx + 1 < len(candidates):
                        continue
                    break
                except Exception as exc:
                    last_err = sanitize_log_str(exc, 100)
                    break
            if last_err:
                break

        if last_err:
            self._health.record_failure(role, base, last_err)
            return "ERROR", None
        if saw_bad:
            return "BAD", None
        if saw_404:
            return "NOT_FOUND", None
        return "ERROR", None

    def _btc_get_json(self, rel_path, timeout=6.0, allow_404=False):
        """Queries Bitcoin explorer bases in health-ordered priority, failing over across all bases on 404 or error."""
        saw_404 = False
        for base in self._ordered_btc_bases():
            st, val = self._http_fetch_base("btc", base, rel_path, timeout=timeout, expect_json=True)
            if st == "OK":
                return val
            if st == "NOT_FOUND":
                saw_404 = True
                continue
        if allow_404 and saw_404:
            return None
        raise ValueError("Bitcoin explorer is temporarily unavailable")

    def _cache_verified_raw_tx(self, tx_low, cand_hex):
        clean = str(cand_hex or "").strip()
        if not clean or len(clean) > MAX_CONSENSUS_TX_HEX_BYTES:
            return ""
        try:
            ptx = parse_raw_segwit_tx(clean, consensus_permissive=True)
        except ValueError:
            return ""
        if ptx["txid"] != tx_low:
            return ""
        with self._raw_tx_lock:
            self._raw_tx_cache[tx_low] = clean
            self._raw_tx_cache.move_to_end(tx_low)
            while len(self._raw_tx_cache) > RAW_TX_CACHE_MAX:
                self._raw_tx_cache.popitem(last=False)
        return clean

    # === 6. DUAL-TIP QUORUM, SUB-SAT FEERATES, OUTSPENDS, RAW TXS & BROADCASTS ===
    def _query_single_indexer_tip(self, base):
        """Verifies nah indexer status JSON & caches the winning status route per base."""
        if base.startswith("sqlite://"):
            t0 = time.monotonic()
            try:
                h = self._sqlite_readers[base].query_tip_height()
                if h >= RUNE_BLOCK:
                    with self._verified_nah_lock:
                        self._verified_nah_bases.add(base)
                    self._health.record_success("nah", base, (time.monotonic() - t0) * 1000.0)
                    return h
            except Exception as exc:
                self._health.record_failure("nah", base, str(exc))
            return 0

        with self._nah_route_lock:
            cached_st = self._nah_status_route_cache.get(base)
        ordered_paths = (
            (cached_st,) + tuple(p for p in _NAH_STATUS_PATHS if p != cached_st)
            if cached_st else _NAH_STATUS_PATHS
        )

        for rel_p in ordered_paths:
            st, obj = self._http_fetch_base(
                "nah", base, rel_p, timeout=4.0, expect_json=True,
                probe_both=(rel_p != cached_st),
            )
            if st == "ERROR":
                break
            if st == "OK" and isinstance(obj, dict):
                if obj.get("nah_indexed") is False:
                    return 0
                h = extract_node_tip_height(obj)
                if h >= RUNE_BLOCK:
                    with self._nah_route_lock:
                        self._nah_status_route_cache[base] = rel_p
                    with self._verified_nah_lock:
                        self._verified_nah_bases.add(base)
                    return h
        return 0

    def _query_btc_tip(self):
        if self._btc_rpc is not None:
            try:
                bh, bhash = self._btc_rpc.get_best_block_info()
                if bh >= RUNE_BLOCK:
                    return bh, bhash
            except Exception:
                pass

        for base in self._ordered_btc_bases():
            st, txt = self._http_fetch_base(
                "btc", base, ("/blocks/tip/height",), timeout=4.0, expect_json=False, probe_both=True
            )
            if st == "OK" and txt:
                h = safe_nonneg_int(txt)
                if h is not None and h >= RUNE_BLOCK:
                    st_h, h_txt = self._http_fetch_base("btc", base, ("/blocks/tip/hash",), timeout=3.0, expect_json=False)
                    bhash = h_txt.strip().lower() if (st_h == "OK" and is_hex64(h_txt)) else ""
                    return int(h), bhash
                try:
                    j = json.loads(txt)
                    hj = extract_node_tip_height(j)
                    if hj >= RUNE_BLOCK:
                        return hj, ""
                except ValueError:
                    pass
            st_s, s_obj = self._http_fetch_base(
                "btc", base, ("/api/v1/status", "/status"), timeout=4.0, expect_json=True, probe_both=True
            )
            if st_s == "OK" and isinstance(s_obj, dict):
                hs = extract_node_tip_height(s_obj)
                if hs >= RUNE_BLOCK:
                    return hs, ""
        return 0, ""

    def _select_quorum_tip(self, heights):
        valid = sorted(h for h in heights if int(h) >= RUNE_BLOCK)
        if len(valid) < self._indexer_quorum:
            return 0
        if self._indexer_quorum == 1:
            return valid[-1]
        best_win = 0
        for i in range(len(valid)):
            cluster = [h for h in valid if abs(h - valid[i]) <= QUORUM_MAX_TIP_DELTA_BLOCKS]
            if len(cluster) >= self._indexer_quorum:
                best_win = max(best_win, min(cluster))
        return best_win

    def live_tips(self, force=False):
        if "tip_heights_fn" in self._mocks:
            nt, bt = self._mocks["tip_heights_fn"]()
            return int(nt), int(bt)

        now_m = time.monotonic()
        with self._tip_lock:
            if not force and self._cached_tips[0] >= RUNE_BLOCK and (now_m - self._tips_updated_mono) < TIP_CACHE_TTL_SEC:
                return self._cached_tips

        nah_heights = []
        for base in self._indexer_bases:
            if not force and not self._health.is_available("nah", base) and len(self._indexer_bases) > 1:
                continue
            h = self._query_single_indexer_tip(base)
            if h >= RUNE_BLOCK:
                nah_heights.append(h)
        if len(nah_heights) < self._indexer_quorum:
            for base in self._indexer_bases:
                h = self._query_single_indexer_tip(base)
                if h >= RUNE_BLOCK and h not in nah_heights:
                    nah_heights.append(h)

        nah_tip = self._select_quorum_tip(nah_heights)
        btc_tip, btc_hash = self._query_btc_tip()

        reorged = False
        with self._tip_lock:
            if (
                (self._last_btc_tip_height > 0 and btc_tip > 0 and btc_tip < self._last_btc_tip_height)
                or (self._last_nah_tip_height > 0 and nah_tip > 0 and nah_tip < self._last_nah_tip_height)
                or (
                    btc_tip > 0 and btc_tip == self._last_btc_tip_height
                    and btc_hash and self._last_btc_tip_hash and btc_hash != self._last_btc_tip_hash
                )
            ):
                reorged = True
                self._reorg_count += 1
            if btc_tip >= RUNE_BLOCK:
                self._last_btc_tip_height = btc_tip
                if btc_hash:
                    self._last_btc_tip_hash = btc_hash
            if nah_tip >= RUNE_BLOCK:
                self._last_nah_tip_height = nah_tip
            if nah_tip >= RUNE_BLOCK and btc_tip >= RUNE_BLOCK:
                self._cached_tips = (nah_tip, btc_tip)
                self._tips_updated_mono = time.monotonic()
                self._tips_updated_unix = int(time.time())

        if reorged:
            with self._raw_tx_lock:
                self._raw_tx_cache.clear()
            with self._tx_conf_lock:
                self._tx_conf_cache.clear()
            if self._btc_rpc is not None:
                self._btc_rpc.clear_caches()
        return int(nah_tip), int(btc_tip)

    def tip_freshness(self):
        with self._tip_lock:
            nt, bt = self._cached_tips
            age = max(0, int(time.time()) - self._tips_updated_unix) if self._tips_updated_unix > 0 else -1
            rc = self._reorg_count
        return {
            "nah_tip_height": nt,
            "btc_tip_height": bt,
            "cache_age_sec": age,
            "reorgs_observed": rc,
        }

    def feerates(self):
        if "feerates_fn" in self._mocks:
            f, h, m = self._mocks["feerates_fn"]()
            fl = self.cfg.relay_feerate_floor()
            return max(fl, float(f)), max(fl, float(h)), max(fl, float(m))

        now_m = time.monotonic()
        with self._fee_lock:
            if self._cached_feerates is not None and (now_m - self._fees_updated_mono) < FEERATE_CACHE_TTL_SEC:
                return self._cached_feerates

        fl = self.cfg.relay_feerate_floor()
        rates = None
        if self._btc_rpc is not None:
            try:
                rates = self._btc_rpc.estimate_feerates(relay_floor=fl)
            except Exception:
                rates = None

        if rates is None:
            for base in self._ordered_btc_bases():
                st, obj = self._http_fetch_base(
                    "btc", base,
                    ("/v1/fees/recommended", "/fees/recommended", "/fee-estimates", "/fees"),
                    timeout=4.0, expect_json=True,
                )
                if st == "OK" and isinstance(obj, dict):
                    raw_fast = safe_pos_float(
                        obj.get("fastestFee") if obj.get("fastestFee") is not None
                        else (obj.get("fastest_feerate") if obj.get("fastest_feerate") is not None
                              else (obj.get("1") if obj.get("1") is not None else obj.get("2")))
                    )
                    raw_half = safe_pos_float(
                        obj.get("halfHourFee") if obj.get("halfHourFee") is not None
                        else (obj.get("half_hour_feerate") if obj.get("half_hour_feerate") is not None
                              else (obj.get("3") if obj.get("3") is not None
                                    else (obj.get("6") if obj.get("6") is not None else obj.get("economyFee"))))
                    )
                    raw_min = safe_pos_float(
                        obj.get("minimumFee") if obj.get("minimumFee") is not None
                        else (obj.get("min_feerate") if obj.get("min_feerate") is not None
                              else (obj.get("1008") if obj.get("1008") is not None
                                    else (obj.get("504") if obj.get("504") is not None else obj.get("144"))))
                    )
                    if raw_fast is None and raw_half is None and raw_min is None:
                        continue
                    min_m = (
                        max(fl, raw_min)
                        if raw_min is not None
                        else max(fl, min(1.0, raw_half or raw_fast or 1.0))
                    )
                    half_h = (
                        max(min_m, raw_half)
                        if raw_half is not None
                        else max(min_m, raw_fast if raw_fast is not None else 1.0)
                    )
                    fast = max(half_h, raw_fast) if raw_fast is not None else half_h
                    rates = (
                        min(MAX_FEERATE_SAT_VB, round(fast, 3)),
                        min(MAX_FEERATE_SAT_VB, round(half_h, 3)),
                        min(MAX_FEERATE_SAT_VB, round(min_m, 3)),
                    )
                    break

        with self._fee_lock:
            if rates is not None:
                self._cached_feerates = rates
                self._fees_updated_mono = time.monotonic()
                return rates
            if self._cached_feerates is not None:
                return self._cached_feerates
        fb_min = max(fl, 1.0)
        return (max(fb_min, 2.0), max(fb_min, 1.5), fb_min)

    def feerates_snapshot(self):
        fast, half_h, min_m = self.feerates()
        return {
            "fastest_sat_vb": fast,
            "half_hour_sat_vb": half_h,
            "minimum_sat_vb": min_m,
        }

    def get_tx_confirmations_pruned_safe(self, txid, max_vout=PRUNED_VOUT_PROBE_LIMIT):
        """Resolves confirmation depth of txid directly from chainstate or HTTP explorer (pruned-block safe)."""
        tl = str(txid or "").strip().lower()
        if not is_hex64(tl):
            return 0
        if "tx_confirmations_fn" in self._mocks:
            return max(0, int(self._mocks["tx_confirmations_fn"](tl)))
        if self._btc_rpc is not None:
            confs = self._btc_rpc.get_tx_confirmations_any_vout(tl, max_vout=max_vout)
            if confs > 0:
                return int(confs)
        if self._btc_http_bases:
            is_c, bh = self._resolve_spender_tx_confirmation(tl)
            if is_c and bh >= RUNE_BLOCK:
                _, btc_tip = self.live_tips()
                return confirmed_depth(bh, btc_tip)
        return 0

    def _resolve_spender_tx_confirmation(self, sp_tx):
        """Resolves (is_confirmed, block_height) via /tx/<sp_tx> when /outspend omits status.block_height."""
        tl = str(sp_tx or "").strip().lower()
        if not is_hex64(tl):
            return None, 0

        now_m = time.monotonic()
        with self._tx_conf_lock:
            hit = self._tx_conf_cache.get(tl)
            if hit is not None and hit[0] > now_m:
                self._tx_conf_cache.move_to_end(tl)
                return hit[1], hit[2]

        def _cache_and_ret(is_c, bh_i):
            with self._tx_conf_lock:
                self._tx_conf_cache[tl] = (time.monotonic() + TIP_CACHE_TTL_SEC, bool(is_c), int(bh_i))
                self._tx_conf_cache.move_to_end(tl)
                while len(self._tx_conf_cache) > TX_CONF_CACHE_MAX:
                    self._tx_conf_cache.popitem(last=False)
            return bool(is_c), int(bh_i)

        if self._btc_rpc is not None:
            raw_v = self._btc_rpc.get_verbose_tx_pruned_safe(tl)
            if isinstance(raw_v, dict):
                confs = safe_nonneg_int(raw_v.get("confirmations")) or 0
                bh = safe_nonneg_int(raw_v.get("_resolved_bh")) or 0
                return _cache_and_ret(confs > 0, bh if confs > 0 else 0)

        for base in self._ordered_btc_bases():
            st, tx_obj = self._http_fetch_base(
                "btc", base, (f"/tx/{tl}", f"/api/v1/tx/{tl}"), timeout=4.0, expect_json=True
            )
            if st == "OK" and isinstance(tx_obj, dict):
                st_sub = tx_obj.get("status") if isinstance(tx_obj.get("status"), dict) else {}
                bh = safe_nonneg_int(
                    st_sub.get("block_height") if st_sub.get("block_height") is not None
                    else (tx_obj.get("block_height") if tx_obj.get("block_height") is not None else tx_obj.get("height"))
                ) or 0
                if "confirmed" in st_sub:
                    is_c = bool(st_sub.get("confirmed"))
                elif "confirmed" in tx_obj:
                    is_c = bool(tx_obj.get("confirmed"))
                else:
                    is_c = bool(bh > 0 or (safe_nonneg_int(tx_obj.get("confirmations")) or 0) > 0)
                if is_c and bh == 0:
                    confs = safe_nonneg_int(tx_obj.get("confirmations")) or 0
                    with self._tip_lock:
                        last_bt = self._last_btc_tip_height
                    if confs > 0 and last_bt >= RUNE_BLOCK:
                        bh = max(1, last_bt - confs + 1)
                return _cache_and_ret(is_c, bh if is_c else 0)
        return None, 0

    def _parse_esplora_outspend_obj(self, obj, tx_low, vo_i, candidate_txids=()):
        if not isinstance(obj, dict):
            return ("UNKNOWN", "", 0)
        if not bool(obj.get("spent")):
            return ("UNSPENT", "", 0)

        sp_tx = str(obj.get("txid") or obj.get("spent_by") or "").strip().lower()
        st_sub = obj.get("status") if isinstance(obj.get("status"), dict) else {}
        if "confirmed" in st_sub:
            explicit_conf = bool(st_sub.get("confirmed"))
        elif "confirmed" in obj:
            explicit_conf = bool(obj.get("confirmed"))
        else:
            explicit_conf = None
        bh = safe_nonneg_int(
            st_sub.get("block_height") if st_sub.get("block_height") is not None else obj.get("block_height")
        ) or 0

        if not is_hex64(sp_tx) and candidate_txids:
            target_op = f"{tx_low}:{vo_i}"
            for cand in candidate_txids:
                cand_l = str(cand or "").strip().lower()
                if not is_hex64(cand_l):
                    continue
                raw_c = self.fetch_raw_tx_safe(cand_l)
                if raw_c:
                    try:
                        ptx = parse_raw_segwit_tx(raw_c, consensus_permissive=True)
                        if any(f"{it}:{int(iv)}" == target_op for it, iv, _ in ptx["inputs"]):
                            sp_tx = cand_l
                            break
                    except ValueError:
                        pass

        if is_hex64(sp_tx) and bh == 0 and explicit_conf is not False:
            res_conf, res_bh = self._resolve_spender_tx_confirmation(sp_tx)
            if res_conf is not None:
                explicit_conf = bool(res_conf)
                bh = int(res_bh)

        is_conf = bool(explicit_conf) or (bh >= RUNE_BLOCK)
        return (
            "SPENT_CONFIRMED" if is_conf else "SPENT_MEMPOOL",
            (sp_tx if is_hex64(sp_tx) else ""),
            int(bh),
        )

    def check_outspend(self, txid, vout, candidate_txids=()):
        tx_low = str(txid or "").strip().lower()
        vo_i = int(vout)
        if not is_hex64(tx_low) or vo_i < 0:
            return ("TX_MISSING", "", 0)
        if "outspend_fn" in self._mocks:
            return self._mocks["outspend_fn"](tx_low, vo_i)

        target_op = f"{tx_low}:{vo_i}"
        rpc_checked = False
        if self._btc_rpc is not None:
            try:
                utxo_mem = self._btc_rpc.get_txout(tx_low, vo_i, include_mempool=True)
                rpc_checked = True
                if isinstance(utxo_mem, dict):
                    return ("UNSPENT", "", 0)
                cand_hit = self._btc_rpc.probe_candidate_spender(target_op, candidate_txids)
                if cand_hit is not None:
                    return cand_hit
                utxo_conf = self._btc_rpc.get_txout(tx_low, vo_i, include_mempool=False)
                mp_hits = self._btc_rpc.find_mempool_spender({target_op})
                if target_op in mp_hits:
                    return ("SPENT_MEMPOOL", mp_hits[target_op], 0)
                if isinstance(utxo_conf, dict):
                    return ("SPENT_MEMPOOL", "", 0)
            except Exception:
                pass

        # HTTP explorer check (trusts 200 OK {"spent": false} directly; fails over across all bases on 404/BAD/ERROR)
        saw_404_all = bool(self._btc_http_bases)
        for base in self._ordered_btc_bases():
            st, obj = self._http_fetch_base("btc", base, f"/tx/{tx_low}/outspend/{vo_i}", timeout=5.0, expect_json=True)
            if st == "OK" and isinstance(obj, dict):
                return self._parse_esplora_outspend_obj(obj, tx_low, vo_i, candidate_txids=candidate_txids)
            if st != "NOT_FOUND":
                saw_404_all = False

        if self._btc_rpc is not None and rpc_checked:
            rpc_sp = self._btc_rpc.confirm_tx_output_spent_rpc(tx_low, vo_i)
            if rpc_sp is not None:
                if rpc_sp[0] in ("TX_MISSING", "SPENT_MEMPOOL"):
                    return rpc_sp
                parent_bh = int(rpc_sp[2] or 0)
                blk_hit = self._btc_rpc.find_recent_block_spender(
                    target_op, min_height=parent_bh, max_blocks=PRUNED_RECENT_BLOCK_SCAN_MAX
                )
                if blk_hit is not None:
                    sp_tx, sp_bh, sp_hex = blk_hit
                    if sp_hex:
                        self._cache_verified_raw_tx(sp_tx, sp_hex)
                    return ("SPENT_CONFIRMED", sp_tx, int(sp_bh))
                return ("SPENT_CONFIRMED", "", 0)

            if not self._btc_http_bases or not saw_404_all:
                blk_hit = self._btc_rpc.find_recent_block_spender(
                    target_op, min_height=0, max_blocks=PRUNED_BLIND_BLOCK_SCAN_MAX
                )
                if blk_hit is not None:
                    sp_tx, sp_bh, sp_hex = blk_hit
                    if sp_hex:
                        self._cache_verified_raw_tx(sp_tx, sp_hex)
                    return ("SPENT_CONFIRMED", sp_tx, int(sp_bh))
            if not self._btc_http_bases:
                return ("TX_MISSING", "", 0)

        if saw_404_all:
            return ("TX_MISSING", "", 0)
        raise ValueError("Bitcoin spend check unavailable — try again in a moment")

    def check_outspends_batch(self, specs, candidate_txids=()):
        clean_specs = []
        for tx_s, vo_s in (specs or ()):
            tl = str(tx_s or "").strip().lower()
            vi = int(vo_s)
            if is_hex64(tl) and vi >= 0:
                clean_specs.append((tl, vi))
        if not clean_specs:
            return {}
        if "outspend_fn" in self._mocks or self._btc_rpc is not None:
            return {
                f"{tl}:{vi}": self.check_outspend(tl, vi, candidate_txids=candidate_txids)
                for tl, vi in clean_specs
            }

        by_tx = collections.defaultdict(list)
        for tl, vi in clean_specs:
            if vi not in by_tx[tl]:
                by_tx[tl].append(vi)

        out = {}
        ordered_bases = self._ordered_btc_bases()
        for tl, vouts in by_tx.items():
            if len(vouts) == 1:
                out[f"{tl}:{vouts[0]}"] = self.check_outspend(tl, vouts[0], candidate_txids=candidate_txids)
                continue
            resolved_batch = False
            for base in ordered_bases:
                st, arr = self._http_fetch_base("btc", base, f"/tx/{tl}/outspends", timeout=6.0, expect_json=True)
                if st == "OK" and isinstance(arr, list):
                    for vi in vouts:
                        if vi < len(arr) and isinstance(arr[vi], dict):
                            out[f"{tl}:{vi}"] = self._parse_esplora_outspend_obj(
                                arr[vi], tl, vi, candidate_txids=candidate_txids
                            )
                        else:
                            out[f"{tl}:{vi}"] = ("TX_MISSING", "", 0)
                    resolved_batch = True
                    break
            if not resolved_batch:
                for vi in vouts:
                    out[f"{tl}:{vi}"] = self.check_outspend(tl, vi, candidate_txids=candidate_txids)
        return out

    def _fetch_confirmed_btc_tx_via_rpc(self, tx_low, block_height=0):
        if self._btc_rpc is None:
            return ""
        try:
            raw = self._btc_rpc.call("getrawtransaction", [tx_low, False], timeout=4.0)
            if isinstance(raw, str) and len(raw) >= 20:
                return raw.strip()
        except Exception:
            pass
        bh = int(block_height or 0)
        if bh >= RUNE_BLOCK:
            try:
                bhash = self._btc_rpc.call("getblockhash", [bh], timeout=3.0)
                if isinstance(bhash, str) and is_hex64(bhash):
                    raw2 = self._btc_rpc.call("getrawtransaction", [tx_low, False, bhash.strip()], timeout=5.0)
                    if isinstance(raw2, str) and len(raw2) >= 20:
                        return raw2.strip()
            except Exception:
                pass
        raw_v = self._btc_rpc.get_verbose_tx_pruned_safe(tx_low)
        if isinstance(raw_v, dict) and isinstance(raw_v.get("hex"), str):
            return raw_v["hex"].strip()
        return ""

    def fetch_raw_tx_safe(self, txid, block_height=0):
        tx_low = str(txid or "").strip().lower()
        if not is_hex64(tx_low):
            return ""
        if "fetch_tx_hex_fn" in self._mocks:
            return str(self._mocks["fetch_tx_hex_fn"](tx_low) or "").strip()

        with self._raw_tx_lock:
            hit = self._raw_tx_cache.get(tx_low)
            if hit:
                self._raw_tx_cache.move_to_end(tx_low)
                return hit

        if self._btc_rpc is not None:
            verified = self._cache_verified_raw_tx(
                tx_low, self._fetch_confirmed_btc_tx_via_rpc(tx_low, block_height=block_height)
            )
            if verified:
                return verified

        for base in self._ordered_btc_bases():
            st, txt = self._http_fetch_base("btc", base, f"/tx/{tx_low}/hex", timeout=6.0, expect_json=False)
            if st == "OK" and txt:
                cand = txt
                if txt.startswith("{"):
                    try:
                        cand = str(json.loads(txt).get("hex") or "")
                    except ValueError:
                        cand = ""
                verified = self._cache_verified_raw_tx(tx_low, cand)
                if verified:
                    return verified
            st_j, obj = self._http_fetch_base(
                "btc", base, (f"/api/v1/tx/{tx_low}", f"/tx/{tx_low}"), timeout=5.0, expect_json=True
            )
            if st_j == "OK" and isinstance(obj, dict) and isinstance(obj.get("hex"), str):
                verified = self._cache_verified_raw_tx(tx_low, obj["hex"])
                if verified:
                    return verified
        return ""

    @staticmethod
    def _classify_broadcast_error(err_text, expected_txid):
        low = str(err_text or "").strip().lower()
        if any(m in low for m in _ALREADY_KNOWN_MARKERS):
            return "ACCEPTED", expected_txid
        if any(m in low for m in _DEFINITIVE_REJECT_MARKERS):
            return "REJECTED", sanitize_log_str(err_text, 160)
        return (
            "UNKNOWN",
            sanitize_log_str(err_text or "Bitcoin network broadcast status is still confirming", 160),
        )

    def broadcast_tx_hex(self, raw_hex):
        """Broadcasts raw_hex with non-definitive HTTP 400/405/501 failover across FALLBACK_MEMPOOL_API."""
        clean_hex = str(raw_hex or "").strip()
        parsed = parse_raw_segwit_tx(clean_hex, consensus_permissive=True)
        exp_txid = parsed["txid"]
        if "broadcast_fn" in self._mocks:
            return self._mocks["broadcast_fn"](clean_hex)

        if self._btc_rpc is not None:
            try:
                res = self._btc_rpc.call("sendrawtransaction", [clean_hex], timeout=8.0)
                if isinstance(res, str) and is_hex64(res):
                    return "ACCEPTED", res.strip().lower()
            except RuntimeError as exc:
                st, msg = self._classify_broadcast_error(str(exc), exp_txid)
                if st in ("ACCEPTED", "REJECTED"):
                    return st, msg

        body_b = clean_hex.encode("ascii")
        last_unknown = "Bitcoin network broadcast service is temporarily unavailable"
        saw_unrecognized_400 = ""
        saw_transient_unknown = False

        for base in self._ordered_btc_bases():
            t0 = time.monotonic()
            for full_u, ptag in self._candidate_prefixed_urls("btc", base, "/tx"):
                req = urllib.request.Request(
                    full_u, data=body_b, method="POST",
                    headers={"Content-Type": "text/plain", "Accept": "text/plain, application/json"},
                )
                try:
                    with _open_url_no_redirect(req, timeout=10.0) as resp:
                        raw_r = _read_bounded_http_bytes(resp, 65536).decode("utf-8", errors="replace").strip()
                        if _is_html_payload(resp, raw_r):
                            continue
                    self._remember_prefix("btc", base, ptag)
                    self._health.record_success("btc", base, (time.monotonic() - t0) * 1000.0)
                    if is_hex64(raw_r):
                        return "ACCEPTED", raw_r.lower()
                    if raw_r.startswith("{"):
                        j = json.loads(raw_r)
                        if is_hex64(j.get("txid")):
                            return "ACCEPTED", str(j["txid"]).lower()
                    return "ACCEPTED", exp_txid
                except urllib.error.HTTPError as exc:
                    code = exc.code
                    try:
                        err_b = exc.read(65536).decode("utf-8", errors="replace")
                    finally:
                        exc.close()
                    if code in (404, 405, 501):
                        continue
                    if code == 400:
                        st, msg = self._classify_broadcast_error(err_b, exp_txid)
                        if st in ("ACCEPTED", "REJECTED"):
                            self._remember_prefix("btc", base, ptag)
                            return st, msg
                        if err_b.strip():
                            saw_unrecognized_400 = sanitize_log_str(err_b, 160)
                        break
                    saw_transient_unknown = True
                    last_unknown = f"HTTP {code}: {sanitize_log_str(err_b, 120)}"
                    self._health.record_failure("btc", base, f"HTTP {code}")
                except Exception as exc:
                    saw_transient_unknown = True
                    last_unknown = sanitize_log_str(exc, 120)
                    self._health.record_failure("btc", base, last_unknown)
                    break

        if saw_unrecognized_400 and not saw_transient_unknown:
            return "REJECTED", saw_unrecognized_400
        return "UNKNOWN", (saw_unrecognized_400 or last_unknown)

    def broadcast_package_hex(self, parent_hex, child_hex):
        """Broadcasts a 1P1C priority fee-bump package, failing over across explorers on unrecognized 400/404/405/501."""
        p_clean = str(parent_hex or "").strip()
        c_clean = str(child_hex or "").strip()
        parse_raw_segwit_tx(p_clean, consensus_permissive=True)
        c_txid = parse_raw_segwit_tx(c_clean, consensus_permissive=True)["txid"]
        if "broadcast_package_fn" in self._mocks:
            return self._mocks["broadcast_package_fn"](p_clean, c_clean)

        if self._btc_rpc is not None:
            try:
                res = self._btc_rpc.call("submitpackage", [[p_clean, c_clean]], timeout=10.0)
                st, msg = parse_package_broadcast_result(json.dumps(res or {}), expected_tx_count=2)
                if st == "ACCEPTED":
                    return "ACCEPTED", c_txid
                if msg:
                    cls_st, cls_msg = self._classify_broadcast_error(msg, c_txid)
                    if cls_st in ("ACCEPTED", "REJECTED"):
                        return cls_st, cls_msg
            except Exception:
                pass

        pkg_body = json.dumps([p_clean, c_clean]).encode("ascii")
        for base in self._ordered_btc_bases():
            for full_u, ptag in self._candidate_prefixed_urls("btc", base, "/txs/package"):
                req = urllib.request.Request(
                    full_u, data=pkg_body, method="POST",
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
                try:
                    with _open_url_no_redirect(req, timeout=10.0) as resp:
                        raw_r = _read_bounded_http_bytes(resp, 131072).decode("utf-8", errors="replace")
                        if _is_html_payload(resp, raw_r):
                            continue
                    self._remember_prefix("btc", base, ptag)
                    st, msg = parse_package_broadcast_result(raw_r, expected_tx_count=2)
                    if st == "ACCEPTED":
                        return "ACCEPTED", c_txid
                    if msg:
                        st_c, msg_c = self._classify_broadcast_error(msg, c_txid)
                        if st_c == "ACCEPTED":
                            return "ACCEPTED", c_txid
                        if st_c == "REJECTED":
                            return "REJECTED", msg_c
                except urllib.error.HTTPError as exc:
                    code = exc.code
                    try:
                        err_b = exc.read(65536).decode("utf-8", errors="replace")
                    finally:
                        exc.close()
                    if code in (404, 405, 501):
                        continue
                    if code == 400:
                        st_c, msg_c = self._classify_broadcast_error(err_b, c_txid)
                        if st_c == "ACCEPTED":
                            return "ACCEPTED", c_txid
                        if st_c == "REJECTED":
                            return "REJECTED", msg_c
                        break
                except Exception:
                    break
        return "UNKNOWN", "Bitcoin priority fee-bump service is temporarily unavailable"

    # === 7. QUORUM NAH INDEXER QUERIES (0-NAH SAFE & PRUNED-TX SAFE) ===
    def _ensure_verified_nah_base(self, base):
        with self._verified_nah_lock:
            if base in self._verified_nah_bases:
                return True
        return self._query_single_indexer_tip(base) >= RUNE_BLOCK

    def _query_single_indexer_address_utxos(self, base, clean_addr):
        """Fetches lightweight unspent nah UTXOs, validating echoed addresses & caching the winning route."""
        addr = normalize_nah_core_address(clean_addr)
        if not addr:
            return 0, {}, False
        if base.startswith("sqlite://"):
            t0 = time.monotonic()
            try:
                tip_h, u_map, complete = self._sqlite_readers[base].query_address_nah_utxos(addr)
                if tip_h >= RUNE_BLOCK:
                    with self._verified_nah_lock:
                        self._verified_nah_bases.add(base)
                    self._health.record_success("nah", base, (time.monotonic() - t0) * 1000.0)
                return tip_h, u_map, complete
            except Exception as exc:
                self._health.record_failure("nah", base, str(exc))
                return 0, {}, False

        if not self._ensure_verified_nah_base(base):
            return 0, {}, False

        with self._nah_route_lock:
            cached_tpl = self._nah_addr_route_cache.get(base)
        ordered_tpls = (
            (cached_tpl,) + tuple(t for t in _NAH_ADDRESS_TEMPLATES if t != cached_tpl)
            if cached_tpl else _NAH_ADDRESS_TEMPLATES
        )

        for tpl in ordered_tpls:
            rel_p = tpl.format(addr=addr)
            st, obj = self._http_fetch_base("nah", base, rel_p, timeout=6.0, expect_json=True)
            if st == "ERROR":
                break
            if st != "OK" or obj is None:
                continue

            raw_list = None
            matched_list_k = ""
            tip_h = 0
            has_more = False
            if isinstance(obj, list):
                raw_list = obj
            elif isinstance(obj, dict):
                # Reject route-collision responses (e.g. "<addr>/utxos" echoed back as "address")
                raw_echo = (
                    obj.get("address") if obj.get("address") is not None else obj.get("script_address")
                )
                if raw_echo is not None:
                    if not isinstance(raw_echo, str) or normalize_nah_core_address(raw_echo) != addr:
                        continue
                tip_h = extract_node_tip_height(obj)
                has_more = bool(obj.get("has_more") or obj.get("truncated") or obj.get("next_cursor"))
                for list_k in ("nah_utxos", "utxos", "outputs", "unspents", "items"):
                    if isinstance(obj.get(list_k), list):
                        raw_list = obj[list_k]
                        matched_list_k = list_k
                        break

            if raw_list is None:
                continue
            if tip_h < RUNE_BLOCK:
                tip_h = self._query_single_indexer_tip(base)
            if tip_h < RUNE_BLOCK:
                return 0, {}, False

            with self._nah_route_lock:
                self._nah_addr_route_cache[base] = tpl

            u_map = {}
            for item in raw_list:
                if not isinstance(item, dict):
                    continue
                if item.get("spent") is True or item.get("is_spent") is True:
                    continue
                item_addr = item.get("address") if item.get("address") is not None else item.get("script_address")
                if isinstance(item_addr, str) and item_addr.strip() and normalize_nah_core_address(item_addr) != addr:
                    continue
                tx_l, vo_i = extract_utxo_txid_vout(item)
                if not is_hex64(tx_l) or vo_i < 0:
                    continue
                amt = extract_nah_amount(item)
                if (
                    (amt is None or amt <= 0)
                    and not any(k in item for k in ("nah", "nah_amount", "amount_nah", "runes", "rune_id", "rune"))
                ):
                    raw_int_amt = safe_nonneg_int(item.get("amount"))
                    if raw_int_amt is not None and raw_int_amt > 0 and (
                        matched_list_k == "nah_utxos"
                        or rel_p.startswith("/nah/")
                        or any(k in item for k in ("sats", "sats_value", "value", "created_height", "outpoint"))
                    ):
                        amt = min(MAX_CIRCULATING_NAHS, int(raw_int_amt))
                if amt is None or amt <= 0:
                    continue
                sats_i = safe_nonneg_int(
                    item.get("sats_value") if item.get("sats_value") is not None
                    else (item.get("sats") if item.get("sats") is not None else item.get("value"))
                ) or 0
                st_sub = item.get("status") if isinstance(item.get("status"), dict) else {}
                bh_i = safe_nonneg_int(
                    item.get("block_height") if item.get("block_height") is not None
                    else (
                        item.get("created_height") if item.get("created_height") is not None
                        else (item.get("height") if item.get("height") is not None else st_sub.get("block_height"))
                    )
                ) or 0
                op = f"{tx_l}:{vo_i}"
                prev = u_map.get(op)
                u_map[op] = {
                    "outpoint": op,
                    "txid": tx_l,
                    "vout": vo_i,
                    "nah_amount": (int(prev["nah_amount"]) if prev else 0) + int(amt),
                    "sats_value": max(sats_i, int(prev["sats_value"]) if prev else 0),
                    "block_height": bh_i,
                }

            is_complete = bool((not has_more) and len(raw_list) < INDEXER_UTXO_PAGE_CAP)
            return tip_h, u_map, is_complete

        return 0, {}, False

    def _query_single_indexer_tx(self, base, tx_low, vo_i, clean_addr="", unspent_verified=False):
        """Resolves output nah balance safely without letting pruned /tx/ or 404 misclassify nah as 0."""
        if base.startswith("sqlite://"):
            t0 = time.monotonic()
            try:
                res = self._sqlite_readers[base].query_tx_vout_nah(
                    tx_low, vo_i, unspent_verified=bool(unspent_verified)
                )
                if res[0] != "DEFERRED":
                    self._health.record_success("nah", base, (time.monotonic() - t0) * 1000.0)
                return res
            except Exception as exc:
                self._health.record_failure("nah", base, str(exc))
                return ("DEFERRED", 0, 0)

        if not self._ensure_verified_nah_base(base):
            return ("DEFERRED", 0, 0)

        # 1. When unspent on clean_addr, resolve from address UTXOs FIRST (0 404s on plain-BTC coins)
        if unspent_verified and clean_addr:
            tip_h, u_map, is_complete = self._query_single_indexer_address_utxos(base, clean_addr)
            if tip_h >= RUNE_BLOCK:
                op = f"{tx_low}:{int(vo_i)}"
                if op in u_map:
                    return ("OK", int(u_map[op]["nah_amount"]), tip_h)
                if is_complete:
                    return ("NOT_INDEXED", 0, tip_h)

        # 2. Explicit nah tx routes next; on spent coins (unspent_verified=False), only trust 0 when archival
        for rel_p in (f"/api/v1/tx/{tx_low}", f"/nah/tx/{tx_low}", f"/output/{tx_low}:{vo_i}", f"/tx/{tx_low}"):
            st, obj = self._http_fetch_base("nah", base, rel_p, timeout=5.0, expect_json=True)
            if st != "OK" or not isinstance(obj, dict):
                continue
            if rel_p.startswith("/output/"):
                if any(k in obj for k in ("runes", "nah", "nah_amount", "amount_nah")):
                    amt = extract_nah_amount(obj) or 0
                    tip_h = extract_node_tip_height(obj) or self._query_single_indexer_tip(base)
                    if tip_h >= RUNE_BLOCK:
                        if amt > 0:
                            return ("OK", int(amt), tip_h)
                        if unspent_verified or obj.get("nah_archival") is True or "runes" in obj:
                            return ("NOT_INDEXED", 0, tip_h)
                continue

            is_auth, amt = _extract_tx_nah_from_json(obj, vo_i)
            if is_auth:
                tip_h = extract_node_tip_height(obj) or self._query_single_indexer_tip(base)
                if tip_h >= RUNE_BLOCK:
                    if amt > 0:
                        return ("OK", int(amt), tip_h)
                    if unspent_verified or obj.get("nah_archival") is True:
                        return ("NOT_INDEXED", 0, tip_h)

        return ("DEFERRED", 0, 0)

    def _query_indexer_quorum_tx_nah(self, tx_low, vo_i, clean_addr="", unspent_verified=False):
        """Requires indexer_quorum agreement on output nah balance within QUORUM_MAX_TIP_DELTA_BLOCKS."""
        votes = []
        for base in self._indexer_bases:
            st, amt, tip_h = self._query_single_indexer_tx(
                base, tx_low, vo_i, clean_addr=clean_addr, unspent_verified=unspent_verified
            )
            if st in ("OK", "NOT_INDEXED") and tip_h >= RUNE_BLOCK:
                votes.append((int(amt), int(tip_h)))

        if len(votes) < self._indexer_quorum:
            return None
        for amt_i, tip_i in votes:
            agree = [
                t for a, t in votes
                if a == amt_i and abs(t - tip_i) <= QUORUM_MAX_TIP_DELTA_BLOCKS
            ]
            if len(agree) >= self._indexer_quorum:
                return amt_i, min(agree)
        return None

    def query_tx_output_nah(self, txid, vout, clean_addr="", unspent_verified=False):
        """Queries quorum-agreed (nah_amount, indexer_tip) for txid:vout, or None if unavailable."""
        tx_low = str(txid or "").strip().lower()
        try:
            vo_i = int(vout)
        except (TypeError, ValueError):
            return None
        if not is_hex64(tx_low) or vo_i < 0:
            return None
        if "query_tx_nah_fn" in self._mocks:
            res = self._mocks["query_tx_nah_fn"](tx_low, vo_i)
            return (int(res[0]), int(res[1])) if res is not None else None
        if self._mocks:
            return None
        return self._query_indexer_quorum_tx_nah(
            tx_low, vo_i, clean_addr=clean_addr, unspent_verified=unspent_verified
        )

    def _fetch_indexer_address_utxos(self, clean_addr):
        """Fetches quorum-agreed unspent nah UTXOs for clean_addr -> (tip_h, u_map, is_complete)."""
        results = []
        for base in self._indexer_bases:
            tip_h, u_map, complete = self._query_single_indexer_address_utxos(base, clean_addr)
            if tip_h >= RUNE_BLOCK:
                results.append((tip_h, u_map, complete))

        if len(results) < self._indexer_quorum:
            return None
        if self._indexer_quorum == 1:
            return results[0]

        base_tip, base_map, base_comp = results[0]
        agreed_map = {}
        all_comp = base_comp
        for op, ent in base_map.items():
            matches = 1
            min_sats = int(ent["sats_value"])
            max_bh = int(ent["block_height"])
            for other_tip, other_map, other_comp in results[1:]:
                all_comp = bool(all_comp and other_comp)
                if abs(other_tip - base_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
                    continue
                o_ent = other_map.get(op)
                if o_ent is not None and int(o_ent["nah_amount"]) == int(ent["nah_amount"]):
                    matches += 1
                    if int(o_ent["sats_value"]) > 0:
                        min_sats = int(o_ent["sats_value"]) if min_sats == 0 else min(min_sats, int(o_ent["sats_value"]))
                    max_bh = max(max_bh, int(o_ent["block_height"]))
            if matches >= self._indexer_quorum:
                agreed_map[op] = {**ent, "sats_value": min_sats, "block_height": max_bh}

        min_tip = min(r[0] for r in results[: self._indexer_quorum])
        return min_tip, agreed_map, all_comp

    def node_indexer_health(self):
        return self._health.snapshot(role="nah")

    def upstream_health(self):
        out = self._health.snapshot(role="btc")
        if self._btc_rpc is not None:
            out["local_bitcoin_rpc"] = {"configured": True, "url": self._btc_rpc.rpc_url}
        return out


__all__ = [
    "CHAINSTATE_SCAN_CACHE_TTL_SEC", "CHAINSTATE_SCAN_LOCK_TIMEOUT_SEC",
    "FEERATE_CACHE_TTL_SEC", "INDEXER_UTXO_PAGE_CAP",
    "MAX_EXPLORER_JSON_BYTES", "MAX_RPC_BLOCK_JSON_BYTES",
    "MEMPOOL_BATCH_PARSE_LIMIT", "MEMPOOL_DELTA_SCAN_MIN_INTERVAL_SEC",
    "MEMPOOL_SEEN_CACHE_MAX", "MEMPOOL_SPENDS_CACHE_MAX", "NodeSyncMixin",
    "PRUNED_BLIND_BLOCK_SCAN_MAX", "PRUNED_RECENT_BLOCK_SCAN_MAX",
    "PRUNED_VOUT_PROBE_LIMIT", "TIP_CACHE_TTL_SEC", "UpstreamHealthTracker",
    "_BtcJsonRpcClient", "_LocalNahSqliteReader", "_open_url_no_redirect",
    "_read_bounded_http_bytes", "validate_indexer_base_url",
    "validate_upstream_base_url",
]


if __name__ == "__main__":
    print(f"nah_back_sync.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
