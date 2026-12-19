#!/usr/bin/env python3
"""nah_back_station.py (v8.0 — Exclusive-Locked WAL/RO SQLite StationDB, O(1) PoR Sync & Ledger)"""

import contextlib
import os
import secrets
import sqlite3
import threading
import urllib.request

try:
    import fcntl
except ImportError:
    fcntl = None

from nah_back_keys import (
    DEFAULT_PEERS_PAGE_LIMIT, DEFAULT_SPONSORED_MAX_FEERATE,
    DEPOSIT_LOCK_TTL_SECONDS, EVICTION_PENALTY_SECONDS,
    EXPIRED_PREP_COOLDOWN_SECONDS, EXTERNAL_CARRIER_SATS,
    INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS, MAX_CIRCULATING_NAHS,
    MAX_CONFIRMING_DEPOSITS_PER_WALLET, MAX_DEPOSIT_TX_HEX_BYTES,
    MAX_VAULT_MEMPOOL_DEPTH, MICRO_RECEIPT_RETENTION_SECONDS,
    PEER_MAX_CONSEC_FAILS, PEER_MIN_REANNOUNCE_SECONDS,
    PEER_STALE_MAX_AGE_SECONDS, SQLITE_SCHEMA_VERSION, STATION_VERSION,
    SURGE_BASE_BPS, TERMINAL_RETENTION_SECONDS, append_unique_urls,
    assert_not_symlink, cfg_or_default, chmod_0600_quietly, clean_hex64,
    close_quietly, compute_dynamic_pocket_floor_nah,
    decay_sponsored_surge_bps, extract_raw_tx_input_ops,
    extract_utxo_txid_vout, format_transfer_record, json_loads_or,
    normalize_p2tr_address, parse_hex_str, parse_strict_int,
    rank_and_paginate_peer_candidates, ratchet_sponsored_surge_bps,
    resolve_safe_path, row_get, sign_ephemeral_receipt,
    validate_pocket_balance_transition,
)
from nah_back_bank import (
    IncrementalPorMerkleTree, evaluate_vault_reserve_status,
    iter_dict_items, parse_vault_coin_triple, sum_coin_sats,
    unpack_treasury_meta_json,
)

READONLY_POOL_MAX = 8

_LIFETIME_METRIC_KEYS = (
    "lifetime_transfers_count", "lifetime_volume_nah", "lifetime_earned_fee_nah",
    "lifetime_earned_fee_sats", "lifetime_vault_miner_fees_sats",
    "total_cold_swept_nahs", "total_cold_swept_sats",
)

_not_confirming_dep_sql = lambda a: (
    f"NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = {a}.outpoint AND d.status = 'CONFIRMING_L1')"
)
_NOT_UNBROADCAST_ORIGIN_V_SQL = (
    "NOT EXISTS (SELECT 1 FROM pending_withdrawals pw "
    "WHERE pw.withdrawal_id = v.origin_id AND pw.status = 'BROADCASTING') "
    "AND NOT EXISTS (SELECT 1 FROM vault_txs vt "
    "WHERE vt.vtx_id = v.origin_id AND vt.status = 'BROADCASTING')"
)
NOT_CONFIRMING_S_DEPOSIT_SQL = _not_confirming_dep_sql("s")
CONFIRMED_VAULT_V_SQL = f"v.confirmed_l1 = 1 AND {_not_confirming_dep_sql('v')}"
EFFECTIVE_VAULT_V_SQL = (
    f"(v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth < {MAX_VAULT_MEMPOOL_DEPTH} "
    f"AND {_NOT_UNBROADCAST_ORIGIN_V_SQL})) "
    f"AND {_not_confirming_dep_sql('v')}"
)
_BACKING_VAULT_V_SQL = (
    f"(v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= {MAX_VAULT_MEMPOOL_DEPTH}) "
    f"OR EXISTS (SELECT 1 FROM pending_withdrawals pw WHERE pw.withdrawal_id = v.origin_id "
    f"AND pw.status IN ('BROADCASTING', 'COMPLETED') AND pw.txid = v.txid)) "
    f"AND {_not_confirming_dep_sql('v')}"
)
_TRUSTED_MEMPOOL_SAT_SQL = (
    "(EXISTS (SELECT 1 FROM vault_txs vt WHERE vt.vtx_id = s.origin_id AND vt.status IN ('BROADCASTING', 'MEMPOOL')) "
    "OR EXISTS (SELECT 1 FROM pending_withdrawals pw WHERE pw.withdrawal_id = s.origin_id "
    "AND pw.is_sponsored = 1 AND pw.status IN ('BROADCASTING', 'COMPLETED')))"
)
_CONFIRMED_SAT_S_SQL = f"s.confirmed_l1 = 1 AND {NOT_CONFIRMING_S_DEPOSIT_SQL}"
_EFFECTIVE_SAT_S_SQL = f"(s.confirmed_l1 = 1 OR {_TRUSTED_MEMPOOL_SAT_SQL}) AND {NOT_CONFIRMING_S_DEPOSIT_SQL}"

_VERIFIED_PEER_SQL = (
    "por_solvent = 1 AND fail_count < ? AND confirmed_bond_nahs >= ? "
    "AND confirmed_bond_sats >= ? AND free_unallocated_nahs >= 0 AND verified_at >= ?"
)
_ACTIVITY_TABLES = ("l1_deposits", "pockets", "pending_withdrawals", "transfers")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS station_metrics (id INTEGER PRIMARY KEY CHECK (id = 1), por_seq INTEGER NOT NULL DEFAULT 1, nonzero_pockets_count INTEGER NOT NULL DEFAULT 0, total_pocket_nah_balance INTEGER NOT NULL DEFAULT 0, sponsored_surge_bps INTEGER NOT NULL DEFAULT 10000, sponsored_surge_updated_at INTEGER NOT NULL DEFAULT 0, announced_beacon_url TEXT NOT NULL DEFAULT '', lifetime_transfers_count INTEGER NOT NULL DEFAULT 0, lifetime_volume_nah INTEGER NOT NULL DEFAULT 0, lifetime_earned_fee_nah INTEGER NOT NULL DEFAULT 0, lifetime_earned_fee_sats INTEGER NOT NULL DEFAULT 0, lifetime_vault_miner_fees_sats INTEGER NOT NULL DEFAULT 0, total_cold_swept_nahs INTEGER NOT NULL DEFAULT 0, total_cold_swept_sats INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS por_dirty_addrs (address TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS vault_utxos (outpoint TEXT PRIMARY KEY, txid TEXT NOT NULL, vout INTEGER NOT NULL, nah_amount INTEGER NOT NULL, sats_value INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0, mempool_depth INTEGER NOT NULL DEFAULT 0, trusted_internal INTEGER NOT NULL DEFAULT 1, confirmed_l1 INTEGER NOT NULL DEFAULT 0, origin_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_vault_utxos_origin ON vault_utxos(origin_id);
CREATE INDEX IF NOT EXISTS idx_vault_utxos_txid ON vault_utxos(txid);
CREATE TABLE IF NOT EXISTS sat_utxos (outpoint TEXT PRIMARY KEY, txid TEXT NOT NULL, vout INTEGER NOT NULL, sats_value INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0, confirmed_l1 INTEGER NOT NULL DEFAULT 0, origin_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_sat_utxos_origin ON sat_utxos(origin_id);
CREATE INDEX IF NOT EXISTS idx_sat_utxos_txid ON sat_utxos(txid);
CREATE TABLE IF NOT EXISTS spent_outpoints (outpoint TEXT PRIMARY KEY, spent_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_spent_outpoints_ts ON spent_outpoints(spent_at);
CREATE TABLE IF NOT EXISTS user_outpoint_locks (outpoint TEXT PRIMARY KEY, user_address TEXT NOT NULL, withdrawal_id TEXT NOT NULL DEFAULT '', verified_owner INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_user_locks_wd ON user_outpoint_locks(withdrawal_id);
CREATE TABLE IF NOT EXISTS pockets (address TEXT PRIMARY KEY, nah_balance INTEGER NOT NULL DEFAULT 0, next_nonce INTEGER NOT NULL DEFAULT 1, cooldown_until INTEGER NOT NULL DEFAULT 0, withdraw_cooldown_until INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS l1_deposits (deposit_id TEXT PRIMARY KEY, outpoint TEXT NOT NULL UNIQUE, txid TEXT NOT NULL, vout INTEGER NOT NULL, depositor_address TEXT NOT NULL, amount_nah INTEGER NOT NULL, sats_value INTEGER NOT NULL, raw_tx_hex TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_l1_deposits_addr_st ON l1_deposits(depositor_address, status);
CREATE INDEX IF NOT EXISTS idx_l1_deposits_status ON l1_deposits(status);
CREATE TABLE IF NOT EXISTS pending_withdrawals (withdrawal_id TEXT PRIMARY KEY, user_address TEXT NOT NULL, recipient_address TEXT NOT NULL DEFAULT '', amount_nah INTEGER NOT NULL, operator_fee_nah INTEGER NOT NULL DEFAULT 0, fee_sats INTEGER NOT NULL, station_fee_sats INTEGER NOT NULL DEFAULT 0, is_sponsored INTEGER NOT NULL DEFAULT 0, user_sat_outpoints_json TEXT NOT NULL DEFAULT '[]', vault_sat_inputs_meta_json TEXT NOT NULL DEFAULT '[]', vault_inputs_meta_json TEXT NOT NULL DEFAULT '[]', vault_nah_changes_json TEXT NOT NULL DEFAULT '[]', vault_sat_recycle_json TEXT NOT NULL DEFAULT '', vault_next_depth INTEGER NOT NULL DEFAULT 1, txid TEXT NOT NULL, inputs_json TEXT NOT NULL DEFAULT '[]', outputs_json TEXT NOT NULL DEFAULT '[]', sighashes_vault_json TEXT NOT NULL DEFAULT '[]', sighashes_user_json TEXT NOT NULL DEFAULT '[]', raw_tx_hex TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_pending_w_addr_st ON pending_withdrawals(user_address, status);
CREATE INDEX IF NOT EXISTS idx_pending_w_status ON pending_withdrawals(status);
CREATE INDEX IF NOT EXISTS idx_pending_w_txid ON pending_withdrawals(txid);
CREATE TABLE IF NOT EXISTS transfers (seq INTEGER PRIMARY KEY AUTOINCREMENT, transfer_id TEXT NOT NULL UNIQUE, sender TEXT NOT NULL, recipient TEXT NOT NULL, amount_nah INTEGER NOT NULL, operator_fee_nah INTEGER NOT NULL DEFAULT 0, station_fee_sats INTEGER NOT NULL DEFAULT 0, rail TEXT NOT NULL, receipt_sig_hex TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_transfers_sender ON transfers(sender, seq DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_recip ON transfers(recipient, seq DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_created ON transfers(created_at);
CREATE TABLE IF NOT EXISTS vault_txs (vtx_id TEXT PRIMARY KEY, tx_kind TEXT NOT NULL, txid TEXT NOT NULL, raw_tx_hex TEXT NOT NULL DEFAULT '', parent_meta_json TEXT NOT NULL DEFAULT '', swept_nah INTEGER NOT NULL DEFAULT 0, swept_sats INTEGER NOT NULL DEFAULT 0, fee_sats INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_vault_txs_status ON vault_txs(status);
CREATE INDEX IF NOT EXISTS idx_vault_txs_txid ON vault_txs(txid);
CREATE TABLE IF NOT EXISTS peer_stations (station_url TEXT PRIMARY KEY, station_pubkey_hex TEXT NOT NULL UNIQUE, station_address TEXT NOT NULL, vault_address TEXT NOT NULL UNIQUE, send_fee_ppm INTEGER NOT NULL, l1_exit_fee_sats INTEGER NOT NULL, sponsored_nah_per_ksat INTEGER NOT NULL DEFAULT 0, sponsored_max_feerate REAL NOT NULL DEFAULT 25.0, free_unallocated_nahs INTEGER NOT NULL DEFAULT 0, confirmed_bond_nahs INTEGER NOT NULL DEFAULT 0, confirmed_bond_sats INTEGER NOT NULL DEFAULT 0, por_solvent INTEGER NOT NULL DEFAULT 1, latency_ms REAL NOT NULL DEFAULT 50.0, is_sticky INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0, last_announce_ts INTEGER NOT NULL DEFAULT 0, verified_at INTEGER NOT NULL DEFAULT 0, last_seen_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_peers_seen ON peer_stations(last_seen_at ASC);
CREATE TRIGGER IF NOT EXISTS trg_pockets_ai AFTER INSERT ON pockets BEGIN UPDATE station_metrics SET nonzero_pockets_count = nonzero_pockets_count + (NEW.nah_balance > 0), total_pocket_nah_balance = total_pocket_nah_balance + MAX(0, NEW.nah_balance) WHERE id = 1; INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT NEW.address WHERE NEW.nah_balance > 0; END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_au AFTER UPDATE OF nah_balance ON pockets WHEN OLD.nah_balance != NEW.nah_balance BEGIN UPDATE station_metrics SET nonzero_pockets_count = MAX(0, nonzero_pockets_count + (NEW.nah_balance > 0) - (OLD.nah_balance > 0)), total_pocket_nah_balance = MAX(0, total_pocket_nah_balance + NEW.nah_balance - OLD.nah_balance) WHERE id = 1; INSERT OR IGNORE INTO por_dirty_addrs (address) VALUES (NEW.address); END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_ad AFTER DELETE ON pockets BEGIN UPDATE station_metrics SET nonzero_pockets_count = MAX(0, nonzero_pockets_count - (OLD.nah_balance > 0)), total_pocket_nah_balance = MAX(0, total_pocket_nah_balance - OLD.nah_balance) WHERE id = 1; INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT OLD.address WHERE OLD.nah_balance > 0; END;
"""


# === 1. LOW-LEVEL SQLITE HELPERS, LOCK FILES & READ-ONLY SNAPSHOT POOL ===
def _op_str(item):
    return str(row_get(item, "outpoint", "") if hasattr(item, "keys") else item).strip().lower()


def _peer_filter_params(cfg, now_ts):
    c = cfg_or_default(cfg)
    return (
        PEER_MAX_CONSEC_FAILS, int(c.min_peer_bond_nahs),
        int(c.min_peer_bond_sats), int(now_ts) - PEER_STALE_MAX_AGE_SECONDS,
    )


def sql_int_ro(cur, sql, params=()):
    row = cur.execute(sql, params).fetchone()
    return int(row[0] or 0) if row is not None else 0


def _row_by_pk_ro(cur, table, pk_col, raw_val, *, lower=True):
    key = str(raw_val or "").strip()
    if lower:
        key = key.lower()
    return cur.execute(f"SELECT * FROM {table} WHERE {pk_col} = ?", (key,)).fetchone() if key else None


def _pk_getter(table, pk_col, *, lower=True):
    return staticmethod(lambda cur, val: _row_by_pk_ro(cur, table, pk_col, val, lower=lower))


def _any_sql_hit(cur, probes):
    return any(cur.execute(sql, params).fetchone() is not None for sql, params in probes)


def _is_vault_coin_outpoint_ro(cur, op):
    return _any_sql_hit(cur, (
        ("SELECT 1 FROM vault_utxos WHERE outpoint = ? LIMIT 1", (op,)),
        ("SELECT 1 FROM sat_utxos WHERE outpoint = ? LIMIT 1", (op,)),
    ))


def _user_outpoint_conflict_ro(cur, outpoint, now_ts, caller_addr=""):
    tx_low, vo_i = extract_utxo_txid_vout(outpoint)
    if not tx_low or vo_i < 0:
        return "", "INVALID"
    op = f"{tx_low}:{vo_i}"
    if _is_vault_coin_outpoint_ro(cur, op) or _any_sql_hit(cur, (
        ("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (op,)),
        ("SELECT 1 FROM l1_deposits WHERE outpoint = ? AND status != 'FAILED' LIMIT 1", (op,)),
    )):
        return op, "BUSY"

    lk = _row_by_pk_ro(cur, "user_outpoint_locks", "outpoint", op)
    if lk is not None and int(lk["locked_until"]) > int(now_ts):
        if int(lk["verified_owner"]) == 1 or (caller_addr and lk["user_address"] == caller_addr.strip().lower()):
            return op, "BUSY"
    return op, ""


def _origin_match_clause(origin_id, txid=""):
    orig, tx_l = str(origin_id or ""), str(txid or "").strip().lower()
    return ("(origin_id = ? OR txid = ?)", (orig, tx_l)) if tx_l else ("origin_id = ?", (orig,))


def _upsert_vault_coin_db(
    cur, table, txid, vout, sats_value, confirmed_l1, origin_id,
    now_ts, skip_if_spent, reset_lock, label, *,
    nah_amount=None, mempool_depth=0, trusted_internal=1,
):
    if int(sats_value) < INTERNAL_CARRIER_SATS:
        return False
    tx_low, vo_i, sats_i = parse_vault_coin_triple(txid, vout, sats_value, label)
    op = f"{tx_low}:{vo_i}"
    if skip_if_spent and cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ?", (op,)).fetchone():
        return False
    if nah_amount is None and cur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ?", (op,)).fetchone():
        return False

    ex = cur.execute(f"SELECT locked_until, confirmed_l1 FROM {table} WHERE outpoint = ?", (op,)).fetchone()
    conf_i = 1 if int(confirmed_l1) else 0
    eff_conf = conf_i if ex is None else (1 if (conf_i or int(ex["confirmed_l1"]) == 1) else 0)
    eff_orig = "" if eff_conf else str(origin_id or "")
    eff_lock = 0 if (ex is None or reset_lock) else int(ex["locked_until"])
    eff_depth = 0 if eff_conf else max(0, int(mempool_depth))
    eff_trust = 1 if (eff_conf or int(trusted_internal)) else 0
    ts = int(now_ts)

    if nah_amount is not None:
        cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op,))
        cur.execute(
            "INSERT INTO vault_utxos (outpoint, txid, vout, nah_amount, sats_value, "
            "locked_until, mempool_depth, trusted_internal, confirmed_l1, origin_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?) "
            "ON CONFLICT(outpoint) DO UPDATE SET nah_amount = excluded.nah_amount, "
            "sats_value = excluded.sats_value, locked_until = ?, mempool_depth = excluded.mempool_depth, "
            "trusted_internal = excluded.trusted_internal, confirmed_l1 = excluded.confirmed_l1, "
            "origin_id = excluded.origin_id",
            (op, tx_low, vo_i, int(nah_amount), sats_i, eff_depth, eff_trust, eff_conf, eff_orig, ts, eff_lock),
        )
    else:
        cur.execute(
            "INSERT INTO sat_utxos (outpoint, txid, vout, sats_value, locked_until, confirmed_l1, origin_id, created_at) "
            "VALUES (?, ?, ?, ?, 0, ?, ?, ?) "
            "ON CONFLICT(outpoint) DO UPDATE SET sats_value = excluded.sats_value, "
            "locked_until = ?, confirmed_l1 = excluded.confirmed_l1, origin_id = excluded.origin_id",
            (op, tx_low, vo_i, sats_i, eff_conf, eff_orig, ts, eff_lock),
        )
    return True


def _exec_sql(conn, sql, params=()):
    with contextlib.closing(conn.cursor()) as cur:
        cur.execute(sql, params)


def _exec_pragmas(conn, *stmts):
    with contextlib.closing(conn.cursor()) as cur:
        for sql in stmts:
            cur.execute(sql).fetchall()


def _open_sqlite_with_pragmas(target, timeout, *pragmas, uri=False, row_factory=True):
    eff_to = max(1.0, float(timeout))
    conn = sqlite3.connect(target, uri=uri, timeout=eff_to, isolation_level=None, check_same_thread=False)
    try:
        if row_factory:
            conn.row_factory = sqlite3.Row
        _exec_pragmas(conn, f"PRAGMA busy_timeout = {int(eff_to * 1000)}", *pragmas)
        return conn
    except BaseException:
        conn.close()
        raise


@contextlib.contextmanager
def _yield_snapshot_cursor(conn, use_snap=True, end_err_flag=None):
    if use_snap:
        _exec_sql(conn, "BEGIN DEFERRED")
    cur = conn.cursor()
    try:
        yield cur
    finally:
        cur.close()
        if use_snap:
            try:
                _exec_sql(conn, "END")
            except sqlite3.Error:
                if end_err_flag is not None:
                    end_err_flag[0] = True


def _read_user_version(conn):
    with contextlib.closing(conn.cursor()) as cur:
        return sql_int_ro(cur, "PRAGMA user_version")


def _assert_schema_version(uv):
    if int(uv) not in (0, SQLITE_SCHEMA_VERSION):
        raise ValueError(
            f"Station database format ({int(uv)}) does not match Station v{STATION_VERSION} ({SQLITE_SCHEMA_VERSION})"
        )


def _try_lock_db_fd(lk_path, create=False):
    assert_not_symlink(lk_path)
    flags = os.O_RDWR | (os.O_CREAT if create else 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lk_path, flags, 0o600) if create else os.open(lk_path, flags)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except OSError:
        os.close(fd)
        return None


def _unlock_and_close_fd(fd):
    if fd is None:
        return
    if fcntl is not None:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
    with contextlib.suppress(OSError):
        os.close(fd)


def _assert_db_files_not_symlink(db_path, include_lock=False):
    abs_p = resolve_safe_path(db_path)
    for sfx in (("-wal", "-shm", ".lock") if include_lock else ("-wal", "-shm")):
        if os.path.exists(side := abs_p + sfx):
            assert_not_symlink(side)
    return abs_p


def _try_passive_offline_wal_recovery(abs_db, timeout=5.0):
    if not os.path.exists(wal_p := abs_db + "-wal"):
        return False
    assert_not_symlink(wal_p)
    lk_p, lk_fd = abs_db + ".lock", None
    try:
        if fcntl is not None and os.path.exists(lk_p):
            if (lk_fd := _try_lock_db_fd(lk_p, create=False)) is None:
                return False
        if not os.access(abs_db, os.W_OK):
            return False
        with contextlib.closing(_open_sqlite_with_pragmas(
            abs_db, timeout, "SELECT 1 FROM sqlite_master LIMIT 1", "PRAGMA wal_checkpoint(PASSIVE)", row_factory=False
        )):
            return True
    except Exception:
        return False
    finally:
        _unlock_and_close_fd(lk_fd)


def open_readonly_sqlite_conn(db_path, timeout=5.0):
    abs_p = _assert_db_files_not_symlink(db_path, include_lock=False)
    if not os.path.exists(abs_p):
        raise ValueError(f"Database file not found ({abs_p})")
    uri, eff_to = f"file:{urllib.request.pathname2url(abs_p)}?mode=ro", max(1.0, float(timeout))
    open_once = lambda: _open_sqlite_with_pragmas(
        uri, eff_to, "PRAGMA query_only = ON", "PRAGMA temp_store = MEMORY", "SELECT 1 FROM sqlite_master LIMIT 1", uri=True
    )
    try:
        return open_once()
    except sqlite3.OperationalError:
        if _try_passive_offline_wal_recovery(abs_p, timeout=eff_to):
            return open_once()
        raise


# === 2. STATIONDB WAL/RO SQLITE ENGINE, O(1) POR SYNC, LEDGER & ROLLBACKS ===
class StationDB:
    def __init__(self, db_path, read_only=False, cfg=None):
        raw_p = str(db_path or ":memory:").strip()
        self.is_memory = raw_p == ":memory:"
        self.read_only = bool(read_only and not self.is_memory)
        self.db_path = ":memory:" if self.is_memory else _assert_db_files_not_symlink(raw_p, include_lock=True)
        self.cfg = cfg_or_default(cfg)

        self._write_lock = threading.RLock()
        self._tx_local = threading.local()
        self._ro_pool_lock = threading.Lock()
        self._ro_pool = []
        self._lock_fd = None
        self._por_tree = None
        self._closed = False

        if self.read_only:
            self._conn = open_readonly_sqlite_conn(self.db_path, timeout=8.0)
            try:
                _assert_schema_version(_read_user_version(self._conn))
            except BaseException:
                close_quietly(self._conn)
                raise
            return

        if not self.is_memory:
            os.makedirs(os.path.dirname(self.db_path) or ".", mode=0o700, exist_ok=True)
            self._acquire_exclusive_lock_file()

        try:
            wal_pragmas = ("PRAGMA journal_mode = WAL", "PRAGMA synchronous = FULL") if not self.is_memory else ()
            if not self.is_memory and os.path.exists(self.db_path):
                chmod_0600_quietly(self.db_path)
            self._conn = _open_sqlite_with_pragmas(
                self.db_path, 15.0, *wal_pragmas, "PRAGMA foreign_keys = ON", "PRAGMA temp_store = MEMORY"
            )
            if not self.is_memory:
                chmod_0600_quietly(self.db_path)
            self._init_or_verify_schema()
        except BaseException:
            close_quietly(getattr(self, "_conn", None))
            self._release_exclusive_lock_file()
            raise

    def _cfg(self, cfg=None):
        return cfg_or_default(self.cfg if cfg is None else cfg)

    def _acquire_exclusive_lock_file(self):
        if fcntl is None or self.is_memory:
            return
        if (fd := _try_lock_db_fd(self.db_path + ".lock", create=True)) is None:
            raise ValueError(f"Another Station server process is already using {self.db_path}")
        self._lock_fd = fd

    def _release_exclusive_lock_file(self):
        fd, self._lock_fd = self._lock_fd, None
        _unlock_and_close_fd(fd)

    def _init_or_verify_schema(self):
        uv = _read_user_version(self._conn)
        with contextlib.closing(self._conn.cursor()) as cur:
            if cur.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'station_metrics'").fetchone():
                _assert_schema_version(uv)
            cur.executescript(_SCHEMA_SQL)
            cur.execute(f"PRAGMA user_version = {SQLITE_SCHEMA_VERSION}").fetchall()

        with self.write_tx() as cur:
            cur.execute("INSERT OR IGNORE INTO station_metrics (id) VALUES (1)")
            cnt, tot = cur.execute("SELECT COUNT(*), COALESCE(SUM(nah_balance), 0) FROM pockets WHERE nah_balance > 0").fetchone()
            cur.execute(
                "UPDATE station_metrics SET nonzero_pockets_count = ?, total_pocket_nah_balance = ? WHERE id = 1",
                (int(cnt), int(tot or 0)),
            )
            cur.execute("DELETE FROM por_dirty_addrs")

    def update_config(self, new_cfg):
        c = self.cfg = cfg_or_default(new_cfg)
        if self._por_tree is not None:
            self._por_tree.set_public_url(c.public_url, allow_loopback_http=c.allow_loopback_peers)

    def close(self):
        with self._write_lock:
            if self._closed:
                return
            self._closed = True
            tree, self._por_tree = self._por_tree, None
            close_quietly(tree)

            with self._ro_pool_lock:
                pooled = list(self._ro_pool)
                self._ro_pool.clear()
            close_quietly(*pooled)

            if getattr(self, "_conn", None) is not None:
                if not self.read_only and not self.is_memory:
                    with contextlib.suppress(sqlite3.Error):
                        _exec_pragmas(self._conn, "PRAGMA wal_checkpoint(TRUNCATE)")
                close_quietly(self._conn)
                self._conn = None
            self._release_exclusive_lock_file()

    def run_hourly_maintenance(self):
        if self.read_only or self.is_memory:
            return
        with self._write_lock:
            if not self._closed and self._conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    _exec_pragmas(self._conn, "PRAGMA optimize", "PRAGMA wal_checkpoint(PASSIVE)")

    @contextlib.contextmanager
    def read_cursor(self):
        if self.is_memory or self.read_only:
            with self._write_lock:
                if self._closed or self._conn is None:
                    raise ValueError("Station database is closed")
                use_snap = not self.is_memory and not getattr(self._tx_local, "in_write_tx", False)
                with _yield_snapshot_cursor(self._conn, use_snap=use_snap) as cur:
                    yield cur
            return

        with self._ro_pool_lock:
            rconn = self._ro_pool.pop() if self._ro_pool else None
        if rconn is None:
            rconn = open_readonly_sqlite_conn(self.db_path, timeout=8.0)

        broken = [False]
        try:
            with _yield_snapshot_cursor(rconn, use_snap=True, end_err_flag=broken) as cur:
                yield cur
        except BaseException:
            broken[0] = True
            raise
        finally:
            if broken[0] or self._closed:
                close_quietly(rconn)
            else:
                with self._ro_pool_lock:
                    if len(self._ro_pool) < READONLY_POOL_MAX and not self._closed:
                        self._ro_pool.append(rconn)
                    else:
                        close_quietly(rconn)

    def fetch_rows_ro(self, sql, params=()):
        with self.read_cursor() as rcur:
            return [dict(r) for r in rcur.execute(sql, params).fetchall()]

    @staticmethod
    def _metric_or_sql_int_ro(cur, col, fallback_sql=""):
        row = cur.execute(f"SELECT {col} FROM station_metrics WHERE id = 1").fetchone()
        if row is not None:
            return max(0, int(row[0] or 0))
        return sql_int_ro(cur, fallback_sql) if fallback_sql else 0

    @classmethod
    def _por_seq_ro(cls, cur):
        return cls._metric_or_sql_int_ro(cur, "por_seq") or 1

    @contextlib.contextmanager
    def write_tx(self):
        if self.read_only:
            raise ValueError("Station database is open in read-only mode")
        if getattr(self._tx_local, "in_write_tx", False):
            raise RuntimeError("Nested StationDB.write_tx() calls are forbidden")
        with self._write_lock:
            if self._closed or self._conn is None:
                raise ValueError("Station database is closed")
            self._tx_local.in_write_tx = True
            _exec_sql(self._conn, "BEGIN IMMEDIATE")
            cur = self._conn.cursor()
            cur_closed, staged_seq = False, None
            try:
                yield cur
                tree = self._por_tree
                if dirty_rows := cur.execute("SELECT address FROM por_dirty_addrs").fetchall():
                    dirty_addrs = [r[0] for r in dirty_rows if r[0]]
                    cur.execute("DELETE FROM por_dirty_addrs")
                    next_seq = self._por_seq_ro(cur) + 1
                    cur.execute("UPDATE station_metrics SET por_seq = ? WHERE id = 1", (next_seq,))
                    if tree is not None and dirty_addrs:
                        updates = {addr: self.pocket_balance_ro(cur, addr) for addr in dirty_addrs}
                        if (staged := tree.stage_updates(updates, next_seq=next_seq)) is not None:
                            staged_seq = int(staged["seq"])
                cur.close()
                cur_closed = True
                with (tree._lock if (staged_seq is not None and tree is not None) else contextlib.nullcontext()):
                    _exec_sql(self._conn, "COMMIT")
                    if staged_seq is not None and tree is not None:
                        tree.commit_staged(staged_seq)
            except BaseException:
                if not cur_closed:
                    close_quietly(cur)
                    cur_closed = True
                with contextlib.suppress(sqlite3.Error):
                    _exec_sql(self._conn, "ROLLBACK")
                if self._por_tree is not None:
                    self._por_tree.abort_staged(staged_seq)
                raise
            finally:
                self._tx_local.in_write_tx = False
                if not cur_closed:
                    close_quietly(cur)

    # --- A. Lookups, O(1) Metrics & Pure 1-for-1 Vault Solvency ---
    get_pocket_ro = _pk_getter("pockets", "address")
    get_pending_withdrawal_ro = _pk_getter("pending_withdrawals", "withdrawal_id")
    get_l1_deposit_ro = _pk_getter("l1_deposits", "deposit_id", lower=False)
    get_vault_tx_ro = _pk_getter("vault_txs", "vtx_id")

    @staticmethod
    def get_transfer_ro(cur, tid, station_pubkey_hex=""):
        row = _row_by_pk_ro(cur, "transfers", "transfer_id", tid)
        return format_transfer_record(row, station_pubkey_hex=station_pubkey_hex) if row is not None else None

    @classmethod
    def get_vault_origin_status_ro(cls, cur, origin_id):
        if not (orig := str(origin_id or "").strip().lower()):
            return ""
        if (vtx := cls.get_vault_tx_ro(cur, orig)) is not None:
            return str(vtx["status"])
        pw = cls.get_pending_withdrawal_ro(cur, orig)
        return str(pw["status"]) if pw is not None else ""

    @classmethod
    def pocket_balance_ro(cls, cur, addr):
        row = cls.get_pocket_ro(cur, addr)
        return int(row["nah_balance"]) if row is not None else 0

    @staticmethod
    def collect_busy_vault_outpoints(cur):
        busy = set()
        for r in cur.execute(
            "SELECT vault_inputs_meta_json, vault_sat_inputs_meta_json "
            "FROM pending_withdrawals WHERE status IN ('PREPARED', 'BROADCASTING', 'COMPLETED')"
        ).fetchall():
            for col in r:
                for it in (json_loads_or(col, ()) or ()):
                    if op := _op_str(it):
                        busy.add(op)
        for (meta_j,) in cur.execute(
            "SELECT parent_meta_json FROM vault_txs WHERE status IN ('BROADCASTING', 'MEMPOOL')"
        ).fetchall():
            nah_metas, sat_metas = unpack_treasury_meta_json(meta_j)
            for it in (*nah_metas, *sat_metas):
                if op := _op_str(it):
                    busy.add(op)
        return busy

    @staticmethod
    def is_known_station_tx_ro(cur, tx_low):
        if not (clean_tx := clean_hex64(tx_low)):
            return False
        return _any_sql_hit(cur, (
            ("SELECT 1 FROM vault_txs WHERE txid = ? LIMIT 1", (clean_tx,)),
            ("SELECT 1 FROM pending_withdrawals WHERE txid = ? LIMIT 1", (clean_tx,)),
        ))

    def finalize_confirmed_withdrawal_db(self, cur, withdrawal_id, txid=""):
        wid = str(withdrawal_id or "").strip().lower()
        self.promote_origin_vault_coins_db(cur, wid, txid)
        cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
        cur.execute("UPDATE pending_withdrawals SET status = 'CONFIRMED_L1', raw_tx_hex = '' WHERE withdrawal_id = ?", (wid,))

    @staticmethod
    def promote_vault_tx_mempool_db(cur, vtx_id, now_ts=0):
        vid, ts = str(vtx_id or "").strip().lower(), int(now_ts)
        cur.execute(
            "UPDATE vault_txs SET status = 'MEMPOOL', updated_at = CASE WHEN ? > 0 THEN ? ELSE updated_at END "
            "WHERE vtx_id = ? AND status = 'BROADCASTING'",
            (ts, ts, vid),
        )
        return cur.rowcount == 1

    def finalize_vault_tx_status_db(self, cur, vtx_id, new_status, now_ts, *, txid="", promote_origin=False):
        vid = str(vtx_id or "").strip().lower()
        cur.execute(
            "UPDATE vault_txs SET status = ?, raw_tx_hex = '', updated_at = ? "
            "WHERE vtx_id = ? AND status IN ('BROADCASTING', 'MEMPOOL')",
            (str(new_status).strip().upper(), int(now_ts), vid),
        )
        if cur.rowcount != 1:
            return False
        if promote_origin:
            self.promote_origin_vault_coins_db(cur, vid, txid)
        return True

    @staticmethod
    def get_announced_beacon_url_ro(cur):
        row = cur.execute("SELECT announced_beacon_url FROM station_metrics WHERE id = 1").fetchone()
        return str(row[0] or "").strip() if row is not None else ""

    @staticmethod
    def set_announced_beacon_url_db(cur, station_url):
        cur.execute("UPDATE station_metrics SET announced_beacon_url = ? WHERE id = 1", (str(station_url or "").strip(),))

    @staticmethod
    def _adjust_transfer_metrics_db(cur, count_d, vol_nah_d, fee_nah_d, fee_sats_d=0):
        cur.execute(
            "UPDATE station_metrics SET "
            "lifetime_transfers_count = MAX(0, lifetime_transfers_count + ?), "
            "lifetime_volume_nah = MAX(0, lifetime_volume_nah + ?), "
            "lifetime_earned_fee_nah = MAX(0, lifetime_earned_fee_nah + ?), "
            "lifetime_earned_fee_sats = MAX(0, lifetime_earned_fee_sats + ?) WHERE id = 1",
            (int(count_d), int(vol_nah_d), int(fee_nah_d), int(fee_sats_d)),
        )

    @staticmethod
    def _adjust_treasury_metrics_db(cur, swept_nah_d=0, swept_sats_d=0, miner_fees_sats_d=0):
        cur.execute(
            "UPDATE station_metrics SET "
            "total_cold_swept_nahs = MAX(0, total_cold_swept_nahs + ?), "
            "total_cold_swept_sats = MAX(0, total_cold_swept_sats + ?), "
            "lifetime_vault_miner_fees_sats = MAX(0, lifetime_vault_miner_fees_sats + ?) WHERE id = 1",
            (int(swept_nah_d), int(swept_sats_d), int(miner_fees_sats_d)),
        )

    @classmethod
    def adjust_vault_miner_fees_sats_db(cls, cur, delta_sats):
        cls._adjust_treasury_metrics_db(cur, 0, 0, int(delta_sats))

    @classmethod
    def nonzero_pockets_count(cls, cur):
        return cls._metric_or_sql_int_ro(cur, "nonzero_pockets_count", "SELECT COUNT(*) FROM pockets WHERE nah_balance > 0")

    @classmethod
    def has_prior_user_activity_ro(cls, cur):
        return (
            cls._metric_or_sql_int_ro(cur, "lifetime_transfers_count") > 0
            or _any_sql_hit(cur, ((f"SELECT 1 FROM {tbl} LIMIT 1", ()) for tbl in _ACTIVITY_TABLES))
        )

    @classmethod
    def total_pocket_liabilities(cls, cur):
        return cls._metric_or_sql_int_ro(
            cur, "total_pocket_nah_balance", "SELECT COALESCE(SUM(nah_balance), 0) FROM pockets WHERE nah_balance > 0"
        )

    @staticmethod
    def build_full_por_liability_map_ro(cur):
        return {
            str(addr): int(amt)
            for addr, amt in cur.execute("SELECT address, nah_balance FROM pockets WHERE nah_balance > 0").fetchall()
            if int(amt) > 0
        }

    def vault_backing_and_trusted_ro(self, cur):
        vault_n = sql_int_ro(cur, f"SELECT COALESCE(SUM(v.nah_amount), 0) FROM vault_utxos v WHERE {_BACKING_VAULT_V_SQL}")
        return vault_n, self.total_pocket_liabilities(cur)

    def assert_vault_por_solvent_ro(self, cur, err_msg="Station Vault does not have enough free nah right now"):
        eff_v, tot_l = self.vault_backing_and_trusted_ro(cur)
        if tot_l > eff_v:
            raise ValueError(err_msg)

    def _query_unlocked_coins_ro(self, cur, table, alias, now_ts, cond_sql, order_sql, *, busy=None):
        eff_busy = self.collect_busy_vault_outpoints(cur) if busy is None else busy
        rows = cur.execute(
            f"SELECT {alias}.* FROM {table} {alias} WHERE {alias}.locked_until <= ? AND {cond_sql} ORDER BY {order_sql}",
            (int(now_ts),),
        ).fetchall()
        return [dict(r) for r in rows if r["outpoint"] not in eff_busy]

    def query_unlocked_confirmed_sats_ro(self, cur, now_ts, *, order_sql="s.sats_value ASC", busy=None):
        return self._query_unlocked_coins_ro(cur, "sat_utxos", "s", now_ts, _CONFIRMED_SAT_S_SQL, order_sql, busy=busy)

    def query_unlocked_vault_nah_ro(self, cur, now_ts, *, confirmed_only=False, order_sql="v.nah_amount DESC", busy=None):
        cond_sql = CONFIRMED_VAULT_V_SQL if confirmed_only else EFFECTIVE_VAULT_V_SQL
        return self._query_unlocked_coins_ro(cur, "vault_utxos", "v", now_ts, cond_sql, order_sql, busy=busy)

    @staticmethod
    def upsert_vault_nah_utxo_db(
        cur, txid, vout, nah_amount, sats_value, mempool_depth=0, trusted_internal=1,
        confirmed_l1=0, origin_id="", now_ts=0, skip_if_spent=False, reset_lock=False,
    ):
        if (amt := int(nah_amount)) <= 0:
            return False
        return _upsert_vault_coin_db(
            cur, "vault_utxos", txid, vout, sats_value, confirmed_l1, origin_id,
            now_ts, skip_if_spent, reset_lock, "Vault coin",
            nah_amount=amt, mempool_depth=mempool_depth, trusted_internal=trusted_internal,
        )

    @staticmethod
    def upsert_vault_sat_utxo_db(
        cur, txid, vout, sats_value, confirmed_l1=0, origin_id="", now_ts=0, skip_if_spent=False, reset_lock=False
    ):
        return _upsert_vault_coin_db(
            cur, "sat_utxos", txid, vout, sats_value, confirmed_l1, origin_id,
            now_ts, skip_if_spent, reset_lock, "Vault fee-coin",
        )

    @staticmethod
    def unlock_vault_outpoints_db(cur, vault_ops=(), sat_ops=()):
        for tbl, ops in (("vault_utxos", vault_ops), ("sat_utxos", sat_ops)):
            for raw_op in (ops or ()):
                if op_l := _op_str(raw_op):
                    cur.execute(f"UPDATE {tbl} SET locked_until = 0 WHERE outpoint = ?", (op_l,))

    @staticmethod
    def tombstone_outpoints_db(cur, now_ts, *, vault_ops=(), user_ops=()):
        ts, seen = int(now_ts), set()
        for ops, clear_vault in ((vault_ops, True), (user_ops, False)):
            for raw_op in (ops or ()):
                if not (op_l := _op_str(raw_op)):
                    continue
                if op_l not in seen:
                    seen.add(op_l)
                    cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))
                if clear_vault:
                    cur.execute("DELETE FROM vault_utxos WHERE outpoint = ?", (op_l,))
                    cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op_l,))

    def _upsert_recycled_outputs_db(
        self, cur, tx_low, nah_changes, sat_changes, *,
        mempool_depth=0, trusted_internal=1, confirmed_l1=0, origin_id="", now_ts=0,
    ):
        conf_i = 1 if int(confirmed_l1) else 0
        eff_depth, eff_orig, ts = (0 if conf_i else max(0, int(mempool_depth))), ("" if conf_i else str(origin_id or "")), int(now_ts)
        for chg in iter_dict_items(nah_changes):
            if int(chg.get("nah_amount", 0)) > 0:
                self.upsert_vault_nah_utxo_db(
                    cur, tx_low, chg["vout"], chg["nah_amount"], chg["sats_value"],
                    mempool_depth=eff_depth, trusted_internal=trusted_internal,
                    confirmed_l1=conf_i, origin_id=eff_orig, now_ts=ts, skip_if_spent=True,
                )
        for so in iter_dict_items(sat_changes):
            if int(so.get("sats_value", 0)) >= INTERNAL_CARRIER_SATS:
                self.upsert_vault_sat_utxo_db(
                    cur, tx_low, so["vout"], so["sats_value"],
                    confirmed_l1=conf_i, origin_id=eff_orig, now_ts=ts, skip_if_spent=True,
                )

    def spend_and_recycle_vault_coins_db(
        self, cur, txid, now_ts, *, vault_ops=(), user_ops=(),
        nah_changes=(), sat_changes=None, next_depth=1,
        trusted_internal=0, confirmed_l1=0, origin_id="",
    ):
        ts = int(now_ts)
        self.tombstone_outpoints_db(cur, ts, vault_ops=vault_ops, user_ops=user_ops)
        self._upsert_recycled_outputs_db(
            cur, str(txid).strip().lower(), nah_changes, sat_changes,
            mempool_depth=max(1, int(next_depth)), trusted_internal=trusted_internal,
            confirmed_l1=confirmed_l1, origin_id=origin_id, now_ts=ts,
        )

    @staticmethod
    def purge_unconfirmed_origin_coins_db(cur, origin_id, txid=""):
        cond, params = _origin_match_clause(origin_id, txid)
        for tbl in ("vault_utxos", "sat_utxos"):
            cur.execute(f"DELETE FROM {tbl} WHERE confirmed_l1 = 0 AND {cond}", params)

    @staticmethod
    def promote_origin_vault_coins_db(cur, origin_id, txid=""):
        cond, params = _origin_match_clause(origin_id, txid)
        cur.execute(
            f"UPDATE vault_utxos SET confirmed_l1 = 1, mempool_depth = 0, trusted_internal = 1, origin_id = '' WHERE {cond}",
            params,
        )
        cur.execute(f"UPDATE sat_utxos SET confirmed_l1 = 1, origin_id = '' WHERE {cond}", params)

    @staticmethod
    def promote_withdrawal_completed_db(cur, withdrawal_id):
        cur.execute(
            "UPDATE pending_withdrawals SET status = 'COMPLETED' WHERE withdrawal_id = ? AND status = 'BROADCASTING'",
            (str(withdrawal_id),),
        )
        return cur.rowcount == 1

    def restore_unspent_vault_coins_db(self, cur, now_ts, *, nah_metas=(), sat_metas=(), user_ops=()):
        ts = int(now_ts)
        for it in (*(nah_metas or ()), *(sat_metas or ()), *(user_ops or ())):
            tl, vi = extract_utxo_txid_vout(it)
            if op_l := (_op_str(it) or (f"{tl}:{vi}" if (tl and vi >= 0) else "")):
                cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op_l,))
        for vm in (nah_metas or ()):
            self.upsert_vault_nah_utxo_db(
                cur, str(vm["txid"]).lower(), int(vm["vout"]), int(vm["nah_amount"]), int(vm["sats_value"]),
                mempool_depth=int(vm.get("mempool_depth", 0)),
                trusted_internal=int(vm.get("trusted_internal", 1)),
                confirmed_l1=int(vm.get("confirmed_l1", 1)), origin_id=str(vm.get("origin_id", "")),
                now_ts=ts, reset_lock=True,
            )
        for sm in (sat_metas or ()):
            self.upsert_vault_sat_utxo_db(
                cur, str(sm["txid"]).lower(), int(sm["vout"]), int(sm["sats_value"]),
                confirmed_l1=int(sm.get("confirmed_l1", 1)), origin_id=str(sm.get("origin_id", "")),
                now_ts=ts, reset_lock=True,
            )

    @staticmethod
    def get_decayed_surge_bps(cur, now_ts):
        row = cur.execute("SELECT sponsored_surge_bps, sponsored_surge_updated_at FROM station_metrics WHERE id = 1").fetchone()
        return SURGE_BASE_BPS if row is None else decay_sponsored_surge_bps(row[0], row[1], now_ts)

    def ratchet_surge_bps_db(self, cur, now_ts):
        next_bps = ratchet_sponsored_surge_bps(self.get_decayed_surge_bps(cur, now_ts))
        cur.execute(
            "UPDATE station_metrics SET sponsored_surge_bps = ?, sponsored_surge_updated_at = ? WHERE id = 1",
            (next_bps, int(now_ts)),
        )
        return next_bps

    # --- B. User Coin Locks, Flat-Fee Pockets, Deposits, Withdrawals & Receipts ---
    @staticmethod
    def assert_external_inputs_not_station_owned(cur, inputs):
        for item in (inputs or ()):
            tx_low, vo_i = extract_utxo_txid_vout(item)
            if tx_low and vo_i >= 0 and _is_vault_coin_outpoint_ro(cur, f"{tx_low}:{vo_i}"):
                raise ValueError(f"Transaction input {tx_low}:{vo_i} belongs to the Station Vault")

    @staticmethod
    def assert_user_outpoint_available(cur, outpoint, now_ts, caller_addr=""):
        op, reason = _user_outpoint_conflict_ro(cur, outpoint, now_ts, caller_addr=caller_addr)
        if reason == "INVALID":
            raise ValueError("Invalid wallet coin reference (expected transaction_id:output_number)")
        if reason:
            raise ValueError(f"Wallet coin {op} is already in use or locked")

    @staticmethod
    def lock_user_outpoints_db(cur, user_addr, outpoints, locked_until, *, withdrawal_id="", verified_owner=0, now_ts=0):
        clean_u = normalize_p2tr_address(user_addr, "Wallet address")
        exp, ver_i = int(locked_until), (1 if int(verified_owner) else 0)
        wid_s, min_active_ts = str(withdrawal_id or ""), int(now_ts)
        for item in (outpoints or ()):
            tx_l, vo_i = extract_utxo_txid_vout(item)
            if not tx_l or vo_i < 0:
                continue
            op = f"{tx_l}:{vo_i}"
            if not ver_i:
                ex = _row_by_pk_ro(cur, "user_outpoint_locks", "outpoint", op)
                if ex is not None and int(ex["verified_owner"]) == 1 and int(ex["locked_until"]) > min_active_ts:
                    continue
            cur.execute(
                "INSERT OR REPLACE INTO user_outpoint_locks "
                "(outpoint, user_address, withdrawal_id, verified_owner, locked_until) "
                "VALUES (?, ?, ?, ?, ?)",
                (op, clean_u, wid_s, ver_i, exp),
            )

    @staticmethod
    def filter_available_user_utxos_ro(cur, utxo_list, now_ts, caller_addr=""):
        return [
            dict(u) for u in (utxo_list or ())
            if _user_outpoint_conflict_ro(cur, u.get("outpoint", ""), now_ts, caller_addr=caller_addr)[1] == ""
        ]

    def effective_new_pocket_floor_nah(self, cur, cfg=None, *, exclude_addr=""):
        _ = exclude_addr
        c = self._cfg(cfg)
        return compute_dynamic_pocket_floor_nah(
            self.nonzero_pockets_count(cur), c.max_active_pockets,
            base_floor_nah=c.min_pocket_balance_nah, max_pocket_nahs=c.max_pocket_nahs,
        )

    def pocket_total_held_nah(self, cur, addr, exclude_deposit_id=""):
        clean = normalize_p2tr_address(addr, "Wallet address")
        pend_dep = sql_int_ro(
            cur,
            "SELECT COALESCE(SUM(amount_nah), 0) FROM l1_deposits "
            "WHERE depositor_address = ? AND status = 'CONFIRMING_L1' AND deposit_id != ?",
            (clean, str(exclude_deposit_id or "")),
        )
        return self.pocket_balance_ro(cur, clean) + pend_dep

    def assert_recipient_pocket_can_receive_ro(self, cur, recip_addr, amount_nah, cfg=None):
        c = self._cfg(cfg)
        clean_r = normalize_p2tr_address(recip_addr, "Recipient address")
        amt = parse_strict_int(amount_nah, "Payment amount", 1, MAX_CIRCULATING_NAHS)
        r_cur = self.pocket_balance_ro(cur, clean_r)
        self.enforce_pocket_balance_rules(cur, r_cur, r_cur + amt, c, addr=clean_r)
        if self.pocket_total_held_nah(cur, clean_r) + amt > int(c.max_pocket_nahs):
            raise ValueError(
                f"Recipient Pocket limit ({int(c.max_pocket_nahs):,} nah) reached — "
                f"ask them to withdraw to direct Bitcoin Cold Self-Custody ({c.cold_wallet_url})"
            )
        return clean_r

    @staticmethod
    def ensure_pocket(cur, addr, now_ts):
        clean = normalize_p2tr_address(addr, "Wallet address")
        cur.execute(
            "INSERT OR IGNORE INTO pockets (address, nah_balance, next_nonce, "
            "cooldown_until, withdraw_cooldown_until, updated_at) VALUES (?, 0, 1, 0, 0, ?)",
            (clean, int(now_ts)),
        )
        return clean

    def apply_pocket_cooldown_db(self, cur, addr, pause_until, now_ts, *, full_cooldown=False):
        ts, pause = int(now_ts), max(int(now_ts), int(pause_until))
        clean = self.ensure_pocket(cur, addr, ts)
        cd_sql, cd_arg = ("cooldown_until = MAX(cooldown_until, ?), ", (pause,)) if full_cooldown else ("", ())
        cur.execute(
            f"UPDATE pockets SET {cd_sql}withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), "
            f"updated_at = ? WHERE address = ?",
            (*cd_arg, pause, ts, clean),
        )

    @classmethod
    def assert_no_pocket_cooldown_ro(cls, cur, addr="", now_ts=0, *, check_withdraw_cooldown=False, p_row=None):
        if (row := cls.get_pocket_ro(cur, addr) if p_row is None else p_row) is None:
            return
        ts, cd_until = int(now_ts), int(row["cooldown_until"])
        if check_withdraw_cooldown:
            cd_until = max(cd_until, int(row["withdraw_cooldown_until"]))
        if cd_until > ts:
            raise ValueError(f"Pocket cooldown active ({cd_until - ts}s remaining) — please wait a moment and try again")

    def enforce_pocket_balance_rules(
        self, cur, old_bal, new_bal, cfg=None, allow_over_cap=False, enforce_floor=True, *, addr=""
    ):
        c = self._cfg(cfg)
        ob, nb = int(old_bal), int(new_bal)
        new_fl = (
            self.effective_new_pocket_floor_nah(cur, c, exclude_addr=addr)
            if (enforce_floor and ob == 0 and nb > 0)
            else c.min_pocket_balance_nah
        )
        return validate_pocket_balance_transition(
            ob, nb, c, new_pocket_floor_nah=new_fl, allow_over_cap=allow_over_cap, enforce_floor=enforce_floor
        )

    @classmethod
    def assert_pocket_ready_for_spend(
        cls, cur, addr, min_required_nah, now_ts, auth_nonce=None,
        check_withdraw_cooldown=False, check_inflight_withdrawal=True,
    ):
        clean, ts = normalize_p2tr_address(addr, "Wallet address"), int(now_ts)
        p_row = cls.get_pocket_ro(cur, clean)
        exp_nonce = int(p_row["next_nonce"]) if p_row is not None else 1
        if auth_nonce is not None and int(auth_nonce) != exp_nonce:
            raise ValueError(
                f"Another payment or withdrawal just updated your Pocket, so your wallet step number changed "
                f"(expected step #{exp_nonce}, got #{int(auth_nonce)}) — refresh your wallet and confirm again"
            )
        if p_row is None or int(p_row["nah_balance"]) < int(min_required_nah):
            raise ValueError("Not enough nah in your Pocket to cover this transfer")
        cls.assert_no_pocket_cooldown_ro(cur, now_ts=ts, check_withdraw_cooldown=check_withdraw_cooldown, p_row=p_row)
        if check_inflight_withdrawal:
            if cur.execute(
                "SELECT 1 FROM pending_withdrawals WHERE user_address = ? AND status IN ('PREPARED', 'BROADCASTING') LIMIT 1",
                (clean,),
            ).fetchone():
                raise ValueError("A Bitcoin withdrawal is already in progress for this Pocket — finish or cancel it first")
            if check_withdraw_cooldown and cur.execute(
                "SELECT 1 FROM pending_withdrawals WHERE user_address = ? AND status = 'COMPLETED' AND is_sponsored = 0 LIMIT 1",
                (clean,),
            ).fetchone():
                raise ValueError(
                    "Your previous Bitcoin withdrawal is still confirming on Bitcoin — "
                    "wait for 3 confirmations before starting another withdrawal"
                )
        return dict(p_row)

    def credit_pocket_balance_db(self, cur, addr, add_nah, cfg, now_ts, enforce_floor=False, allow_over_cap=False):
        c, ts = self._cfg(cfg), int(now_ts)
        add_i = parse_strict_int(add_nah, "Pocket credit amount", 1, MAX_CIRCULATING_NAHS)
        clean = self.ensure_pocket(cur, addr, ts)
        cur_bal = self.pocket_balance_ro(cur, clean)
        new_bal = cur_bal + add_i
        self.enforce_pocket_balance_rules(
            cur, cur_bal, new_bal, c, allow_over_cap=allow_over_cap, enforce_floor=enforce_floor, addr=clean
        )
        cur.execute("UPDATE pockets SET nah_balance = ?, updated_at = ? WHERE address = ?", (new_bal, ts, clean))
        return new_bal

    def debit_pocket_balance_db(self, cur, addr, debit_nah, cfg, now_ts, bump_nonce=False):
        c, ts = self._cfg(cfg), int(now_ts)
        clean = normalize_p2tr_address(addr, "Wallet address")
        deb_i = parse_strict_int(debit_nah, "Pocket debit amount", 1, MAX_CIRCULATING_NAHS)
        cur_bal = self.pocket_balance_ro(cur, clean)
        if cur_bal < deb_i:
            raise ValueError("Not enough nah in your Pocket to cover this transfer")
        new_bal = cur_bal - deb_i
        self.enforce_pocket_balance_rules(cur, cur_bal, new_bal, c, allow_over_cap=True, addr=clean)
        cur.execute(
            "UPDATE pockets SET nah_balance = ?, next_nonce = next_nonce + ?, updated_at = ? "
            "WHERE address = ? AND nah_balance = ?",
            (new_bal, (1 if bump_nonce else 0), ts, clean, cur_bal),
        )
        if cur.rowcount != 1:
            raise ValueError("Another transfer updated your Pocket balance at the same time — refresh your wallet and try again")
        return new_bal

    @classmethod
    def read_pocket_sync_state(cls, cur, addr):
        p = cls.get_pocket_ro(cur, normalize_p2tr_address(addr, "Wallet address"))
        return {"pocket_nahs": 0, "next_auth_nonce": 1} if p is None else {
            "pocket_nahs": int(p["nah_balance"]), "next_auth_nonce": int(p["next_nonce"])
        }

    @classmethod
    def record_signed_transfer(
        cls, cur, transfer_id, sender, recipient, amount_nah, operator_fee_nah,
        rail, station_priv32, now_ts, station_fee_sats=0,
    ):
        raw_tid = str(transfer_id or "").strip()
        tid = parse_hex_str(raw_tid, 16, "Transfer receipt ID") if raw_tid else secrets.token_hex(16)
        if (ex := cls.get_transfer_ro(cur, tid)) is not None:
            return ex
        s_clean = normalize_p2tr_address(sender, "Sender address")
        r_clean = normalize_p2tr_address(recipient, "Recipient address")
        amt, op_f, st_sats = int(amount_nah), int(operator_fee_nah), max(0, int(station_fee_sats))
        rail_u, ts = str(rail).strip().upper(), int(now_ts)

        rec = sign_ephemeral_receipt(tid, s_clean, r_clean, amt, op_f, st_sats, rail_u, ts, station_priv32)
        cur.execute(
            "INSERT INTO transfers (transfer_id, sender, recipient, amount_nah, "
            "operator_fee_nah, station_fee_sats, rail, receipt_sig_hex, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (tid, s_clean, r_clean, amt, op_f, st_sats, rail_u, rec["receipt_sig_hex"], ts),
        )
        cls._adjust_transfer_metrics_db(cur, 1, amt, op_f, st_sats)
        return rec

    @staticmethod
    def _release_deposit_input_locks_db(cur, depositor_addr, raw_tx_hex, exclude_deposit_id=""):
        clean_dep = str(depositor_addr or "").strip().lower()
        if not (cand_ops := extract_raw_tx_input_ops(raw_tx_hex) if clean_dep else set()):
            return
        still_used = {
            op
            for (raw_h,) in cur.execute(
                "SELECT raw_tx_hex FROM l1_deposits WHERE depositor_address = ? "
                "AND status = 'CONFIRMING_L1' AND deposit_id != ? AND raw_tx_hex != ''",
                (clean_dep, str(exclude_deposit_id or "")),
            ).fetchall()
            for op in extract_raw_tx_input_ops(raw_h)
        }
        for op in (cand_ops - still_used):
            cur.execute(
                "DELETE FROM user_outpoint_locks WHERE outpoint = ? AND user_address = ? AND withdrawal_id = ''",
                (op, clean_dep),
            )

    @staticmethod
    def find_overlapping_confirming_deposits_ro(cur, dep_txid, inputs):
        dep_tx = str(dep_txid or "").strip().lower()
        want_ops = {f"{str(it).lower()}:{int(iv)}" for it, iv, _ in (inputs or ())}
        if not want_ops:
            return []
        return [
            {**dict(r), "input_ops": r_ops}
            for r in cur.execute(
                "SELECT deposit_id, txid, depositor_address, amount_nah, raw_tx_hex FROM l1_deposits "
                "WHERE status = 'CONFIRMING_L1' AND txid != ?",
                (dep_tx,),
            ).fetchall()
            if (r_ops := extract_raw_tx_input_ops(r["raw_tx_hex"])) & want_ops
        ]

    def validate_l1_deposit_preconditions_ro(
        self, cur, dep_info, depositor_addr, raw_hex="", cfg=None, now_ts=0, *,
        confirmed_active=False, allow_overlaps=False,
    ):
        c, ts = self._cfg(cfg), int(now_ts)
        clean_dep = normalize_p2tr_address(depositor_addr, "Depositor address")
        self.assert_external_inputs_not_station_owned(cur, dep_info["inputs"])

        dep_tx, dep_vo = str(dep_info["txid"]).lower(), int(dep_info["vout"])
        dep_op, amt = f"{dep_tx}:{dep_vo}", int(dep_info["amount_nah"])
        if self.is_known_station_tx_ro(cur, dep_tx):
            raise ValueError("Deposit transaction belongs to an internal Station transaction")

        ex = _row_by_pk_ro(cur, "l1_deposits", "outpoint", dep_op)
        if ex is not None and ex["status"] in ("CREDITED", "CONFIRMING_L1"):
            if ex["depositor_address"] != clean_dep or int(ex["amount_nah"]) != amt:
                raise ValueError("Deposit coin is already registered with different details")
            return {"clean_dep": clean_dep, "existing": ex, "idempotent": True, "overlaps": [], "stored_raw": ""}

        overlaps = self.find_overlapping_confirming_deposits_ro(cur, dep_tx, dep_info.get("inputs"))
        if overlaps and not allow_overlaps:
            raise ValueError("Deposit input coin is already used by an active pending deposit")

        sup_locks = {
            (op, str(ov["depositor_address"]).lower())
            for ov in overlaps
            for op in ov["input_ops"]
        }
        for in_tx, in_vo, _ in (dep_info.get("inputs") or ()):
            in_op = f"{str(in_tx).lower()}:{int(in_vo)}"
            lk = _row_by_pk_ro(cur, "user_outpoint_locks", "outpoint", in_op)
            if lk is None or int(lk["locked_until"]) <= ts:
                continue
            has_wd = str(row_get(lk, "withdrawal_id", "")) != ""
            if (lk["user_address"] == clean_dep and has_wd) or (
                lk["user_address"] != clean_dep
                and int(lk["verified_owner"]) == 1
                and (has_wd or (in_op, str(lk["user_address"]).lower()) not in sup_locks)
            ):
                raise ValueError(f"Deposit input coin {in_op} is already locked by an active withdrawal")

        stored_raw = "" if confirmed_active else str(raw_hex or "").strip().lower()
        if len(stored_raw) > MAX_DEPOSIT_TX_HEX_BYTES:
            raise ValueError("Deposit transaction exceeds standard Bitcoin size limit")

        own_sup = [ov for ov in overlaps if ov["depositor_address"] == clean_dep]
        if not confirmed_active:
            pend_cnt = sql_int_ro(
                cur,
                "SELECT COUNT(*) FROM l1_deposits WHERE depositor_address = ? AND status = 'CONFIRMING_L1'",
                (clean_dep,),
            ) - len(own_sup)
            if pend_cnt >= MAX_CONFIRMING_DEPOSITS_PER_WALLET:
                raise ValueError(
                    f"Too many unconfirmed deposits pending ({MAX_CONFIRMING_DEPOSITS_PER_WALLET} max) — "
                    f"wait for 3 Bitcoin confirmations before registering more"
                )

        cur_bal = self.pocket_balance_ro(cur, clean_dep)
        self.enforce_pocket_balance_rules(cur, cur_bal, cur_bal + amt, c, allow_over_cap=False, addr=clean_dep)
        ex_id = ex["deposit_id"] if ex is not None else ""
        own_sup_amt = sum(int(ov["amount_nah"]) for ov in own_sup if ov["deposit_id"] != ex_id)
        if self.pocket_total_held_nah(cur, clean_dep, exclude_deposit_id=ex_id) - own_sup_amt + amt > int(c.max_pocket_nahs):
            raise ValueError(
                f"Pocket balance plus pending deposits cannot exceed {int(c.max_pocket_nahs):,} nah — "
                f"use direct Bitcoin Cold Self-Custody ({c.cold_wallet_url}) for larger holdings"
            )
        return {"clean_dep": clean_dep, "existing": ex, "idempotent": False, "overlaps": overlaps, "stored_raw": stored_raw}

    def register_l1_deposit_db(
        self, cur, dep_id, dep_info, depositor_addr, raw_hex, cfg, now_ts,
        station_priv32=None, coin_unspent_on_l1=True, confirmed_active=False,
        superseded_deposit_ids=(),
    ):
        c, ts = self._cfg(cfg), int(now_ts)
        dep_tx, dep_vo = str(dep_info["txid"]).lower(), int(dep_info["vout"])
        dep_op, amt, sats_v = f"{dep_tx}:{dep_vo}", int(dep_info["amount_nah"]), int(dep_info["sats_value"])

        def _maybe_credit_and_dict(row):
            if row["status"] == "CONFIRMING_L1" and confirmed_active and station_priv32 is not None:
                self.credit_confirmed_l1_deposit_db(
                    cur, row, station_priv32, ts, cfg=c, coin_unspent_on_l1=coin_unspent_on_l1
                )
                row = self.get_l1_deposit_ro(cur, row["deposit_id"])
            return dict(row)

        if superseded_deposit_ids:
            ex0 = _row_by_pk_ro(cur, "l1_deposits", "outpoint", dep_op)
            if ex0 is None or ex0["status"] == "FAILED":
                for sup_id in superseded_deposit_ids:
                    if sup_s := str(sup_id or "").strip():
                        self.fail_l1_deposit_db(cur, sup_s, ts)

        pre = self.validate_l1_deposit_preconditions_ro(
            cur, dep_info, depositor_addr, raw_hex, c, ts,
            confirmed_active=confirmed_active, allow_overlaps=False,
        )
        if pre["idempotent"]:
            return _maybe_credit_and_dict(pre["existing"]), True

        clean_dep, ex, stored_raw = pre["clean_dep"], pre["existing"], pre["stored_raw"]
        eff_dep_id = ex["deposit_id"] if ex is not None else parse_hex_str(dep_id, 16, "Deposit ID")
        owner_op = str(dep_info["owner_op"]).lower()
        other_ins = [
            (in_tx, in_vo) for in_tx, in_vo, _ in (dep_info.get("inputs") or ())
            if f"{str(in_tx).lower()}:{int(in_vo)}" != owner_op
        ]
        if not confirmed_active:
            lock_exp = ts + DEPOSIT_LOCK_TTL_SECONDS
            self.lock_user_outpoints_db(cur, clean_dep, (owner_op,), lock_exp, verified_owner=1)
            self.lock_user_outpoints_db(cur, clean_dep, other_ins, lock_exp, verified_owner=0, now_ts=ts)
        else:
            cur.execute(
                "DELETE FROM user_outpoint_locks WHERE outpoint = ? AND verified_owner = 0 AND user_address != ?",
                (owner_op, clean_dep),
            )

        if ex is not None:
            cur.execute(
                "UPDATE l1_deposits SET depositor_address = ?, amount_nah = ?, sats_value = ?, "
                "raw_tx_hex = ?, status = 'CONFIRMING_L1', updated_at = ? "
                "WHERE deposit_id = ? AND status = 'FAILED'",
                (clean_dep, amt, sats_v, stored_raw, ts, eff_dep_id),
            )
            if cur.rowcount != 1:
                raise ValueError("Deposit coin state changed concurrently — retry")
        else:
            cur.execute(
                "INSERT INTO l1_deposits (deposit_id, outpoint, txid, vout, depositor_address, "
                "amount_nah, sats_value, raw_tx_hex, status, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'CONFIRMING_L1', ?, ?)",
                (eff_dep_id, dep_op, dep_tx, dep_vo, clean_dep, amt, sats_v, stored_raw, ts, ts),
            )
        out_row = _maybe_credit_and_dict(self.get_l1_deposit_ro(cur, eff_dep_id))
        self.assert_vault_por_solvent_ro(cur)
        return out_row, False

    def credit_confirmed_l1_deposit_db(self, cur, dep_row, station_priv32, now_ts, cfg=None, coin_unspent_on_l1=True):
        dep_id = dep_row["deposit_id"]
        if (live := self.get_l1_deposit_ro(cur, dep_id)) is None:
            raise ValueError("Deposit record not found")
        if live["status"] == "CREDITED":
            return False
        if live["status"] != "CONFIRMING_L1":
            raise ValueError("Deposit is no longer eligible for crediting")

        c, ts, dep_addr = self._cfg(cfg), int(now_ts), live["depositor_address"]
        amt, sats_v = int(live["amount_nah"]), int(live["sats_value"])

        if coin_unspent_on_l1:
            self.upsert_vault_nah_utxo_db(
                cur, live["txid"], int(live["vout"]), amt, sats_v, confirmed_l1=1, now_ts=ts, skip_if_spent=True
            )

        cur.execute(
            "UPDATE l1_deposits SET status = 'CREDITED', raw_tx_hex = '', updated_at = ? "
            "WHERE deposit_id = ? AND status = 'CONFIRMING_L1'",
            (ts, dep_id),
        )
        if cur.rowcount != 1:
            return False
        self._release_deposit_input_locks_db(cur, dep_addr, live["raw_tx_hex"], exclude_deposit_id=dep_id)

        self.credit_pocket_balance_db(cur, dep_addr, amt, c, ts, enforce_floor=False, allow_over_cap=True)
        self.assert_vault_por_solvent_ro(cur)
        self.record_signed_transfer(cur, dep_id, dep_addr, dep_addr, amt, 0, "POCKET_DEPOSIT", station_priv32, ts)
        return True

    @classmethod
    def fail_l1_deposit_db(cls, cur, deposit_id, now_ts):
        prev = cls.get_l1_deposit_ro(cur, deposit_id)
        cur.execute(
            "UPDATE l1_deposits SET status = 'FAILED', raw_tx_hex = '', updated_at = ? "
            "WHERE deposit_id = ? AND status = 'CONFIRMING_L1'",
            (int(now_ts), deposit_id),
        )
        if cur.rowcount == 1 and prev is not None:
            cls._release_deposit_input_locks_db(cur, prev["depositor_address"], prev["raw_tx_hex"], exclude_deposit_id=deposit_id)

    def abort_prepared_withdrawal_db(self, cur, pw_row):
        wid = pw_row["withdrawal_id"]
        cur.execute("DELETE FROM pending_withdrawals WHERE withdrawal_id = ? AND status = 'PREPARED'", (wid,))
        if cur.rowcount == 1:
            self.unlock_vault_outpoints_db(
                cur, json_loads_or(pw_row["vault_inputs_meta_json"], ()), json_loads_or(pw_row["vault_sat_inputs_meta_json"], ())
            )
            cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
            cur.execute(
                "UPDATE pockets SET next_nonce = next_nonce + 1 WHERE address = ?",
                (str(pw_row["user_address"]).strip().lower(),),
            )

    def sweep_expired_locks(self, cur, now_ts):
        ts = int(now_ts)
        exp_pause = ts + EXPIRED_PREP_COOLDOWN_SECONDS
        for pw in cur.execute(
            "SELECT withdrawal_id, user_address, vault_inputs_meta_json, vault_sat_inputs_meta_json "
            "FROM pending_withdrawals WHERE status = 'PREPARED' AND expires_at <= ?",
            (ts,),
        ).fetchall():
            self.apply_pocket_cooldown_db(cur, pw["user_address"], exp_pause, ts, full_cooldown=False)
            self.abort_prepared_withdrawal_db(cur, pw)

        for tbl in ("vault_utxos", "sat_utxos"):
            cur.execute(f"UPDATE {tbl} SET locked_until = 0 WHERE locked_until > 0 AND locked_until <= ?", (ts,))
        cur.execute(
            "DELETE FROM user_outpoint_locks WHERE locked_until <= ? "
            "AND NOT EXISTS (SELECT 1 FROM pending_withdrawals w "
            "WHERE w.withdrawal_id = user_outpoint_locks.withdrawal_id AND w.status = 'PREPARED')",
            (ts,),
        )

    def sweep_expired_locks_committed(self, now_ts):
        if getattr(self, "read_only", False):
            return
        ts = int(now_ts)
        with self.read_cursor() as rcur:
            has_expired = _any_sql_hit(rcur, (
                *((f"SELECT 1 FROM {t} WHERE locked_until > 0 AND locked_until <= ? LIMIT 1", (ts,)) for t in ("vault_utxos", "sat_utxos")),
                ("SELECT 1 FROM user_outpoint_locks WHERE locked_until <= ? LIMIT 1", (ts,)),
                ("SELECT 1 FROM pending_withdrawals WHERE status = 'PREPARED' AND expires_at <= ? LIMIT 1", (ts,)),
            ))
        if has_expired:
            with self.write_tx() as cur:
                self.sweep_expired_locks(cur, ts)

    def revert_evicted_withdrawal_db(
        self, cur, w_row, unspent_vault_meta, user_conflict, now_ts,
        unspent_vault_sat_meta=(), cfg=None, unspent_user_sat_ops=(),
    ):
        wid = w_row["withdrawal_id"]
        live = self.get_pending_withdrawal_ro(cur, wid)
        if live is None or live["status"] not in ("BROADCASTING", "COMPLETED"):
            return False

        c, ts, w_tx, u_addr = self._cfg(cfg), int(now_ts), str(live["txid"]).lower(), live["user_address"]
        cur.execute(
            "UPDATE pending_withdrawals SET status = 'EVICTED_REVERTED', raw_tx_hex = '' "
            "WHERE withdrawal_id = ? AND status IN ('BROADCASTING', 'COMPLETED')",
            (wid,),
        )
        if cur.rowcount != 1:
            return False

        cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
        self.purge_unconfirmed_origin_coins_db(cur, wid, w_tx)
        self.restore_unspent_vault_coins_db(
            cur, ts, nah_metas=unspent_vault_meta, sat_metas=unspent_vault_sat_meta, user_ops=unspent_user_sat_ops
        )
        if (tot_ref := int(live["amount_nah"]) + int(live["operator_fee_nah"])) > 0:
            self.credit_pocket_balance_db(cur, u_addr, tot_ref, c, ts, enforce_floor=False, allow_over_cap=True)
        if int(live["is_sponsored"]):
            self.adjust_vault_miner_fees_sats_db(cur, -(EXTERNAL_CARRIER_SATS + max(0, int(live["fee_sats"]))))

        if (tr := _row_by_pk_ro(cur, "transfers", "transfer_id", wid)) is not None:
            cur.execute("DELETE FROM transfers WHERE transfer_id = ?", (wid,))
            self._adjust_transfer_metrics_db(
                cur, -1, -int(tr["amount_nah"]), -int(tr["operator_fee_nah"]), -int(tr["station_fee_sats"])
            )
        if user_conflict:
            self.apply_pocket_cooldown_db(cur, u_addr, ts + EVICTION_PENALTY_SECONDS, ts, full_cooldown=True)
        return True

    def commit_vault_tx_db(
        self, cur, vtx_id, tx_kind, plan, meta_json, now_ts, announced_url="", *, initial_status="MEMPOOL"
    ):
        ts, kind, vid = int(now_ts), str(tx_kind).strip().upper(), str(vtx_id).strip().lower()
        init_st = "BROADCASTING" if str(initial_status).strip().upper() == "BROADCASTING" else "MEMPOOL"
        tx_l = str(plan["txid"]).strip().lower()
        nah_outs = (
            iter_dict_items(plan.get("split_packets"))
            + iter_dict_items(plan.get("nah_change_output"))
            + iter_dict_items(plan.get("merged_nah_packet"))
        )
        sat_outs = iter_dict_items(plan.get("sat_change_output")) + iter_dict_items(plan.get("sat_outputs"))
        swept_nah = max(0, int(plan.get("swept_nah", 0)))
        swept_sats = max(0, int(plan.get("swept_sats", 0))) + max(0, int(plan.get("cold_nah_carrier_sats", 0)))
        fee_sats = max(0, int(plan.get("fee_sats", 0)))

        self.spend_and_recycle_vault_coins_db(
            cur, tx_l, ts, vault_ops=(plan.get("spent_outpoints") or ()),
            nah_changes=nah_outs, sat_changes=sat_outs,
            next_depth=1, trusted_internal=1, confirmed_l1=0, origin_id=vid,
        )
        cur.execute(
            "INSERT INTO vault_txs (vtx_id, tx_kind, txid, raw_tx_hex, parent_meta_json, "
            "swept_nah, swept_sats, fee_sats, status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (vid, kind, tx_l, str(plan.get("raw_hex", "")), str(meta_json or ""), swept_nah, swept_sats, fee_sats, init_st, ts, ts),
        )
        self._adjust_treasury_metrics_db(cur, swept_nah, swept_sats, fee_sats)
        if kind == "BEACON_ANNOUNCE" and str(announced_url or "").strip():
            self.set_announced_beacon_url_db(cur, announced_url)
        self.assert_vault_por_solvent_ro(
            cur, "Station Vault maintenance transaction would reduce Vault nah below 1-for-1 user Pocket balances"
        )

    def revert_vault_tx_db(self, cur, vtx_row, now_ts, unspent_ops_set=()):
        vid = vtx_row["vtx_id"]
        live = self.get_vault_tx_ro(cur, vid)
        if (
            live is None
            or live["status"] not in ("BROADCASTING", "MEMPOOL")
            or not self.finalize_vault_tx_status_db(cur, vid, "REVERTED", now_ts)
        ):
            return False

        ts = int(now_ts)
        self.purge_unconfirmed_origin_coins_db(cur, vid, str(live["txid"]).lower())
        self._adjust_treasury_metrics_db(cur, -int(live["swept_nah"]), -int(live["swept_sats"]), -int(live["fee_sats"]))
        if live["tx_kind"] == "BEACON_ANNOUNCE":
            self.set_announced_beacon_url_db(cur, "")

        if unspent_low := {_op_str(op) for op in (unspent_ops_set or ()) if _op_str(op)}:
            nah_cands, sat_cands = unpack_treasury_meta_json(live["parent_meta_json"])
            self.restore_unspent_vault_coins_db(
                cur, ts,
                nah_metas=[nm for nm in nah_cands if _op_str(nm) in unspent_low],
                sat_metas=[sm for sm in sat_cands if _op_str(sm) in unspent_low],
            )
        return True

    # --- C. MVCC Backing Tree Views, Peer Directory & 30-Day L1 Reconciliation ---
    def _build_por_tree_from_cursor(self, rcur, blind_seed32, station_priv32, vault_address, vault_priv32=None, *, root_ts=None):
        c = self._cfg()
        return IncrementalPorMerkleTree(
            blind_seed32, station_priv32, vault_address=vault_address,
            initial_map=self.build_full_por_liability_map_ro(rcur), root_ts=root_ts,
            initial_seq=self._por_seq_ro(rcur), vault_priv32=vault_priv32,
            public_url=c.public_url, allow_loopback_http=c.allow_loopback_peers,
        )

    def query_por_account_breakdown(self, cur, addr):
        p_nah = max(0, self.pocket_balance_ro(cur, normalize_p2tr_address(addr, "Wallet address")))
        return {"pocket_nahs": p_nah, "por_account_liability_nah": p_nah}

    def init_por_tree(self, blind_seed32, station_priv32, vault_address, vault_priv32=None):
        with self.read_cursor() as rcur:
            new_tree = self._build_por_tree_from_cursor(rcur, blind_seed32, station_priv32, vault_address, vault_priv32)
        with self._write_lock:
            old_tree, self._por_tree = self._por_tree, new_tree
        close_quietly(old_tree)

    def get_por_snapshot_for_cursor(
        self, rcur, blind_seed32, station_priv32, vault_address,
        now_ts=None, vault_priv32=None, *, address="",
    ):
        seq = self._por_seq_ro(rcur)
        clean_a = normalize_p2tr_address(address, "Wallet address") if address else ""
        query_tree = lambda t, s=None: (
            t.extract_proof(clean_a, root_ts=now_ts, seq=s)
            if clean_a else t.get_root(root_ts=now_ts, seq=s)
        )
        if (tree := self._por_tree) is not None and (res := query_tree(tree, seq)) is not None:
            return res

        eph = self._build_por_tree_from_cursor(rcur, blind_seed32, station_priv32, vault_address, vault_priv32, root_ts=now_ts)
        try:
            return query_tree(eph)
        finally:
            eph.close()

    def prune_and_reconcile_l1(
        self, now_ts, confirmed_nah, confirmed_sats,
        spent_nah_ops=(), spent_sat_ops=(), revived_vault_ops=(),
        transfers_ring_limit=100_000, micro_tx_threshold_nah=10_000,
    ):
        ts = int(now_ts)
        with self.write_tx() as cur:
            self.sweep_expired_locks(cur, ts)
            live_busy = self.collect_busy_vault_outpoints(cur)
            for rop in (revived_vault_ops or ()):
                if (op_l := str(rop).lower()) not in live_busy:
                    cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ? AND spent_at < ?", (op_l, ts))

            self.tombstone_outpoints_db(cur, ts, vault_ops=(*spent_nah_ops, *spent_sat_ops))
            for op_raw, tx_low, vo_i, n_amt, s_val in (confirmed_nah or ()):
                if str(op_raw).lower() not in live_busy:
                    self.upsert_vault_nah_utxo_db(cur, tx_low, vo_i, n_amt, s_val, confirmed_l1=1, now_ts=ts, skip_if_spent=True)
            for op_raw, tx_low, vo_i, s_val in (confirmed_sats or ()):
                if str(op_raw).lower() not in live_busy:
                    self.upsert_vault_sat_utxo_db(cur, tx_low, vo_i, s_val, confirmed_l1=1, now_ts=ts, skip_if_spent=True)

            cutoff_30d = ts - TERMINAL_RETENTION_SECONDS
            for prune_sql in (
                "DELETE FROM spent_outpoints WHERE spent_at < ?",
                "DELETE FROM l1_deposits WHERE status = 'FAILED' AND updated_at < ?",
                "DELETE FROM pending_withdrawals WHERE status IN ('CONFIRMED_L1', 'EVICTED_REVERTED', 'FAILED') AND created_at < ?",
                "DELETE FROM vault_txs WHERE status IN ('CONFIRMED_L1', 'REVERTED') AND updated_at < ?",
            ):
                cur.execute(prune_sql, (cutoff_30d,))
            cur.execute(
                "DELETE FROM peer_stations WHERE is_sticky = 0 AND last_seen_at < ? AND verified_at < ?",
                (cutoff_30d, cutoff_30d),
            )

            cur.execute(
                "DELETE FROM transfers WHERE amount_nah < ? AND station_fee_sats = 0 AND created_at < ?",
                (max(1, int(micro_tx_threshold_nah)), ts - MICRO_RECEIPT_RETENTION_SECONDS),
            )
            if (min_keep_seq := sql_int_ro(cur, "SELECT COALESCE(MAX(seq), 0) FROM transfers") - max(1_000, int(transfers_ring_limit))) > 0:
                cur.execute("DELETE FROM transfers WHERE seq <= ?", (min_keep_seq,))

            cur.execute(
                "DELETE FROM pockets WHERE nah_balance = 0 AND updated_at < ? "
                "AND cooldown_until <= ? AND withdraw_cooldown_until <= ? "
                "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.depositor_address = pockets.address AND d.status = 'CONFIRMING_L1') "
                "AND NOT EXISTS (SELECT 1 FROM pending_withdrawals w WHERE w.user_address = pockets.address AND w.status IN ('PREPARED', 'BROADCASTING', 'COMPLETED'))",
                (cutoff_30d, ts, ts),
            )

    @staticmethod
    def can_accept_peer_announce_ro(cur, ann, now_ts):
        ts, a_ts = int(now_ts), int(ann["timestamp"])
        for r in cur.execute(
            "SELECT last_announce_ts, fail_count FROM peer_stations "
            "WHERE station_url = ? OR vault_address = ? OR station_pubkey_hex = ?",
            (ann["station_url"], ann["vault_address"], ann["station_pubkey_hex"]),
        ).fetchall():
            last_ann = int(r["last_announce_ts"])
            if last_ann > 0 and (ts - last_ann) < PEER_MIN_REANNOUNCE_SECONDS and int(r["fail_count"]) == 0:
                raise ValueError("Peer Station announcement rate limit active — wait 60 seconds before re-announcing")
            if a_ts <= last_ann:
                raise ValueError("A newer announcement is already recorded for this peer Station")
        return True

    @staticmethod
    def upsert_verified_peer_db(
        cur, peer_record, confirmed_bond_nahs, por_solvent, latency_ms, now_ts,
        confirmed_bond_sats=0, is_signed_announce=False, cfg=None,
    ):
        c, ts = cfg_or_default(cfg), int(now_ts)
        url, st_pk, st_addr, v_addr = (
            peer_record["station_url"], peer_record["station_pubkey_hex"],
            peer_record["station_address"], peer_record["vault_address"],
        )
        ann_ts = int(peer_record.get("timestamp", ts)) if is_signed_announce else 0

        conflicts = cur.execute(
            "SELECT station_url, fail_count, last_announce_ts, verified_at, is_sticky "
            "FROM peer_stations WHERE (vault_address = ? OR station_pubkey_hex = ?) AND station_url != ?",
            (v_addr, st_pk, url),
        ).fetchall()
        inherited_sticky = 0
        if conflicts:
            if is_signed_announce:
                if ann_ts <= max(int(r["last_announce_ts"]) for r in conflicts):
                    raise ValueError("A newer announcement is already active for this Station Vault or signing key")
            else:
                stale_cut = ts - PEER_STALE_MAX_AGE_SECONDS
                if not all(int(r["fail_count"]) >= PEER_MAX_CONSEC_FAILS or int(r["verified_at"]) < stale_cut for r in conflicts):
                    return False
            inherited_sticky = max(int(r["is_sticky"]) for r in conflicts)
            for r in conflicts:
                cur.execute("DELETE FROM peer_stations WHERE station_url = ?", (r["station_url"],))

        ex = cur.execute("SELECT is_sticky, last_announce_ts FROM peer_stations WHERE station_url = ?", (url,)).fetchone()
        in_seeds = url in set(c.seed_peers or ())
        if ex is not None:
            sticky = 1 if (int(ex["is_sticky"]) or in_seeds or inherited_sticky) else 0
            eff_ann_ts = max(int(ex["last_announce_ts"]), ann_ts)
        else:
            sticky_cnt = sql_int_ro(cur, "SELECT COUNT(*) FROM peer_stations WHERE is_sticky = 1")
            sticky = 1 if (in_seeds or inherited_sticky or sticky_cnt < min(4, int(c.max_sticky_peers))) else 0
            eff_ann_ts = ann_ts

        cur.execute(
            "INSERT OR REPLACE INTO peer_stations (station_url, station_pubkey_hex, "
            "station_address, vault_address, send_fee_ppm, l1_exit_fee_sats, "
            "sponsored_nah_per_ksat, sponsored_max_feerate, free_unallocated_nahs, "
            "confirmed_bond_nahs, confirmed_bond_sats, por_solvent, latency_ms, "
            "is_sticky, fail_count, last_announce_ts, verified_at, last_seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
            (
                url, st_pk, st_addr, v_addr,
                int(peer_record["send_fee_ppm"]), int(peer_record["l1_exit_fee_sats"]),
                int(peer_record.get("sponsored_nah_per_ksat", 0)),
                round(float(peer_record.get("sponsored_max_feerate", DEFAULT_SPONSORED_MAX_FEERATE)), 3),
                int(peer_record["free_unallocated_nahs"]),
                int(confirmed_bond_nahs), int(confirmed_bond_sats),
                (1 if por_solvent else 0), round(float(latency_ms), 2),
                sticky, eff_ann_ts, ts, ts,
            ),
        )
        if (cnt := sql_int_ro(cur, "SELECT COUNT(*) FROM peer_stations")) > int(c.max_tracked_peers):
            cur.execute(
                "DELETE FROM peer_stations WHERE station_url IN ("
                "SELECT station_url FROM peer_stations WHERE is_sticky = 0 "
                "ORDER BY fail_count DESC, por_solvent ASC, verified_at ASC, latency_ms DESC, send_fee_ppm DESC LIMIT ?)",
                (cnt - int(c.max_tracked_peers),),
            )
        return True

    @staticmethod
    def query_peers_page_ro(
        cur, cfg, now_ts, self_candidate=None, limit=DEFAULT_PEERS_PAGE_LIMIT,
        offset=0, required_amount_nah=0, require_sponsored=False,
    ):
        rows = cur.execute(f"SELECT * FROM peer_stations WHERE {_VERIFIED_PEER_SQL}", _peer_filter_params(cfg, now_ts)).fetchall()
        return rank_and_paginate_peer_candidates(
            rows, cfg, self_candidate=self_candidate, limit=limit, offset=offset,
            required_amount_nah=required_amount_nah, now_ts=now_ts, require_sponsored=require_sponsored,
        )

    @staticmethod
    def record_peer_probe_failure_db(
        cur, peer_url, now_ts, mark_insolvent=False, confirmed_bond_nahs=None, confirmed_bond_sats=None, *, cfg=None
    ):
        url, ts = str(peer_url or "").strip(), int(now_ts)
        sets, params = ["fail_count = fail_count + 1", "last_seen_at = ?"], [ts]
        if mark_insolvent:
            sets.append("por_solvent = 0")
        if confirmed_bond_nahs is not None:
            sets.append("confirmed_bond_nahs = ?")
            params.append(max(0, int(confirmed_bond_nahs)))
        if confirmed_bond_sats is not None:
            sets.append("confirmed_bond_sats = ?")
            params.append(max(0, int(confirmed_bond_sats)))
        params.append(url)
        cur.execute(f"UPDATE peer_stations SET {', '.join(sets)} WHERE station_url = ?", tuple(params))
        cur.execute(
            "DELETE FROM peer_stations WHERE station_url = ? AND is_sticky = 0 AND fail_count >= ?",
            (url, PEER_MAX_CONSEC_FAILS * 2),
        )
        if url not in set(cfg_or_default(cfg).seed_peers or ()):
            cur.execute(
                "DELETE FROM peer_stations WHERE station_url = ? AND fail_count >= ?",
                (url, PEER_MAX_CONSEC_FAILS * 4),
            )

    @staticmethod
    def count_verified_peers_ro(cur, cfg, now_ts):
        return sql_int_ro(cur, f"SELECT COUNT(*) FROM peer_stations WHERE {_VERIFIED_PEER_SQL}", _peer_filter_params(cfg, now_ts))

    @staticmethod
    def list_seed_and_sticky_peer_urls_ro(cur, cfg=None):
        c = cfg_or_default(cfg)
        out = append_unique_urls([], c.seed_peers, exclude_url=c.public_url)
        sticky_rows = cur.execute(
            "SELECT station_url FROM peer_stations WHERE is_sticky = 1 AND fail_count < ? ORDER BY verified_at DESC LIMIT 16",
            (PEER_MAX_CONSEC_FAILS,),
        ).fetchall()
        return append_unique_urls(out, (u for (u,) in sticky_rows), exclude_url=c.public_url)

    # --- D. Vault Health, Bond Hints & Unified Harvest Dashboard Queries ---
    def usable_vault_sats(self, cur, now_ts):
        return sum_coin_sats(self.query_unlocked_confirmed_sats_ro(cur, now_ts))

    @staticmethod
    def count_confirmed_sat_utxos_ro(cur):
        return sql_int_ro(cur, f"SELECT COUNT(*) FROM sat_utxos s WHERE {_CONFIRMED_SAT_S_SQL}")

    @staticmethod
    def trusted_mempool_vault_sats_ro(cur):
        return sql_int_ro(
            cur,
            f"SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s "
            f"WHERE s.confirmed_l1 = 0 AND {_TRUSTED_MEMPOOL_SAT_SQL} AND {NOT_CONFIRMING_S_DEPOSIT_SQL}",
        )

    @staticmethod
    def confirmed_accreted_carrier_sats_ro(cur):
        return sql_int_ro(
            cur,
            f"SELECT COALESCE(SUM(CASE WHEN v.sats_value > ? THEN (v.sats_value - ?) ELSE 0 END), 0) "
            f"FROM vault_utxos v WHERE {CONFIRMED_VAULT_V_SQL}",
            (INTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS),
        )

    @staticmethod
    def vault_bond_sats_ro(cur, include_trusted_mempool=True):
        v_where = _BACKING_VAULT_V_SQL if include_trusted_mempool else CONFIRMED_VAULT_V_SQL
        v_expr = (
            f"CASE WHEN v.confirmed_l1 = 0 AND v.trusted_internal = 0 "
            f"THEN MIN(v.sats_value, {INTERNAL_CARRIER_SATS}) ELSE v.sats_value END"
            if include_trusted_mempool else "v.sats_value"
        )
        s_where = _EFFECTIVE_SAT_S_SQL if include_trusted_mempool else _CONFIRMED_SAT_S_SQL
        return (
            sql_int_ro(cur, f"SELECT COALESCE(SUM({v_expr}), 0) FROM vault_utxos v WHERE {v_where}")
            + sql_int_ro(cur, f"SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s WHERE {s_where}")
        )

    @staticmethod
    def query_bond_utxo_hints(cur, limit=MAX_BOND_UTXO_HINTS):
        cap = max(1, min(MAX_BOND_UTXO_HINTS, int(limit)))
        v_ops = [
            r[0] for r in cur.execute(
                f"SELECT outpoint FROM vault_utxos v WHERE {_BACKING_VAULT_V_SQL} "
                f"ORDER BY v.confirmed_l1 ASC, v.nah_amount DESC, v.sats_value DESC LIMIT ?",
                (cap,),
            ).fetchall()
        ]
        s_ops = [
            r[0] for r in cur.execute(
                f"SELECT outpoint FROM sat_utxos s WHERE {_EFFECTIVE_SAT_S_SQL} "
                f"ORDER BY s.sats_value DESC, s.confirmed_l1 ASC LIMIT ?",
                (cap,),
            ).fetchall()
        ]
        half = (cap + 1) // 2
        return append_unique_urls(v_ops[:half], (*s_ops, *v_ops[half:]), max_total=cap)

    def query_confirmed_sweepable_utxos(self, cur, now_ts):
        ts, busy = int(now_ts), self.collect_busy_vault_outpoints(cur)
        return (
            self.query_unlocked_vault_nah_ro(cur, ts, confirmed_only=True, busy=busy),
            self.query_unlocked_confirmed_sats_ro(cur, ts, order_sql="s.sats_value DESC", busy=busy),
            self.total_pocket_liabilities(cur),
        )

    def _eval_reserve_metrics_ro(self, cur, cfg, now_ts):
        c, ts = self._cfg(cfg), int(now_ts)
        eff_v, tot_l = self.vault_backing_and_trusted_ro(cur)
        u_sats = self.usable_vault_sats(cur, ts)
        mem_sats = self.trusted_mempool_vault_sats_ro(cur)
        had_act = None

        def _had_activity():
            nonlocal had_act
            if had_act is None:
                had_act = self.has_prior_user_activity_ro(cur)
            return had_act

        st_code, st_note = evaluate_vault_reserve_status(
            eff_v, tot_l, u_sats, mem_sats, c, had_activity_fn=_had_activity
        )
        init_needed = bool(eff_v == 0 and u_sats == 0 and mem_sats == 0 and not _had_activity())
        return c, ts, eff_v, tot_l, u_sats, mem_sats, init_needed, st_code, st_note

    def query_health_status_ro(self, cur, cfg, now_ts):
        _, _, eff_v, tot_l, _, _, _, st_code, st_note = self._eval_reserve_metrics_ro(cur, cfg, now_ts)
        return eff_v, tot_l, st_code, st_note

    def query_dashboard_stats(self, cur, now_ts, cfg=None, vault_address=""):
        c, ts, eff_v, tot_l, u_sats, mem_sats, init_needed, st_code, st_note = self._eval_reserve_metrics_ro(cur, cfg, now_ts)
        acc_sats = self.confirmed_accreted_carrier_sats_ro(cur)
        b_sats = self.vault_bond_sats_ro(cur)
        conf_v_cnt = sql_int_ro(cur, f"SELECT COUNT(*) FROM vault_utxos v WHERE {CONFIRMED_VAULT_V_SQL}")
        s_cnt = self.count_confirmed_sat_utxos_ro(cur)
        m_row = cur.execute("SELECT * FROM station_metrics WHERE id = 1").fetchone()

        cutoff_30d = ts - TERMINAL_RETENTION_SECONDS
        tr_30d = cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(amount_nah), 0), "
            "COALESCE(SUM(operator_fee_nah), 0), COALESCE(SUM(station_fee_sats), 0) "
            "FROM transfers WHERE created_at >= ?",
            (cutoff_30d,),
        ).fetchone()
        vtx_miner_30d = sql_int_ro(
            cur, "SELECT COALESCE(SUM(fee_sats), 0) FROM vault_txs WHERE status != 'REVERTED' AND created_at >= ?",
            (cutoff_30d,),
        )
        spons_row = cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(fee_sats), 0) FROM pending_withdrawals "
            "WHERE is_sponsored = 1 AND status IN ('BROADCASTING', 'COMPLETED', 'CONFIRMED_L1') AND created_at >= ?",
            (cutoff_30d,),
        ).fetchone()

        out = {
            "vault_nahs": int(eff_v),
            "pocket_liabilities_nahs": int(tot_l),
            "free_unallocated_nahs": max(0, int(eff_v) - int(tot_l)),
            "usable_sats": int(u_sats),
            "trusted_mempool_sats": int(mem_sats),
            "accreted_carrier_sats": int(acc_sats),
            "confirmed_bond_sats": int(b_sats),
            "confirmed_vault_packets": int(conf_v_cnt),
            "confirmed_sat_utxos": int(s_cnt),
            "active_pockets": self.nonzero_pockets_count(cur),
            "effective_new_pocket_floor_nah": self.effective_new_pocket_floor_nah(cur, c),
            "verified_peer_stations": self.count_verified_peers_ro(cur, c, ts),
            "transfers_30d_count": int(tr_30d[0]),
            "volume_30d_nah": int(tr_30d[1]),
            "earned_operator_fees_30d_nah": int(tr_30d[2]),
            "earned_ceremony_sats_30d": int(tr_30d[3]),
            "vault_miner_fees_30d_sats": int(vtx_miner_30d) + int(spons_row[0]) * EXTERNAL_CARRIER_SATS + int(spons_row[1]),
            **{k: (int(m_row[k]) if m_row else 0) for k in _LIFETIME_METRIC_KEYS},
            "announced_beacon_url": str(m_row["announced_beacon_url"] or "") if m_row else "",
            "sponsored_surge_bps": self.get_decayed_surge_bps(cur, ts),
            "status": str(st_code),
            "status_note": str(st_note),
            "initial_funding_needed": init_needed,
            "bond_utxo_hints": self.query_bond_utxo_hints(cur),
        }
        if vault_address:
            out["vault_address"] = str(vault_address)
        return out
