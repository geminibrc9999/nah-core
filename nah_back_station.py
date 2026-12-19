#!/usr/bin/env python3
"""nah_back_station.py (v8.0 — Exclusive-Locked WAL/RO StationDB & Autonomous StationWorker)"""

import collections
import contextlib
import math
import os
import secrets
import sqlite3
import sys
import threading
import time

from nah_back_keys import (
    CONFIRMING_DEPOSIT_TTL_SECONDS, DEFAULT_PEERS_PAGE_LIMIT,
    DEFAULT_SPONSORED_MAX_FEERATE, DEPOSIT_LOCK_TTL_SECONDS,
    DEPOSIT_MISSING_TTL_SECONDS, EVICTION_PENALTY_SECONDS,
    EXPIRED_PREP_COOLDOWN_SECONDS, EXTERNAL_CARRIER_SATS,
    INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS, MAX_CIRCULATING_NAHS,
    MAX_CONFIRMING_DEPOSITS_PER_WALLET, MAX_DEPOSIT_TX_HEX_BYTES,
    MAX_GOSSIP_PROBES_PER_CYCLE, MAX_VAULT_MEMPOOL_DEPTH,
    MICRO_RECEIPT_RETENTION_SECONDS, MIN_L1_CONFIRMATIONS,
    PEER_MAX_CONSEC_FAILS, PEER_MIN_REANNOUNCE_SECONDS,
    PEER_STALE_MAX_AGE_SECONDS, RUNE_BLOCK, SQLITE_SCHEMA_VERSION,
    STATION_VERSION, SURGE_BASE_BPS, TERMINAL_RETENTION_SECONDS,
    VAULT_EMERGENCY_SATS, append_unique_urls, assert_db_files_not_symlink,
    cfg_or_default, chmod_0600_quietly, clean_hex64, close_quietly,
    confirmed_utxo_confs, exec_pragmas, exec_sql, extract_raw_tx_input_ops,
    extract_utxo_txid_vout, fcntl, format_transfer_record, json_loads_or,
    lru_put_bounded, normalize_p2tr_address, normalize_peer_station_url,
    open_readonly_sqlite_conn, open_sqlite_with_pragmas, p2tr_spk,
    parse_hex_str, parse_strict_int, reload_station_config,
    resolve_safe_path, row_get, safe_nonneg_int, sanitize_log_str,
    sign_ephemeral_receipt, sql_int_ro, try_lock_db_fd, unix_ts,
    unlock_and_close_fd, yield_snapshot_cursor,
)
from nah_back_bank import (
    IncrementalPorMerkleTree, build_l1_beacon_announce_tx,
    compute_dynamic_pocket_floor_nah, decay_sponsored_surge_bps,
    evaluate_vault_reserve_status, iter_dict_items,
    meets_peer_directory_bond, pack_treasury_meta_json,
    parse_vault_coin_triple, plan_evacuation_sweep_batch,
    plan_next_treasury_upkeep, rank_and_paginate_peer_candidates,
    ratchet_sponsored_surge_bps, select_beacon_sat_coin, sum_coin_sats,
    unpack_treasury_meta_json, validate_peer_keys,
    validate_pocket_balance_transition,
)
from nah_back_node import PeerHttpError, StationNodeClient

READONLY_POOL_MAX = 8

DEFAULT_TREASURY_INTERVAL_SEC, WORKER_HEALTH_MAX_AGE_SEC = 20.0, 180.0
VAULT_RECONCILE_INTERVAL_SEC, HOURLY_MAINTENANCE_INTERVAL_SEC = 60.0, 3_600.0
BEACON_VERIFY_RETRY_SEC, WITHDRAW_MISSING_REVERT_GRACE_SEC = 60.0, 60

_MAX_ADAPTIVE_SOVEREIGN_PROBES = 24
_PEER_REFRESH_TARGET_WINDOW_SEC = 2 * 86_400
_GOSSIP_DISCOVERY_RESERVE_SLOTS = 4
_CRAWL_PAGE_LIMIT = 100
_FAILED_DISCOVERY_COOLDOWN_SEC = 1_800
_MAX_FAILED_DISCOVERY_CACHE, _MAX_CRAWL_OFFSET_PEERS = 4_096, 256
_SOVEREIGN_SYNC_MODES = ("SOVEREIGN_NODE", "HYBRID_NODE")
_HEALTHY_PEER_WHERE_SQL = "por_solvent = 1 AND fail_count < ?"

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


# === 1. SHARED VAULT QUERY, ORIGIN-META & BROADCAST HELPERS ===
def _op_str(item):
    return str(row_get(item, "outpoint", "") if hasattr(item, "keys") else item).strip().lower()


def _peer_filter_params(cfg, now_ts):
    c = cfg_or_default(cfg)
    return (
        PEER_MAX_CONSEC_FAILS, int(c.min_peer_bond_nahs),
        int(c.min_peer_bond_sats), int(now_ts) - PEER_STALE_MAX_AGE_SECONDS,
    )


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


def _read_user_version(conn):
    with contextlib.closing(conn.cursor()) as cur:
        return sql_int_ro(cur, "PRAGMA user_version")


def _assert_schema_version(uv):
    if int(uv) not in (0, SQLITE_SCHEMA_VERSION):
        raise ValueError(
            f"Station database format ({int(uv)}) does not match Station v{STATION_VERSION} ({SQLITE_SCHEMA_VERSION})"
        )


def format_bcast_reject(prefix, b_res):
    return f"{prefix}: {b_res.get('error') or 'rejected'}"


def origin_reverted_pred(rev_origs):
    return (
        lambda m: int(m.get("confirmed_l1", 1)) != 1
        and str(m.get("origin_id") or "").strip().lower() in rev_origs
    )


def resolve_vault_input_metas_ro(db, raw_metas):
    items = [m for m in (raw_metas or ()) if isinstance(m, dict)]
    if not any(int(m.get("confirmed_l1", 0)) != 1 and m.get("origin_id") for m in items):
        return items
    with db.read_cursor() as rcur:
        return [
            (
                {**m, "confirmed_l1": 1}
                if int(m.get("confirmed_l1", 0)) != 1 and db.get_vault_origin_status_ro(rcur, m.get("origin_id")) == "CONFIRMED_L1"
                else m
            )
            for m in items
        ]


def reverted_origins_for_metas_ro(db, metas, cur=None):
    orig_ids = {
        str(m.get("origin_id") or "").strip().lower()
        for m in (metas or ())
        if isinstance(m, dict) and int(m.get("confirmed_l1", 1)) != 1 and m.get("origin_id")
    }
    if not orig_ids:
        return set()

    def _collect(rcur):
        return {
            oid for oid in orig_ids
            if db.get_vault_origin_status_ro(rcur, oid) in ("REVERTED", "EVICTED_REVERTED")
        }

    if cur is not None:
        return _collect(cur)
    with db.read_cursor() as rcur:
        return _collect(rcur)


# === 2. STATIONDB WAL/RO SQLITE ENGINE, O(1) POR SYNC, LEDGER & ROLLBACKS ===
class StationDB:
    def __init__(self, db_path, read_only=False, cfg=None):
        raw_p = str(db_path or ":memory:").strip()
        self.is_memory = raw_p == ":memory:"
        self.read_only = bool(read_only and not self.is_memory)
        self.db_path = ":memory:" if self.is_memory else assert_db_files_not_symlink(raw_p, include_lock=True)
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
            self._conn = open_sqlite_with_pragmas(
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
        if (fd := try_lock_db_fd(self.db_path + ".lock", create=True)) is None:
            raise ValueError(f"Another Station server process is already using {self.db_path}")
        self._lock_fd = fd

    def _release_exclusive_lock_file(self):
        fd, self._lock_fd = self._lock_fd, None
        unlock_and_close_fd(fd)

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
                        exec_pragmas(self._conn, "PRAGMA wal_checkpoint(TRUNCATE)")
                close_quietly(self._conn)
                self._conn = None
            self._release_exclusive_lock_file()

    def run_hourly_maintenance(self):
        if self.read_only or self.is_memory:
            return
        with self._write_lock:
            if not self._closed and self._conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    exec_pragmas(self._conn, "PRAGMA optimize", "PRAGMA wal_checkpoint(PASSIVE)")

    @contextlib.contextmanager
    def read_cursor(self):
        if self.is_memory or self.read_only:
            with self._write_lock:
                if self._closed or self._conn is None:
                    raise ValueError("Station database is closed")
                use_snap = not self.is_memory and not getattr(self._tx_local, "in_write_tx", False)
                with yield_snapshot_cursor(self._conn, use_snap=use_snap) as cur:
                    yield cur
            return

        with self._ro_pool_lock:
            rconn = self._ro_pool.pop() if self._ro_pool else None
        if rconn is None:
            rconn = open_readonly_sqlite_conn(self.db_path, timeout=8.0)

        broken = [False]
        try:
            with yield_snapshot_cursor(rconn, use_snap=True, end_err_flag=broken) as cur:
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
            exec_sql(self._conn, "BEGIN IMMEDIATE")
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
                    exec_sql(self._conn, "COMMIT")
                    if staged_seq is not None and tree is not None:
                        tree.commit_staged(staged_seq)
            except BaseException:
                if not cur_closed:
                    close_quietly(cur)
                    cur_closed = True
                with contextlib.suppress(sqlite3.Error):
                    exec_sql(self._conn, "ROLLBACK")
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
            w_st = cur.execute(
                "SELECT status FROM pending_withdrawals WHERE user_address = ? "
                "AND (status IN ('PREPARED', 'BROADCASTING') OR (? AND status = 'COMPLETED' AND is_sponsored = 0)) "
                "ORDER BY (status = 'COMPLETED') ASC LIMIT 1",
                (clean, 1 if check_withdraw_cooldown else 0),
            ).fetchone()
            if w_st is not None:
                if w_st[0] == "COMPLETED":
                    raise ValueError(
                        "Your previous Bitcoin withdrawal is still confirming on Bitcoin — "
                        "wait for 3 confirmations before starting another withdrawal"
                    )
                raise ValueError("A Bitcoin withdrawal is already in progress for this Pocket — finish or cancel it first")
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
        is_seed = 1 if url in set(cfg_or_default(cfg).seed_peers or ()) else 0
        cur.execute(
            "DELETE FROM peer_stations WHERE station_url = ? "
            "AND ((is_sticky = 0 AND fail_count >= ?) OR (? = 0 AND fail_count >= ?))",
            (url, PEER_MAX_CONSEC_FAILS * 2, is_seed, PEER_MAX_CONSEC_FAILS * 4),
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

    def opt_public_bond_sats_ro(self, cur, cfg=None):
        return self.vault_bond_sats_ro(cur) if self._cfg(cfg).public_url else None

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


# === 3. STATION WORKER (HEALER, TREASURY, INTEGRATED MESH GOSSIP & HOT-RELOAD) ===
def _is_peer_tracked_ro(rcur, station_url):
    return rcur.execute("SELECT 1 FROM peer_stations WHERE station_url = ? LIMIT 1", (station_url,)).fetchone() is not None


def _peer_urls_ro(rcur, sql, params, pub_u=""):
    return [u for (u,) in rcur.execute(sql, params).fetchall() if u and u != pub_u]


class StationWorker:
    def __init__(self, bank, treasury_interval_sec=DEFAULT_TREASURY_INTERVAL_SEC, env_path="", config_loader=None, quiet=False):
        self._stop_evt = threading.Event()
        self._closed = False
        self._last_ok_mono = time.monotonic()
        self._last_ok_ts = unix_ts()
        self._last_error = ""

        self.bank = bank
        self.treasury_interval_sec = max(2.0, float(treasury_interval_sec))
        self._config_loader, self._quiet = config_loader, bool(quiet)

        self._env_path = str(env_path or getattr(bank.cfg, "env_path", "") or "").strip()
        self._last_env_sig = self._stat_env_sig(self._env_path)
        self._last_reload_ts, self._last_reload_error, self._reload_count = 0, "", 0

        self._treasury_lock, self._gossip_lock = threading.Lock(), threading.Lock()
        self._treasury_thread = self._gossip_thread = None

        self._last_reconcile_mono = self._last_beacon_probe_mono = 0.0
        self._last_hourly_mono = self._last_ok_mono
        self._last_gossip_ok_ts = self._treasury_cycles = self._gossip_cycles = 0
        self._beacon_cursor = self._crawl_peer_cursor = self._announce_cursor = self._sticky_announce_cursor = 0
        self._crawl_offsets, self._failed_discovery_until = collections.OrderedDict(), collections.OrderedDict()

    def _rotate_cursor(self, items, cursor_attr, step):
        if not items:
            return []
        n = len(items)
        off = int(getattr(self, cursor_attr, 0)) % n
        setattr(self, cursor_attr, (off + int(step)) % n)
        return items[off:] + items[:off]

    def _mark_ok(self, ts=None, clear_error=True):
        self._last_ok_mono = time.monotonic()
        if ts is not None:
            self._last_ok_ts = int(ts)
        if clear_error:
            self._last_error = ""

    def _spawn_loop(self, attr, name, cycle_fn, wait_sec_fn, initial_delay_sec=0.0):
        if (th := getattr(self, attr, None)) is not None and th.is_alive():
            return

        def _loop():
            if initial_delay_sec > 0.0 and self._stop_evt.wait(initial_delay_sec):
                return
            while not self._stop_evt.is_set():
                try:
                    cycle_fn()
                except Exception as exc:
                    self._last_error = sanitize_log_str(exc, 140)
                self._stop_evt.wait(wait_sec_fn())

        new_th = threading.Thread(target=_loop, name=name, daemon=True)
        setattr(self, attr, new_th)
        new_th.start()

    def _run_locked_cycle(self, lock, fn, *, record_err=True):
        if self._closed or not lock.acquire(blocking=False):
            return {"skipped": True}
        try:
            return fn()
        except Exception as exc:
            if record_err:
                self._last_error = sanitize_log_str(exc, 140)
            raise
        finally:
            lock.release()

    @staticmethod
    def _stat_env_sig(path, raise_on_error=False):
        if not (raw_p := str(path or "").strip()):
            return None
        try:
            abs_p = resolve_safe_path(raw_p)
            if not os.path.exists(abs_p):
                return None
            st = os.stat(abs_p)
            return (int(st.st_mtime_ns), int(st.st_size))
        except (OSError, ValueError):
            if raise_on_error:
                raise
            return None

    @staticmethod
    def _has_inflight_treasury_tx_ro(cur):
        return cur.execute("SELECT 1 FROM vault_txs WHERE status IN ('BROADCASTING', 'MEMPOOL') LIMIT 1").fetchone() is not None

    def _log_note(self, msg):
        if not self._quiet:
            sys.stderr.write(f"[nah-worker] {sanitize_log_str(msg, 200)}\n")
            sys.stderr.flush()

    def _fail_hot_reload(self, exc, *, log_skip=False):
        self._last_reload_error = sanitize_log_str(exc, 140)
        if log_skip:
            self._log_note(f"nah_station.env reload skipped (keeping previous valid config): {self._last_reload_error}")
        return {"reloaded": False, "changed_keys": [], "error": self._last_reload_error}

    def start(self):
        if self._closed:
            raise RuntimeError("StationWorker is already closed")
        if (
            self._treasury_thread is not None and self._treasury_thread.is_alive()
            and self._gossip_thread is not None and self._gossip_thread.is_alive()
        ):
            return
        self._stop_evt.clear()
        self._last_ok_mono = time.monotonic()
        self._spawn_loop("_treasury_thread", "nah-station-treasury", self.run_treasury_cycle, lambda: self.treasury_interval_sec)
        self._spawn_loop(
            "_gossip_thread", "nah-station-gossip", self.run_gossip_cycle,
            lambda: max(15.0, float(self.bank.cfg.peer_gossip_interval_sec)), initial_delay_sec=3.0,
        )

    def stop(self, timeout=8.0):
        self._stop_evt.set()
        wait_each = max(0.5, float(timeout) / 2.0)
        for attr in ("_treasury_thread", "_gossip_thread"):
            th = getattr(self, attr, None)
            if th is not None and th.is_alive() and th is not threading.current_thread():
                th.join(timeout=wait_each)
            setattr(self, attr, None)

    def close(self):
        self.stop()
        with self._treasury_lock:
            self._closed = True
        with self._gossip_lock:
            self._crawl_offsets.clear()
            self._failed_discovery_until.clear()

    def is_healthy(self):
        if self._closed:
            return False
        if self._treasury_thread is not None:
            if not self._treasury_thread.is_alive() or (time.monotonic() - self._last_ok_mono) > float(WORKER_HEALTH_MAX_AGE_SEC):
                return False
        return not (self._gossip_thread is not None and not self._gossip_thread.is_alive())

    def health_snapshot(self):
        return {
            "workers_healthy": self.is_healthy(),
            "treasury_cycles": int(self._treasury_cycles),
            "gossip_cycles": int(self._gossip_cycles),
            "last_treasury_ok_unix_time": int(self._last_ok_ts),
            "last_gossip_ok_unix_time": int(self._last_gossip_ok_ts),
            "hot_reload_count": int(self._reload_count),
            "last_reload_unix_time": int(self._last_reload_ts),
            "last_reload_error": str(self._last_reload_error),
            "last_error": str(self._last_error),
        }

    def check_hot_reload(self, force=False):
        cur_cfg = self.bank.cfg
        noop = {"reloaded": False, "changed_keys": []}
        if not (raw_path := str(self._env_path or getattr(cur_cfg, "env_path", "") or "").strip()):
            return noop

        try:
            self._env_path = path = resolve_safe_path(raw_path)
            sig = self._stat_env_sig(path, raise_on_error=True)
        except (OSError, ValueError) as exc:
            return self._fail_hot_reload(exc)
        if sig is None or (not force and self._last_env_sig is not None and sig == self._last_env_sig):
            return noop

        self._last_env_sig = sig
        try:
            res = (self._config_loader or reload_station_config)(path, cur_cfg)
            new_cfg, changed_keys = (res[0], list(res[1] or ())) if (isinstance(res, tuple) and len(res) == 2) else (res, [])
            if new_cfg is None:
                return noop
            if changed_keys or force:
                self.bank.update_config(new_cfg)
                self._reload_count += 1
                self._last_reload_ts = unix_ts()
                if changed_keys:
                    self._log_note(f"Hot-reloaded {os.path.basename(path)} ({', '.join(changed_keys[:10])})")
            self._last_reload_error = ""
            return {"reloaded": bool(changed_keys or force), "changed_keys": list(changed_keys)}
        except (ValueError, OSError) as exc:
            return self._fail_hot_reload(exc, log_skip=True)

    def run_treasury_cycle(self, now_ts=None):
        def _cycle():
            reload_res = self.check_hot_reload(force=False)
            ts, cfg = unix_ts(now_ts), self.bank.cfg
            self.bank.db.sweep_expired_locks_committed(ts)

            now_m = time.monotonic()
            if (now_m - self._last_hourly_mono) >= HOURLY_MAINTENANCE_INTERVAL_SEC:
                self.bank.db.run_hourly_maintenance()
                self._last_hourly_mono = now_m

            if (eff_tip := self.bank.node.get_consensus_tip()) < RUNE_BLOCK:
                self._mark_ok(ts, clear_error=False)
                return {"skipped": True, "reason": "syncing", "hot_reloaded": reload_res["reloaded"]}

            healed = (
                self._heal_confirming_deposits(eff_tip, ts, cfg)
                + self._heal_mempool_vault_txs(eff_tip, ts)
                + self._heal_pending_withdrawals(eff_tip, ts, cfg)
            )

            reconciled = False
            if self._last_reconcile_mono == 0.0 or (time.monotonic() - self._last_reconcile_mono) >= VAULT_RECONCILE_INTERVAL_SEC:
                if reconciled := self.sync_vault_and_prune(now_ts=ts):
                    self._last_reconcile_mono = time.monotonic()

            upkeep_action = self._run_treasury_upkeep(ts, cfg)
            self._treasury_cycles += 1
            self._mark_ok(ts)
            return {
                "skipped": False, "hot_reloaded": reload_res["reloaded"],
                "healed": healed, "reconciled": reconciled, "upkeep_action": upkeep_action,
            }

        return self._run_locked_cycle(self._treasury_lock, _cycle)

    def _rebroadcast_missing_tx(self, raw_tx_hex):
        if not raw_tx_hex:
            return "MISSING", False
        b_res = self.bank.node.broadcast_raw_tx(raw_tx_hex)
        if b_res["accepted"]:
            return "REBCAST_ACCEPTED", False
        if b_res["transient"]:
            return "UNAVAILABLE", False
        return "MISSING", bool(b_res["conflict"])

    def _classify_inflight_vault_tx(self, txid, raw_tx_hex, raw_metas, eff_tip, *, classify_revert=False):
        if (st := self.bank.node.get_tx_status(txid)) is None:
            return "UNAVAILABLE", False, (), set(), None
        if st.get("seen"):
            state = "CONFIRMED" if confirmed_utxo_confs(st, eff_tip) >= MIN_L1_CONFIRMATIONS else "SEEN"
            return state, False, (), set(), None
        r_state, b_conflict = self._rebroadcast_missing_tx(raw_tx_hex)
        if r_state != "MISSING":
            return r_state, b_conflict, (), set(), None
        if not (metas := resolve_vault_input_metas_ro(self.bank.db, raw_metas)):
            return "MISSING", b_conflict, (), set(), None
        if classify_revert:
            rev_origs = reverted_origins_for_metas_ro(self.bank.db, metas)
            cls_res = self.bank.node.classify_missing_tx_inputs(
                metas, target_txid=txid, eff_tip=eff_tip,
                origin_reverted_fn=origin_reverted_pred(rev_origs), check_all_3conf=True,
            )
            is_3conf = bool(cls_res and cls_res["all_3conf_spent"])
        else:
            rev_origs, cls_res = set(), None
            is_3conf = self.bank.node.are_vault_inputs_3conf_spent(metas, txid, eff_tip)
        if is_3conf:
            self._last_reconcile_mono = 0.0
            return "CONFIRMED", False, metas, rev_origs, None
        return "MISSING", b_conflict, metas, rev_origs, cls_res

    def _heal_confirming_deposits(self, eff_tip, now_ts, cfg):
        db, node, vault_spk = self.bank.db, self.bank.node, p2tr_spk(self.bank.vault_pubkey32)
        rows = db.fetch_rows_ro("SELECT * FROM l1_deposits WHERE status = 'CONFIRMING_L1' ORDER BY created_at ASC")
        healed = 0

        def _credit_dep(dep_row, coin_unspent):
            with contextlib.suppress(ValueError):
                with db.write_tx() as cur:
                    return int(bool(db.credit_confirmed_l1_deposit_db(
                        cur, dep_row, self.bank._station_priv32, now_ts, cfg=cfg, coin_unspent_on_l1=coin_unspent
                    )))
            return 0

        def _fail_dep(dep_row):
            with db.write_tx() as cur:
                db.fail_l1_deposit_db(cur, dep_row["deposit_id"], now_ts)
            return 1

        for dep in rows:
            tx_l, vo_i = str(dep["txid"]).lower(), int(dep["vout"])
            exp_sats, exp_nah = int(dep["sats_value"]), int(dep["amount_nah"])
            age_sec = int(now_ts) - int(dep["created_at"])
            state = node.inspect_funding_outpoint(tx_l, vo_i, vault_spk, exp_sats, exp_nah)["state"]
            if state == "CONFIRMED_MATCH":
                healed += _credit_dep(dep, True)
            elif state == "SPENT":
                sp_ver = node.verify_spent_deposit_confirmed(tx_l, vo_i, exp_nah, eff_tip, expected_sats=exp_sats)
                if sp_ver == "VERIFIED":
                    healed += _credit_dep(dep, False)
                elif sp_ver == "MISMATCH":
                    healed += _fail_dep(dep)
            elif state == "CONFIRMED_MISMATCH" or (state == "CONFIRMING" and age_sec >= CONFIRMING_DEPOSIT_TTL_SECONDS):
                healed += _fail_dep(dep)
            elif state == "MISSING":
                r_st, conflict = self._rebroadcast_missing_tx(dep["raw_tx_hex"])
                if r_st == "MISSING" and (conflict or age_sec >= DEPOSIT_MISSING_TTL_SECONDS):
                    healed += _fail_dep(dep)
        return healed

    def _heal_pending_withdrawals(self, eff_tip, now_ts, cfg):
        db = self.bank.db
        rows = db.fetch_rows_ro("SELECT * FROM pending_withdrawals WHERE status IN ('BROADCASTING', 'COMPLETED') ORDER BY created_at ASC")
        healed = 0
        for w in rows:
            wid, w_tx = w["withdrawal_id"], str(w["txid"]).lower()
            raw_metas = (*json_loads_or(w["vault_inputs_meta_json"], ()), *json_loads_or(w["vault_sat_inputs_meta_json"], ()))
            state, b_conflict, _, _, _ = self._classify_inflight_vault_tx(w_tx, w["raw_tx_hex"], raw_metas, eff_tip)
            if state == "CONFIRMED":
                with db.write_tx() as cur:
                    db.finalize_confirmed_withdrawal_db(cur, wid, w_tx)
                healed += 1
            elif state in ("SEEN", "REBCAST_ACCEPTED"):
                if w["status"] == "BROADCASTING":
                    with db.write_tx() as cur:
                        healed += int(db.promote_withdrawal_completed_db(cur, wid))
            elif state == "MISSING" and (
                b_conflict or (now_ts - int(w["created_at"])) >= WITHDRAW_MISSING_REVERT_GRACE_SEC
            ) and self.bank.inspect_and_revert_withdrawal(
                w, b_conflict=b_conflict, now_ts=now_ts, cfg=cfg, eff_tip=eff_tip
            ):
                healed += 1
        return healed

    def _heal_mempool_vault_txs(self, eff_tip, now_ts):
        db = self.bank.db
        rows = db.fetch_rows_ro("SELECT * FROM vault_txs WHERE status IN ('BROADCASTING', 'MEMPOOL') ORDER BY created_at ASC")
        healed = 0
        for vtx in rows:
            vid, v_tx = vtx["vtx_id"], str(vtx["txid"]).lower()
            nah_metas, sat_metas = unpack_treasury_meta_json(vtx["parent_meta_json"])
            state, _, all_metas, rev_origs, cls_res = self._classify_inflight_vault_tx(
                v_tx, vtx["raw_tx_hex"], (*nah_metas, *sat_metas), eff_tip, classify_revert=True
            )
            if state == "CONFIRMED":
                with db.write_tx() as cur:
                    healed += int(db.finalize_vault_tx_status_db(cur, vid, "CONFIRMED_L1", now_ts, txid=v_tx, promote_origin=True))
            elif state in ("SEEN", "REBCAST_ACCEPTED"):
                if vtx["status"] == "BROADCASTING":
                    with db.write_tx() as cur:
                        healed += int(db.promote_vault_tx_mempool_db(cur, vid, now_ts))
            elif state == "MISSING" and cls_res is not None and cls_res.get("can_revert", True):
                has_perm_conflict = bool(cls_res["has_explicit_conflict"] or cls_res["has_3conf_spend"])
                age_expired = (int(now_ts) - int(vtx["created_at"])) >= DEPOSIT_MISSING_TTL_SECONDS
                if has_perm_conflict or (age_expired and cls_res["unspent"]):
                    with db.write_tx() as cur:
                        if not rev_origs or reverted_origins_for_metas_ro(db, all_metas, cur=cur) == rev_origs:
                            healed += int(db.revert_vault_tx_db(cur, vtx, now_ts, unspent_ops_set=set(cls_res["unspent"])))
        return healed

    def sync_vault_and_prune(self, now_ts=None):
        ts, cfg, db = unix_ts(now_ts), self.bank.cfg, self.bank.db
        with db.read_cursor() as rcur:
            v_rows, s_rows = (
                [dict(r) for r in rcur.execute(f"SELECT * FROM {tbl}").fetchall()]
                for tbl in ("vault_utxos", "sat_utxos")
            )
            inflight = db.collect_busy_vault_outpoints(rcur)

        scan = self.bank.node.scan_vault_l1_state(
            self.bank.vault_address, known_vault_rows=v_rows, known_sat_rows=s_rows, inflight_spent_ops=inflight
        )
        if scan is None:
            return False

        db.prune_and_reconcile_l1(
            ts, scan["confirmed_nah"], scan["confirmed_sats"],
            spent_nah_ops=scan["spent_nah_ops"], spent_sat_ops=scan["spent_sat_ops"],
            revived_vault_ops=scan["revived_vault_ops"],
            transfers_ring_limit=cfg.max_transfers_ring_buffer,
            micro_tx_threshold_nah=cfg.pocket_micro_tx_threshold_nah,
        )
        return True

    def commit_and_broadcast_treasury_plan(
        self, tx_kind, plan, meta_json, now_ts, *,
        announced_url="", allow_parallel_mempool=False,
        require_accepted=False, reject_label="Treasury transaction",
    ):
        db, vid = self.bank.db, secrets.token_hex(16)
        spent_ops = [str(op).lower() for op in (plan.get("spent_outpoints") or ())]
        with db.write_tx() as cur:
            if not allow_parallel_mempool and self._has_inflight_treasury_tx_ro(cur):
                return ""
            busy = db.collect_busy_vault_outpoints(cur)
            if any(op in busy for op in spent_ops):
                if require_accepted:
                    raise ValueError(f"{reject_label} inputs are currently busy")
                return ""
            db.commit_vault_tx_db(
                cur, vid, tx_kind, plan, meta_json, now_ts,
                announced_url=announced_url, initial_status="BROADCASTING",
            )

        b_res = self.bank.node.broadcast_raw_tx(plan["raw_hex"])
        if b_res["accepted"]:
            with db.write_tx() as cur:
                db.promote_vault_tx_mempool_db(cur, vid, unix_ts())
            return tx_kind
        if b_res["transient"]:
            if require_accepted:
                raise ValueError(
                    f"{reject_label} broadcast timed out while contacting Bitcoin node — "
                    f"recorded in-flight ({plan['txid']}) for automatic verification; check --status before retrying"
                )
            return tx_kind

        live_unspent = {
            op for op in spent_ops
            if ":" in op and (
                (live := self.bank.node.get_live_outpoint(*op.split(":", 1), include_mempool=True)) is None
                or live.get("unspent")
            )
        }
        with db.write_tx() as cur:
            if (v_row := db.get_vault_tx_ro(cur, vid)) is not None:
                db.revert_vault_tx_db(cur, v_row, unix_ts(), unspent_ops_set=live_unspent)
        if require_accepted:
            raise ValueError(format_bcast_reject(f"{reject_label} rejected by Bitcoin network", b_res))
        return ""

    def evacuate_surplus_to_cold(self, cold_pk32, keep_sats=0, *, max_batches=32, out_stream=None):
        cfg = self.bank.cfg
        rate = float(self.bank.node.get_fee_estimates()["half_hour_sat_vb"])
        relay_fl = float(cfg.min_relay_feerate)
        batches = tot_nah = tot_sats = 0

        for _ in range(max(1, int(max_batches))):
            now_ts = unix_ts()
            with self.bank.db.read_cursor() as rcur:
                conf_v, conf_s, live_liab = self.bank.db.query_confirmed_sweepable_utxos(rcur, now_ts)
            plan, meta_j = plan_evacuation_sweep_batch(
                conf_v, conf_s, live_liab, keep_sats, rate,
                self.bank._vault_priv32, cold_pk32, min_relay_feerate=relay_fl,
            )
            if plan is None:
                break
            self.commit_and_broadcast_treasury_plan(
                "EVACUATION_SWEEP", plan, meta_j, now_ts,
                allow_parallel_mempool=True, require_accepted=True, reject_label="Evacuation batch",
            )
            batches += 1
            tot_nah += int(plan["swept_nah"])
            tot_sats += int(plan["swept_sats"]) + int(plan["cold_nah_carrier_sats"])
            if out_stream is not None:
                out_stream.write(
                    f"[Batch {batches}] Broadcast {plan['txid']} "
                    f"(+{int(plan['swept_nah']):,} nah, +{int(plan['swept_sats']):,} sats)\n"
                )
        return {"batches": batches, "swept_nah": tot_nah, "swept_sats": tot_sats}

    def _try_auto_beacon_announce(self, conf_vault, conf_sats, tot_liab, bond_sats, econ_rate, now_ts, cfg):
        if not (pub_u := cfg.public_url) or not conf_sats:
            return ""
        db = self.bank.db
        with db.read_cursor() as rcur:
            eff_v, live_liab = db.vault_backing_and_trusted_ro(rcur)
            if db.get_announced_beacon_url_ro(rcur) == pub_u or eff_v < max(tot_liab, live_liab):
                return ""

        if not meets_peer_directory_bond(
            sum(int(v["nah_amount"]) for v in conf_vault), int(bond_sats or 0),
            tot_liab, cfg.min_peer_bond_nahs, cfg.min_peer_bond_sats,
        ):
            return ""

        now_m = time.monotonic()
        if self._last_beacon_probe_mono > 0.0 and (now_m - self._last_beacon_probe_mono) < BEACON_VERIFY_RETRY_SEC:
            return ""
        self._last_beacon_probe_mono = now_m

        b_scan, self_seen = self.bank.scan_and_sync_l1_beacons(pub_u, max_txs=64)
        if self_seen:
            return "BEACON_ALREADY_ON_L1"
        if not b_scan.get("complete", False) or not self.bank.verify_self_public_info_reachable()[0]:
            return ""

        try:
            sat_coin, min_chg = select_beacon_sat_coin(
                conf_sats, protected_sat_floor=VAULT_EMERGENCY_SATS,
                total_vault_bond_sats=bond_sats, min_peer_bond_sats=cfg.min_peer_bond_sats, feerate_sat_vb=econ_rate,
            )
            plan = build_l1_beacon_announce_tx(
                pub_u, sat_coin, econ_rate, self.bank._vault_priv32,
                min_vault_sat_change=min_chg, allow_loopback_http=cfg.allow_loopback_peers,
                min_relay_feerate=cfg.min_relay_feerate,
            )
        except ValueError:
            return ""

        return self.commit_and_broadcast_treasury_plan(
            "BEACON_ANNOUNCE", plan, pack_treasury_meta_json(sat_inputs=(sat_coin,)), now_ts, announced_url=pub_u
        )

    def _run_treasury_upkeep(self, now_ts, cfg):
        db = self.bank.db
        with db.read_cursor() as rcur:
            if self._has_inflight_treasury_tx_ro(rcur):
                return ""
            conf_vault, conf_sats, tot_liab = db.query_confirmed_sweepable_utxos(rcur, now_ts)
            bond_sats = db.opt_public_bond_sats_ro(rcur, cfg)
        if not conf_vault and not conf_sats:
            return ""

        econ_rate = float(self.bank.node.get_fee_estimates()["economy_sat_vb"])
        if beacon_res := self._try_auto_beacon_announce(conf_vault, conf_sats, tot_liab, bond_sats, econ_rate, now_ts, cfg):
            return beacon_res
        tx_kind, plan, meta_j = plan_next_treasury_upkeep(
            conf_vault, conf_sats, tot_liab, econ_rate, cfg, self.bank._vault_priv32, total_vault_bond_sats=bond_sats
        )
        return self.commit_and_broadcast_treasury_plan(tx_kind, plan, meta_j, now_ts) if plan is not None else ""

    def _crawl_peer_directory_page(self, cfg, pub_u):
        if self._stop_evt.is_set():
            return []
        db, node = self.bank.db, self.bank.node
        with db.read_cursor() as rcur:
            sources = _peer_urls_ro(
                rcur,
                f"SELECT station_url FROM peer_stations "
                f"WHERE {_HEALTHY_PEER_WHERE_SQL} AND verified_at > 0 "
                f"ORDER BY is_sticky DESC, fail_count ASC, latency_ms ASC, send_fee_ppm ASC, verified_at DESC, station_url ASC LIMIT 32",
                (PEER_MAX_CONSEC_FAILS,), pub_u,
            )
        append_unique_urls(sources, cfg.seed_peers, exclude_url=pub_u)
        if not sources:
            return []

        src_u = sources[int(self._crawl_peer_cursor) % len(sources)]
        self._crawl_peer_cursor = (int(self._crawl_peer_cursor) + 1) % 1_000_000
        off = int(self._crawl_offsets.get(src_u, 0))

        try:
            payload, _ = node.fetch_peer_json(src_u, f"/station/v1/peers?limit={_CRAWL_PAGE_LIMIT}&offset={off}")
        except Exception:
            return []
        if not isinstance(payload, dict) or not isinstance(raw_peers := payload.get("peers"), list):
            return []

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
        lru_put_bounded(self._crawl_offsets, src_u, next_off, _MAX_CRAWL_OFFSET_PEERS)

        allow_loop, min_bn, min_bs = bool(cfg.allow_loopback_peers), int(cfg.min_peer_bond_nahs), int(cfg.min_peer_bond_sats)
        forbidden = self.bank.forbidden_user_addresses()
        parsed_cands, seen_urls = [], set()
        for item in raw_peers[:_CRAWL_PAGE_LIMIT]:
            if not isinstance(item, dict) or item.get("proof_of_reserves_solvent") is False:
                continue
            rep_bn, rep_bs = safe_nonneg_int(item.get("confirmed_bond_nahs")), safe_nonneg_int(item.get("confirmed_bond_sats"))
            if (rep_bn is not None and rep_bn < min_bn) or (rep_bs is not None and rep_bs < min_bs):
                continue
            try:
                cand_u = normalize_peer_station_url(item.get("station_url"), allow_loopback_http=allow_loop)
                raw_pk = parse_hex_str(item.get("station_pubkey_hex"), 32)
                _, raw_v = validate_peer_keys(bytes.fromhex(raw_pk), item.get("vault_address"), forbidden)
            except ValueError:
                continue
            if not cand_u or cand_u == pub_u or cand_u in seen_urls:
                continue
            seen_urls.add(cand_u)
            parsed_cands.append((cand_u, raw_v, raw_pk))

        if not parsed_cands:
            return []

        with db.read_cursor() as rcur:
            db_filtered = [
                (cand_u, raw_v)
                for cand_u, raw_v, raw_pk in parsed_cands
                if not _is_peer_tracked_ro(rcur, cand_u)
                and not rcur.execute(
                    f"SELECT 1 FROM peer_stations WHERE (vault_address = ? OR station_pubkey_hex = ?) "
                    f"AND {_HEALTHY_PEER_WHERE_SQL} LIMIT 1",
                    (raw_v, raw_pk, PEER_MAX_CONSEC_FAILS),
                ).fetchone()
            ]

        use_local_nah = (
            getattr(node, "_local_nah", None) is not None
            and getattr(node, "sync_mode", "") in _SOVEREIGN_SYNC_MODES
            and getattr(node, "_can_use_local", lambda: True)()
            and type(node).verify_peer_vault_bond is StationNodeClient.verify_peer_vault_bond
            and "verify_peer_vault_bond" not in getattr(node, "__dict__", {})
        )
        local_nah = node._local_nah if use_local_nah else None
        out = []
        for cand_u, raw_v in db_filtered:
            if local_nah is not None and min_bn > 0:
                with contextlib.suppress(Exception):
                    if sum(int(r["nah_amount"]) for r in local_nah.get_unspent_address_nah(raw_v)) < min_bn:
                        continue
            out.append(cand_u)
        return out

    def _build_gossip_probe_queue(self, cfg, pub_u, beacon_urls, crawled_urls, now_ts):
        rot_beacons = self._rotate_cursor(beacon_urls, "_beacon_cursor", _GOSSIP_DISCOVERY_RESERVE_SLOTS)
        is_sovereign = getattr(self.bank.node, "sync_mode", "") in _SOVEREIGN_SYNC_MODES

        with self.bank.db.read_cursor() as rcur:
            tracked_cnt = sql_int_ro(rcur, "SELECT COUNT(*) FROM peer_stations")
            if is_sovereign and tracked_cnt > 0:
                cycles = max(1.0, float(_PEER_REFRESH_TARGET_WINDOW_SEC) / max(15.0, float(cfg.peer_gossip_interval_sec)))
                cap = min(
                    _MAX_ADAPTIVE_SOVEREIGN_PROBES,
                    max(MAX_GOSSIP_PROBES_PER_CYCLE, int(math.ceil(tracked_cnt / cycles)) + _GOSSIP_DISCOVERY_RESERVE_SLOTS),
                )
            else:
                cap = MAX_GOSSIP_PROBES_PER_CYCLE

            refresh_db_urls = _peer_urls_ro(
                rcur, "SELECT station_url FROM peer_stations ORDER BY last_seen_at ASC, verified_at ASC, station_url ASC LIMIT ?",
                (cap * 2,), pub_u,
            )

            def _untracked(candidates, exclude=()):
                excl = set(exclude)
                return append_unique_urls(
                    [], candidates, exclude_url=pub_u,
                    predicate=lambda u: u not in excl and not _is_peer_tracked_ro(rcur, u),
                )

            unbootstrapped_seeds = _untracked(cfg.seed_peers)
            unseen_discovery = _untracked((*rot_beacons, *crawled_urls), exclude=unbootstrapped_seeds)

        ts = int(now_ts)
        max_future = ts + _FAILED_DISCOVERY_COOLDOWN_SEC + 60
        for u in [k for k, until_ts in self._failed_discovery_until.items() if int(until_ts) <= ts or int(until_ts) > max_future]:
            self._failed_discovery_until.pop(u, None)

        fresh_seeds = [u for u in unbootstrapped_seeds if u not in self._failed_discovery_until]
        fresh_discovery = [u for u in unseen_discovery if u not in self._failed_discovery_until]
        untracked_set = set(unbootstrapped_seeds) | set(unseen_discovery)
        cooldown_retries = [u for u in self._failed_discovery_until if u in untracked_set and u != pub_u]

        probe_queue = []
        append_unique_urls(probe_queue, fresh_seeds, exclude_url=pub_u, max_total=min(cap, 2))
        refresh_cap = max(min(cap, MAX_GOSSIP_PROBES_PER_CYCLE // 2), cap - _GOSSIP_DISCOVERY_RESERVE_SLOTS) if fresh_discovery else cap
        append_unique_urls(probe_queue, refresh_db_urls, exclude_url=pub_u, max_total=refresh_cap)
        for batch in (fresh_discovery, refresh_db_urls, fresh_seeds):
            append_unique_urls(probe_queue, batch, exclude_url=pub_u, max_total=cap)
        if len(probe_queue) < cap and cooldown_retries:
            retry_cap = cap if tracked_cnt == 0 else min(cap, len(probe_queue) + 2)
            append_unique_urls(probe_queue, cooldown_retries, exclude_url=pub_u, max_total=retry_cap)
        return probe_queue

    def _select_announce_targets(self, cfg, pub_u):
        with self.bank.db.read_cursor() as rcur:
            seed_sticky = self.bank.db.list_seed_and_sticky_peer_urls_ro(rcur, cfg)
            total_healthy = sql_int_ro(rcur, f"SELECT COUNT(*) FROM peer_stations WHERE {_HEALTHY_PEER_WHERE_SQL}", (PEER_MAX_CONSEC_FAILS,))
            rot_extra = []
            if total_healthy > 0:
                off = int(self._announce_cursor) % total_healthy
                self._announce_cursor = (off + 4) % total_healthy
                rot_extra = _peer_urls_ro(
                    rcur,
                    f"SELECT station_url FROM peer_stations WHERE {_HEALTHY_PEER_WHERE_SQL} "
                    f"ORDER BY fail_count ASC, latency_ms ASC, send_fee_ppm ASC, verified_at DESC, station_url ASC LIMIT ? OFFSET ?",
                    (PEER_MAX_CONSEC_FAILS, MAX_GOSSIP_PROBES_PER_CYCLE, off), pub_u,
                )

        sticky_pick = seed_sticky if len(seed_sticky) <= 4 else self._rotate_cursor(seed_sticky, "_sticky_announce_cursor", 4)[:4]
        return append_unique_urls([], (*sticky_pick, *rot_extra, *seed_sticky), exclude_url=pub_u, max_total=MAX_GOSSIP_PROBES_PER_CYCLE)

    def run_gossip_cycle(self, now_ts=None):
        def _cycle():
            if not self.bank.node.is_indexer_synced():
                return {"skipped": True, "reason": "syncing"}
            ts, cfg = unix_ts(now_ts), self.bank.cfg
            pub_u = cfg.public_url

            b_scan, _ = self.bank.scan_and_sync_l1_beacons(pub_u, max_txs=64)
            beacon_urls = [u for u in (b_scan.get("urls") or ()) if u and u != pub_u]
            crawled_urls = self._crawl_peer_directory_page(cfg, pub_u)
            probe_queue = self._build_gossip_probe_queue(cfg, pub_u, beacon_urls, crawled_urls, ts)

            verified_cnt = 0
            for u in probe_queue:
                if self._stop_evt.is_set():
                    break
                res = self.bank.probe_and_verify_peer_url(u, raise_on_error=False)
                if res.get("verified"):
                    verified_cnt += 1
                    self._failed_discovery_until.pop(u, None)
                elif u and not res.get("transient_local"):
                    lru_put_bounded(
                        self._failed_discovery_until, u, ts + _FAILED_DISCOVERY_COOLDOWN_SEC, _MAX_FAILED_DISCOVERY_CACHE
                    )

            pushed_cnt = 0
            if pub_u and not self._stop_evt.is_set() and (ann := self.bank.build_signed_self_announcement(now_ts=unix_ts())) is not None:
                for tgt_u in self._select_announce_targets(cfg, pub_u):
                    if self._stop_evt.is_set():
                        break
                    with contextlib.suppress(PeerHttpError, ValueError):
                        self.bank.node.post_peer_json(tgt_u, "/station/v1/peers/announce", ann)
                        pushed_cnt += 1

            self._gossip_cycles += 1
            self._last_gossip_ok_ts = ts
            return {"skipped": False, "probed": len(probe_queue), "verified": verified_cnt, "announced": pushed_cnt}

        return self._run_locked_cycle(self._gossip_lock, _cycle, record_err=False)
