#!/usr/bin/env python3
"""
nah_back_storage.py (v8.0 — Local Database Engine, MVCC Proofs, Peers & Pruning)
Local SQLite storage engine (StationDB, inheriting StationPocketsMixin) and
crash-safe read-only connection helper (open_readonly_sqlite_conn): manages
exclusive process file locking, WAL synchronous=FULL durability, thread-safe
nested-write protection, pooled concurrent read-only cursors, trigger-driven
por_dirty_addrs tracking with Vault-bound MVCC Sparse Merkle-Sum snapshots,
30-day L1 Vault reconciliation and SQLite pruning, single-bond-per-Station
anti-Sybil peer directory persistence with 1-pass insolvency/bond-drop
delisting, replay-immune cross-Station connector lock-receipt accounting,
4-hop-aware mixed nah/BTC bond hints, Day-1 onboarding status detection, and
unified Station harvest queries.
Requires Files 1..4 (keys, rules, vault, pockets).
"""

import contextlib
import json
import os
import sqlite3
import threading
import urllib.request

try:
    import fcntl
except ImportError:
    fcntl = None

from nah_back_keys import (
    BRIDGE_MIN_CLTV_GAP, BRIDGE_POCKET_ACK_SAFETY_BLOCKS,
    DEFAULT_LOW_FREE_NAHS_ALERT, DEFAULT_LOW_USABLE_SATS_ALERT,
    DEFAULT_MAX_BRIDGES_PER_ADDRESS, DEFAULT_MAX_BRIDGES_PER_DEST,
    DEFAULT_MAX_POCKET_NAHS, DEFAULT_MAX_STICKY_PEERS,
    DEFAULT_MAX_TRACKED_BRIDGES, DEFAULT_MAX_TRACKED_PEERS,
    DEFAULT_MIN_PEER_BOND_NAHS, DEFAULT_MIN_PEER_BOND_SATS,
    DEFAULT_PEERS_PAGE_LIMIT, DEFAULT_PREP_LOCK_SECONDS, EXTERNAL_CARRIER_SATS,
    HTLC_CHANNEL_MIN_CLTV_GAP, INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS,
    SQLITE_SCHEMA_VERSION, STATION_VERSION, TERMINAL_CHANNEL_STATUSES_SQL,
    VAULT_EMERGENCY_SATS, assert_not_symlink, normalize_p2tr_address,
    parse_strict_hex, sha256,
)
from nah_back_rules import (
    PEER_MAX_CONSEC_FAILS, cfg_val, effective_min_channel_htlc_nah,
    evaluate_bridge_quote_window, format_reserve_deficit_note,
    normalize_peer_station_url, score_station_candidate,
)
from nah_back_vault import IncrementalPorMerkleTree
from nah_back_pockets import (
    CONFIRMED_VAULT_V_SQL, EFFECTIVE_VAULT_V_SQL,
    MICRO_RECEIPT_RETENTION_SECONDS, NOT_CONFIRMING_S_DEPOSIT_SQL,
    REORG_WATCH_WINDOW_SECONDS, StationPocketsMixin,
    TERMINAL_RETENTION_SECONDS, route_upstream_cltv_gap, sql_int_ro,
)

# ==============================================================================
# IMMUTABLE & DIRECTORY TIMING CONSTANTS
# ==============================================================================
PEER_MIN_REANNOUNCE_SECONDS = 60
PEER_STALE_MAX_AGE_SECONDS = 3 * 86_400
READONLY_POOL_MAX = 8

_TRUSTED_MEMPOOL_SAT_SQL = (
    "(EXISTS (SELECT 1 FROM vault_txs vt WHERE vt.vtx_id = s.origin_id "
    "AND vt.status = 'MEMPOOL' AND vt.tx_kind != 'REFUND') "
    "OR EXISTS (SELECT 1 FROM pending_withdrawals pw WHERE pw.withdrawal_id = s.origin_id "
    "AND pw.is_sponsored = 1 AND pw.status IN ('BROADCASTING', 'COMPLETED')) "
    "OR s.origin_id LIKE '1p1c_%' "
    "OR s.origin_id LIKE 'pen_%' "
    "OR s.origin_id LIKE 'csv_%' "
    "OR s.origin_id LIKE 'htlc_%')"
)
_VALID_SAT_S_SQL = f"s.origin_id NOT LIKE 'reorg_%' AND {NOT_CONFIRMING_S_DEPOSIT_SQL}"
_CONFIRMED_SAT_S_SQL = f"s.confirmed_l1 = 1 AND {_VALID_SAT_S_SQL}"
_EFFECTIVE_SAT_S_SQL = f"(s.confirmed_l1 = 1 OR {_TRUSTED_MEMPOOL_SAT_SQL}) AND {_VALID_SAT_S_SQL}"
_OPEN_CHANNELS_WHERE_SQL = (
    f"status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} "
    f"AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL')"
)
_VERIFIED_PEER_SQL = (
    "{p}por_solvent = 1 AND {p}fail_count < ? "
    "AND {p}confirmed_bond_nahs >= ? AND {p}confirmed_bond_sats >= ? "
    "AND {p}free_unallocated_nahs >= 0 AND {p}verified_at >= ?"
)
_PEER_ROW_STR_KEYS = (
    "station_url", "channel_pubkey_hex",
    "channel_station_address", "vault_address",
)
_PEER_ROW_INT_KEYS = (
    "send_fee_ppm", "dual_open_fee_sats", "l1_exit_fee_sats",
    "free_unallocated_nahs", "confirmed_bond_nahs",
    "confirmed_bond_sats", "fail_count", "verified_at",
)
_BRIDGE_QUOTE_STR_KEYS = (
    "bridge_id", "bridge_address", "bridge_pubkey_hex",
    "source_station_url", "dest_station_url", "schnorr_sig_hex",
)
_BRIDGE_QUOTE_INT_KEYS = (
    "fee_ppm", "min_amount_nah", "max_amount_nah", "timestamp", "expires_at",
)
_LIFETIME_METRIC_KEYS = (
    "lifetime_transfers_count",
    "lifetime_volume_nah",
    "lifetime_earned_fee_nah",
    "lifetime_earned_fee_sats",
    "lifetime_vault_miner_fees_sats",
    "total_cold_swept_nahs",
    "total_cold_swept_sats",
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS station_metrics (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    por_seq INTEGER NOT NULL DEFAULT 1,
    nonzero_pockets_count INTEGER NOT NULL DEFAULT 0,
    sponsored_surge_bps INTEGER NOT NULL DEFAULT 10000,
    sponsored_surge_updated_at INTEGER NOT NULL DEFAULT 0,
    announced_beacon_url TEXT NOT NULL DEFAULT '',
    lifetime_transfers_count INTEGER NOT NULL DEFAULT 0,
    lifetime_volume_nah INTEGER NOT NULL DEFAULT 0,
    lifetime_earned_fee_nah INTEGER NOT NULL DEFAULT 0,
    lifetime_earned_fee_sats INTEGER NOT NULL DEFAULT 0,
    lifetime_vault_miner_fees_sats INTEGER NOT NULL DEFAULT 0,
    total_cold_swept_nahs INTEGER NOT NULL DEFAULT 0,
    total_cold_swept_sats INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS por_dirty_addrs (
    address TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS vault_utxos (
    outpoint TEXT PRIMARY KEY,
    txid TEXT NOT NULL,
    vout INTEGER NOT NULL,
    nah_amount INTEGER NOT NULL,
    sats_value INTEGER NOT NULL,
    locked_until INTEGER NOT NULL DEFAULT 0,
    mempool_depth INTEGER NOT NULL DEFAULT 0,
    trusted_internal INTEGER NOT NULL DEFAULT 1,
    confirmed_l1 INTEGER NOT NULL DEFAULT 0,
    origin_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_vault_utxos_origin ON vault_utxos(origin_id);
CREATE INDEX IF NOT EXISTS idx_vault_utxos_txid ON vault_utxos(txid);
CREATE TABLE IF NOT EXISTS sat_utxos (
    outpoint TEXT PRIMARY KEY,
    txid TEXT NOT NULL,
    vout INTEGER NOT NULL,
    sats_value INTEGER NOT NULL,
    locked_until INTEGER NOT NULL DEFAULT 0,
    confirmed_l1 INTEGER NOT NULL DEFAULT 0,
    origin_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sat_utxos_origin ON sat_utxos(origin_id);
CREATE INDEX IF NOT EXISTS idx_sat_utxos_txid ON sat_utxos(txid);
CREATE TABLE IF NOT EXISTS spent_outpoints (
    outpoint TEXT PRIMARY KEY,
    spent_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_spent_outpoints_ts ON spent_outpoints(spent_at);
CREATE TABLE IF NOT EXISTS blacklisted_outpoints (
    outpoint TEXT PRIMARY KEY,
    reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT 0,
    last_checked_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS user_outpoint_locks (
    outpoint TEXT PRIMARY KEY,
    user_address TEXT NOT NULL,
    channel_id TEXT NOT NULL DEFAULT '',
    withdrawal_id TEXT NOT NULL DEFAULT '',
    verified_owner INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_user_locks_ch ON user_outpoint_locks(channel_id);
CREATE INDEX IF NOT EXISTS idx_user_locks_wd ON user_outpoint_locks(withdrawal_id);
CREATE TABLE IF NOT EXISTS pockets (
    address TEXT PRIMARY KEY,
    nah_balance INTEGER NOT NULL DEFAULT 0,
    next_nonce INTEGER NOT NULL DEFAULT 1,
    cooldown_until INTEGER NOT NULL DEFAULT 0,
    withdraw_cooldown_until INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS l1_deposits (
    deposit_id TEXT PRIMARY KEY,
    outpoint TEXT NOT NULL UNIQUE,
    txid TEXT NOT NULL,
    vout INTEGER NOT NULL,
    depositor_address TEXT NOT NULL,
    amount_nah INTEGER NOT NULL,
    sats_value INTEGER NOT NULL,
    raw_tx_hex TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_l1_deposits_addr_st ON l1_deposits(depositor_address, status);
CREATE INDEX IF NOT EXISTS idx_l1_deposits_status ON l1_deposits(status);
CREATE TABLE IF NOT EXISTS pending_withdrawals (
    withdrawal_id TEXT PRIMARY KEY,
    user_address TEXT NOT NULL,
    amount_nah INTEGER NOT NULL,
    operator_fee_nah INTEGER NOT NULL DEFAULT 0,
    vault_change_nah INTEGER NOT NULL DEFAULT 0,
    fee_sats INTEGER NOT NULL,
    station_fee_sats INTEGER NOT NULL DEFAULT 0,
    is_sponsored INTEGER NOT NULL DEFAULT 0,
    user_sat_outpoints_json TEXT NOT NULL DEFAULT '[]',
    vault_sat_outpoints_json TEXT NOT NULL DEFAULT '[]',
    vault_sat_inputs_meta_json TEXT NOT NULL DEFAULT '[]',
    vault_outpoints_json TEXT NOT NULL DEFAULT '[]',
    vault_inputs_meta_json TEXT NOT NULL DEFAULT '[]',
    vault_nah_changes_json TEXT NOT NULL DEFAULT '[]',
    vault_sat_recycle_json TEXT NOT NULL DEFAULT '',
    vault_next_depth INTEGER NOT NULL DEFAULT 1,
    txid TEXT NOT NULL,
    inputs_json TEXT NOT NULL DEFAULT '[]',
    outputs_json TEXT NOT NULL DEFAULT '[]',
    sighashes_vault_json TEXT NOT NULL DEFAULT '[]',
    sighashes_user_json TEXT NOT NULL DEFAULT '[]',
    raw_tx_hex TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    expires_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_w_addr_st ON pending_withdrawals(user_address, status);
CREATE INDEX IF NOT EXISTS idx_pending_w_status ON pending_withdrawals(status);
CREATE INDEX IF NOT EXISTS idx_pending_w_txid ON pending_withdrawals(txid);
CREATE TABLE IF NOT EXISTS channels (
    channel_id TEXT PRIMARY KEY,
    user_address TEXT NOT NULL,
    user_pubkey TEXT NOT NULL,
    funding_address TEXT NOT NULL,
    funding_txid TEXT NOT NULL,
    funding_vout INTEGER NOT NULL,
    funding_sats INTEGER NOT NULL,
    total_nah INTEGER NOT NULL,
    inbound_grant_nah INTEGER NOT NULL DEFAULT 0,
    cumulative_volume_nah INTEGER NOT NULL DEFAULT 0,
    fee_ppm INTEGER NOT NULL DEFAULT 1,
    close_fee_sats INTEGER NOT NULL DEFAULT 330,
    state_num INTEGER NOT NULL DEFAULT 0,
    user_nah INTEGER NOT NULL,
    station_nah INTEGER NOT NULL,
    htlc_direction TEXT NOT NULL DEFAULT '',
    htlc_amount_nah INTEGER NOT NULL DEFAULT 0,
    htlc_hash_hex TEXT NOT NULL DEFAULT '',
    htlc_cltv_expiry INTEGER NOT NULL DEFAULT 0,
    current_user_rev_pub TEXT NOT NULL,
    latest_user_txid TEXT NOT NULL DEFAULT '',
    latest_user_tx_hex TEXT NOT NULL DEFAULT '',
    latest_station_txid TEXT NOT NULL DEFAULT '',
    latest_station_tx_hex TEXT NOT NULL DEFAULT '',
    open_draft_json TEXT NOT NULL DEFAULT '',
    pending_funding_hex TEXT NOT NULL DEFAULT '',
    closing_holder TEXT NOT NULL DEFAULT '',
    closing_txid TEXT NOT NULL DEFAULT '',
    closing_tx_hex TEXT NOT NULL DEFAULT '',
    closing_child_hex TEXT NOT NULL DEFAULT '',
    closing_sat_outpoint TEXT NOT NULL DEFAULT '',
    closing_sat_change_json TEXT NOT NULL DEFAULT '',
    closing_sat_reconciled INTEGER NOT NULL DEFAULT 0,
    closing_last_fee_sats INTEGER NOT NULL DEFAULT 0,
    closing_started_at INTEGER NOT NULL DEFAULT 0,
    last_settle_attempt_at INTEGER NOT NULL DEFAULT 0,
    station_delayed_swept_txid TEXT NOT NULL DEFAULT '',
    station_delayed_last_fee INTEGER NOT NULL DEFAULT 0,
    station_delayed_extra_sat_op TEXT NOT NULL DEFAULT '',
    station_delayed_changes_json TEXT NOT NULL DEFAULT '',
    htlc_swept_txid TEXT NOT NULL DEFAULT '',
    htlc_last_fee_sats INTEGER NOT NULL DEFAULT 0,
    htlc_extra_sat_op TEXT NOT NULL DEFAULT '',
    htlc_changes_json TEXT NOT NULL DEFAULT '',
    breach_detected_at INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    closed_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_channels_user ON channels(user_address, status);
CREATE INDEX IF NOT EXISTS idx_channels_status ON channels(status);
CREATE INDEX IF NOT EXISTS idx_channels_funding ON channels(funding_txid, funding_vout);
CREATE INDEX IF NOT EXISTS idx_channels_faddr ON channels(funding_address);
CREATE TABLE IF NOT EXISTS revocations (
    channel_id TEXT NOT NULL,
    state_num INTEGER NOT NULL,
    rev_secret_hex TEXT NOT NULL,
    revoked_user_txid TEXT NOT NULL,
    revoked_outputs_json TEXT NOT NULL,
    swept_penalty_txid TEXT NOT NULL DEFAULT '',
    last_fee_sats INTEGER NOT NULL DEFAULT 0,
    extra_sat_outpoint TEXT NOT NULL DEFAULT '',
    penalty_changes_json TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (channel_id, state_num)
);
CREATE INDEX IF NOT EXISTS idx_revocations_txid ON revocations(channel_id, revoked_user_txid);
CREATE TABLE IF NOT EXISTS htlc_routes (
    payment_hash_hex TEXT PRIMARY KEY,
    route_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    sender_address TEXT NOT NULL,
    upstream_channel_id TEXT NOT NULL DEFAULT '',
    recipient_channel_id TEXT NOT NULL DEFAULT '',
    recipient_address TEXT NOT NULL,
    dest_station_url TEXT NOT NULL DEFAULT '',
    amount_nah INTEGER NOT NULL,
    fee_nah INTEGER NOT NULL DEFAULT 0,
    bridge_fee_nah INTEGER NOT NULL DEFAULT 0,
    upstream_cltv INTEGER NOT NULL,
    downstream_cltv INTEGER NOT NULL DEFAULT 0,
    forward_envelope_json TEXT NOT NULL DEFAULT '',
    lock_ack_json TEXT NOT NULL DEFAULT '',
    lock_ack_issued INTEGER NOT NULL DEFAULT 0,
    preimage_hex TEXT NOT NULL DEFAULT '',
    settled_transfer_id TEXT NOT NULL DEFAULT '',
    route_status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_sender ON htlc_routes(sender_address, route_status);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_recip ON htlc_routes(recipient_address, route_status);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_rcid ON htlc_routes(recipient_channel_id, route_status);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_status ON htlc_routes(route_status);
CREATE TABLE IF NOT EXISTS transfers (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    transfer_id TEXT NOT NULL UNIQUE,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    amount_nah INTEGER NOT NULL,
    operator_fee_nah INTEGER NOT NULL DEFAULT 0,
    station_fee_sats INTEGER NOT NULL DEFAULT 0,
    rail TEXT NOT NULL,
    receipt_sig_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transfers_sender ON transfers(sender, seq DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_recip ON transfers(recipient, seq DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_created ON transfers(created_at);
CREATE TABLE IF NOT EXISTS vault_txs (
    vtx_id TEXT PRIMARY KEY,
    tx_kind TEXT NOT NULL,
    txid TEXT NOT NULL,
    raw_tx_hex TEXT NOT NULL DEFAULT '',
    parent_outpoint TEXT NOT NULL DEFAULT '',
    parent_meta_json TEXT NOT NULL DEFAULT '',
    swept_nah INTEGER NOT NULL DEFAULT 0,
    swept_sats INTEGER NOT NULL DEFAULT 0,
    fee_sats INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vault_txs_status ON vault_txs(status);
CREATE INDEX IF NOT EXISTS idx_vault_txs_txid ON vault_txs(txid);
CREATE TABLE IF NOT EXISTS peer_stations (
    station_url TEXT PRIMARY KEY,
    channel_pubkey_hex TEXT NOT NULL UNIQUE,
    channel_station_address TEXT NOT NULL,
    vault_address TEXT NOT NULL UNIQUE,
    send_fee_ppm INTEGER NOT NULL,
    dual_open_fee_sats INTEGER NOT NULL DEFAULT 330,
    l1_exit_fee_sats INTEGER NOT NULL,
    free_unallocated_nahs INTEGER NOT NULL DEFAULT 0,
    confirmed_bond_nahs INTEGER NOT NULL DEFAULT 0,
    confirmed_bond_sats INTEGER NOT NULL DEFAULT 0,
    por_solvent INTEGER NOT NULL DEFAULT 1,
    latency_ms REAL NOT NULL DEFAULT 50.0,
    is_sticky INTEGER NOT NULL DEFAULT 0,
    fail_count INTEGER NOT NULL DEFAULT 0,
    last_announce_ts INTEGER NOT NULL DEFAULT 0,
    verified_at INTEGER NOT NULL DEFAULT 0,
    last_seen_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_peers_seen ON peer_stations(last_seen_at ASC);
CREATE TABLE IF NOT EXISTS bridge_quotes (
    bridge_id TEXT PRIMARY KEY,
    bridge_address TEXT NOT NULL,
    bridge_pubkey_hex TEXT NOT NULL,
    source_station_url TEXT NOT NULL,
    dest_station_url TEXT NOT NULL,
    fee_ppm INTEGER NOT NULL,
    min_amount_nah INTEGER NOT NULL,
    max_amount_nah INTEGER NOT NULL,
    available_nah INTEGER NOT NULL,
    timestamp INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    schnorr_sig_hex TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bridges_dest ON bridge_quotes(dest_station_url, fee_ppm ASC);
CREATE INDEX IF NOT EXISTS idx_bridges_addr ON bridge_quotes(bridge_address);

CREATE TRIGGER IF NOT EXISTS trg_pockets_ai AFTER INSERT ON pockets BEGIN
    UPDATE station_metrics
    SET nonzero_pockets_count = nonzero_pockets_count + (CASE WHEN NEW.nah_balance > 0 THEN 1 ELSE 0 END)
    WHERE id = 1;
    INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT NEW.address WHERE NEW.nah_balance > 0;
END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_au AFTER UPDATE OF nah_balance ON pockets
WHEN OLD.nah_balance != NEW.nah_balance BEGIN
    UPDATE station_metrics
    SET nonzero_pockets_count = MAX(
        0,
        nonzero_pockets_count
        + (CASE WHEN NEW.nah_balance > 0 THEN 1 ELSE 0 END)
        - (CASE WHEN OLD.nah_balance > 0 THEN 1 ELSE 0 END)
    )
    WHERE id = 1;
    INSERT OR IGNORE INTO por_dirty_addrs (address) VALUES (NEW.address);
END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_ad AFTER DELETE ON pockets BEGIN
    UPDATE station_metrics
    SET nonzero_pockets_count = MAX(0, nonzero_pockets_count - (CASE WHEN OLD.nah_balance > 0 THEN 1 ELSE 0 END))
    WHERE id = 1;
    INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT OLD.address WHERE OLD.nah_balance > 0;
END;
CREATE TRIGGER IF NOT EXISTS trg_htlc_ai AFTER INSERT ON htlc_routes BEGIN
    INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT NEW.sender_address WHERE NEW.source_type = 'POCKET' AND NEW.sender_address != '';
    INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT NEW.recipient_address WHERE NEW.recipient_channel_id = '' AND NEW.recipient_address != '';
END;
CREATE TRIGGER IF NOT EXISTS trg_htlc_au AFTER UPDATE OF route_status, amount_nah, fee_nah, recipient_channel_id ON htlc_routes BEGIN
    INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT NEW.sender_address WHERE NEW.source_type = 'POCKET' AND NEW.sender_address != '';
    INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT OLD.sender_address WHERE OLD.source_type = 'POCKET' AND OLD.sender_address != '';
    INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT NEW.recipient_address WHERE NEW.recipient_address != '';
    INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT OLD.recipient_address WHERE OLD.recipient_address != '';
END;
CREATE TRIGGER IF NOT EXISTS trg_htlc_ad AFTER DELETE ON htlc_routes BEGIN
    INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT OLD.sender_address WHERE OLD.source_type = 'POCKET' AND OLD.sender_address != '';
    INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT OLD.recipient_address WHERE OLD.recipient_channel_id = '' AND OLD.recipient_address != '';
END;
"""


# === 1. CRASH-SAFE READ-ONLY SQLITE CONNECTION & CURSOR HELPERS ===
def _close_sqlite_quietly(conn):
    if conn is not None:
        try:
            conn.close()
        except sqlite3.Error:
            pass


def _exec_sql(conn, sql, params=()):
    """Executes a statement and deterministically closes the cursor (PyPy GC safe)."""
    with contextlib.closing(conn.cursor()) as cur:
        cur.execute(sql, params)


def _exec_pragmas(conn, *stmts):
    """Executes PRAGMA/probe statements, drains result rows, and closes the cursor."""
    with contextlib.closing(conn.cursor()) as cur:
        for sql in stmts:
            cur.execute(sql).fetchall()


def _open_sqlite_with_pragmas(target, timeout, *pragmas, uri=False, row_factory=True):
    eff_to = max(1.0, float(timeout))
    conn = sqlite3.connect(
        target, uri=uri, timeout=eff_to,
        isolation_level=None, check_same_thread=False,
    )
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
    """Wraps a connection cursor in an optional BEGIN DEFERRED / END read snapshot."""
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
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def _assert_db_files_not_symlink(db_path, include_lock=False):
    assert_not_symlink(db_path)
    sides = (db_path + "-wal", db_path + "-shm", db_path + ".lock") if include_lock else (db_path + "-wal", db_path + "-shm")
    for side in sides:
        if os.path.exists(side):
            assert_not_symlink(side)


def _peer_filter_params(cfg, now_ts):
    return (
        PEER_MAX_CONSEC_FAILS,
        cfg_val(cfg, "min_peer_bond_nahs", DEFAULT_MIN_PEER_BOND_NAHS),
        cfg_val(cfg, "min_peer_bond_sats", DEFAULT_MIN_PEER_BOND_SATS),
        int(now_ts) - PEER_STALE_MAX_AGE_SECONDS,
    )


def _trim_table_to_cap_db(
    cur, table, pk_col, cap, order_sql, *,
    count_where_sql="", delete_where_sql=None, args=(),
):
    cnt_w = f" {count_where_sql}" if count_where_sql else ""
    del_w_raw = count_where_sql if delete_where_sql is None else delete_where_sql
    del_w = f" {del_w_raw}" if del_w_raw else ""
    cnt = sql_int_ro(cur, f"SELECT COUNT(*) FROM {table}{cnt_w}", args)
    if cnt > int(cap):
        cur.execute(
            f"DELETE FROM {table} WHERE {pk_col} IN ("
            f"SELECT {pk_col} FROM {table}{del_w} "
            f"ORDER BY {order_sql} LIMIT ?)",
            (*args, cnt - int(cap)),
        )


def _resolve_connector_down_cltv(min_cltv, max_cltv, req_cltv):
    if min_cltv > max_cltv:
        raise ValueError(
            "Destination lock receipt timeout block does not leave enough safety margin before upstream timeout"
        )
    if req_cltv > 0:
        if not (min_cltv <= req_cltv <= max_cltv):
            raise ValueError(
                f"Connector timeout block ({req_cltv}) must be between block {min_cltv} and block {max_cltv}"
            )
        return req_cltv
    return max_cltv


def _try_passive_offline_wal_recovery(abs_db, timeout=5.0):
    """Passively recovers an unfinalized WAL file after an offline power outage."""
    wal_p = abs_db + "-wal"
    if not os.path.exists(wal_p):
        return False
    assert_not_symlink(wal_p)
    lk_p = abs_db + ".lock"
    lk_fd = None
    try:
        if fcntl is not None and os.path.exists(lk_p):
            lk_fd = _try_lock_db_fd(lk_p, create=False)
            if lk_fd is None:
                return False
        if not os.access(abs_db, os.W_OK):
            return False
        with contextlib.closing(_open_sqlite_with_pragmas(
            abs_db, timeout,
            "SELECT 1 FROM sqlite_master LIMIT 1",
            "PRAGMA wal_checkpoint(PASSIVE)",
            row_factory=False,
        )):
            pass
        return True
    except Exception:
        return False
    finally:
        _unlock_and_close_fd(lk_fd)


def open_readonly_sqlite_conn(db_path, timeout=5.0):
    """Opens a strict read-only SQLite connection, passively recovering offline WAL files first."""
    abs_p = os.path.abspath(os.path.expanduser(str(db_path or "").strip()))
    _assert_db_files_not_symlink(abs_p, include_lock=False)
    if not os.path.exists(abs_p):
        raise ValueError(f"Database file not found ({abs_p})")

    uri = f"file:{urllib.request.pathname2url(abs_p)}?mode=ro"
    eff_to = max(1.0, float(timeout))

    def _open_once():
        return _open_sqlite_with_pragmas(
            uri, eff_to,
            "PRAGMA query_only = ON",
            "PRAGMA temp_store = MEMORY",
            "SELECT 1 FROM sqlite_master LIMIT 1",
            uri=True,
        )

    try:
        return _open_once()
    except sqlite3.OperationalError:
        if _try_passive_offline_wal_recovery(abs_p, timeout=eff_to):
            return _open_once()
        raise


# === 2. STATIONDB ENGINE, CONNECTION POOL & MVCC MERKLE-SUM INTEGRATION ===
class StationDB(StationPocketsMixin):
    """Local SQLite database engine with trigger-driven MVCC 1-for-1 backing proofs."""

    def __init__(self, db_path, read_only=False, cfg=None):
        raw_p = str(db_path or ":memory:").strip()
        self.is_memory = (raw_p == ":memory:")
        self.read_only = bool(read_only and not self.is_memory)
        self.db_path = ":memory:" if self.is_memory else os.path.abspath(os.path.expanduser(raw_p))
        self.cfg = cfg

        self._write_lock = threading.RLock()
        self._tx_local = threading.local()
        self._ro_pool_lock = threading.Lock()
        self._ro_pool = []
        self._lock_fd = None
        self._por_tree = None
        self._closed = False

        if not self.is_memory:
            _assert_db_files_not_symlink(self.db_path, include_lock=True)

        if self.read_only:
            self._conn = open_readonly_sqlite_conn(self.db_path, timeout=8.0)
            try:
                _assert_schema_version(_read_user_version(self._conn))
            except BaseException:
                _close_sqlite_quietly(self._conn)
                raise
            return

        if not self.is_memory:
            os.makedirs(os.path.dirname(self.db_path) or ".", mode=0o700, exist_ok=True)
            self._acquire_exclusive_lock_file()

        try:
            wal_pragmas = ("PRAGMA journal_mode = WAL", "PRAGMA synchronous = FULL") if not self.is_memory else ()
            if not self.is_memory and os.path.exists(self.db_path):
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass
            self._conn = _open_sqlite_with_pragmas(
                self.db_path, 15.0,
                *wal_pragmas,
                "PRAGMA foreign_keys = ON",
                "PRAGMA temp_store = MEMORY",
            )
            if not self.is_memory:
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass
            self._init_or_verify_schema()
        except BaseException:
            _close_sqlite_quietly(getattr(self, "_conn", None))
            self._release_exclusive_lock_file()
            raise

    def _acquire_exclusive_lock_file(self):
        if fcntl is None or self.is_memory:
            return
        fd = _try_lock_db_fd(self.db_path + ".lock", create=True)
        if fd is None:
            raise ValueError(
                f"Another Station server process is already using {self.db_path}"
            )
        self._lock_fd = fd

    def _release_exclusive_lock_file(self):
        fd, self._lock_fd = self._lock_fd, None
        _unlock_and_close_fd(fd)

    def _init_or_verify_schema(self):
        uv = _read_user_version(self._conn)
        with contextlib.closing(self._conn.cursor()) as cur:
            if cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'station_metrics'"
            ).fetchone():
                _assert_schema_version(uv)
            cur.executescript(_SCHEMA_SQL)
            cur.execute(f"PRAGMA user_version = {SQLITE_SCHEMA_VERSION}").fetchall()

        with self.write_tx() as cur:
            cur.execute("INSERT OR IGNORE INTO station_metrics (id) VALUES (1)")
            cur.execute(
                "UPDATE station_metrics SET nonzero_pockets_count = ? WHERE id = 1",
                (sql_int_ro(cur, "SELECT COUNT(*) FROM pockets WHERE nah_balance > 0"),),
            )
            cur.execute("DELETE FROM por_dirty_addrs")

    def update_config(self, new_cfg):
        """Hot-reloads configuration and refreshes PoR Vault-bind URL metadata."""
        self.cfg = new_cfg
        tree = self._por_tree
        if tree is not None and new_cfg is not None:
            tree.set_public_url(
                cfg_val(new_cfg, "public_url", ""),
                allow_loopback_http=cfg_val(new_cfg, "allow_loopback_peers", False),
            )

    def close(self):
        with self._write_lock:
            if self._closed:
                return
            self._closed = True

            if self._por_tree is not None:
                try:
                    self._por_tree.close()
                finally:
                    self._por_tree = None

            with self._ro_pool_lock:
                pooled = list(self._ro_pool)
                self._ro_pool.clear()
            for rc in pooled:
                _close_sqlite_quietly(rc)

            if getattr(self, "_conn", None) is not None:
                try:
                    if not self.read_only and not self.is_memory:
                        _exec_pragmas(self._conn, "PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.Error:
                    pass
                _close_sqlite_quietly(self._conn)
                self._conn = None

            self._release_exclusive_lock_file()

    def run_hourly_maintenance(self):
        if self.read_only or self.is_memory:
            return
        with self._write_lock:
            if not self._closed and self._conn is not None:
                try:
                    _exec_pragmas(self._conn, "PRAGMA optimize", "PRAGMA wal_checkpoint(PASSIVE)")
                except sqlite3.Error:
                    pass

    @contextlib.contextmanager
    def read_cursor(self):
        """Yields a concurrent read-only snapshot cursor (using pooled readers for disk DBs)."""
        if self.is_memory or self.read_only:
            with self._write_lock:
                if self._closed or self._conn is None:
                    raise ValueError("Station database is closed")
                use_snap = (not self.is_memory and not getattr(self._tx_local, "in_write_tx", False))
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
                _close_sqlite_quietly(rconn)
            else:
                with self._ro_pool_lock:
                    if len(self._ro_pool) < READONLY_POOL_MAX and not self._closed:
                        self._ro_pool.append(rconn)
                    else:
                        _close_sqlite_quietly(rconn)

    @staticmethod
    def _por_seq_ro(cur):
        return sql_int_ro(cur, "SELECT por_seq FROM station_metrics WHERE id = 1") or 1

    @contextlib.contextmanager
    def write_tx(self):
        """Executes an atomic immediate write transaction & syncs MVCC 1-for-1 backing proofs."""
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
                dirty_rows = cur.execute("SELECT address FROM por_dirty_addrs").fetchall()
                if dirty_rows:
                    dirty_addrs = [r[0] for r in dirty_rows if r[0]]
                    cur.execute("DELETE FROM por_dirty_addrs")
                    next_seq = self._por_seq_ro(cur) + 1
                    cur.execute("UPDATE station_metrics SET por_seq = ? WHERE id = 1", (next_seq,))
                    if self._por_tree is not None and dirty_addrs:
                        updates = {
                            addr: self.query_por_account_breakdown(cur, addr)["por_account_liability_nah"]
                            for addr in dirty_addrs
                        }
                        staged = self._por_tree.stage_updates(updates, next_seq=next_seq)
                        if staged is not None:
                            staged_seq = int(staged["seq"])
                cur.close()
                cur_closed = True
                _exec_sql(self._conn, "COMMIT")
                if staged_seq is not None and self._por_tree is not None:
                    self._por_tree.commit_staged(staged_seq)
            except BaseException:
                if not cur_closed:
                    _close_sqlite_quietly(cur)
                    cur_closed = True
                try:
                    _exec_sql(self._conn, "ROLLBACK")
                except sqlite3.Error:
                    pass
                if self._por_tree is not None:
                    self._por_tree.abort_staged(staged_seq)
                raise
            finally:
                self._tx_local.in_write_tx = False
                if not cur_closed:
                    _close_sqlite_quietly(cur)

    # === 3. 1-FOR-1 VAULT BACKING TREE & L1 RECONCILIATION / 30-DAY PRUNING ===
    def _new_por_tree(
        self, rcur, seq, rev_seed32, station_priv32, vault_address,
        vault_priv32=None, root_ts=None,
    ):
        return IncrementalPorMerkleTree(
            rev_seed32, station_priv32, vault_address=vault_address,
            initial_map=self.build_full_por_liability_map_ro(rcur),
            root_ts=root_ts, initial_seq=seq, vault_priv32=vault_priv32,
            public_url=cfg_val(self.cfg, "public_url", ""),
            allow_loopback_http=cfg_val(self.cfg, "allow_loopback_peers", False),
        )

    def _resolve_por_view(
        self, rcur, rev_seed32, station_priv32, vault_address,
        now_ts, vault_priv32, *, fetch_seq_fn, expected_nah, val_key,
        find_seq_fn, eph_fn,
    ):
        seq = self._por_seq_ro(rcur)
        tree = self._por_tree
        if tree is not None:
            res = fetch_seq_fn(tree, seq)
            if res is not None and (
                expected_nah is None or int(res[val_key]) == int(expected_nah)
            ):
                return res
            if expected_nah is not None:
                hit_seq = find_seq_fn(tree, expected_nah)
                if hit_seq is not None:
                    hit_res = fetch_seq_fn(tree, hit_seq)
                    if hit_res is not None:
                        return hit_res

        eph_tree = self._new_por_tree(
            rcur, seq, rev_seed32, station_priv32, vault_address,
            vault_priv32=vault_priv32, root_ts=now_ts,
        )
        try:
            return eph_fn(eph_tree)
        finally:
            eph_tree.close()

    def init_por_tree(self, rev_seed32, station_priv32, vault_address, vault_priv32=None):
        with self.read_cursor() as rcur:
            new_tree = self._new_por_tree(
                rcur, self._por_seq_ro(rcur), rev_seed32, station_priv32,
                vault_address, vault_priv32=vault_priv32,
            )
        with self._write_lock:
            old_tree, self._por_tree = self._por_tree, new_tree
        if old_tree is not None:
            old_tree.close()

    def get_por_snapshot_for_cursor(
        self, rcur, rev_seed32, station_priv32, vault_address,
        expected_total_nah=None, now_ts=None, vault_priv32=None,
    ):
        return self._resolve_por_view(
            rcur, rev_seed32, station_priv32, vault_address, now_ts, vault_priv32,
            fetch_seq_fn=lambda t, s: t.get_root_for_seq(s, root_ts=now_ts),
            expected_nah=expected_total_nah,
            val_key="por_total_liabilities_nah",
            find_seq_fn=lambda t, exp: t.find_seq_matching_total(exp),
            eph_fn=lambda t: t.root_metadata(root_ts=now_ts),
        )

    def get_por_account_proof(
        self, rcur, addr, rev_seed32, station_priv32, vault_address,
        now_ts=None, expected_account_nah=None, vault_priv32=None,
    ):
        clean_a = normalize_p2tr_address(addr, "Wallet address")
        return self._resolve_por_view(
            rcur, rev_seed32, station_priv32, vault_address, now_ts, vault_priv32,
            fetch_seq_fn=lambda t, s: t.extract_proof_for_seq(s, clean_a, root_ts=now_ts),
            expected_nah=expected_account_nah,
            val_key="liability_nah",
            find_seq_fn=lambda t, exp: t.find_seq_matching_account(clean_a, exp),
            eph_fn=lambda t: t.extract_proof(clean_a, root_ts=now_ts),
        )

    def prune_and_reconcile_l1(
        self, now_ts, confirmed_nah, confirmed_sats,
        spent_nah_ops=(), spent_sat_ops=(), revived_vault_ops=(),
        confirmed_spent_blacklists=(), checked_unspent_blacklists=(),
        missing_abandoned_blacklists=(),
        transfers_ring_limit=100_000, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS,
        micro_tx_threshold_nah=10_000, cfg=None,
    ):
        """Reconciles 3-conf Vault nah & BTC coins on L1, strips 2h-closed hex & prunes 30-day rows."""
        with self.write_tx() as cur:
            ts = int(now_ts)
            self.sweep_expired_locks(cur, ts, dual_lock_sec=dual_lock_sec, cfg=cfg)

            for rop in (revived_vault_ops or ()):
                cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (str(rop).lower(),))

            self.tombstone_outpoints_db(
                cur, ts, both_vault_ops=(*spent_nah_ops, *spent_sat_ops)
            )

            for _, tx_low, vo_i, n_amt, s_val in (confirmed_nah or ()):
                self.upsert_vault_nah_utxo_db(
                    cur, tx_low, vo_i, n_amt, s_val,
                    confirmed_l1=1, now_ts=ts, skip_if_spent=True,
                )

            for _, tx_low, vo_i, s_val in (confirmed_sats or ()):
                self.upsert_vault_sat_utxo_db(
                    cur, tx_low, vo_i, s_val,
                    confirmed_l1=1, now_ts=ts, skip_if_spent=True,
                )

            for bop in (*confirmed_spent_blacklists, *missing_abandoned_blacklists):
                cur.execute("DELETE FROM blacklisted_outpoints WHERE outpoint = ?", (str(bop).lower(),))
            for uop in (checked_unspent_blacklists or ()):
                cur.execute(
                    "UPDATE blacklisted_outpoints SET last_checked_at = ? WHERE outpoint = ?",
                    (ts, str(uop).lower()),
                )

            cutoff_reorg = ts - REORG_WATCH_WINDOW_SECONDS
            cur.execute(
                f"UPDATE channels SET latest_user_tx_hex = '', latest_station_tx_hex = '', "
                f"closing_tx_hex = '', closing_child_hex = '', open_draft_json = '', "
                f"pending_funding_hex = '' "
                f"WHERE status IN {TERMINAL_CHANNEL_STATUSES_SQL} "
                f"AND closed_at > 0 AND closed_at < ? "
                f"AND (latest_user_tx_hex != '' OR latest_station_tx_hex != '' "
                f"OR closing_tx_hex != '' OR closing_child_hex != '')",
                (cutoff_reorg,),
            )

            cutoff_30d = ts - TERMINAL_RETENTION_SECONDS
            cur.execute("DELETE FROM bridge_quotes WHERE expires_at <= ?", (ts,))
            cur.execute(
                f"UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
                f"WHERE source_type = 'CHANNEL' AND preimage_hex = '' "
                f"AND route_status = 'DOWNSTREAM_TIMED_OUT' "
                f"AND NOT EXISTS (SELECT 1 FROM channels c WHERE c.channel_id = htlc_routes.upstream_channel_id "
                f"AND c.status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL})",
                (ts,),
            )
            for prune_sql in (
                "DELETE FROM spent_outpoints WHERE spent_at < ?",
                "DELETE FROM l1_deposits WHERE status = 'FAILED' AND updated_at < ?",
                "DELETE FROM pending_withdrawals WHERE status IN ('CONFIRMED_L1', 'EVICTED_REVERTED', 'FAILED') AND created_at < ?",
                "DELETE FROM vault_txs WHERE status IN ('CONFIRMED_L1', 'REVERTED') AND updated_at < ?",
                "DELETE FROM htlc_routes WHERE route_status IN ('SETTLED', 'CANCELLED') AND updated_at < ?",
            ):
                cur.execute(prune_sql, (cutoff_30d,))
            cur.execute(
                "DELETE FROM peer_stations WHERE is_sticky = 0 AND last_seen_at < ? AND verified_at < ?",
                (cutoff_30d, cutoff_30d),
            )

            for (ocid,) in cur.execute(
                f"SELECT channel_id FROM channels WHERE status IN {TERMINAL_CHANNEL_STATUSES_SQL} "
                f"AND closed_at > 0 AND closed_at < ?",
                (cutoff_30d,),
            ).fetchall():
                for tbl in ("revocations", "user_outpoint_locks", "channels"):
                    cur.execute(f"DELETE FROM {tbl} WHERE channel_id = ?", (ocid,))

            cur.execute(
                "DELETE FROM transfers WHERE amount_nah < ? AND station_fee_sats = 0 AND created_at < ?",
                (max(1, int(micro_tx_threshold_nah)), ts - MICRO_RECEIPT_RETENTION_SECONDS),
            )
            min_keep_seq = (
                sql_int_ro(cur, "SELECT COALESCE(MAX(seq), 0) FROM transfers")
                - max(1_000, int(transfers_ring_limit))
            )
            if min_keep_seq > 0:
                cur.execute("DELETE FROM transfers WHERE seq <= ?", (min_keep_seq,))

            cur.execute(
                "DELETE FROM pockets WHERE nah_balance = 0 AND next_nonce <= 1 AND updated_at < ? "
                "AND cooldown_until <= ? AND withdraw_cooldown_until <= ? "
                "AND NOT EXISTS (SELECT 1 FROM channels c WHERE c.user_address = pockets.address) "
                "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.depositor_address = pockets.address AND d.status = 'CONFIRMING_L1') "
                "AND NOT EXISTS (SELECT 1 FROM pending_withdrawals w WHERE w.user_address = pockets.address AND w.status IN ('PREPARED', 'BROADCASTING', 'COMPLETED')) "
                "AND NOT EXISTS (SELECT 1 FROM htlc_routes h WHERE (h.sender_address = pockets.address OR h.recipient_address = pockets.address) AND h.route_status NOT IN ('SETTLED', 'CANCELLED'))",
                (cutoff_30d, ts, ts),
            )

    # === 4. PEER DIRECTORY (1-BOND ANTI-SYBIL) & CROSS-STATION CONNECTORS ===
    @staticmethod
    def can_accept_peer_announce_ro(cur, ann, now_ts):
        ts, ann_ts = int(now_ts), int(ann["timestamp"])
        rows = cur.execute(
            "SELECT last_announce_ts, fail_count FROM peer_stations "
            "WHERE station_url = ? OR vault_address = ? OR channel_pubkey_hex = ?",
            (ann["station_url"], ann["vault_address"], ann["channel_pubkey_hex"]),
        ).fetchall()
        for r in rows:
            last_ann = int(r["last_announce_ts"])
            if last_ann > 0 and (ts - last_ann) < PEER_MIN_REANNOUNCE_SECONDS and int(r["fail_count"]) == 0:
                raise ValueError("Peer Station announcement rate limit active — wait 60 seconds before re-announcing")
            if ann_ts <= last_ann:
                raise ValueError("A newer announcement is already recorded for this peer Station")
        return True

    @staticmethod
    def upsert_verified_peer_db(
        cur, peer_record, confirmed_bond_nahs, por_solvent, latency_ms, now_ts,
        confirmed_bond_sats=0, is_signed_announce=False, cfg=None,
    ):
        ts = int(now_ts)
        url = peer_record["station_url"]
        ch_pk = peer_record["channel_pubkey_hex"]
        ch_addr = peer_record["channel_station_address"]
        v_addr = peer_record["vault_address"]
        ann_ts = int(peer_record.get("timestamp", ts)) if is_signed_announce else 0

        seed_set = set(cfg_val(cfg, "seed_peers", ()) or ())
        max_sticky = cfg_val(cfg, "max_sticky_peers", DEFAULT_MAX_STICKY_PEERS)
        max_tracked = cfg_val(cfg, "max_tracked_peers", DEFAULT_MAX_TRACKED_PEERS)

        conflicts = cur.execute(
            "SELECT station_url, fail_count, last_announce_ts, verified_at, is_sticky "
            "FROM peer_stations WHERE (vault_address = ? OR channel_pubkey_hex = ?) AND station_url != ?",
            (v_addr, ch_pk, url),
        ).fetchall()
        inherited_sticky = 0
        if conflicts:
            if is_signed_announce:
                if ann_ts <= max(int(r["last_announce_ts"]) for r in conflicts):
                    raise ValueError("A newer announcement is already active for this Station Vault or account key")
            else:
                stale_cut = ts - PEER_STALE_MAX_AGE_SECONDS
                if not all(
                    int(r["fail_count"]) >= PEER_MAX_CONSEC_FAILS or int(r["verified_at"]) < stale_cut
                    for r in conflicts
                ):
                    return False
            for r in conflicts:
                inherited_sticky = max(inherited_sticky, int(r["is_sticky"]))
                cur.execute("DELETE FROM peer_stations WHERE station_url = ?", (r["station_url"],))

        ex = cur.execute("SELECT is_sticky, last_announce_ts FROM peer_stations WHERE station_url = ?", (url,)).fetchone()
        if ex is not None:
            sticky = 1 if (int(ex["is_sticky"]) or url in seed_set or inherited_sticky) else 0
            eff_ann_ts = max(int(ex["last_announce_ts"]), ann_ts)
        else:
            sticky_cnt = sql_int_ro(cur, "SELECT COUNT(*) FROM peer_stations WHERE is_sticky = 1")
            sticky = 1 if (url in seed_set or inherited_sticky or sticky_cnt < min(4, max_sticky)) else 0
            eff_ann_ts = ann_ts

        cur.execute(
            "INSERT OR REPLACE INTO peer_stations (station_url, channel_pubkey_hex, "
            "channel_station_address, vault_address, send_fee_ppm, dual_open_fee_sats, "
            "l1_exit_fee_sats, free_unallocated_nahs, confirmed_bond_nahs, confirmed_bond_sats, "
            "por_solvent, latency_ms, is_sticky, fail_count, last_announce_ts, verified_at, last_seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
            (
                url, ch_pk, ch_addr, v_addr,
                int(peer_record["send_fee_ppm"]),
                int(peer_record.get("dual_open_fee_sats", 330)),
                int(peer_record["l1_exit_fee_sats"]),
                int(peer_record["free_unallocated_nahs"]),
                int(confirmed_bond_nahs), int(confirmed_bond_sats),
                (1 if por_solvent else 0), round(float(latency_ms), 2),
                sticky, eff_ann_ts, ts, ts,
            ),
        )
        _trim_table_to_cap_db(
            cur, "peer_stations", "station_url", max_tracked,
            "fail_count DESC, confirmed_bond_nahs ASC, verified_at ASC",
            delete_where_sql="WHERE is_sticky = 0",
        )
        return True

    @staticmethod
    def record_peer_probe_failure_db(
        cur, peer_url, now_ts, mark_insolvent=False,
        confirmed_bond_nahs=None, confirmed_bond_sats=None,
    ):
        """Increments fail_count on transient timeouts, or delists in 1 pass when insolvency or bond drain is observed."""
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

    @staticmethod
    def get_verified_peer_ro(cur, station_url, cfg, now_ts, *, allow_solvent_fallback=False):
        try:
            norm_u = normalize_peer_station_url(
                station_url, allow_loopback_http=cfg_val(cfg, "allow_loopback_peers", False)
            )
        except ValueError:
            return None
        row = cur.execute(
            f"SELECT * FROM peer_stations WHERE station_url = ? AND {_VERIFIED_PEER_SQL.format(p='')}",
            (norm_u, *_peer_filter_params(cfg, now_ts)),
        ).fetchone()
        if row is None and allow_solvent_fallback:
            row = cur.execute(
                "SELECT * FROM peer_stations WHERE station_url = ? AND por_solvent = 1 AND verified_at > 0",
                (norm_u,),
            ).fetchone()
        return dict(row) if row is not None else None

    @staticmethod
    def count_verified_peers_ro(cur, cfg, now_ts):
        return sql_int_ro(
            cur,
            f"SELECT COUNT(*) FROM peer_stations WHERE {_VERIFIED_PEER_SQL.format(p='')}",
            _peer_filter_params(cfg, now_ts),
        )

    @staticmethod
    def query_peers_page_ro(
        cur, cfg, now_ts, self_candidate=None,
        limit=DEFAULT_PEERS_PAGE_LIMIT, offset=0, required_amount_nah=0,
    ):
        params = _peer_filter_params(cfg, now_ts)
        _, min_bn, min_bs, _ = params
        req_amt = max(0, int(required_amount_nah))

        rows = cur.execute(
            f"SELECT * FROM peer_stations WHERE {_VERIFIED_PEER_SQL.format(p='')}",
            params,
        ).fetchall()

        ranked, seen_urls = [], set()

        def _try_rank(cand, is_self):
            sc = score_station_candidate(cand, min_bn, min_bs, req_amt)
            if sc["eligible"]:
                seen_urls.add(cand["station_url"])
                item = {**cand, "is_self": is_self, "score": sc["score"]}
                if not is_self:
                    item.pop("fail_count", None)
                ranked.append(item)

        if isinstance(self_candidate, dict) and self_candidate.get("station_url"):
            _try_rank(self_candidate, True)

        for r in rows:
            if r["station_url"] in seen_urls:
                continue
            _try_rank(
                {
                    **{k: r[k] for k in _PEER_ROW_STR_KEYS},
                    **{k: int(r[k]) for k in _PEER_ROW_INT_KEYS},
                    "proof_of_reserves_solvent": bool(int(r["por_solvent"])),
                    "latency_ms": float(r["latency_ms"]),
                },
                False,
            )

        ranked.sort(key=lambda x: (-float(x["score"]), -int(x["confirmed_bond_nahs"]), x["station_url"]))
        off, lim = max(0, int(offset)), max(1, int(limit))
        return ranked[off : off + lim], len(ranked)

    @staticmethod
    def list_seed_and_sticky_peer_urls_ro(cur, cfg):
        pub_u = cfg_val(cfg, "public_url", "")
        out = [u for u in (cfg_val(cfg, "seed_peers", ()) or ()) if u and u != pub_u]
        for (u,) in cur.execute(
            "SELECT station_url FROM peer_stations WHERE is_sticky = 1 AND fail_count < ? ORDER BY verified_at DESC LIMIT 16",
            (PEER_MAX_CONSEC_FAILS,),
        ).fetchall():
            if u != pub_u and u not in out:
                out.append(u)
        return out

    def compute_bridge_account_room_ro(
        self, cur, bridge_addr, cfg, now_ts, exclude_cid="", require_free_vault=False
    ):
        """Computes connector 2-of-2 & Pocket room, capping Pocket room by free_vault only when require_free_vault=True."""
        clean_b = normalize_p2tr_address(bridge_addr, "Connector address")
        p_bal = self.pocket_balance_ro(cur, clean_b)

        ch_rows = cur.execute(
            "SELECT channel_id, station_nah, total_nah FROM channels "
            "WHERE user_address = ? AND channel_id != ? AND status = 'ACTIVE'",
            (clean_b, str(exclude_cid or "")),
        ).fetchall()
        has_any_ch = bool(
            ch_rows or (
                exclude_cid and cur.execute(
                    "SELECT 1 FROM channels WHERE user_address = ? AND status = 'ACTIVE' LIMIT 1",
                    (clean_b,),
                ).fetchone()
            )
        )
        best_cid, best_ch_room = "", 0
        for ch in ch_rows:
            rm = self.available_channel_inbound_nah_ro(cur, ch)
            if rm > best_ch_room:
                best_ch_room, best_cid = rm, ch["channel_id"]

        max_cap = cfg_val(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS)
        rem_cap = max(0, max_cap - self.pocket_total_held_nah(cur, clean_b))
        if p_bal == 0:
            dyn_fl = self.effective_new_pocket_floor_nah(cur, cfg)
            if dyn_fl is None:
                rem_cap, pk_min = 0, max_cap + 1
            else:
                pk_min = max(1, int(dyn_fl))
        else:
            pk_min = 1

        if require_free_vault:
            rem_cap = min(rem_cap, self.free_vault_nah_ro(cur, now_ts, cfg))
        if rem_cap < pk_min:
            rem_cap = 0

        return {
            "has_skin_in_game": bool(p_bal > 0 or has_any_ch),
            "best_bridge_channel_id": best_cid,
            "channel_room_nah": best_ch_room,
            "pocket_room_nah": rem_cap,
            "pocket_min_credit_nah": pk_min,
        }

    @staticmethod
    def upsert_bridge_quote_db(
        cur, q_info, available_nah, now_ts,
        max_per_address=DEFAULT_MAX_BRIDGES_PER_ADDRESS,
        max_per_dest=DEFAULT_MAX_BRIDGES_PER_DEST,
        max_tracked=DEFAULT_MAX_TRACKED_BRIDGES,
    ):
        ts = int(now_ts)
        b_addr, src_u, dst_u = q_info["bridge_address"], q_info["source_station_url"], q_info["dest_station_url"]
        bid = sha256(f"bridge|{b_addr}|{src_u}|{dst_u}".encode("ascii")).hex()[:32]

        cur.execute("DELETE FROM bridge_quotes WHERE expires_at <= ?", (ts,))
        ex = cur.execute("SELECT timestamp FROM bridge_quotes WHERE bridge_id = ?", (bid,)).fetchone()
        if ex is not None and int(q_info["timestamp"]) < int(ex[0]):
            raise ValueError("A newer connector quote is already active for this destination Station")

        cur.execute(
            "INSERT OR REPLACE INTO bridge_quotes (bridge_id, bridge_address, bridge_pubkey_hex, "
            "source_station_url, dest_station_url, fee_ppm, min_amount_nah, max_amount_nah, "
            "available_nah, timestamp, expires_at, schnorr_sig_hex, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                bid, b_addr, q_info["bridge_pubkey_hex"], src_u, dst_u,
                int(q_info["fee_ppm"]), int(q_info["min_amount_nah"]),
                int(q_info["max_amount_nah"]), int(available_nah),
                int(q_info["timestamp"]), int(q_info["expires_at"]),
                q_info["schnorr_sig_hex"], ts,
            ),
        )

        for where_sql, args, cap_v, order_sql in (
            ("WHERE bridge_address = ?", (b_addr,), max_per_address, "updated_at ASC"),
            ("WHERE dest_station_url = ?", (dst_u,), max_per_dest, "fee_ppm DESC, available_nah ASC, updated_at ASC"),
            ("", (), max_tracked, "expires_at ASC"),
        ):
            _trim_table_to_cap_db(
                cur, "bridge_quotes", "bridge_id", cap_v, order_sql,
                count_where_sql=where_sql, args=args,
            )
        return bid

    def list_active_bridges_ro(
        self, cur, now_ts, source_url="", dest_url="", amount_nah=0,
        cfg=None, bridge_address="", limit=DEFAULT_PEERS_PAGE_LIMIT,
        exclude_cid="", require_free_vault=False,
    ):
        ts = int(now_ts)
        clauses, params = ["expires_at > ?"], [ts]
        for col, val in (
            ("source_station_url", source_url),
            ("dest_station_url", dest_url),
            ("bridge_address", bridge_address),
        ):
            if val:
                clauses.append(f"{col} = ?")
                params.append(val)

        rows = cur.execute(
            f"SELECT * FROM bridge_quotes WHERE {' AND '.join(clauses)} "
            f"ORDER BY fee_ppm ASC, available_nah DESC, updated_at DESC",
            tuple(params),
        ).fetchall()

        min_ch_fl = effective_min_channel_htlc_nah(cfg)
        req_amt, cap = max(0, int(amount_nah)), max(1, int(limit))
        verified_dests, room_by_addr, out = {}, {}, []

        for r in rows:
            d_url = r["dest_station_url"]
            if d_url not in verified_dests:
                verified_dests[d_url] = self.get_verified_peer_ro(cur, d_url, cfg, ts) is not None
            if not verified_dests[d_url]:
                continue

            b_addr = r["bridge_address"]
            rm = room_by_addr.get(b_addr)
            if rm is None:
                rm = self.compute_bridge_account_room_ro(
                    cur, b_addr, cfg, ts,
                    exclude_cid=exclude_cid, require_free_vault=require_free_vault,
                )
                room_by_addr[b_addr] = rm

            win = evaluate_bridge_quote_window(
                r["min_amount_nah"], r["max_amount_nah"], r["max_amount_nah"],
                r["fee_ppm"], rm, min_channel_htlc_nah=min_ch_fl,
                requested_deliver_nah=req_amt,
            )
            if not win["eligible"]:
                continue

            out.append({
                **{k: r[k] for k in _BRIDGE_QUOTE_STR_KEYS},
                **{k: int(r[k]) for k in _BRIDGE_QUOTE_INT_KEYS},
                "available_nah": int(win["max_deliver_nah"]),
                "best_bridge_channel_id": rm["best_bridge_channel_id"] if win["channel_ok"] else "",
            })
            if len(out) >= cap:
                break

        out.sort(key=lambda x: (int(x["fee_ppm"]), -int(x["available_nah"]), x["bridge_id"]))
        return out

    @staticmethod
    def accept_bridge_htlc_db(cur, ph_hex, bridge_addr, ack_info, down_req, now_ts):
        """Records a destination lock receipt funded by the assigned connector, arming lock_ack_issued=1."""
        ph = parse_strict_hex(ph_hex, 32, "Payment lock ID").hex()
        clean_b = normalize_p2tr_address(bridge_addr, "Connector address")
        rt = StationPocketsMixin.get_htlc_route_ro(cur, ph)
        if rt is None or not rt["dest_station_url"]:
            raise ValueError("No matching cross-Station locked payment found for this payment lock ID")
        if rt["recipient_address"] != clean_b:
            raise ValueError("Cross-Station locked payment is assigned to a different connector address")
        if rt["preimage_hex"] != "" or rt["route_status"] == "SETTLED":
            raise ValueError("Cross-Station locked payment was already claimed")
        if rt["route_status"] in ("CANCELLED", "DOWNSTREAM_TIMED_OUT"):
            raise ValueError("Cross-Station locked payment already expired and can no longer accept a lock receipt")
        if ack_info["payment_hash_hex"] != ph:
            raise ValueError("Payment lock receipt lock ID does not match this cross-Station payment")
        if ack_info["station_url"] != rt["dest_station_url"]:
            raise ValueError("Payment lock receipt Station URL does not match destination Station")
        if ack_info["sender_address"] != clean_b:
            raise ValueError(
                "Payment lock receipt must be funded on the destination Station by the assigned connector address"
            )
        if not rt["forward_envelope_json"]:
            raise ValueError("Cross-Station forwarding details are missing on this route")

        env = json.loads(rt["forward_envelope_json"])
        if env.get("final_recipient_address") and ack_info["recipient_address"] != env["final_recipient_address"]:
            raise ValueError("Payment lock receipt recipient address does not match final recipient")
        if int(env.get("final_deliver_nah", 0)) > 0 and int(ack_info["deliver_nah"]) != int(env["final_deliver_nah"]):
            raise ValueError("Payment lock receipt amount does not match final payment amount")
        max_env_cltv = int(env.get("max_downstream_cltv", 0))
        if max_env_cltv > 0 and int(ack_info["cltv_expiry"]) > max_env_cltv:
            raise ValueError("Destination lock receipt timeout block exceeds maximum safe timeout window")

        if rt["lock_ack_json"]:
            prev_ack = json.loads(rt["lock_ack_json"])
            if prev_ack.get("lock_ack_sig_hex") == ack_info["lock_ack_sig_hex"]:
                return dict(rt), True
            raise ValueError("A payment lock receipt was already recorded for this cross-Station payment")

        min_down = int(ack_info["cltv_expiry"]) + BRIDGE_MIN_CLTV_GAP
        up_cltv, req_down = int(rt["upstream_cltv"]), int(down_req or 0)

        if rt["recipient_channel_id"]:
            max_pull = up_cltv - route_upstream_cltv_gap(rt["source_type"])
            if int(rt["downstream_cltv"]) > 0:
                max_pull = min(max_pull, int(rt["downstream_cltv"]))
            if rt["route_status"] == "DOWNSTREAM_LOCKED":
                _resolve_connector_down_cltv(min_down, max_pull, 0)
                if int(rt["downstream_cltv"]) < min_down:
                    raise ValueError("2-of-2 account timeout block is too close to destination lock receipt timeout block")
                eff_down, next_st = int(rt["downstream_cltv"]), "DOWNSTREAM_LOCKED"
            else:
                eff_down = _resolve_connector_down_cltv(min_down, max_pull, req_down)
                next_st = "UPSTREAM_LOCKED"
        else:
            eff_gap = (
                HTLC_CHANNEL_MIN_CLTV_GAP
                if rt["source_type"] == "CHANNEL"
                else BRIDGE_POCKET_ACK_SAFETY_BLOCKS
            )
            base_down = int(rt["downstream_cltv"]) if int(rt["downstream_cltv"]) > 0 else (up_cltv - eff_gap)
            eff_down = _resolve_connector_down_cltv(min_down, base_down, req_down)
            next_st = "DOWNSTREAM_LOCKED"

        ack_json = json.dumps(ack_info, separators=(",", ":"))
        cur.execute(
            "UPDATE htlc_routes SET lock_ack_json = ?, lock_ack_issued = 1, "
            "downstream_cltv = ?, route_status = ?, updated_at = ? "
            "WHERE payment_hash_hex = ? AND preimage_hex = '' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')",
            (ack_json, eff_down, next_st, int(now_ts), ph),
        )
        if cur.rowcount != 1:
            raise ValueError("Cross-Station locked payment state changed at the same time — refresh and retry")
        return dict(StationPocketsMixin.get_htlc_route_ro(cur, ph)), False

    # === 5. VAULT HEALTH, BOND HINTS & UNIFIED HARVEST OVERVIEW QUERIES ===
    def usable_vault_sats(self, cur, now_ts):
        return sum(
            int(s["sats_value"])
            for s in self.query_unlocked_confirmed_sats_ro(cur, now_ts, exclude_nonterminal_channels=True)
        )

    @staticmethod
    def count_confirmed_sat_utxos_ro(cur):
        return sql_int_ro(
            cur,
            "SELECT COUNT(*) FROM sat_utxos WHERE confirmed_l1 = 1 AND origin_id NOT LIKE 'reorg_%'",
        )

    @staticmethod
    def open_channels_summary_ro(cur):
        """Returns (open_channels_count, total_station_nah_in_channels) across non-terminal, non-draft accounts."""
        row = cur.execute(
            f"SELECT COUNT(*), COALESCE(SUM(station_nah), 0) FROM channels WHERE {_OPEN_CHANNELS_WHERE_SQL}"
        ).fetchone()
        return int(row[0]), int(row[1])

    def query_unlocked_vault_nah_ro(
        self, cur, now_ts, *, confirmed_only=False,
        order_sql="v.nah_amount DESC", busy=None,
    ):
        """Returns unlocked, non-busy Vault nah packets (3-conf only or <=4-hop trusted effective packets)."""
        eff_busy = (
            self.collect_busy_vault_outpoints(cur, include_channel_boosts=True)
            if busy is None else busy
        )
        cond_sql = CONFIRMED_VAULT_V_SQL if confirmed_only else EFFECTIVE_VAULT_V_SQL
        rows = cur.execute(
            f"SELECT v.* FROM vault_utxos v WHERE v.locked_until <= ? AND {cond_sql} ORDER BY {order_sql}",
            (int(now_ts),),
        ).fetchall()
        return [dict(r) for r in rows if r["outpoint"] not in eff_busy]

    def query_unlocked_trusted_mempool_sats_ro(self, cur, now_ts, exclude_nonterminal_channels=True):
        """Returns unlocked trusted internal plain-BTC change outputs (e.g. 1-to-2-conf 1P1C/upkeep change) for urgent sweeps."""
        return self._query_unlocked_sats_ro(
            cur, now_ts,
            cond_sql=f"s.confirmed_l1 = 0 AND {_TRUSTED_MEMPOOL_SAT_SQL}",
            exclude_nonterminal_channels=exclude_nonterminal_channels,
        )

    @staticmethod
    def trusted_mempool_vault_sats_ro(cur):
        """Returns unconfirmed plain-BTC Vault change from maintenance, zero-BTC exits & priority/guard sweeps."""
        return sql_int_ro(
            cur,
            f"SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s "
            f"WHERE s.confirmed_l1 = 0 AND {_TRUSTED_MEMPOOL_SAT_SQL} AND {_VALID_SAT_S_SQL}",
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
    def trusted_vault_nah_ro(cur):
        """Returns 3-conf plus <=4-hop trusted internal mempool Vault nah for directory self-scoring."""
        return sql_int_ro(
            cur,
            f"SELECT COALESCE(SUM(v.nah_amount), 0) FROM vault_utxos v WHERE {EFFECTIVE_VAULT_V_SQL}",
        )

    @staticmethod
    def vault_bond_sats_ro(cur, include_trusted_mempool=False):
        """Returns 3-conf Vault bond sats (plus <=4-hop trusted internal mempool change when include_trusted_mempool=True)."""
        v_where = EFFECTIVE_VAULT_V_SQL if include_trusted_mempool else CONFIRMED_VAULT_V_SQL
        s_where = _EFFECTIVE_SAT_S_SQL if include_trusted_mempool else _CONFIRMED_SAT_S_SQL
        return (
            sql_int_ro(cur, f"SELECT COALESCE(SUM(v.sats_value), 0) FROM vault_utxos v WHERE {v_where}")
            + sql_int_ro(cur, f"SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s WHERE {s_where}")
        )

    @staticmethod
    def query_bond_utxo_hints(cur, limit=MAX_BOND_UTXO_HINTS):
        """Includes top confirmed Vault nah/BTC coins plus trusted internal mempool change for 4-hop verifiers."""
        cap = max(1, min(MAX_BOND_UTXO_HINTS, int(limit)))
        v_ops = [
            r[0] for r in cur.execute(
                f"SELECT outpoint FROM vault_utxos v WHERE {EFFECTIVE_VAULT_V_SQL} "
                f"ORDER BY v.confirmed_l1 DESC, v.nah_amount DESC, v.sats_value DESC LIMIT ?",
                (cap,),
            ).fetchall()
        ]
        s_ops = [
            r[0] for r in cur.execute(
                f"SELECT outpoint FROM sat_utxos s WHERE {_EFFECTIVE_SAT_S_SQL} "
                f"ORDER BY s.confirmed_l1 DESC, s.sats_value DESC LIMIT ?",
                (cap,),
            ).fetchall()
        ]
        half = (cap + 1) // 2
        out = list(v_ops[:half])
        for op in (*s_ops, *v_ops[half:]):
            if len(out) >= cap:
                break
            if op not in out:
                out.append(op)
        return out

    def query_confirmed_sweepable_utxos(
        self, cur, now_ts, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS
    ):
        ts = int(now_ts)
        busy = self.collect_busy_vault_outpoints(cur, include_channel_boosts=True)
        conf_vault = self.query_unlocked_vault_nah_ro(cur, ts, confirmed_only=True, busy=busy)
        conf_sats = self._query_unlocked_sats_ro(cur, ts, order_sql="s.sats_value DESC", busy=busy)
        return (
            conf_vault,
            conf_sats,
            self.total_pocket_liabilities(cur),
            self.pending_dual_open_holds_nah_ro(cur, ts, dual_lock_sec),
        )

    def compute_station_status(
        self, cur, cfg, now_ts, *,
        eff_v=None, tot_l=None, u_sats=None, mem_sats=None, had_activity=None,
    ):
        ts = int(now_ts)
        eff_v = (
            self.effective_vault_nah(cur, ts, cfg_val(cfg, "prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS))
            if eff_v is None else int(eff_v)
        )
        tot_l = self.total_pocket_liabilities(cur) if tot_l is None else int(tot_l)

        if eff_v < tot_l:
            return ("RESERVE_DEFICIT", format_reserve_deficit_note(tot_l - eff_v))

        def _had_prior_activity():
            return self.has_prior_user_activity_ro(cur) if had_activity is None else bool(had_activity)

        u_sats = self.usable_vault_sats(cur, ts) if u_sats is None else int(u_sats)
        mem_sats = self.trusted_mempool_vault_sats_ro(cur) if mem_sats is None else int(mem_sats)
        low_sats = max(
            VAULT_EMERGENCY_SATS,
            cfg_val(cfg, "low_usable_sats_alert", DEFAULT_LOW_USABLE_SATS_ALERT),
        )
        if (u_sats + mem_sats) < low_sats:
            if eff_v == 0 and u_sats == 0 and mem_sats == 0 and not _had_prior_activity():
                return (
                    "LOW_FEE_SATS",
                    f"Initial Vault deposit needed — send at least {low_sats:,} plain BTC fee sats plus working nah liquidity to your Vault address to start operating.",
                )
            mem_lbl = f" (+ {mem_sats:,} confirming)" if mem_sats > 0 else ""
            return (
                "LOW_FEE_SATS",
                f"Plain-BTC emergency fee reserve ({u_sats:,} sats{mem_lbl}) is below warning threshold ({low_sats:,} sats) — send plain BTC sats to the Vault address.",
            )

        free_n = eff_v - tot_l
        low_nah = max(0, cfg_val(cfg, "low_free_nahs_alert", DEFAULT_LOW_FREE_NAHS_ALERT))
        if low_nah > 0 and free_n < low_nah:
            if eff_v == 0 and not _had_prior_activity():
                return (
                    "LOW_FREE_NAH",
                    f"Plain-BTC fee reserve is ready ({u_sats + mem_sats:,} sats) — send working nah liquidity (at least {low_nah:,} nah) to your Vault address to finish initial funding.",
                )
            return (
                "LOW_FREE_NAH",
                f"Free unallocated Vault nah ({free_n:,} nah) is below warning threshold ({low_nah:,} nah).",
            )

        if u_sats < low_sats:
            return (
                "WARMING_UP",
                f"Vault maintenance transaction confirming on Bitcoin ({u_sats:,} confirmed + {mem_sats:,} confirming plain sats) — full fee reserve activates at 3 confirmations (no deposit needed).",
            )
        return ("HEALTHY", "Station is healthy and harvesting hands-off.")

    def query_health_status_ro(self, cur, cfg, now_ts):
        ts = int(now_ts)
        eff_v = self.effective_vault_nah(
            cur, ts, cfg_val(cfg, "prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS)
        )
        tot_l = self.total_pocket_liabilities(cur)
        st_code, st_note = self.compute_station_status(cur, cfg, ts, eff_v=eff_v, tot_l=tot_l)
        return eff_v, tot_l, st_code, st_note

    def query_dashboard_stats(self, cur, now_ts, cfg=None, vault_address=""):
        """Returns unified canonical Vault, Pocket, account, peer, and 30-day/lifetime harvest metrics."""
        ts = int(now_ts)
        lock_sec = cfg_val(cfg, "prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS)
        eff_v = self.effective_vault_nah(cur, ts, lock_sec)
        tot_l = self.total_pocket_liabilities(cur)
        u_sats = self.usable_vault_sats(cur, ts)
        mem_sats = self.trusted_mempool_vault_sats_ro(cur)
        acc_sats = self.confirmed_accreted_carrier_sats_ro(cur)
        b_sats = self.vault_bond_sats_ro(cur, include_trusted_mempool=False)

        v_cnt = self.count_effective_vault_packets_ro(cur)
        conf_v_cnt = sql_int_ro(cur, f"SELECT COUNT(*) FROM vault_utxos v WHERE {CONFIRMED_VAULT_V_SQL}")
        s_cnt = self.count_confirmed_sat_utxos_ro(cur)
        act_ch, ch_st_nahs = self.open_channels_summary_ro(cur)

        m_row = cur.execute("SELECT * FROM station_metrics WHERE id = 1").fetchone()
        had_activity = True if eff_v > 0 else self.has_prior_user_activity_ro(cur)
        initial_funding_needed = bool(
            not had_activity and eff_v == 0 and u_sats == 0 and mem_sats == 0
        )
        st_code, st_note = self.compute_station_status(
            cur, cfg, ts, eff_v=eff_v, tot_l=tot_l,
            u_sats=u_sats, mem_sats=mem_sats, had_activity=had_activity,
        )

        pub_u = cfg_val(cfg, "public_url", "")
        ver_peers = self.count_verified_peers_ro(cur, cfg, ts)
        if not pub_u:
            act_bridges = 0
        else:
            raw_bq_cnt = sql_int_ro(
                cur,
                f"SELECT COUNT(*) FROM bridge_quotes bq "
                f"JOIN peer_stations ps ON ps.station_url = bq.dest_station_url "
                f"WHERE bq.source_station_url = ? AND bq.expires_at > ? "
                f"AND {_VERIFIED_PEER_SQL.format(p='ps.')}",
                (pub_u, ts, *_peer_filter_params(cfg, ts)),
            )
            act_bridges = (
                len(self.list_active_bridges_ro(cur, ts, source_url=pub_u, cfg=cfg, limit=64))
                if raw_bq_cnt > 0 else 0
            )

        cutoff_30d = ts - TERMINAL_RETENTION_SECONDS
        tr_30d = cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(amount_nah), 0), "
            "COALESCE(SUM(operator_fee_nah), 0), COALESCE(SUM(station_fee_sats), 0) "
            "FROM transfers WHERE created_at >= ?",
            (cutoff_30d,),
        ).fetchone()
        vtx_miner_30d = sql_int_ro(
            cur,
            "SELECT COALESCE(SUM(fee_sats), 0) FROM vault_txs "
            "WHERE status != 'REVERTED' AND tx_kind != 'REFUND' AND created_at >= ?",
            (cutoff_30d,),
        )
        spons_row = cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(fee_sats), 0) FROM pending_withdrawals "
            "WHERE is_sponsored = 1 AND status IN ('BROADCASTING', 'COMPLETED', 'CONFIRMED_L1') "
            "AND created_at >= ?",
            (cutoff_30d,),
        ).fetchone()
        miner_30d = vtx_miner_30d + int(spons_row[0]) * EXTERNAL_CARRIER_SATS + int(spons_row[1])

        out = {
            "vault_nahs": eff_v,
            "pocket_liabilities_nahs": tot_l,
            "free_unallocated_nahs": max(0, eff_v - tot_l),
            "channel_station_nahs": ch_st_nahs,
            "usable_sats": u_sats,
            "trusted_mempool_sats": mem_sats,
            "accreted_carrier_sats": acc_sats,
            "confirmed_bond_sats": b_sats,
            "confirmed_vault_packets": conf_v_cnt,
            "confirmed_sat_utxos": s_cnt,
            "active_channels": act_ch,
            "active_pockets": self.nonzero_pockets_count(cur),
            "effective_new_pocket_floor_nah": self.effective_new_pocket_floor_nah(cur, cfg),
            "verified_peer_stations": ver_peers,
            "active_bridge_quotes": act_bridges,
            "por_lease_headroom": self.query_por_lease_headroom_ro(
                cur, ts, cfg, eff_v=eff_v, tot_l=tot_l, pkt_cnt=v_cnt
            ),
            "transfers_30d_count": int(tr_30d[0]),
            "volume_30d_nah": int(tr_30d[1]),
            "earned_operator_fees_30d_nah": int(tr_30d[2]),
            "earned_ceremony_sats_30d": int(tr_30d[3]),
            "vault_miner_fees_30d_sats": miner_30d,
            **{k: (int(m_row[k]) if m_row else 0) for k in _LIFETIME_METRIC_KEYS},
            "announced_beacon_url": str(m_row["announced_beacon_url"] or "") if m_row else "",
            "sponsored_surge_bps": self.get_decayed_surge_bps(cur, ts),
            "status": st_code,
            "status_note": st_note,
            "initial_funding_needed": initial_funding_needed,
            "bond_utxo_hints": self.query_bond_utxo_hints(cur),
        }
        if vault_address:
            out["vault_address"] = str(vault_address)
        return out


__all__ = [
    "PEER_MIN_REANNOUNCE_SECONDS", "PEER_STALE_MAX_AGE_SECONDS",
    "READONLY_POOL_MAX", "StationDB", "open_readonly_sqlite_conn",
]


if __name__ == "__main__":
    print(f"nah_back_storage.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
