#!/usr/bin/env python3
"""
nah_back_storage.py (v8.0 — Local Database Engine, MVCC Proofs, Peers & Connectors)
Local SQLite storage engine (StationDB, inheriting StationRecoveryMixin) and
crash-safe read-only connection helper (open_readonly_sqlite_conn): manages
exclusive process file locking, double-reboot-safe startup reconciliation
latches, thread-safe nested-write protection, pooled concurrent read-only
cursors, trigger-driven por_dirty_addrs tracking with Vault-bound MVCC Sparse
Merkle-Sum snapshots, single-bond-per-Station anti-Sybil peer directory
persistence with 1-pass insolvency/bond-drop delisting, replay-immune cross-
Station connector lock-receipt accounting, hold-exempt inflow tracking, 4-hop-
aware mixed nah/BTC bond hints, Day-1 onboarding and priority fee-bump reserve
detection, and single-pass Station harvest queries.
Requires Files 1, 2, 4, 5, and 6 (keys, rules, vault, pockets, recovery).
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
    DEFAULT_MIN_CHANNEL_HTLC_NAH, DEFAULT_MIN_PEER_BOND_NAHS,
    DEFAULT_MIN_PEER_BOND_SATS, DEFAULT_MIN_POR_RESERVE_BPS,
    DEFAULT_MIN_TRANSFER_NAH, DEFAULT_PEERS_PAGE_LIMIT,
    DEFAULT_PREP_LOCK_SECONDS, EXTERNAL_CARRIER_SATS,
    HTLC_CHANNEL_MIN_CLTV_GAP, HTLC_POCKET_MIN_CLTV_GAP, INTERNAL_CARRIER_SATS,
    MAX_BOND_UTXO_HINTS, MAX_VAULT_MEMPOOL_DEPTH, REORG_DEMOTED_MEMPOOL_DEPTH,
    SQLITE_SCHEMA_VERSION, STATION_VERSION, TERMINAL_CHANNEL_STATUSES_SQL,
    VAULT_EMERGENCY_SATS, assert_not_symlink, normalize_p2tr_address,
    parse_strict_hex, sha256,
)
from nah_back_rules import (
    PEER_MAX_CONSEC_FAILS, compute_por_lease_headroom_nah,
    evaluate_bridge_quote_window, normalize_peer_station_url,
    score_station_candidate,
)
from nah_back_vault import IncrementalPorMerkleTree
from nah_back_pockets import DUAL_OPEN_LOCK_SECONDS
from nah_back_recovery import StationRecoveryMixin, TERMINAL_RETENTION_SECONDS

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

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS station_metrics (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    clean_shutdown INTEGER NOT NULL DEFAULT 1,
    por_seq INTEGER NOT NULL DEFAULT 1,
    nonzero_pockets_count INTEGER NOT NULL DEFAULT 0,
    sponsored_surge_bps INTEGER NOT NULL DEFAULT 10000,
    sponsored_surge_updated_at INTEGER NOT NULL DEFAULT 0,
    restore_hold_until INTEGER NOT NULL DEFAULT 0,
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
    locked_send_fee_ppm INTEGER NOT NULL DEFAULT 1,
    locked_exit_fee_sats INTEGER NOT NULL DEFAULT 330,
    grandfathered_nah INTEGER NOT NULL DEFAULT 0,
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

CREATE TABLE IF NOT EXISTS external_vault_inflows (
    outpoint TEXT PRIMARY KEY,
    txid TEXT NOT NULL,
    vout INTEGER NOT NULL,
    nah_amount INTEGER NOT NULL,
    sats_value INTEGER NOT NULL,
    claimed_deposit_id TEXT NOT NULL DEFAULT '',
    hold_exempt INTEGER NOT NULL DEFAULT 0,
    discovered_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_withdrawals (
    withdrawal_id TEXT PRIMARY KEY,
    user_address TEXT NOT NULL,
    amount_nah INTEGER NOT NULL,
    operator_fee_nah INTEGER NOT NULL DEFAULT 0,
    vault_change_nah INTEGER NOT NULL DEFAULT 0,
    fee_sats INTEGER NOT NULL,
    station_fee_sats INTEGER NOT NULL DEFAULT 0,
    is_sponsored INTEGER NOT NULL DEFAULT 0,
    gf_nah_locked INTEGER NOT NULL DEFAULT 0,
    gf_send_ppm INTEGER NOT NULL DEFAULT 1,
    gf_exit_sats INTEGER NOT NULL DEFAULT 330,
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
    gf_nah_locked INTEGER NOT NULL DEFAULT 0,
    gf_send_ppm INTEGER NOT NULL DEFAULT 1,
    gf_exit_sats INTEGER NOT NULL DEFAULT 330,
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


# === 1. CRASH-SAFE READ-ONLY SQLITE CONNECTION HELPER ===
def _try_passive_offline_wal_recovery(abs_db, timeout=5.0):
    """Passively recovers an unfinalized journal file after an offline crash without touching clean_shutdown."""
    wal_p = abs_db + "-wal"
    if not os.path.exists(wal_p):
        return False
    assert_not_symlink(wal_p)
    lk_p = abs_db + ".lock"
    lk_fd = None
    try:
        if fcntl is not None and os.path.exists(lk_p):
            assert_not_symlink(lk_p)
            lk_fd = os.open(lk_p, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
            try:
                fcntl.flock(lk_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return False
        if not os.access(abs_db, os.W_OK):
            return False
        rw_conn = sqlite3.connect(abs_db, timeout=max(1.0, float(timeout)), isolation_level=None)
        try:
            rw_conn.execute(f"PRAGMA busy_timeout = {int(max(1000, float(timeout) * 1000))}")
            rw_conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            rw_conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        finally:
            rw_conn.close()
        return True
    except Exception:
        return False
    finally:
        if lk_fd is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(lk_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(lk_fd)
            except OSError:
                pass


def open_readonly_sqlite_conn(db_path, timeout=5.0):
    """Opens a strict read-only SQLite connection, passively recovering crashed offline journal files first."""
    abs_p = os.path.abspath(os.path.expanduser(str(db_path or "").strip()))
    assert_not_symlink(abs_p)
    for side in (abs_p + "-wal", abs_p + "-shm"):
        if os.path.exists(side):
            assert_not_symlink(side)
    if not os.path.exists(abs_p):
        raise ValueError(f"Database file not found ({abs_p})")

    uri = f"file:{urllib.request.pathname2url(abs_p)}?mode=ro"
    eff_to = max(1.0, float(timeout))
    busy_ms = int(eff_to * 1000)

    def _open_once():
        c = sqlite3.connect(uri, uri=True, timeout=eff_to, isolation_level=None, check_same_thread=False)
        try:
            c.row_factory = sqlite3.Row
            c.execute(f"PRAGMA busy_timeout = {busy_ms}")
            c.execute("PRAGMA query_only = ON")
            c.execute("PRAGMA temp_store = MEMORY")
            c.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            return c
        except BaseException:
            c.close()
            raise

    try:
        return _open_once()
    except sqlite3.OperationalError:
        if _try_passive_offline_wal_recovery(abs_p, timeout=eff_to):
            return _open_once()
        raise


# === 2. STATIONDB ENGINE, CONNECTION POOL & MVCC MERKLE-SUM INTEGRATION ===
class StationDB(StationRecoveryMixin):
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
        self.boot_snapshot_detected = False
        self.needs_startup_reconcile = False

        if not self.is_memory:
            assert_not_symlink(self.db_path)
            for side in (self.db_path + "-wal", self.db_path + "-shm", self.db_path + ".lock"):
                if os.path.exists(side):
                    assert_not_symlink(side)

        if self.read_only:
            self._conn = open_readonly_sqlite_conn(self.db_path, timeout=8.0)
            uv = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
            if uv != 0 and uv != SQLITE_SCHEMA_VERSION:
                self._conn.close()
                raise ValueError(
                    f"Station database format ({uv}) does not match Station v{STATION_VERSION} ({SQLITE_SCHEMA_VERSION})"
                )
            return

        if not self.is_memory:
            db_dir = os.path.dirname(self.db_path) or "."
            os.makedirs(db_dir, mode=0o700, exist_ok=True)
            self._acquire_exclusive_lock_file()

        try:
            self._conn = sqlite3.connect(
                self.db_path, timeout=15.0, isolation_level=None, check_same_thread=False
            )
            self._conn.row_factory = sqlite3.Row
            if not self.is_memory:
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._conn.execute("PRAGMA synchronous = FULL")
            self._conn.execute("PRAGMA busy_timeout = 15000")
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA temp_store = MEMORY")
            self._init_or_verify_schema()
        except BaseException:
            if getattr(self, "_conn", None) is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
            self._release_exclusive_lock_file()
            raise

    def _acquire_exclusive_lock_file(self):
        if fcntl is None or self.is_memory:
            return
        lk_path = self.db_path + ".lock"
        assert_not_symlink(lk_path)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(lk_path, flags, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise ValueError(
                f"Another Station server process is already using {self.db_path}"
            )
        self._lock_fd = fd

    def _release_exclusive_lock_file(self):
        if self._lock_fd is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = None

    def _init_or_verify_schema(self):
        uv = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
        has_tables = bool(
            self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'station_metrics'"
            ).fetchone()
        )
        if has_tables and uv != 0 and uv != SQLITE_SCHEMA_VERSION:
            raise ValueError(
                f"Station database format ({uv}) does not match Station v{STATION_VERSION} ({SQLITE_SCHEMA_VERSION})"
            )

        self._conn.executescript(_SCHEMA_SQL)
        self._conn.execute(f"PRAGMA user_version = {SQLITE_SCHEMA_VERSION}")

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            m_row = self._conn.execute("SELECT clean_shutdown FROM station_metrics WHERE id = 1").fetchone()
            if m_row is None:
                init_cs = 1 if self.is_memory else 0
                self._conn.execute(
                    "INSERT INTO station_metrics (id, clean_shutdown) VALUES (1, ?)",
                    (init_cs,),
                )
                self.boot_snapshot_detected = False
                self.needs_startup_reconcile = False
                next_cs = init_cs
            else:
                prev_cs = int(m_row[0])
                self.boot_snapshot_detected = (prev_cs == 2)
                self.needs_startup_reconcile = (not self.is_memory) and (prev_cs in (0, 2))
                # Preserve clean_shutdown = 2 on disk until mark_startup_reconcile_complete() commits
                next_cs = 2 if prev_cs == 2 else (1 if self.is_memory else 0)

            actual_nz = int(self._conn.execute("SELECT COUNT(*) FROM pockets WHERE nah_balance > 0").fetchone()[0])
            self._conn.execute(
                "UPDATE station_metrics SET clean_shutdown = ?, nonzero_pockets_count = ? WHERE id = 1",
                (next_cs, actual_nz),
            )
            self._conn.execute("DELETE FROM por_dirty_addrs")
            self._conn.execute("COMMIT")
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise

    def mark_startup_reconcile_complete(self):
        """Latches completion of post-crash / post-restore startup spend reconciliation."""
        with self._write_lock:
            self.needs_startup_reconcile = False
            self.boot_snapshot_detected = False
            if self.read_only or self.is_memory or self._closed or self._conn is None:
                return
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "UPDATE station_metrics SET clean_shutdown = 0 WHERE id = 1 AND clean_shutdown = 2"
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise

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
                try:
                    rc.close()
                except sqlite3.Error:
                    pass

            if getattr(self, "_conn", None) is not None:
                try:
                    if not self.read_only and not self.is_memory:
                        if not self.needs_startup_reconcile:
                            self._conn.execute("BEGIN IMMEDIATE")
                            self._conn.execute("UPDATE station_metrics SET clean_shutdown = 1 WHERE id = 1")
                            self._conn.execute("COMMIT")
                        self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.Error:
                    pass
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None

            self._release_exclusive_lock_file()

    def run_hourly_maintenance(self):
        if self.read_only or self.is_memory:
            return
        with self._write_lock:
            if self._closed or self._conn is None:
                return
            try:
                self._conn.execute("PRAGMA optimize")
                self._conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            except sqlite3.Error:
                pass

    @contextlib.contextmanager
    def read_cursor(self):
        """Yields a concurrent read-only snapshot cursor (using pooled readers for disk DBs)."""
        if self.is_memory or self.read_only:
            with self._write_lock:
                if self._closed or self._conn is None:
                    raise ValueError("Station database is closed")
                in_w = getattr(self._tx_local, "in_write_tx", False)
                if not self.is_memory and not in_w:
                    self._conn.execute("BEGIN DEFERRED")
                cur = self._conn.cursor()
                try:
                    yield cur
                finally:
                    cur.close()
                    if not self.is_memory and not in_w:
                        try:
                            self._conn.execute("END")
                        except sqlite3.Error:
                            pass
            return

        rconn = None
        with self._ro_pool_lock:
            if self._ro_pool:
                rconn = self._ro_pool.pop()
        if rconn is None:
            rconn = open_readonly_sqlite_conn(self.db_path, timeout=8.0)

        broken = False
        try:
            rconn.execute("BEGIN DEFERRED")
            cur = rconn.cursor()
            try:
                yield cur
            finally:
                cur.close()
                try:
                    rconn.execute("END")
                except sqlite3.Error:
                    broken = True
        except BaseException:
            broken = True
            raise
        finally:
            if broken or self._closed:
                try:
                    rconn.close()
                except sqlite3.Error:
                    pass
            else:
                with self._ro_pool_lock:
                    if len(self._ro_pool) < READONLY_POOL_MAX and not self._closed:
                        self._ro_pool.append(rconn)
                    else:
                        rconn.close()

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
            self._conn.execute("BEGIN IMMEDIATE")
            cur = self._conn.cursor()
            staged_seq = None
            try:
                yield cur
                dirty_rows = cur.execute("SELECT address FROM por_dirty_addrs").fetchall()
                if dirty_rows:
                    dirty_addrs = [r[0] for r in dirty_rows if r[0]]
                    cur.execute("DELETE FROM por_dirty_addrs")
                    m_row = cur.execute("SELECT por_seq FROM station_metrics WHERE id = 1").fetchone()
                    next_seq = (int(m_row[0]) if m_row is not None else 1) + 1
                    cur.execute("UPDATE station_metrics SET por_seq = ? WHERE id = 1", (next_seq,))
                    if self._por_tree is not None and dirty_addrs:
                        updates = {
                            addr: self.query_por_account_breakdown(cur, addr)["por_account_liability_nah"]
                            for addr in dirty_addrs
                        }
                        staged = self._por_tree.stage_updates(updates, next_seq=next_seq)
                        if staged is not None:
                            staged_seq = int(staged["seq"])
                self._conn.execute("COMMIT")
                if staged_seq is not None and self._por_tree is not None:
                    self._por_tree.commit_staged(staged_seq)
            except BaseException:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                if self._por_tree is not None:
                    self._por_tree.abort_staged(staged_seq)
                raise
            finally:
                self._tx_local.in_write_tx = False
                cur.close()

    # === 3. 1-FOR-1 VAULT BACKING TREE & EPHEMERAL SNAPSHOT HELPERS ===
    @staticmethod
    def _build_full_por_liability_map_ro(cur):
        acc = {}
        for r in cur.execute("SELECT address, nah_balance FROM pockets WHERE nah_balance > 0").fetchall():
            acc[r[0]] = acc.get(r[0], 0) + int(r[1])
        for r in cur.execute(
            "SELECT sender_address, COALESCE(SUM(amount_nah + fee_nah), 0) FROM htlc_routes "
            "WHERE source_type = 'POCKET' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT') "
            "GROUP BY sender_address"
        ).fetchall():
            if int(r[1]) > 0:
                acc[r[0]] = acc.get(r[0], 0) + int(r[1])
        for r in cur.execute(
            "SELECT recipient_address, COALESCE(SUM(amount_nah), 0) FROM htlc_routes "
            "WHERE source_type = 'CHANNEL' AND recipient_channel_id = '' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED') "
            "GROUP BY recipient_address"
        ).fetchall():
            if int(r[1]) > 0:
                acc[r[0]] = acc.get(r[0], 0) + int(r[1])
        return acc

    def _por_url_opts(self):
        pub_u = str(getattr(self.cfg, "public_url", "") or "") if self.cfg is not None else ""
        allow_loop = bool(getattr(self.cfg, "allow_loopback_peers", False)) if self.cfg is not None else False
        return pub_u, allow_loop

    def init_por_tree(self, rev_seed32, station_priv32, vault_address, vault_priv32=None):
        with self.read_cursor() as rcur:
            m_row = rcur.execute("SELECT por_seq FROM station_metrics WHERE id = 1").fetchone()
            init_seq = int(m_row[0]) if m_row is not None else 1
            init_map = self._build_full_por_liability_map_ro(rcur)
        pub_u, allow_loop = self._por_url_opts()
        new_tree = IncrementalPorMerkleTree(
            rev_seed32, station_priv32, vault_address=vault_address,
            initial_map=init_map, initial_seq=init_seq,
            vault_priv32=vault_priv32, public_url=pub_u,
            allow_loopback_http=allow_loop,
        )
        with self._write_lock:
            old_tree = self._por_tree
            self._por_tree = new_tree
        if old_tree is not None:
            old_tree.close()

    def get_por_snapshot_for_cursor(
        self, rcur, rev_seed32, station_priv32, vault_address,
        expected_total_nah=None, now_ts=None, vault_priv32=None,
    ):
        m_row = rcur.execute("SELECT por_seq FROM station_metrics WHERE id = 1").fetchone()
        seq = int(m_row[0]) if m_row is not None else 1
        if self._por_tree is not None:
            meta = self._por_tree.get_root_for_seq(seq, root_ts=now_ts)
            if meta is not None and (expected_total_nah is None or int(meta["por_total_liabilities_nah"]) == int(expected_total_nah)):
                return meta
            if expected_total_nah is not None:
                hit_seq = self._por_tree.find_seq_matching_total(expected_total_nah)
                if hit_seq is not None:
                    hit_meta = self._por_tree.get_root_for_seq(hit_seq, root_ts=now_ts)
                    if hit_meta is not None:
                        return hit_meta

        pub_u, allow_loop = self._por_url_opts()
        eph_tree = IncrementalPorMerkleTree(
            rev_seed32, station_priv32, vault_address=vault_address,
            initial_map=self._build_full_por_liability_map_ro(rcur),
            root_ts=now_ts, initial_seq=seq, vault_priv32=vault_priv32,
            public_url=pub_u, allow_loopback_http=allow_loop,
        )
        try:
            return eph_tree.root_metadata(root_ts=now_ts)
        finally:
            eph_tree.close()

    def get_por_account_proof(
        self, addr, rev_seed32, station_priv32, vault_address,
        now_ts=None, rcur=None, expected_account_nah=None, vault_priv32=None,
    ):
        clean_a = normalize_p2tr_address(addr, "Wallet address")
        if rcur is not None:
            m_row = rcur.execute("SELECT por_seq FROM station_metrics WHERE id = 1").fetchone()
            seq = int(m_row[0]) if m_row is not None else 1
            if self._por_tree is not None:
                pr = self._por_tree.extract_proof_for_seq(seq, clean_a, root_ts=now_ts)
                if pr is not None and (expected_account_nah is None or int(pr["liability_nah"]) == int(expected_account_nah)):
                    return pr
                if expected_account_nah is not None:
                    hit_seq = self._por_tree.find_seq_matching_account(clean_a, expected_account_nah)
                    if hit_seq is not None:
                        hit_pr = self._por_tree.extract_proof_for_seq(hit_seq, clean_a, root_ts=now_ts)
                        if hit_pr is not None:
                            return hit_pr
            pub_u, allow_loop = self._por_url_opts()
            eph_tree = IncrementalPorMerkleTree(
                rev_seed32, station_priv32, vault_address=vault_address,
                initial_map=self._build_full_por_liability_map_ro(rcur),
                root_ts=now_ts, initial_seq=seq, vault_priv32=vault_priv32,
                public_url=pub_u, allow_loopback_http=allow_loop,
            )
            try:
                return eph_tree.extract_proof(clean_a, root_ts=now_ts)
            finally:
                eph_tree.close()

        if self._por_tree is not None:
            return self._por_tree.extract_proof(clean_a, root_ts=now_ts)
        with self.read_cursor() as cur_ro:
            return self.get_por_account_proof(
                clean_a, rev_seed32, station_priv32, vault_address,
                now_ts=now_ts, rcur=cur_ro, expected_account_nah=expected_account_nah,
                vault_priv32=vault_priv32,
            )

    # === 4. PEER DIRECTORY (1-BOND ANTI-SYBIL) & CROSS-STATION CONNECTORS ===
    @staticmethod
    def get_announced_beacon_url_ro(cur):
        row = cur.execute("SELECT announced_beacon_url FROM station_metrics WHERE id = 1").fetchone()
        return str(row[0] or "").strip() if row is not None else ""

    @staticmethod
    def set_announced_beacon_url_db(cur, station_url):
        cur.execute(
            "UPDATE station_metrics SET announced_beacon_url = ? WHERE id = 1",
            (str(station_url or "").strip(),),
        )

    @staticmethod
    def can_accept_peer_announce_ro(cur, ann, now_ts):
        ts = int(now_ts)
        url = ann["station_url"]
        v_addr = ann["vault_address"]
        ch_pk = ann["channel_pubkey_hex"]
        ann_ts = int(ann["timestamp"])

        rows = cur.execute(
            "SELECT station_url, last_announce_ts, verified_at, fail_count "
            "FROM peer_stations WHERE station_url = ? OR vault_address = ? OR channel_pubkey_hex = ?",
            (url, v_addr, ch_pk),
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

        seed_set = set(getattr(cfg, "seed_peers", ()) or ()) if cfg is not None else set()
        max_sticky = int(getattr(cfg, "max_sticky_peers", DEFAULT_MAX_STICKY_PEERS)) if cfg is not None else DEFAULT_MAX_STICKY_PEERS
        max_tracked = int(getattr(cfg, "max_tracked_peers", DEFAULT_MAX_TRACKED_PEERS)) if cfg is not None else DEFAULT_MAX_TRACKED_PEERS

        # Enforce 1-row-per-Vault and 1-row-per-account-key against single-bond Sybil / reverse-proxy clones
        conflicts = cur.execute(
            "SELECT station_url, fail_count, last_announce_ts, verified_at, is_sticky "
            "FROM peer_stations WHERE (vault_address = ? OR channel_pubkey_hex = ?) AND station_url != ?",
            (v_addr, ch_pk, url),
        ).fetchall()
        inherited_sticky = 0
        if conflicts:
            if is_signed_announce:
                max_prev_ann = max(int(r["last_announce_ts"]) for r in conflicts)
                if ann_ts <= max_prev_ann:
                    raise ValueError("A newer announcement is already active for this Station Vault or account key")
            else:
                all_stale_or_failed = all(
                    int(r["fail_count"]) >= PEER_MAX_CONSEC_FAILS
                    or int(r["verified_at"]) < (ts - PEER_STALE_MAX_AGE_SECONDS)
                    for r in conflicts
                )
                if not all_stale_or_failed:
                    return False
            for r in conflicts:
                inherited_sticky = max(inherited_sticky, int(r["is_sticky"]))
                cur.execute("DELETE FROM peer_stations WHERE station_url = ?", (r["station_url"],))

        ex = cur.execute("SELECT is_sticky, last_announce_ts FROM peer_stations WHERE station_url = ?", (url,)).fetchone()
        if ex is not None:
            sticky = 1 if (int(ex["is_sticky"]) or url in seed_set or inherited_sticky) else 0
            eff_ann_ts = max(int(ex["last_announce_ts"]), ann_ts)
        else:
            sticky_cnt = int(cur.execute("SELECT COUNT(*) FROM peer_stations WHERE is_sticky = 1").fetchone()[0])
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

        tot_cnt = int(cur.execute("SELECT COUNT(*) FROM peer_stations").fetchone()[0])
        if tot_cnt > max_tracked:
            excess = tot_cnt - max_tracked
            cur.execute(
                "DELETE FROM peer_stations WHERE station_url IN ("
                "SELECT station_url FROM peer_stations WHERE is_sticky = 0 "
                "ORDER BY fail_count DESC, confirmed_bond_nahs ASC, verified_at ASC LIMIT ?)",
                (excess,),
            )
        return True

    @staticmethod
    def record_peer_probe_failure_db(
        cur, peer_url, now_ts, mark_insolvent=False,
        confirmed_bond_nahs=None, confirmed_bond_sats=None,
    ):
        """Increments fail_count on transient timeouts, or delists in 1 pass when insolvency or bond drain is observed."""
        url = str(peer_url or "").strip()
        ts = int(now_ts)
        sets = ["fail_count = fail_count + 1", "last_seen_at = ?"]
        params = [ts]
        if mark_insolvent:
            sets.append("por_solvent = 0")
        if confirmed_bond_nahs is not None:
            sets.append("confirmed_bond_nahs = ?")
            params.append(max(0, int(confirmed_bond_nahs)))
        if confirmed_bond_sats is not None:
            sets.append("confirmed_bond_sats = ?")
            params.append(max(0, int(confirmed_bond_sats)))
        params.append(url)
        cur.execute(
            f"UPDATE peer_stations SET {', '.join(sets)} WHERE station_url = ?",
            tuple(params),
        )
        cur.execute(
            "DELETE FROM peer_stations WHERE station_url = ? AND is_sticky = 0 AND fail_count >= ?",
            (url, PEER_MAX_CONSEC_FAILS * 2),
        )

    @staticmethod
    def get_verified_peer_ro(cur, station_url, cfg, now_ts):
        allow_loop = bool(getattr(cfg, "allow_loopback_peers", False)) if cfg is not None else False
        try:
            norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loop)
        except ValueError:
            return None
        row = cur.execute("SELECT * FROM peer_stations WHERE station_url = ?", (norm_u,)).fetchone()
        if row is None:
            return None
        min_bn = int(getattr(cfg, "min_peer_bond_nahs", DEFAULT_MIN_PEER_BOND_NAHS)) if cfg is not None else DEFAULT_MIN_PEER_BOND_NAHS
        min_bs = int(getattr(cfg, "min_peer_bond_sats", DEFAULT_MIN_PEER_BOND_SATS)) if cfg is not None else DEFAULT_MIN_PEER_BOND_SATS
        if (
            not int(row["por_solvent"])
            or int(row["fail_count"]) >= PEER_MAX_CONSEC_FAILS
            or int(row["confirmed_bond_nahs"]) < min_bn
            or int(row["confirmed_bond_sats"]) < min_bs
            or int(row["verified_at"]) < (int(now_ts) - PEER_STALE_MAX_AGE_SECONDS)
        ):
            return None
        return dict(row)

    @staticmethod
    def count_verified_peers_ro(cur, cfg, now_ts):
        ts = int(now_ts)
        min_bn = int(getattr(cfg, "min_peer_bond_nahs", DEFAULT_MIN_PEER_BOND_NAHS)) if cfg is not None else DEFAULT_MIN_PEER_BOND_NAHS
        min_bs = int(getattr(cfg, "min_peer_bond_sats", DEFAULT_MIN_PEER_BOND_SATS)) if cfg is not None else DEFAULT_MIN_PEER_BOND_SATS
        stale_cut = ts - PEER_STALE_MAX_AGE_SECONDS
        return int(cur.execute(
            "SELECT COUNT(*) FROM peer_stations WHERE por_solvent = 1 AND fail_count < ? "
            "AND confirmed_bond_nahs >= ? AND confirmed_bond_sats >= ? "
            "AND free_unallocated_nahs >= 0 AND verified_at >= ?",
            (PEER_MAX_CONSEC_FAILS, min_bn, min_bs, stale_cut),
        ).fetchone()[0])

    @staticmethod
    def query_peers_page_ro(
        cur, cfg, now_ts, self_candidate=None,
        limit=DEFAULT_PEERS_PAGE_LIMIT, offset=0, required_amount_nah=0,
    ):
        ts = int(now_ts)
        min_bn = int(getattr(cfg, "min_peer_bond_nahs", DEFAULT_MIN_PEER_BOND_NAHS)) if cfg is not None else DEFAULT_MIN_PEER_BOND_NAHS
        min_bs = int(getattr(cfg, "min_peer_bond_sats", DEFAULT_MIN_PEER_BOND_SATS)) if cfg is not None else DEFAULT_MIN_PEER_BOND_SATS
        req_amt = max(0, int(required_amount_nah))
        stale_cut = ts - PEER_STALE_MAX_AGE_SECONDS

        rows = cur.execute(
            "SELECT * FROM peer_stations WHERE por_solvent = 1 AND fail_count < ? "
            "AND confirmed_bond_nahs >= ? AND confirmed_bond_sats >= ? AND verified_at >= ?",
            (PEER_MAX_CONSEC_FAILS, min_bn, min_bs, stale_cut),
        ).fetchall()

        ranked = []
        seen_urls = set()
        if isinstance(self_candidate, dict) and self_candidate.get("station_url"):
            sc = score_station_candidate(self_candidate, min_bn, min_bs, req_amt)
            if sc["eligible"]:
                seen_urls.add(self_candidate["station_url"])
                ranked.append({
                    **self_candidate,
                    "is_self": True,
                    "score": sc["score"],
                })

        for r in rows:
            if r["station_url"] in seen_urls:
                continue
            cand = {
                "station_url": r["station_url"],
                "channel_pubkey_hex": r["channel_pubkey_hex"],
                "channel_station_address": r["channel_station_address"],
                "vault_address": r["vault_address"],
                "send_fee_ppm": int(r["send_fee_ppm"]),
                "dual_open_fee_sats": int(r["dual_open_fee_sats"]),
                "l1_exit_fee_sats": int(r["l1_exit_fee_sats"]),
                "free_unallocated_nahs": int(r["free_unallocated_nahs"]),
                "confirmed_bond_nahs": int(r["confirmed_bond_nahs"]),
                "confirmed_bond_sats": int(r["confirmed_bond_sats"]),
                "proof_of_reserves_solvent": bool(int(r["por_solvent"])),
                "latency_ms": float(r["latency_ms"]),
                "fail_count": int(r["fail_count"]),
                "verified_at": int(r["verified_at"]),
                "is_self": False,
            }
            sc = score_station_candidate(cand, min_bn, min_bs, req_amt)
            if sc["eligible"]:
                cand.pop("fail_count", None)
                cand["score"] = sc["score"]
                ranked.append(cand)

        ranked.sort(key=lambda x: (-float(x["score"]), -int(x["confirmed_bond_nahs"]), x["station_url"]))
        total = len(ranked)
        off = max(0, int(offset))
        lim = max(1, int(limit))
        return ranked[off : off + lim], total

    @staticmethod
    def list_seed_and_sticky_peer_urls_ro(cur, cfg):
        pub_u = getattr(cfg, "public_url", "") if cfg is not None else ""
        out = [u for u in (getattr(cfg, "seed_peers", ()) or ()) if u and u != pub_u]
        for r in cur.execute(
            "SELECT station_url FROM peer_stations WHERE is_sticky = 1 AND fail_count < ? ORDER BY verified_at DESC LIMIT 16",
            (PEER_MAX_CONSEC_FAILS,),
        ).fetchall():
            if r[0] != pub_u and r[0] not in out:
                out.append(r[0])
        return out

    @staticmethod
    def list_peers_for_refresh_ro(cur, cfg, limit=16):
        pub_u = getattr(cfg, "public_url", "") if cfg is not None else ""
        cap = max(1, int(limit))
        out = [u for u in (getattr(cfg, "seed_peers", ()) or ()) if u and u != pub_u]
        for r in cur.execute(
            "SELECT station_url FROM peer_stations ORDER BY last_seen_at ASC, verified_at ASC LIMIT ?",
            (cap * 2,),
        ).fetchall():
            if r[0] != pub_u and r[0] not in out:
                out.append(r[0])
                if len(out) >= cap * 2:
                    break
        return out

    def compute_bridge_account_room_ro(
        self, cur, bridge_addr, cfg, now_ts, exclude_cid="", require_free_vault=False
    ):
        """Computes connector 2-of-2 & Pocket room, capping Pocket room by free_vault only when require_free_vault=True."""
        clean_b = normalize_p2tr_address(bridge_addr, "Connector address")
        p_row = cur.execute("SELECT nah_balance FROM pockets WHERE address = ?", (clean_b,)).fetchone()
        p_bal = int(p_row[0]) if p_row is not None else 0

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
        has_skin = bool(p_bal > 0 or has_any_ch)

        best_cid, best_ch_room = "", 0
        for ch in ch_rows:
            rm = max(0, int(ch["station_nah"]) - self.inbound_reserved_nah(cur, ch["channel_id"]))
            if rm > best_ch_room:
                best_ch_room = rm
                best_cid = ch["channel_id"]

        max_cap = int(getattr(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS)) if cfg is not None else DEFAULT_MAX_POCKET_NAHS
        held = self.pocket_total_held_nah(cur, clean_b)
        rem_cap = max(0, max_cap - held)
        if p_bal == 0:
            dyn_fl = self.effective_new_pocket_floor_nah(cur, cfg)
            if dyn_fl is None:
                rem_cap, pk_min = 0, max_cap + 1
            else:
                pk_min = max(1, int(dyn_fl))
        else:
            pk_min = 1

        if require_free_vault:
            lock_sec = int(getattr(cfg, "prep_lock_seconds", DUAL_OPEN_LOCK_SECONDS)) if cfg is not None else DUAL_OPEN_LOCK_SECONDS
            free_v = max(0, self.effective_vault_nah(cur, now_ts, lock_sec) - self.total_pocket_liabilities(cur))
            rem_cap = min(rem_cap, free_v)
        if rem_cap < pk_min:
            rem_cap = 0

        return {
            "has_skin_in_game": has_skin,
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
        b_addr = q_info["bridge_address"]
        src_u = q_info["source_station_url"]
        dst_u = q_info["dest_station_url"]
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

        addr_cnt = int(cur.execute("SELECT COUNT(*) FROM bridge_quotes WHERE bridge_address = ?", (b_addr,)).fetchone()[0])
        if addr_cnt > int(max_per_address):
            cur.execute(
                "DELETE FROM bridge_quotes WHERE bridge_id IN ("
                "SELECT bridge_id FROM bridge_quotes WHERE bridge_address = ? "
                "ORDER BY updated_at ASC LIMIT ?)",
                (b_addr, addr_cnt - int(max_per_address)),
            )

        dst_cnt = int(cur.execute("SELECT COUNT(*) FROM bridge_quotes WHERE dest_station_url = ?", (dst_u,)).fetchone()[0])
        if dst_cnt > int(max_per_dest):
            cur.execute(
                "DELETE FROM bridge_quotes WHERE bridge_id IN ("
                "SELECT bridge_id FROM bridge_quotes WHERE dest_station_url = ? "
                "ORDER BY fee_ppm DESC, available_nah ASC, updated_at ASC LIMIT ?)",
                (dst_u, dst_cnt - int(max_per_dest)),
            )

        tot_cnt = int(cur.execute("SELECT COUNT(*) FROM bridge_quotes").fetchone()[0])
        if tot_cnt > int(max_tracked):
            cur.execute(
                "DELETE FROM bridge_quotes WHERE bridge_id IN ("
                "SELECT bridge_id FROM bridge_quotes ORDER BY expires_at ASC LIMIT ?)",
                (tot_cnt - int(max_tracked),),
            )
        return bid

    def list_active_bridges_ro(
        self, cur, now_ts, source_url="", dest_url="", amount_nah=0,
        cfg=None, bridge_address="", limit=DEFAULT_PEERS_PAGE_LIMIT,
        exclude_cid="", require_free_vault=False,
    ):
        ts = int(now_ts)
        clauses = ["expires_at > ?"]
        params = [ts]
        if source_url:
            clauses.append("source_station_url = ?")
            params.append(source_url)
        if dest_url:
            clauses.append("dest_station_url = ?")
            params.append(dest_url)
        if bridge_address:
            clauses.append("bridge_address = ?")
            params.append(bridge_address)

        rows = cur.execute(
            f"SELECT * FROM bridge_quotes WHERE {' AND '.join(clauses)} "
            f"ORDER BY fee_ppm ASC, available_nah DESC, updated_at DESC",
            tuple(params),
        ).fetchall()

        min_ch_fl = (
            max(int(getattr(cfg, "min_transfer_nah", DEFAULT_MIN_TRANSFER_NAH)), int(getattr(cfg, "min_channel_htlc_nah", DEFAULT_MIN_CHANNEL_HTLC_NAH)))
            if cfg is not None else DEFAULT_MIN_CHANNEL_HTLC_NAH
        )
        req_amt = max(0, int(amount_nah))
        cap = max(1, int(limit))
        verified_dests = {}
        room_by_addr = {}
        out = []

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
                "bridge_id": r["bridge_id"],
                "bridge_address": b_addr,
                "bridge_pubkey_hex": r["bridge_pubkey_hex"],
                "source_station_url": r["source_station_url"],
                "dest_station_url": d_url,
                "fee_ppm": int(r["fee_ppm"]),
                "min_amount_nah": int(r["min_amount_nah"]),
                "max_amount_nah": int(r["max_amount_nah"]),
                "available_nah": int(win["max_deliver_nah"]),
                "best_bridge_channel_id": rm["best_bridge_channel_id"] if win["channel_ok"] else "",
                "timestamp": int(r["timestamp"]),
                "expires_at": int(r["expires_at"]),
                "schnorr_sig_hex": r["schnorr_sig_hex"],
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
        rt = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph,)).fetchone()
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

        ack_cltv = int(ack_info["cltv_expiry"])
        up_cltv = int(rt["upstream_cltv"])
        req_down = int(down_req or 0)

        if rt["recipient_channel_id"]:
            up_gap = HTLC_CHANNEL_MIN_CLTV_GAP if rt["source_type"] == "CHANNEL" else HTLC_POCKET_MIN_CLTV_GAP
            max_pull = up_cltv - up_gap
            if int(rt["downstream_cltv"]) > 0:
                max_pull = min(max_pull, int(rt["downstream_cltv"]))
            min_pull = ack_cltv + BRIDGE_MIN_CLTV_GAP
            if min_pull > max_pull:
                raise ValueError("Destination lock receipt timeout block does not leave enough safety margin before upstream timeout")
            if rt["route_status"] == "DOWNSTREAM_LOCKED":
                if int(rt["downstream_cltv"]) < min_pull:
                    raise ValueError("2-of-2 account timeout block is too close to destination lock receipt timeout block")
                eff_down = int(rt["downstream_cltv"])
                next_st = "DOWNSTREAM_LOCKED"
            else:
                if req_down > 0:
                    if not (min_pull <= req_down <= max_pull):
                        raise ValueError(f"Connector timeout block ({req_down}) must be between block {min_pull} and block {max_pull}")
                    eff_down = req_down
                else:
                    eff_down = max_pull
                next_st = "UPSTREAM_LOCKED"
        else:
            eff_gap = (
                HTLC_CHANNEL_MIN_CLTV_GAP
                if rt["source_type"] == "CHANNEL"
                else BRIDGE_POCKET_ACK_SAFETY_BLOCKS
            )
            base_down = int(rt["downstream_cltv"]) if int(rt["downstream_cltv"]) > 0 else (up_cltv - eff_gap)
            min_p_down = ack_cltv + BRIDGE_MIN_CLTV_GAP
            if min_p_down > base_down:
                raise ValueError("Destination lock receipt timeout block does not leave enough safety margin before upstream timeout")
            if req_down > 0:
                if not (min_p_down <= req_down <= base_down):
                    raise ValueError(f"Connector timeout block ({req_down}) must be between block {min_p_down} and block {base_down}")
                eff_down = req_down
            else:
                eff_down = base_down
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
        updated = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph,)).fetchone()
        return dict(updated), False

    # === 5. VAULT HEALTH, BOND HINTS & UNIFIED HARVEST OVERVIEW QUERIES ===
    def usable_vault_sats(self, cur, now_ts):
        return sum(
            int(s["sats_value"])
            for s in self.query_unlocked_confirmed_sats_ro(cur, now_ts, exclude_nonterminal_channels=True)
        )

    def query_unlocked_trusted_mempool_sats_ro(self, cur, now_ts, exclude_nonterminal_channels=True):
        """Returns unlocked trusted internal plain-BTC change outputs (e.g. 1-to-2-conf 1P1C/upkeep change) for urgent sweeps."""
        busy = self.collect_busy_vault_outpoints(cur, include_channel_boosts=bool(exclude_nonterminal_channels))
        rows = cur.execute(
            f"SELECT * FROM sat_utxos s "
            f"WHERE s.confirmed_l1 = 0 AND s.locked_until <= ? "
            f"AND {_TRUSTED_MEMPOOL_SAT_SQL} "
            f"AND s.origin_id NOT LIKE 'reorg_%' "
            f"AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = s.outpoint AND d.status = 'CONFIRMING_L1') "
            f"ORDER BY s.sats_value ASC",
            (int(now_ts),),
        ).fetchall()
        return [dict(r) for r in rows if r["outpoint"] not in busy]

    @staticmethod
    def trusted_mempool_vault_sats_ro(cur):
        """Returns unconfirmed plain-BTC Vault change from maintenance, zero-BTC exits & priority/guard sweeps."""
        return int(cur.execute(
            f"SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s "
            f"WHERE s.confirmed_l1 = 0 AND {_TRUSTED_MEMPOOL_SAT_SQL} "
            f"AND s.origin_id NOT LIKE 'reorg_%' "
            f"AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = s.outpoint AND d.status = 'CONFIRMING_L1')"
        ).fetchone()[0])

    @staticmethod
    def confirmed_accreted_carrier_sats_ro(cur):
        return int(cur.execute(
            "SELECT COALESCE(SUM(CASE WHEN v.sats_value > ? THEN (v.sats_value - ?) ELSE 0 END), 0) "
            "FROM vault_utxos v "
            "WHERE v.confirmed_l1 = 1 AND v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
            (INTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, REORG_DEMOTED_MEMPOOL_DEPTH),
        ).fetchone()[0])

    @staticmethod
    def confirmed_vault_bond_sats(cur):
        v_sats = int(cur.execute(
            "SELECT COALESCE(SUM(v.sats_value), 0) FROM vault_utxos v "
            "WHERE v.confirmed_l1 = 1 AND v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
            (REORG_DEMOTED_MEMPOOL_DEPTH,),
        ).fetchone()[0])
        s_sats = int(cur.execute(
            "SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s "
            "WHERE s.confirmed_l1 = 1 AND s.origin_id NOT LIKE 'reorg_%' "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = s.outpoint AND d.status = 'CONFIRMING_L1')"
        ).fetchone()[0])
        return v_sats + s_sats

    @staticmethod
    def effective_vault_bond_sats(cur):
        """Includes 3-conf Vault coins plus <=4-hop trusted internal mempool Vault change for self-peer parity."""
        v_sats = int(cur.execute(
            "SELECT COALESCE(SUM(v.sats_value), 0) FROM vault_utxos v "
            "WHERE (v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= ?)) "
            "AND v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
            (MAX_VAULT_MEMPOOL_DEPTH, REORG_DEMOTED_MEMPOOL_DEPTH),
        ).fetchone()[0])
        s_sats = int(cur.execute(
            f"SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s "
            f"WHERE (s.confirmed_l1 = 1 OR {_TRUSTED_MEMPOOL_SAT_SQL}) "
            f"AND s.origin_id NOT LIKE 'reorg_%' "
            f"AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = s.outpoint AND d.status = 'CONFIRMING_L1')"
        ).fetchone()[0])
        return v_sats + s_sats

    @staticmethod
    def query_bond_utxo_hints(cur, limit=MAX_BOND_UTXO_HINTS):
        """Includes top confirmed Vault nah/BTC coins plus trusted internal mempool change for 4-hop verifiers."""
        cap = max(1, min(MAX_BOND_UTXO_HINTS, int(limit)))
        v_rows = cur.execute(
            "SELECT outpoint FROM vault_utxos v "
            "WHERE (v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= ?)) "
            "AND v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1') "
            "ORDER BY v.confirmed_l1 DESC, v.nah_amount DESC, v.sats_value DESC LIMIT ?",
            (MAX_VAULT_MEMPOOL_DEPTH, REORG_DEMOTED_MEMPOOL_DEPTH, cap),
        ).fetchall()
        s_rows = cur.execute(
            f"SELECT outpoint FROM sat_utxos s "
            f"WHERE (s.confirmed_l1 = 1 OR {_TRUSTED_MEMPOOL_SAT_SQL}) "
            f"AND s.origin_id NOT LIKE 'reorg_%' "
            f"AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = s.outpoint AND d.status = 'CONFIRMING_L1') "
            f"ORDER BY s.confirmed_l1 DESC, s.sats_value DESC LIMIT ?",
            (cap,),
        ).fetchall()

        half = (cap + 1) // 2
        out = [r[0] for r in v_rows[:half]]
        for r in s_rows:
            if len(out) >= cap:
                break
            if r[0] not in out:
                out.append(r[0])
        for r in v_rows[half:]:
            if len(out) >= cap:
                break
            if r[0] not in out:
                out.append(r[0])
        return out

    @staticmethod
    def query_unconfirmed_vault_totals_ro(cur):
        unconf_nah = int(cur.execute(
            "SELECT COALESCE(SUM(v.nah_amount), 0) FROM vault_utxos v "
            "WHERE v.confirmed_l1 = 0 AND v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
            (REORG_DEMOTED_MEMPOOL_DEPTH,),
        ).fetchone()[0])
        unconf_v_excess_sats = int(cur.execute(
            "SELECT COALESCE(SUM(CASE WHEN v.sats_value > ? THEN (v.sats_value - ?) ELSE 0 END), 0) "
            "FROM vault_utxos v "
            "WHERE v.confirmed_l1 = 0 AND v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
            (INTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, REORG_DEMOTED_MEMPOOL_DEPTH),
        ).fetchone()[0])
        unconf_sats = int(cur.execute(
            "SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s "
            "WHERE s.confirmed_l1 = 0 AND s.origin_id NOT LIKE 'reorg_%'"
        ).fetchone()[0])
        return unconf_nah, (unconf_sats + unconf_v_excess_sats)

    def query_confirmed_sweepable_utxos(
        self, cur, now_ts, dual_lock_sec=DUAL_OPEN_LOCK_SECONDS,
        include_unclaimed_inflow_hold=True,
    ):
        ts = int(now_ts)
        busy = self.collect_busy_vault_outpoints(cur, include_channel_boosts=True)
        v_rows = cur.execute(
            "SELECT v.* FROM vault_utxos v "
            "WHERE v.confirmed_l1 = 1 AND v.locked_until <= ? AND v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1') "
            "ORDER BY EXISTS (SELECT 1 FROM external_vault_inflows e WHERE e.outpoint = v.outpoint "
            "AND e.claimed_deposit_id = '' AND e.hold_exempt = 0) ASC, "
            "v.nah_amount DESC",
            (ts, REORG_DEMOTED_MEMPOOL_DEPTH),
        ).fetchall()
        conf_vault = [dict(r) for r in v_rows if r["outpoint"] not in busy]

        s_rows = cur.execute(
            "SELECT * FROM sat_utxos s "
            "WHERE s.confirmed_l1 = 1 AND s.locked_until <= ? AND s.origin_id NOT LIKE 'reorg_%' "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = s.outpoint AND d.status = 'CONFIRMING_L1') "
            "ORDER BY s.sats_value DESC",
            (ts,),
        ).fetchall()
        conf_sats = [dict(r) for r in s_rows if r["outpoint"] not in busy]

        tot_liab = self.total_pocket_liabilities(cur)
        dual_hold = int(cur.execute(
            "SELECT COALESCE(SUM(inbound_grant_nah), 0) FROM channels "
            "WHERE status = 'PRESIGNED_DUAL' AND created_at >= ?",
            (ts - int(dual_lock_sec),),
        ).fetchone()[0])
        inflow_hold = self.unclaimed_inflow_hold_nah(cur, ts) if include_unclaimed_inflow_hold else 0
        return conf_vault, conf_sats, tot_liab, (dual_hold + inflow_hold)

    def compute_station_status(
        self, cur, cfg, now_ts, *,
        eff_v=None, tot_l=None, u_sats=None, mem_sats=None, hold_until=None,
    ):
        ts = int(now_ts)
        if eff_v is None:
            lock_sec = int(getattr(cfg, "prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS)) if cfg is not None else DEFAULT_PREP_LOCK_SECONDS
            eff_v = self.effective_vault_nah(cur, ts, lock_sec)
        else:
            eff_v = int(eff_v)
        tot_l = self.total_pocket_liabilities(cur) if tot_l is None else int(tot_l)

        if eff_v < tot_l:
            gap = tot_l - eff_v
            return (
                "RESERVE_DEFICIT",
                f"URGENT: Deposit at least {gap:,} nah to the Station Vault immediately to restore 100% 1-for-1 user Pocket backing.",
            )

        if hold_until is None:
            m_row = cur.execute("SELECT restore_hold_until FROM station_metrics WHERE id = 1").fetchone()
            hold_until = int(m_row[0]) if m_row is not None else 0
        else:
            hold_until = int(hold_until)

        if hold_until > ts:
            hrs = max(1, (hold_until - ts + 3599) // 3600)
            return (
                "RESTORE_HOLD",
                f"Backup restore safety pause active (~{hrs}h remaining on automatic Cold sweeps while accounts verify).",
            )

        u_sats = self.usable_vault_sats(cur, ts) if u_sats is None else int(u_sats)
        mem_sats = self.trusted_mempool_vault_sats_ro(cur) if mem_sats is None else int(mem_sats)
        low_sats = cfg.effective_low_sats_alert() if (cfg is not None and hasattr(cfg, "effective_low_sats_alert")) else max(VAULT_EMERGENCY_SATS, DEFAULT_LOW_USABLE_SATS_ALERT)
        if (u_sats + mem_sats) < low_sats:
            if eff_v == 0 and u_sats == 0 and mem_sats == 0 and not self.has_prior_user_activity_ro(cur):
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
        low_nah = cfg.effective_low_nahs_alert() if (cfg is not None and hasattr(cfg, "effective_low_nahs_alert")) else DEFAULT_LOW_FREE_NAHS_ALERT
        if low_nah > 0 and free_n < low_nah:
            if eff_v == 0 and not self.has_prior_user_activity_ro(cur):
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

    def _compute_ops_snapshot_ro(
        self, cur, cfg, now_ts, eff_v, tot_l, v_cnt, u_sats=None, mem_sats=None
    ):
        ts = int(now_ts)
        m_row = cur.execute("SELECT * FROM station_metrics WHERE id = 1").fetchone()
        hold_until = int(m_row["restore_hold_until"]) if m_row is not None else 0
        st_code, st_note = self.compute_station_status(
            cur, cfg, ts, eff_v=eff_v, tot_l=tot_l,
            u_sats=u_sats, mem_sats=mem_sats, hold_until=hold_until,
        )
        surge_bps = self.get_decayed_surge_bps(cur, ts)
        act_pockets = self.nonzero_pockets_count(cur)
        dyn_fl = self.effective_new_pocket_floor_nah(cur, cfg)

        pub_u = str(getattr(cfg, "public_url", "") or "") if cfg is not None else ""
        ver_peers = self.count_verified_peers_ro(cur, cfg, ts)
        if not pub_u:
            act_bridges = 0
        else:
            min_bn = int(getattr(cfg, "min_peer_bond_nahs", DEFAULT_MIN_PEER_BOND_NAHS)) if cfg is not None else DEFAULT_MIN_PEER_BOND_NAHS
            min_bs = int(getattr(cfg, "min_peer_bond_sats", DEFAULT_MIN_PEER_BOND_SATS)) if cfg is not None else DEFAULT_MIN_PEER_BOND_SATS
            raw_bq_cnt = int(cur.execute(
                "SELECT COUNT(*) FROM bridge_quotes bq "
                "JOIN peer_stations ps ON ps.station_url = bq.dest_station_url "
                "WHERE bq.source_station_url = ? AND bq.expires_at > ? "
                "AND ps.por_solvent = 1 AND ps.fail_count < ? "
                "AND ps.confirmed_bond_nahs >= ? AND ps.confirmed_bond_sats >= ? "
                "AND ps.verified_at >= ?",
                (pub_u, ts, PEER_MAX_CONSEC_FAILS, min_bn, min_bs, ts - PEER_STALE_MAX_AGE_SECONDS),
            ).fetchone()[0])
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
        vtx_miner_30d = int(cur.execute(
            "SELECT COALESCE(SUM(fee_sats), 0) FROM vault_txs "
            "WHERE status != 'REVERTED' AND tx_kind != 'REFUND' AND created_at >= ?",
            (cutoff_30d,),
        ).fetchone()
        [0])
        spons_row = cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(fee_sats), 0) FROM pending_withdrawals "
            "WHERE is_sponsored = 1 AND status IN ('BROADCASTING', 'COMPLETED', 'CONFIRMED_L1') "
            "AND created_at >= ?",
            (cutoff_30d,),
        ).fetchone()
        miner_30d = vtx_miner_30d + int(spons_row[0]) * EXTERNAL_CARRIER_SATS + int(spons_row[1])

        inflow_hold = self.unclaimed_inflow_hold_nah(cur, ts)
        min_por_bps = int(getattr(cfg, "min_por_reserve_bps", DEFAULT_MIN_POR_RESERVE_BPS)) if cfg is not None else DEFAULT_MIN_POR_RESERVE_BPS
        hr = compute_por_lease_headroom_nah(max(0, eff_v - inflow_hold), tot_l, min_por_bps, max(1, v_cnt))

        return {
            "status": st_code,
            "status_note": st_note,
            "sponsored_surge_bps": surge_bps,
            "active_pockets": act_pockets,
            "effective_new_pocket_floor_nah": dyn_fl,
            "verified_peer_stations": ver_peers,
            "active_bridge_quotes": act_bridges,
            "restore_hold_active": bool(hold_until > ts),
            "restore_hold_until": hold_until,
            "por_lease_headroom": hr,
            "transfers_30d_count": int(tr_30d[0]),
            "volume_30d_nah": int(tr_30d[1]),
            "earned_operator_fees_30d_nah": int(tr_30d[2]),
            "earned_ceremony_sats_30d": int(tr_30d[3]),
            "vault_miner_fees_30d_sats": miner_30d,
            "lifetime_transfers_count": int(m_row["lifetime_transfers_count"]) if m_row else 0,
            "lifetime_volume_nah": int(m_row["lifetime_volume_nah"]) if m_row else 0,
            "lifetime_earned_fee_nah": int(m_row["lifetime_earned_fee_nah"]) if m_row else 0,
            "lifetime_earned_fee_sats": int(m_row["lifetime_earned_fee_sats"]) if m_row else 0,
            "lifetime_vault_miner_fees_sats": int(m_row["lifetime_vault_miner_fees_sats"]) if m_row else 0,
            "total_cold_swept_nahs": int(m_row["total_cold_swept_nahs"]) if m_row else 0,
            "total_cold_swept_sats": int(m_row["total_cold_swept_sats"]) if m_row else 0,
            "announced_beacon_url": str(m_row["announced_beacon_url"] or "") if m_row else "",
        }

    def query_dashboard_stats(self, cur, now_ts, cfg=None):
        ts = int(now_ts)
        lock_sec = int(getattr(cfg, "prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS)) if cfg is not None else DEFAULT_PREP_LOCK_SECONDS
        eff_v = self.effective_vault_nah(cur, ts, lock_sec)
        tot_l = self.total_pocket_liabilities(cur)
        u_sats = self.usable_vault_sats(cur, ts)
        mem_sats = self.trusted_mempool_vault_sats_ro(cur)
        acc_sats = self.confirmed_accreted_carrier_sats_ro(cur)
        b_sats = self.confirmed_vault_bond_sats(cur)

        v_cnt = self.count_effective_vault_packets_ro(cur)
        conf_v_cnt = int(cur.execute(
            "SELECT COUNT(*) FROM vault_utxos v "
            "WHERE v.confirmed_l1 = 1 AND v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
            (REORG_DEMOTED_MEMPOOL_DEPTH,),
        ).fetchone()[0])
        s_cnt = int(cur.execute(
            "SELECT COUNT(*) FROM sat_utxos WHERE confirmed_l1 = 1 AND origin_id NOT LIKE 'reorg_%'"
        ).fetchone()[0])
        ch_row = cur.execute(
            f"SELECT COUNT(*), COALESCE(SUM(station_nah), 0) FROM channels "
            f"WHERE status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} "
            f"AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL')"
        ).fetchone()
        act_ch, ch_st_nahs = int(ch_row[0]), int(ch_row[1])

        ops = self._compute_ops_snapshot_ro(
            cur, cfg, ts, eff_v, tot_l, v_cnt, u_sats=u_sats, mem_sats=mem_sats
        )
        return {
            "eff_vault": eff_v,
            "tot_liab": tot_l,
            "ch_st_nahs": ch_st_nahs,
            "usable_sats": u_sats,
            "trusted_mempool_sats": mem_sats,
            "accreted_carrier_sats": acc_sats,
            "confirmed_bond_sats": b_sats,
            "vault_count": conf_v_cnt,
            "sat_count": s_cnt,
            "active_ch": act_ch,
            "bond_utxo_hints": self.query_bond_utxo_hints(cur),
            "ops_30d": ops,
        }

    def query_station_report(self, cur, cfg, now_ts, vault_address=""):
        stats = self.query_dashboard_stats(cur, now_ts, cfg=cfg)
        ops = stats["ops_30d"]
        eff_v = int(stats["eff_vault"])
        tot_l = int(stats["tot_liab"])
        return {
            "vault_address": vault_address,
            "vault_nahs": eff_v,
            "pocket_liabilities_nahs": tot_l,
            "free_unallocated_nahs": max(0, eff_v - tot_l),
            "channel_station_nahs": int(stats["ch_st_nahs"]),
            "usable_sats": int(stats["usable_sats"]),
            "trusted_mempool_sats": int(stats["trusted_mempool_sats"]),
            "accreted_carrier_sats": int(stats["accreted_carrier_sats"]),
            "confirmed_bond_sats": int(stats["confirmed_bond_sats"]),
            "confirmed_vault_packets": int(stats["vault_count"]),
            "confirmed_sat_utxos": int(stats["sat_count"]),
            "active_channels": int(stats["active_ch"]),
            **ops,
        }


__all__ = [
    "PEER_MIN_REANNOUNCE_SECONDS", "PEER_STALE_MAX_AGE_SECONDS",
    "READONLY_POOL_MAX", "StationDB", "open_readonly_sqlite_conn",
]


if __name__ == "__main__":
    print(f"nah_back_storage.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
