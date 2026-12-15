#!/usr/bin/env python3
"""nah_back_data.py (v8.0 — StationDB WAL/RO SQLite Engine, MVCC PoR Sync, Ledger & Rollbacks)
Crash-safe WAL synchronous=FULL SQLite engine, UTXO/lock/pocket/route/peer CRUD, rollbacks & pruning."""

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
    EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS,
    MAX_CIRCULATING_NAHS, MAX_VAULT_MEMPOOL_DEPTH,
    OFFCHAIN_SETTLE_CLTV_BUFFER, REORG_DEMOTED_MEMPOOL_DEPTH, RUNE_BLOCK,
    SQLITE_SCHEMA_VERSION, STATION_VERSION, SURGE_BASE_BPS,
    TERMINAL_CHANNEL_STATUSES_SQL, assert_not_symlink, chmod_0600_quietly,
    close_quietly, compact_json, extract_raw_tx_input_ops,
    format_transfer_record, is_hex64, json_loads_or, normalize_p2tr_address,
    parse_strict_hex, parse_strict_int, project_row, resolve_safe_path,
    sha256, sign_ephemeral_receipt, verify_htlc_preimage,
)
from nah_back_rules import (
    DEFAULT_MAX_BRIDGES_PER_ADDRESS, DEFAULT_MAX_BRIDGES_PER_DEST,
    DEFAULT_MAX_TRACKED_BRIDGES, DEFAULT_PEERS_PAGE_LIMIT,
    DEFAULT_PREP_LOCK_SECONDS, EVICTION_PENALTY_SECONDS,
    MICRO_RECEIPT_RETENTION_SECONDS, PEER_MAX_CONSEC_FAILS,
    PEER_MIN_REANNOUNCE_SECONDS, PEER_STALE_MAX_AGE_SECONDS,
    PRESIGNED_TTL_SECONDS, REORG_WATCH_WINDOW_SECONDS,
    TERMINAL_RETENTION_SECONDS, append_refund_candidate_json,
    append_unique_urls, cfg_or_default, clamp_carrier_fee_sats,
    compute_dynamic_pocket_floor_nah, compute_htlc_cancel_settlement,
    compute_por_lease_headroom_nah, decay_sponsored_surge_bps,
    effective_min_channel_htlc_nah, effective_route_downstream_cltv,
    evaluate_bridge_quote_window, evaluate_vault_reserve_status,
    extract_utxo_txid_vout, is_acked_bridge_timeout_route,
    normalize_peer_station_url, parse_change_candidates_json,
    parse_packed_sat_ops, parse_refund_candidates_json,
    ratchet_sponsored_surge_bps, route_has_lock_ack, score_station_candidate,
    sign_htlc_lock_ack, unpack_treasury_meta_json,
    validate_bridge_lock_ack_for_route,
)
from nah_back_vault import IncrementalPorMerkleTree, resolve_por_tree_view

# ==============================================================================
# IMMUTABLE SQL PREDICATES & COMPACT SCHEMA (VERSION 800)
# ==============================================================================
READONLY_POOL_MAX = 8


def _not_confirming_dep_sql(alias):
    return f"NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = {alias}.outpoint AND d.status = 'CONFIRMING_L1')"


NOT_CONFIRMING_V_DEPOSIT_SQL = _not_confirming_dep_sql("v")
NOT_CONFIRMING_S_DEPOSIT_SQL = _not_confirming_dep_sql("s")
CONFIRMED_VAULT_V_SQL = (
    f"v.confirmed_l1 = 1 AND v.mempool_depth < {REORG_DEMOTED_MEMPOOL_DEPTH} AND {NOT_CONFIRMING_V_DEPOSIT_SQL}"
)
EFFECTIVE_VAULT_V_SQL = (
    f"(v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= {MAX_VAULT_MEMPOOL_DEPTH})) "
    f"AND v.mempool_depth < {REORG_DEMOTED_MEMPOOL_DEPTH} AND {NOT_CONFIRMING_V_DEPOSIT_SQL}"
)
_TRUSTED_MEMPOOL_SAT_SQL = (
    "(EXISTS (SELECT 1 FROM vault_txs vt WHERE vt.vtx_id = s.origin_id AND vt.status = 'MEMPOOL' AND vt.tx_kind != 'REFUND') "
    "OR EXISTS (SELECT 1 FROM pending_withdrawals pw WHERE pw.withdrawal_id = s.origin_id AND pw.is_sponsored = 1 AND pw.status IN ('BROADCASTING', 'COMPLETED')) "
    "OR s.origin_id LIKE '1p1c_%' OR s.origin_id LIKE 'pen_%' OR s.origin_id LIKE 'csv_%' OR s.origin_id LIKE 'htlc_%')"
)
_VALID_SAT_S_SQL = f"s.origin_id NOT LIKE 'reorg_%' AND {NOT_CONFIRMING_S_DEPOSIT_SQL}"
_CONFIRMED_SAT_S_SQL = f"s.confirmed_l1 = 1 AND {_VALID_SAT_S_SQL}"
_EFFECTIVE_SAT_S_SQL = f"(s.confirmed_l1 = 1 OR {_TRUSTED_MEMPOOL_SAT_SQL}) AND {_VALID_SAT_S_SQL}"

INBOUND_POCKET_HTLC_WHERE = (
    "recipient_channel_id = '' AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')"
)
POR_OUTBOUND_POCKET_HTLC_WHERE = (
    "source_type = 'POCKET' AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')"
)
_POR_INBOUND_CH_TO_POCKET_WHERE = f"source_type = 'CHANNEL' AND {INBOUND_POCKET_HTLC_WHERE}"
ACTIVE_OR_LIVE_DRAFT_SQL = (
    "NOT (status = 'PRESIGNED' AND created_at < ?) AND NOT (status = 'PRESIGNED_DUAL' AND created_at < ?)"
)
OPEN_CHANNELS_WHERE_SQL = (
    f"status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL')"
)
_VERIFIED_PEER_SQL = (
    "{p}por_solvent = 1 AND {p}fail_count < ? AND {p}confirmed_bond_nahs >= ? "
    "AND {p}confirmed_bond_sats >= ? AND {p}free_unallocated_nahs >= 0 AND {p}verified_at >= ?"
)

_ACTIVITY_TABLES = ("l1_deposits", "pockets", "channels", "pending_withdrawals", "htlc_routes", "transfers")
_CHANNEL_CHANGE_JSON_COLS = ("closing_sat_change_json", "station_delayed_changes_json", "htlc_changes_json")
_PEER_ROW_STR_KEYS = ("station_url", "channel_pubkey_hex", "channel_station_address", "vault_address")
_PEER_ROW_INT_KEYS = (
    "send_fee_ppm", "dual_open_fee_sats", "l1_exit_fee_sats", "free_unallocated_nahs",
    "confirmed_bond_nahs", "confirmed_bond_sats", "fail_count", "verified_at",
)
_BRIDGE_QUOTE_STR_KEYS = (
    "bridge_id", "bridge_address", "bridge_pubkey_hex",
    "source_station_url", "dest_station_url", "schnorr_sig_hex",
)
_BRIDGE_QUOTE_INT_KEYS = ("fee_ppm", "min_amount_nah", "max_amount_nah", "timestamp", "expires_at")
_LIFETIME_METRIC_KEYS = (
    "lifetime_transfers_count", "lifetime_volume_nah", "lifetime_earned_fee_nah",
    "lifetime_earned_fee_sats", "lifetime_vault_miner_fees_sats",
    "total_cold_swept_nahs", "total_cold_swept_sats",
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS station_metrics (
id INTEGER PRIMARY KEY CHECK (id = 1), por_seq INTEGER NOT NULL DEFAULT 1,
nonzero_pockets_count INTEGER NOT NULL DEFAULT 0, sponsored_surge_bps INTEGER NOT NULL DEFAULT 10000,
sponsored_surge_updated_at INTEGER NOT NULL DEFAULT 0, announced_beacon_url TEXT NOT NULL DEFAULT '',
lifetime_transfers_count INTEGER NOT NULL DEFAULT 0, lifetime_volume_nah INTEGER NOT NULL DEFAULT 0,
lifetime_earned_fee_nah INTEGER NOT NULL DEFAULT 0, lifetime_earned_fee_sats INTEGER NOT NULL DEFAULT 0,
lifetime_vault_miner_fees_sats INTEGER NOT NULL DEFAULT 0, total_cold_swept_nahs INTEGER NOT NULL DEFAULT 0,
total_cold_swept_sats INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS por_dirty_addrs (address TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS vault_utxos (
outpoint TEXT PRIMARY KEY, txid TEXT NOT NULL, vout INTEGER NOT NULL, nah_amount INTEGER NOT NULL,
sats_value INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0, mempool_depth INTEGER NOT NULL DEFAULT 0,
trusted_internal INTEGER NOT NULL DEFAULT 1, confirmed_l1 INTEGER NOT NULL DEFAULT 0,
origin_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_vault_utxos_origin ON vault_utxos(origin_id);
CREATE INDEX IF NOT EXISTS idx_vault_utxos_txid ON vault_utxos(txid);
CREATE TABLE IF NOT EXISTS sat_utxos (
outpoint TEXT PRIMARY KEY, txid TEXT NOT NULL, vout INTEGER NOT NULL, sats_value INTEGER NOT NULL,
locked_until INTEGER NOT NULL DEFAULT 0, confirmed_l1 INTEGER NOT NULL DEFAULT 0,
origin_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_sat_utxos_origin ON sat_utxos(origin_id);
CREATE INDEX IF NOT EXISTS idx_sat_utxos_txid ON sat_utxos(txid);
CREATE TABLE IF NOT EXISTS spent_outpoints (outpoint TEXT PRIMARY KEY, spent_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_spent_outpoints_ts ON spent_outpoints(spent_at);
CREATE TABLE IF NOT EXISTS blacklisted_outpoints (
outpoint TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '',
created_at INTEGER NOT NULL DEFAULT 0, last_checked_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS user_outpoint_locks (
outpoint TEXT PRIMARY KEY, user_address TEXT NOT NULL, channel_id TEXT NOT NULL DEFAULT '',
withdrawal_id TEXT NOT NULL DEFAULT '', verified_owner INTEGER NOT NULL DEFAULT 0,
locked_until INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_user_locks_ch ON user_outpoint_locks(channel_id);
CREATE INDEX IF NOT EXISTS idx_user_locks_wd ON user_outpoint_locks(withdrawal_id);
CREATE TABLE IF NOT EXISTS pockets (
address TEXT PRIMARY KEY, nah_balance INTEGER NOT NULL DEFAULT 0, next_nonce INTEGER NOT NULL DEFAULT 1,
cooldown_until INTEGER NOT NULL DEFAULT 0, withdraw_cooldown_until INTEGER NOT NULL DEFAULT 0,
updated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS l1_deposits (
deposit_id TEXT PRIMARY KEY, outpoint TEXT NOT NULL UNIQUE, txid TEXT NOT NULL, vout INTEGER NOT NULL,
depositor_address TEXT NOT NULL, amount_nah INTEGER NOT NULL, sats_value INTEGER NOT NULL,
raw_tx_hex TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_l1_deposits_addr_st ON l1_deposits(depositor_address, status);
CREATE INDEX IF NOT EXISTS idx_l1_deposits_status ON l1_deposits(status);
CREATE TABLE IF NOT EXISTS pending_withdrawals (
withdrawal_id TEXT PRIMARY KEY, user_address TEXT NOT NULL, amount_nah INTEGER NOT NULL,
operator_fee_nah INTEGER NOT NULL DEFAULT 0, vault_change_nah INTEGER NOT NULL DEFAULT 0,
fee_sats INTEGER NOT NULL, station_fee_sats INTEGER NOT NULL DEFAULT 0, is_sponsored INTEGER NOT NULL DEFAULT 0,
user_sat_outpoints_json TEXT NOT NULL DEFAULT '[]', vault_sat_outpoints_json TEXT NOT NULL DEFAULT '[]',
vault_sat_inputs_meta_json TEXT NOT NULL DEFAULT '[]', vault_outpoints_json TEXT NOT NULL DEFAULT '[]',
vault_inputs_meta_json TEXT NOT NULL DEFAULT '[]', vault_nah_changes_json TEXT NOT NULL DEFAULT '[]',
vault_sat_recycle_json TEXT NOT NULL DEFAULT '', vault_next_depth INTEGER NOT NULL DEFAULT 1,
txid TEXT NOT NULL, inputs_json TEXT NOT NULL DEFAULT '[]', outputs_json TEXT NOT NULL DEFAULT '[]',
sighashes_vault_json TEXT NOT NULL DEFAULT '[]', sighashes_user_json TEXT NOT NULL DEFAULT '[]',
raw_tx_hex TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0,
created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_pending_w_addr_st ON pending_withdrawals(user_address, status);
CREATE INDEX IF NOT EXISTS idx_pending_w_status ON pending_withdrawals(status);
CREATE INDEX IF NOT EXISTS idx_pending_w_txid ON pending_withdrawals(txid);
CREATE TABLE IF NOT EXISTS channels (
channel_id TEXT PRIMARY KEY, user_address TEXT NOT NULL, user_pubkey TEXT NOT NULL,
funding_address TEXT NOT NULL, funding_txid TEXT NOT NULL, funding_vout INTEGER NOT NULL,
funding_sats INTEGER NOT NULL, total_nah INTEGER NOT NULL, inbound_grant_nah INTEGER NOT NULL DEFAULT 0,
cumulative_volume_nah INTEGER NOT NULL DEFAULT 0, fee_ppm INTEGER NOT NULL DEFAULT 1,
close_fee_sats INTEGER NOT NULL DEFAULT 330, state_num INTEGER NOT NULL DEFAULT 0,
user_nah INTEGER NOT NULL, station_nah INTEGER NOT NULL, htlc_direction TEXT NOT NULL DEFAULT '',
htlc_amount_nah INTEGER NOT NULL DEFAULT 0, htlc_hash_hex TEXT NOT NULL DEFAULT '',
htlc_cltv_expiry INTEGER NOT NULL DEFAULT 0, current_user_rev_pub TEXT NOT NULL,
latest_user_txid TEXT NOT NULL DEFAULT '', latest_user_tx_hex TEXT NOT NULL DEFAULT '',
latest_station_txid TEXT NOT NULL DEFAULT '', latest_station_tx_hex TEXT NOT NULL DEFAULT '',
open_draft_json TEXT NOT NULL DEFAULT '', pending_funding_hex TEXT NOT NULL DEFAULT '',
closing_holder TEXT NOT NULL DEFAULT '', closing_txid TEXT NOT NULL DEFAULT '',
closing_tx_hex TEXT NOT NULL DEFAULT '', closing_child_hex TEXT NOT NULL DEFAULT '',
closing_sat_outpoint TEXT NOT NULL DEFAULT '', closing_sat_change_json TEXT NOT NULL DEFAULT '',
closing_sat_reconciled INTEGER NOT NULL DEFAULT 0, closing_last_fee_sats INTEGER NOT NULL DEFAULT 0,
closing_started_at INTEGER NOT NULL DEFAULT 0, last_settle_attempt_at INTEGER NOT NULL DEFAULT 0,
station_delayed_swept_txid TEXT NOT NULL DEFAULT '', station_delayed_last_fee INTEGER NOT NULL DEFAULT 0,
station_delayed_extra_sat_op TEXT NOT NULL DEFAULT '', station_delayed_changes_json TEXT NOT NULL DEFAULT '',
htlc_swept_txid TEXT NOT NULL DEFAULT '', htlc_last_fee_sats INTEGER NOT NULL DEFAULT 0,
htlc_extra_sat_op TEXT NOT NULL DEFAULT '', htlc_changes_json TEXT NOT NULL DEFAULT '',
breach_detected_at INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, created_at INTEGER NOT NULL,
updated_at INTEGER NOT NULL, closed_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_channels_user ON channels(user_address, status);
CREATE INDEX IF NOT EXISTS idx_channels_status ON channels(status);
CREATE INDEX IF NOT EXISTS idx_channels_funding ON channels(funding_txid, funding_vout);
CREATE INDEX IF NOT EXISTS idx_channels_faddr ON channels(funding_address);
CREATE TABLE IF NOT EXISTS revocations (
channel_id TEXT NOT NULL, state_num INTEGER NOT NULL, rev_secret_hex TEXT NOT NULL,
revoked_user_txid TEXT NOT NULL, revoked_outputs_json TEXT NOT NULL,
swept_penalty_txid TEXT NOT NULL DEFAULT '', last_fee_sats INTEGER NOT NULL DEFAULT 0,
extra_sat_outpoint TEXT NOT NULL DEFAULT '', penalty_changes_json TEXT NOT NULL DEFAULT '',
PRIMARY KEY (channel_id, state_num));
CREATE INDEX IF NOT EXISTS idx_revocations_txid ON revocations(channel_id, revoked_user_txid);
CREATE TABLE IF NOT EXISTS htlc_routes (
payment_hash_hex TEXT PRIMARY KEY, route_id TEXT NOT NULL, source_type TEXT NOT NULL,
sender_address TEXT NOT NULL, upstream_channel_id TEXT NOT NULL DEFAULT '',
recipient_channel_id TEXT NOT NULL DEFAULT '', recipient_address TEXT NOT NULL,
dest_station_url TEXT NOT NULL DEFAULT '', amount_nah INTEGER NOT NULL, fee_nah INTEGER NOT NULL DEFAULT 0,
bridge_fee_nah INTEGER NOT NULL DEFAULT 0, upstream_cltv INTEGER NOT NULL,
downstream_cltv INTEGER NOT NULL DEFAULT 0, forward_envelope_json TEXT NOT NULL DEFAULT '',
lock_ack_json TEXT NOT NULL DEFAULT '', lock_ack_issued INTEGER NOT NULL DEFAULT 0,
preimage_hex TEXT NOT NULL DEFAULT '', settled_transfer_id TEXT NOT NULL DEFAULT '',
route_status TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_sender ON htlc_routes(sender_address, route_status);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_recip ON htlc_routes(recipient_address, route_status);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_rcid ON htlc_routes(recipient_channel_id, route_status);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_status ON htlc_routes(route_status);
CREATE TABLE IF NOT EXISTS transfers (
seq INTEGER PRIMARY KEY AUTOINCREMENT, transfer_id TEXT NOT NULL UNIQUE, sender TEXT NOT NULL,
recipient TEXT NOT NULL, amount_nah INTEGER NOT NULL, operator_fee_nah INTEGER NOT NULL DEFAULT 0,
station_fee_sats INTEGER NOT NULL DEFAULT 0, rail TEXT NOT NULL, receipt_sig_hex TEXT NOT NULL,
created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_transfers_sender ON transfers(sender, seq DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_recip ON transfers(recipient, seq DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_created ON transfers(created_at);
CREATE TABLE IF NOT EXISTS vault_txs (
vtx_id TEXT PRIMARY KEY, tx_kind TEXT NOT NULL, txid TEXT NOT NULL, raw_tx_hex TEXT NOT NULL DEFAULT '',
parent_outpoint TEXT NOT NULL DEFAULT '', parent_meta_json TEXT NOT NULL DEFAULT '',
swept_nah INTEGER NOT NULL DEFAULT 0, swept_sats INTEGER NOT NULL DEFAULT 0,
fee_sats INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, created_at INTEGER NOT NULL,
updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_vault_txs_status ON vault_txs(status);
CREATE INDEX IF NOT EXISTS idx_vault_txs_txid ON vault_txs(txid);
CREATE TABLE IF NOT EXISTS peer_stations (
station_url TEXT PRIMARY KEY, channel_pubkey_hex TEXT NOT NULL UNIQUE,
channel_station_address TEXT NOT NULL, vault_address TEXT NOT NULL UNIQUE,
send_fee_ppm INTEGER NOT NULL, dual_open_fee_sats INTEGER NOT NULL DEFAULT 330,
l1_exit_fee_sats INTEGER NOT NULL, free_unallocated_nahs INTEGER NOT NULL DEFAULT 0,
confirmed_bond_nahs INTEGER NOT NULL DEFAULT 0, confirmed_bond_sats INTEGER NOT NULL DEFAULT 0,
por_solvent INTEGER NOT NULL DEFAULT 1, latency_ms REAL NOT NULL DEFAULT 50.0,
is_sticky INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0,
last_announce_ts INTEGER NOT NULL DEFAULT 0, verified_at INTEGER NOT NULL DEFAULT 0,
last_seen_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_peers_seen ON peer_stations(last_seen_at ASC);
CREATE TABLE IF NOT EXISTS bridge_quotes (
bridge_id TEXT PRIMARY KEY, bridge_address TEXT NOT NULL, bridge_pubkey_hex TEXT NOT NULL,
source_station_url TEXT NOT NULL, dest_station_url TEXT NOT NULL, fee_ppm INTEGER NOT NULL,
min_amount_nah INTEGER NOT NULL, max_amount_nah INTEGER NOT NULL, available_nah INTEGER NOT NULL,
timestamp INTEGER NOT NULL, expires_at INTEGER NOT NULL, schnorr_sig_hex TEXT NOT NULL,
updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_bridges_dest ON bridge_quotes(dest_station_url, fee_ppm ASC);
CREATE INDEX IF NOT EXISTS idx_bridges_addr ON bridge_quotes(bridge_address);
CREATE TRIGGER IF NOT EXISTS trg_pockets_ai AFTER INSERT ON pockets BEGIN
UPDATE station_metrics SET nonzero_pockets_count = nonzero_pockets_count + (CASE WHEN NEW.nah_balance > 0 THEN 1 ELSE 0 END) WHERE id = 1;
INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT NEW.address WHERE NEW.nah_balance > 0;
END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_au AFTER UPDATE OF nah_balance ON pockets WHEN OLD.nah_balance != NEW.nah_balance BEGIN
UPDATE station_metrics SET nonzero_pockets_count = MAX(0, nonzero_pockets_count + (CASE WHEN NEW.nah_balance > 0 THEN 1 ELSE 0 END) - (CASE WHEN OLD.nah_balance > 0 THEN 1 ELSE 0 END)) WHERE id = 1;
INSERT OR IGNORE INTO por_dirty_addrs (address) VALUES (NEW.address);
END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_ad AFTER DELETE ON pockets BEGIN
UPDATE station_metrics SET nonzero_pockets_count = MAX(0, nonzero_pockets_count - (CASE WHEN OLD.nah_balance > 0 THEN 1 ELSE 0 END)) WHERE id = 1;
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


# === 1. LOW-LEVEL SQLITE HELPERS, CONFLICTS & CRASH-SAFE READ-ONLY CONNECTIONS ===
def sql_int_ro(cur, sql, params=()):
    row = cur.execute(sql, params).fetchone()
    return int(row[0] or 0) if row is not None else 0


def lock_expiry_cutoffs(now_ts, dual_lock_sec):
    ts = int(now_ts)
    return ts, ts - int(dual_lock_sec), ts - PRESIGNED_TTL_SECONDS


def _sum_htlc_routes_ro(cur, expr, where_sql, params=()):
    return sql_int_ro(cur, f"SELECT COALESCE(SUM({expr}), 0) FROM htlc_routes WHERE {where_sql}", params)


def _row_by_pk_ro(cur, table, pk_col, raw_val, *, lower=True, extra_col="", extra_val=""):
    key = str(raw_val or "").strip()
    if lower:
        key = key.lower()
    if not key:
        return None
    if extra_col and extra_val:
        return cur.execute(
            f"SELECT * FROM {table} WHERE {pk_col} = ? AND {extra_col} = ?",
            (key, str(extra_val).strip().upper()),
        ).fetchone()
    return cur.execute(f"SELECT * FROM {table} WHERE {pk_col} = ?", (key,)).fetchone()


def _any_sql_hit(cur, probes):
    return any(cur.execute(sql, params).fetchone() is not None for sql, params in probes)


def _is_vault_coin_outpoint_ro(cur, op):
    return _any_sql_hit(cur, ((f"SELECT 1 FROM {t} WHERE outpoint = ? LIMIT 1", (op,)) for t in ("vault_utxos", "sat_utxos")))


def _user_outpoint_conflict_ro(cur, outpoint, now_ts, caller_addr="", exclude_cid=""):
    tx_low, vo_i = extract_utxo_txid_vout(outpoint)
    if not tx_low or vo_i < 0:
        return "", "INVALID"
    op = f"{tx_low}:{vo_i}"
    if cur.execute("SELECT 1 FROM blacklisted_outpoints WHERE outpoint = ? LIMIT 1", (op,)).fetchone():
        return op, "BLACKLISTED"
    excl = str(exclude_cid or "").strip()
    if _is_vault_coin_outpoint_ro(cur, op) or _any_sql_hit(cur, (
        ("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (op,)),
        ("SELECT 1 FROM l1_deposits WHERE outpoint = ? AND status != 'FAILED' LIMIT 1", (op,)),
        (
            "SELECT 1 FROM channels WHERE funding_txid = ? AND funding_vout = ? "
            "AND channel_id != ? AND status NOT IN ('PRESIGNED', 'INVALID_FUNDING') LIMIT 1",
            (tx_low, vo_i, excl),
        ),
        ("SELECT 1 FROM vault_txs WHERE tx_kind = 'REFUND' AND parent_outpoint = ? AND status != 'REVERTED' LIMIT 1", (op,)),
    )):
        return op, "BUSY"

    lk = _row_by_pk_ro(cur, "user_outpoint_locks", "outpoint", op)
    if lk is not None and int(lk["locked_until"]) > int(now_ts):
        if excl and lk["channel_id"] == excl:
            return op, ""
        if int(lk["verified_owner"]) == 1 or (caller_addr and lk["user_address"] == caller_addr.strip().lower()):
            return op, "BUSY"
    return op, ""


def _origin_match_clause(origin_id, txid=""):
    orig, tx_l = str(origin_id or ""), str(txid or "").strip().lower()
    return ("(origin_id = ? OR txid = ?)", (orig, tx_l)) if tx_l else ("origin_id = ?", (orig,))


def _iter_change_json_txids(*raw_jsons):
    for raw_j in raw_jsons:
        for c in parse_change_candidates_json(raw_j):
            yield c["txid"]


def _get_formatted_transfer_ro(cur, tid, station_pubkey_hex=""):
    row = _row_by_pk_ro(cur, "transfers", "transfer_id", tid)
    return format_transfer_record(row, station_pubkey_hex=station_pubkey_hex) if row is not None else None


def _upsert_vault_coin_db(
    cur, table, txid, vout, sats_value, confirmed_l1, origin_id,
    now_ts, skip_if_spent, reset_lock, is_demote, label, *,
    nah_amount=None, mempool_depth=0, trusted_internal=1,
):
    sats_i = int(sats_value)
    if sats_i < INTERNAL_CARRIER_SATS:
        return False
    tx_low = parse_strict_hex(txid, 32, f"{label} transaction ID").hex()
    vo_i = parse_strict_int(vout, f"{label} output number", 0, 65535)
    op = f"{tx_low}:{vo_i}"
    if skip_if_spent and cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ?", (op,)).fetchone():
        return False
    if nah_amount is None and cur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ?", (op,)).fetchone():
        return False

    conf_i = 1 if int(confirmed_l1) else 0
    ex = cur.execute(f"SELECT locked_until, confirmed_l1 FROM {table} WHERE outpoint = ?", (op,)).fetchone()
    eff_conf = conf_i if ex is None else (0 if is_demote else (1 if (conf_i or int(ex["confirmed_l1"]) == 1) else 0))
    eff_orig = "" if eff_conf else str(origin_id or "")
    eff_lock = 0 if (ex is None or reset_lock) else int(ex["locked_until"])
    ts = int(now_ts)

    if nah_amount is not None:
        cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op,))
        eff_depth = 0 if eff_conf else max(0, int(mempool_depth))
        eff_trust = 1 if (eff_conf or int(trusted_internal)) else 0
        cur.execute(
            "INSERT INTO vault_utxos (outpoint, txid, vout, nah_amount, sats_value, "
            "locked_until, mempool_depth, trusted_internal, confirmed_l1, origin_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(outpoint) DO UPDATE SET nah_amount = excluded.nah_amount, "
            "sats_value = excluded.sats_value, locked_until = excluded.locked_until, "
            "mempool_depth = excluded.mempool_depth, trusted_internal = excluded.trusted_internal, "
            "confirmed_l1 = excluded.confirmed_l1, origin_id = excluded.origin_id",
            (op, tx_low, vo_i, int(nah_amount), sats_i, eff_lock, eff_depth, eff_trust, eff_conf, eff_orig, ts),
        )
    else:
        cur.execute(
            "INSERT INTO sat_utxos (outpoint, txid, vout, sats_value, locked_until, confirmed_l1, origin_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(outpoint) DO UPDATE SET sats_value = excluded.sats_value, "
            "locked_until = excluded.locked_until, confirmed_l1 = excluded.confirmed_l1, origin_id = excluded.origin_id",
            (op, tx_low, vo_i, sats_i, eff_lock, eff_conf, eff_orig, ts),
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
    suffixes = ("-wal", "-shm", ".lock") if include_lock else ("-wal", "-shm")
    for sfx in suffixes:
        side = abs_p + sfx
        if os.path.exists(side):
            assert_not_symlink(side)
    return abs_p


def _peer_filter_params(cfg, now_ts):
    c = cfg_or_default(cfg)
    return (
        PEER_MAX_CONSEC_FAILS,
        int(c.min_peer_bond_nahs),
        int(c.min_peer_bond_sats),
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
            f"SELECT {pk_col} FROM {table}{del_w} ORDER BY {order_sql} LIMIT ?)",
            (*args, cnt - int(cap)),
        )


def _try_passive_offline_wal_recovery(abs_db, timeout=5.0):
    wal_p = abs_db + "-wal"
    if not os.path.exists(wal_p):
        return False
    assert_not_symlink(wal_p)
    lk_p, lk_fd = abs_db + ".lock", None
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
    abs_p = _assert_db_files_not_symlink(db_path, include_lock=False)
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


# === 2. MODULE-LEVEL LEDGER, RECONCILIATION, PEER & DASHBOARD ENGINES ===
def _register_l1_deposit_db(
    db, cur, dep_id, dep_info, depositor_addr, raw_hex, c, ts,
    station_priv32=None, coin_unspent_on_l1=True, confirmed_active=False,
    dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS,
):
    clean_dep = normalize_p2tr_address(depositor_addr, "Depositor address")
    db.reject_vault_2of2_destination(cur, clean_dep)
    db.assert_external_inputs_not_station_owned(cur, dep_info["inputs"])

    dep_tx, dep_vo = str(dep_info["txid"]).lower(), int(dep_info["vout"])
    dep_op = f"{dep_tx}:{dep_vo}"
    amt, sats_v = int(dep_info["amount_nah"]), int(dep_info["sats_value"])

    if db.is_known_station_tx_ro(cur, dep_tx):
        raise ValueError("Deposit transaction belongs to an internal Station transaction")

    def _maybe_credit_and_dict(row):
        if row["status"] == "CONFIRMING_L1" and confirmed_active and station_priv32 is not None:
            db.credit_confirmed_l1_deposit_db(
                cur, row, station_priv32, ts,
                dual_lock_sec=dual_lock_sec, cfg=c, coin_unspent_on_l1=coin_unspent_on_l1,
            )
            row = db.get_l1_deposit_ro(cur, row["deposit_id"])
        return dict(row)

    ex = _row_by_pk_ro(cur, "l1_deposits", "outpoint", dep_op)
    if ex is not None and ex["status"] in ("CREDITED", "CONFIRMING_L1"):
        if ex["depositor_address"] != clean_dep or int(ex["amount_nah"]) != amt:
            raise ValueError("Deposit coin is already registered with different details")
        return _maybe_credit_and_dict(ex), True

    for in_tx, in_vo, _ in (dep_info.get("inputs") or ()):
        in_op = f"{str(in_tx).lower()}:{int(in_vo)}"
        lk = _row_by_pk_ro(cur, "user_outpoint_locks", "outpoint", in_op)
        if lk is not None and int(lk["locked_until"]) > ts:
            if (lk["user_address"] == clean_dep and (lk["channel_id"] != "" or lk["withdrawal_id"] != "")) or (
                lk["user_address"] != clean_dep and int(lk["verified_owner"]) == 1
            ):
                raise ValueError(
                    f"Deposit input coin {in_op} is already locked by an active account open or withdrawal"
                )

    eff_dep_id = ex["deposit_id"] if ex is not None else parse_strict_hex(dep_id, 16, "Deposit ID").hex()
    cur_bal = db.pocket_balance_ro(cur, clean_dep)
    db.enforce_pocket_balance_rules(cur, clean_dep, cur_bal, cur_bal + amt, c, allow_over_cap=True)

    owner_tx = dep_info.get("owner_input_txid") or dep_info["input0_txid"]
    owner_vo = dep_info["owner_input_vout"] if dep_info.get("owner_input_txid") else dep_info["input0_vout"]
    owner_op = f"{str(owner_tx).lower()}:{int(owner_vo)}"

    if not confirmed_active:
        lock_exp = ts + PRESIGNED_TTL_SECONDS
        db.lock_user_outpoints_db(cur, clean_dep, (owner_op,), lock_exp, verified_owner=1)
        other_ins = [
            (in_tx, in_vo) for in_tx, in_vo, _ in (dep_info.get("inputs") or ())
            if f"{str(in_tx).lower()}:{int(in_vo)}" != owner_op
        ]
        db.lock_user_outpoints_db(cur, clean_dep, other_ins, lock_exp, verified_owner=0, now_ts=ts)
    else:
        cur.execute(
            "DELETE FROM user_outpoint_locks WHERE outpoint = ? AND verified_owner = 0 AND user_address != ?",
            (owner_op, clean_dep),
        )

    store_hex = "" if confirmed_active else str(raw_hex or "")
    cur.execute(
        "INSERT INTO l1_deposits (deposit_id, outpoint, txid, vout, depositor_address, "
        "amount_nah, sats_value, raw_tx_hex, status, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'CONFIRMING_L1', ?, ?) "
        "ON CONFLICT(deposit_id) DO UPDATE SET depositor_address = excluded.depositor_address, "
        "amount_nah = excluded.amount_nah, sats_value = excluded.sats_value, "
        "raw_tx_hex = excluded.raw_tx_hex, status = 'CONFIRMING_L1', updated_at = excluded.updated_at "
        "WHERE l1_deposits.status = 'FAILED'",
        (eff_dep_id, dep_op, dep_tx, dep_vo, clean_dep, amt, sats_v, store_hex, ts, ts),
    )
    return _maybe_credit_and_dict(db.get_l1_deposit_ro(cur, eff_dep_id)), False


def _prune_and_reconcile_l1_db(
    db, cur, ts, confirmed_nah, confirmed_sats, spent_nah_ops, spent_sat_ops,
    revived_vault_ops, confirmed_spent_blacklists, checked_unspent_blacklists,
    missing_abandoned_blacklists, transfers_ring_limit, dual_lock_sec,
    micro_tx_threshold_nah, cfg,
):
    db.sweep_expired_locks(cur, ts, dual_lock_sec=dual_lock_sec, cfg=cfg)

    for rop in (revived_vault_ops or ()):
        cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (str(rop).lower(),))

    db.tombstone_outpoints_db(cur, ts, both_vault_ops=(*spent_nah_ops, *spent_sat_ops))

    for _, tx_low, vo_i, n_amt, s_val in (confirmed_nah or ()):
        db.upsert_vault_nah_utxo_db(
            cur, tx_low, vo_i, n_amt, s_val, confirmed_l1=1, now_ts=ts, skip_if_spent=True
        )
    for _, tx_low, vo_i, s_val in (confirmed_sats or ()):
        db.upsert_vault_sat_utxo_db(
            cur, tx_low, vo_i, s_val, confirmed_l1=1, now_ts=ts, skip_if_spent=True
        )

    for bop in (*confirmed_spent_blacklists, *missing_abandoned_blacklists):
        cur.execute("DELETE FROM blacklisted_outpoints WHERE outpoint = ?", (str(bop).lower(),))
    for uop in (checked_unspent_blacklists or ()):
        cur.execute("UPDATE blacklisted_outpoints SET last_checked_at = ? WHERE outpoint = ?", (ts, str(uop).lower()))

    cur.execute(
        f"UPDATE channels SET latest_user_tx_hex = '', latest_station_tx_hex = '', "
        f"closing_tx_hex = '', closing_child_hex = '', open_draft_json = '', pending_funding_hex = '' "
        f"WHERE status IN {TERMINAL_CHANNEL_STATUSES_SQL} AND closed_at > 0 AND closed_at < ? "
        f"AND (latest_user_tx_hex != '' OR latest_station_tx_hex != '' OR closing_tx_hex != '' OR closing_child_hex != '')",
        (ts - REORG_WATCH_WINDOW_SECONDS,),
    )

    cutoff_30d = ts - TERMINAL_RETENTION_SECONDS
    cur.execute("DELETE FROM bridge_quotes WHERE expires_at <= ?", (ts,))
    cur.execute(
        f"UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
        f"WHERE source_type = 'CHANNEL' AND preimage_hex = '' AND route_status = 'DOWNSTREAM_TIMED_OUT' "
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

    old_ch_where = f"status IN {TERMINAL_CHANNEL_STATUSES_SQL} AND closed_at > 0 AND closed_at < ?"
    for child_tbl in ("revocations", "user_outpoint_locks"):
        cur.execute(f"DELETE FROM {child_tbl} WHERE channel_id IN (SELECT channel_id FROM channels WHERE {old_ch_where})", (cutoff_30d,))
    cur.execute(f"DELETE FROM channels WHERE {old_ch_where}", (cutoff_30d,))

    cur.execute(
        "DELETE FROM transfers WHERE amount_nah < ? AND station_fee_sats = 0 AND created_at < ?",
        (max(1, int(micro_tx_threshold_nah)), ts - MICRO_RECEIPT_RETENTION_SECONDS),
    )
    min_keep_seq = sql_int_ro(cur, "SELECT COALESCE(MAX(seq), 0) FROM transfers") - max(1_000, int(transfers_ring_limit))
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


def _upsert_verified_peer_db(
    cur, peer_record, confirmed_bond_nahs, por_solvent, latency_ms, now_ts,
    confirmed_bond_sats=0, is_signed_announce=False, cfg=None,
):
    c, ts = cfg_or_default(cfg), int(now_ts)
    url = peer_record["station_url"]
    ch_pk, ch_addr, v_addr = peer_record["channel_pubkey_hex"], peer_record["channel_station_address"], peer_record["vault_address"]
    ann_ts = int(peer_record.get("timestamp", ts)) if is_signed_announce else 0
    seed_set = set(c.seed_peers or ())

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
            if not all(int(r["fail_count"]) >= PEER_MAX_CONSEC_FAILS or int(r["verified_at"]) < stale_cut for r in conflicts):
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
        sticky = 1 if (url in seed_set or inherited_sticky or sticky_cnt < min(4, int(c.max_sticky_peers))) else 0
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
        cur, "peer_stations", "station_url", c.max_tracked_peers,
        "fail_count DESC, confirmed_bond_nahs ASC, verified_at ASC",
        delete_where_sql="WHERE is_sticky = 0",
    )
    return True


def _query_peers_page_ro(
    cur, cfg, now_ts, self_candidate=None,
    limit=DEFAULT_PEERS_PAGE_LIMIT, offset=0, required_amount_nah=0,
):
    params = _peer_filter_params(cfg, now_ts)
    _, min_bn, min_bs, _ = params
    req_amt = max(0, int(required_amount_nah))
    rows = cur.execute(f"SELECT * FROM peer_stations WHERE {_VERIFIED_PEER_SQL.format(p='')}", params).fetchall()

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
        if r["station_url"] not in seen_urls:
            _try_rank(
                project_row(
                    r, _PEER_ROW_STR_KEYS, _PEER_ROW_INT_KEYS,
                    proof_of_reserves_solvent=bool(int(r["por_solvent"])),
                    latency_ms=float(r["latency_ms"]),
                ),
                False,
            )

    ranked.sort(key=lambda x: (-float(x["score"]), -int(x["confirmed_bond_nahs"]), x["station_url"]))
    off, lim = max(0, int(offset)), max(1, int(limit))
    return ranked[off : off + lim], len(ranked)


def _list_active_bridges_ro(
    db, cur, ts, c, source_url="", dest_url="", amount_nah=0,
    bridge_address="", limit=DEFAULT_PEERS_PAGE_LIMIT,
    exclude_cid="", require_free_vault=False,
):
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

    min_ch_fl = effective_min_channel_htlc_nah(c)
    req_amt, cap = max(0, int(amount_nah)), max(1, int(limit))
    verified_dests, room_by_addr, out = {}, {}, []

    for r in rows:
        d_url = r["dest_station_url"]
        if d_url not in verified_dests:
            verified_dests[d_url] = db.get_verified_peer_ro(cur, d_url, c, ts) is not None
        if not verified_dests[d_url]:
            continue

        b_addr = r["bridge_address"]
        rm = room_by_addr.get(b_addr)
        if rm is None:
            rm = db.compute_bridge_account_room_ro(
                cur, b_addr, c, ts, exclude_cid=exclude_cid, require_free_vault=require_free_vault
            )
            room_by_addr[b_addr] = rm

        win = evaluate_bridge_quote_window(
            r["min_amount_nah"], r["max_amount_nah"], r["max_amount_nah"],
            r["fee_ppm"], rm, min_channel_htlc_nah=min_ch_fl, requested_deliver_nah=req_amt,
        )
        if not win["eligible"]:
            continue

        out.append(project_row(
            r, _BRIDGE_QUOTE_STR_KEYS, _BRIDGE_QUOTE_INT_KEYS,
            available_nah=int(win["max_deliver_nah"]),
            best_bridge_channel_id=(rm["best_bridge_channel_id"] if win["channel_ok"] else ""),
        ))
        if len(out) >= cap:
            break

    out.sort(key=lambda x: (int(x["fee_ppm"]), -int(x["available_nah"]), x["bridge_id"]))
    return out


def _query_dashboard_stats_ro(db, cur, ts, c, vault_address=""):
    eff_v, tot_l = db.vault_backing_totals_ro(cur, ts, c)
    u_sats = db.usable_vault_sats(cur, ts)
    mem_sats = db.trusted_mempool_vault_sats_ro(cur)
    acc_sats = db.confirmed_accreted_carrier_sats_ro(cur)
    b_sats = db.vault_bond_sats_ro(cur, include_trusted_mempool=False)

    v_cnt = db.count_effective_vault_packets_ro(cur)
    conf_v_cnt = sql_int_ro(cur, f"SELECT COUNT(*) FROM vault_utxos v WHERE {CONFIRMED_VAULT_V_SQL}")
    s_cnt = db.count_confirmed_sat_utxos_ro(cur)
    act_ch, ch_st_nahs = db.open_channels_summary_ro(cur)

    m_row = cur.execute("SELECT * FROM station_metrics WHERE id = 1").fetchone()
    had_activity = True if eff_v > 0 else db.has_prior_user_activity_ro(cur)
    initial_funding_needed = bool(not had_activity and eff_v == 0 and u_sats == 0 and mem_sats == 0)
    st_code, st_note = db.compute_station_status(
        cur, c, ts, eff_v=eff_v, tot_l=tot_l,
        u_sats=u_sats, mem_sats=mem_sats, had_activity=had_activity,
    )

    ver_peers = db.count_verified_peers_ro(cur, c, ts)
    if not c.public_url:
        act_bridges = 0
    else:
        raw_bq_cnt = sql_int_ro(
            cur,
            f"SELECT COUNT(*) FROM bridge_quotes bq "
            f"JOIN peer_stations ps ON ps.station_url = bq.dest_station_url "
            f"WHERE bq.source_station_url = ? AND bq.expires_at > ? AND {_VERIFIED_PEER_SQL.format(p='ps.')}",
            (c.public_url, ts, *_peer_filter_params(c, ts)),
        )
        act_bridges = len(_list_active_bridges_ro(db, cur, ts, c, source_url=c.public_url, limit=64)) if raw_bq_cnt > 0 else 0

    cutoff_30d = ts - TERMINAL_RETENTION_SECONDS
    tr_30d = cur.execute(
        "SELECT COUNT(*), COALESCE(SUM(amount_nah), 0), "
        "COALESCE(SUM(operator_fee_nah), 0), COALESCE(SUM(station_fee_sats), 0) "
        "FROM transfers WHERE created_at >= ?",
        (cutoff_30d,),
    ).fetchone()
    vtx_miner_30d = sql_int_ro(
        cur,
        "SELECT COALESCE(SUM(fee_sats), 0) FROM vault_txs WHERE status != 'REVERTED' AND tx_kind != 'REFUND' AND created_at >= ?",
        (cutoff_30d,),
    )
    spons_row = cur.execute(
        "SELECT COUNT(*), COALESCE(SUM(fee_sats), 0) FROM pending_withdrawals "
        "WHERE is_sponsored = 1 AND status IN ('BROADCASTING', 'COMPLETED', 'CONFIRMED_L1') AND created_at >= ?",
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
        "active_pockets": db.nonzero_pockets_count(cur),
        "effective_new_pocket_floor_nah": db.effective_new_pocket_floor_nah(cur, c),
        "verified_peer_stations": ver_peers,
        "active_bridge_quotes": act_bridges,
        "por_lease_headroom": db.query_por_lease_headroom_ro(cur, ts, c, eff_v=eff_v, tot_l=tot_l, pkt_cnt=v_cnt),
        "transfers_30d_count": int(tr_30d[0]),
        "volume_30d_nah": int(tr_30d[1]),
        "earned_operator_fees_30d_nah": int(tr_30d[2]),
        "earned_ceremony_sats_30d": int(tr_30d[3]),
        "vault_miner_fees_30d_sats": miner_30d,
        **{k: (int(m_row[k]) if m_row else 0) for k in _LIFETIME_METRIC_KEYS},
        "announced_beacon_url": str(m_row["announced_beacon_url"] or "") if m_row else "",
        "sponsored_surge_bps": db.get_decayed_surge_bps(cur, ts),
        "status": st_code,
        "status_note": st_note,
        "initial_funding_needed": initial_funding_needed,
        "bond_utxo_hints": db.query_bond_utxo_hints(cur),
    }
    if vault_address:
        out["vault_address"] = str(vault_address)
    return out


# === 3. UNIFIED STATIONDB ENGINE ===
class StationDB:
    """Local WAL SQLite engine with trigger-driven MVCC 1-for-1 backing proofs & full Station ledger."""

    def __init__(self, db_path, read_only=False, cfg=None):
        raw_p = str(db_path or ":memory:").strip()
        self.is_memory = (raw_p == ":memory:")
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
                self.db_path, 15.0, *wal_pragmas,
                "PRAGMA foreign_keys = ON", "PRAGMA temp_store = MEMORY",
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
        fd = _try_lock_db_fd(self.db_path + ".lock", create=True)
        if fd is None:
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
            cur.execute(
                "UPDATE station_metrics SET nonzero_pockets_count = ? WHERE id = 1",
                (sql_int_ro(cur, "SELECT COUNT(*) FROM pockets WHERE nah_balance > 0"),),
            )
            cur.execute("DELETE FROM por_dirty_addrs")

    def update_config(self, new_cfg):
        c = cfg_or_default(new_cfg)
        self.cfg = c
        if self._por_tree is not None:
            self._por_tree.set_public_url(c.public_url, allow_loopback_http=c.allow_loopback_peers)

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
                pooled =**File 5 of 8: `nah_back_data.py`**

```python
#!/usr/bin/env python3
"""nah_back_data.py (v8.0 — StationDB WAL/RO SQLite Engine, MVCC PoR Sync, Ledger & Rollbacks)
Crash-safe WAL synchronous=FULL SQLite engine, UTXO/lock/pocket/route/peer CRUD, rollbacks & pruning."""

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
    EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS,
    MAX_CIRCULATING_NAHS, MAX_VAULT_MEMPOOL_DEPTH,
    OFFCHAIN_SETTLE_CLTV_BUFFER, REORG_DEMOTED_MEMPOOL_DEPTH, RUNE_BLOCK,
    SQLITE_SCHEMA_VERSION, STATION_VERSION, SURGE_BASE_BPS,
    TERMINAL_CHANNEL_STATUSES_SQL, assert_not_symlink, chmod_0600_quietly,
    close_quietly, compact_json, extract_raw_tx_input_ops,
    format_transfer_record, is_hex64, json_loads_or, normalize_p2tr_address,
    parse_strict_hex, parse_strict_int, project_row, resolve_safe_path,
    sha256, sign_ephemeral_receipt, unix_ts, verify_htlc_preimage,
)
from nah_back_rules import (
    DEFAULT_MAX_BRIDGES_PER_ADDRESS, DEFAULT_MAX_BRIDGES_PER_DEST,
    DEFAULT_MAX_TRACKED_BRIDGES, DEFAULT_PEERS_PAGE_LIMIT,
    DEFAULT_PREP_LOCK_SECONDS, EVICTION_PENALTY_SECONDS,
    MICRO_RECEIPT_RETENTION_SECONDS, PEER_MAX_CONSEC_FAILS,
    PEER_MIN_REANNOUNCE_SECONDS, PEER_STALE_MAX_AGE_SECONDS,
    PRESIGNED_TTL_SECONDS, REORG_WATCH_WINDOW_SECONDS,
    TERMINAL_RETENTION_SECONDS, append_refund_candidate_json,
    append_unique_urls, cfg_or_default, clamp_carrier_fee_sats,
    compute_dynamic_pocket_floor_nah, compute_htlc_cancel_settlement,
    compute_por_lease_headroom_nah, decay_sponsored_surge_bps,
    effective_min_channel_htlc_nah, effective_route_downstream_cltv,
    evaluate_bridge_quote_window, evaluate_vault_reserve_status,
    extract_utxo_txid_vout, is_acked_bridge_timeout_route,
    normalize_peer_station_url, parse_change_candidates_json,
    parse_packed_sat_ops, parse_refund_candidates_json,
    ratchet_sponsored_surge_bps, route_has_lock_ack, score_station_candidate,
    sign_htlc_lock_ack, unpack_treasury_meta_json,
    validate_bridge_lock_ack_for_route,
)
from nah_back_vault import IncrementalPorMerkleTree, resolve_por_tree_view

# ==============================================================================
# IMMUTABLE SQL PREDICATES & COMPACT SCHEMA (VERSION 800)
# ==============================================================================
READONLY_POOL_MAX = 8

NOT_CONFIRMING_V_DEPOSIT_SQL = (
    "NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')"
)
NOT_CONFIRMING_S_DEPOSIT_SQL = (
    "NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = s.outpoint AND d.status = 'CONFIRMING_L1')"
)
CONFIRMED_VAULT_V_SQL = (
    f"v.confirmed_l1 = 1 AND v.mempool_depth < {REORG_DEMOTED_MEMPOOL_DEPTH} AND {NOT_CONFIRMING_V_DEPOSIT_SQL}"
)
EFFECTIVE_VAULT_V_SQL = (
    f"(v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= {MAX_VAULT_MEMPOOL_DEPTH})) "
    f"AND v.mempool_depth < {REORG_DEMOTED_MEMPOOL_DEPTH} AND {NOT_CONFIRMING_V_DEPOSIT_SQL}"
)
_TRUSTED_MEMPOOL_SAT_SQL = (
    "(EXISTS (SELECT 1 FROM vault_txs vt WHERE vt.vtx_id = s.origin_id AND vt.status = 'MEMPOOL' AND vt.tx_kind != 'REFUND') "
    "OR EXISTS (SELECT 1 FROM pending_withdrawals pw WHERE pw.withdrawal_id = s.origin_id AND pw.is_sponsored = 1 AND pw.status IN ('BROADCASTING', 'COMPLETED')) "
    "OR s.origin_id LIKE '1p1c_%' OR s.origin_id LIKE 'pen_%' OR s.origin_id LIKE 'csv_%' OR s.origin_id LIKE 'htlc_%')"
)
_VALID_SAT_S_SQL = f"s.origin_id NOT LIKE 'reorg_%' AND {NOT_CONFIRMING_S_DEPOSIT_SQL}"
_CONFIRMED_SAT_S_SQL = f"s.confirmed_l1 = 1 AND {_VALID_SAT_S_SQL}"
_EFFECTIVE_SAT_S_SQL = f"(s.confirmed_l1 = 1 OR {_TRUSTED_MEMPOOL_SAT_SQL}) AND {_VALID_SAT_S_SQL}"

INBOUND_POCKET_HTLC_WHERE = (
    "recipient_channel_id = '' AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')"
)
POR_OUTBOUND_POCKET_HTLC_WHERE = (
    "source_type = 'POCKET' AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')"
)
_POR_INBOUND_CH_TO_POCKET_WHERE = f"source_type = 'CHANNEL' AND {INBOUND_POCKET_HTLC_WHERE}"
ACTIVE_OR_LIVE_DRAFT_SQL = (
    "NOT (status = 'PRESIGNED' AND created_at < ?) AND NOT (status = 'PRESIGNED_DUAL' AND created_at < ?)"
)
OPEN_CHANNELS_WHERE_SQL = (
    f"status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL')"
)
_VERIFIED_PEER_SQL = (
    "{p}por_solvent = 1 AND {p}fail_count < ? AND {p}confirmed_bond_nahs >= ? "
    "AND {p}confirmed_bond_sats >= ? AND {p}free_unallocated_nahs >= 0 AND {p}verified_at >= ?"
)

_ACTIVITY_TABLES = ("l1_deposits", "pockets", "channels", "pending_withdrawals", "htlc_routes", "transfers")
_CHANNEL_CHANGE_JSON_COLS = ("closing_sat_change_json", "station_delayed_changes_json", "htlc_changes_json")
_PEER_ROW_STR_KEYS = ("station_url", "channel_pubkey_hex", "channel_station_address", "vault_address")
_PEER_ROW_INT_KEYS = (
    "send_fee_ppm", "dual_open_fee_sats", "l1_exit_fee_sats", "free_unallocated_nahs",
    "confirmed_bond_nahs", "confirmed_bond_sats", "fail_count", "verified_at",
)
_BRIDGE_QUOTE_STR_KEYS = (
    "bridge_id", "bridge_address", "bridge_pubkey_hex",
    "source_station_url", "dest_station_url", "schnorr_sig_hex",
)
_BRIDGE_QUOTE_INT_KEYS = ("fee_ppm", "min_amount_nah", "max_amount_nah", "timestamp", "expires_at")
_LIFETIME_METRIC_KEYS = (
    "lifetime_transfers_count", "lifetime_volume_nah", "lifetime_earned_fee_nah",
    "lifetime_earned_fee_sats", "lifetime_vault_miner_fees_sats",
    "total_cold_swept_nahs", "total_cold_swept_sats",
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS station_metrics (
id INTEGER PRIMARY KEY CHECK (id = 1), por_seq INTEGER NOT NULL DEFAULT 1,
nonzero_pockets_count INTEGER NOT NULL DEFAULT 0, sponsored_surge_bps INTEGER NOT NULL DEFAULT 10000,
sponsored_surge_updated_at INTEGER NOT NULL DEFAULT 0, announced_beacon_url TEXT NOT NULL DEFAULT '',
lifetime_transfers_count INTEGER NOT NULL DEFAULT 0, lifetime_volume_nah INTEGER NOT NULL DEFAULT 0,
lifetime_earned_fee_nah INTEGER NOT NULL DEFAULT 0, lifetime_earned_fee_sats INTEGER NOT NULL DEFAULT 0,
lifetime_vault_miner_fees_sats INTEGER NOT NULL DEFAULT 0, total_cold_swept_nahs INTEGER NOT NULL DEFAULT 0,
total_cold_swept_sats INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS por_dirty_addrs (address TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS vault_utxos (
outpoint TEXT PRIMARY KEY, txid TEXT NOT NULL, vout INTEGER NOT NULL, nah_amount INTEGER NOT NULL,
sats_value INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0, mempool_depth INTEGER NOT NULL DEFAULT 0,
trusted_internal INTEGER NOT NULL DEFAULT 1, confirmed_l1 INTEGER NOT NULL DEFAULT 0,
origin_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_vault_utxos_origin ON vault_utxos(origin_id);
CREATE INDEX IF NOT EXISTS idx_vault_utxos_txid ON vault_utxos(txid);
CREATE TABLE IF NOT EXISTS sat_utxos (
outpoint TEXT PRIMARY KEY, txid TEXT NOT NULL, vout INTEGER NOT NULL, sats_value INTEGER NOT NULL,
locked_until INTEGER NOT NULL DEFAULT 0, confirmed_l1 INTEGER NOT NULL DEFAULT 0,
origin_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_sat_utxos_origin ON sat_utxos(origin_id);
CREATE INDEX IF NOT EXISTS idx_sat_utxos_txid ON sat_utxos(txid);
CREATE TABLE IF NOT EXISTS spent_outpoints (outpoint TEXT PRIMARY KEY, spent_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_spent_outpoints_ts ON spent_outpoints(spent_at);
CREATE TABLE IF NOT EXISTS blacklisted_outpoints (
outpoint TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '',
created_at INTEGER NOT NULL DEFAULT 0, last_checked_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS user_outpoint_locks (
outpoint TEXT PRIMARY KEY, user_address TEXT NOT NULL, channel_id TEXT NOT NULL DEFAULT '',
withdrawal_id TEXT NOT NULL DEFAULT '', verified_owner INTEGER NOT NULL DEFAULT 0,
locked_until INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_user_locks_ch ON user_outpoint_locks(channel_id);
CREATE INDEX IF NOT EXISTS idx_user_locks_wd ON user_outpoint_locks(withdrawal_id);
CREATE TABLE IF NOT EXISTS pockets (
address TEXT PRIMARY KEY, nah_balance INTEGER NOT NULL DEFAULT 0, next_nonce INTEGER NOT NULL DEFAULT 1,
cooldown_until INTEGER NOT NULL DEFAULT 0, withdraw_cooldown_until INTEGER NOT NULL DEFAULT 0,
updated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS l1_deposits (
deposit_id TEXT PRIMARY KEY, outpoint TEXT NOT NULL UNIQUE, txid TEXT NOT NULL, vout INTEGER NOT NULL,
depositor_address TEXT NOT NULL, amount_nah INTEGER NOT NULL, sats_value INTEGER NOT NULL,
raw_tx_hex TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_l1_deposits_addr_st ON l1_deposits(depositor_address, status);
CREATE INDEX IF NOT EXISTS idx_l1_deposits_status ON l1_deposits(status);
CREATE TABLE IF NOT EXISTS pending_withdrawals (
withdrawal_id TEXT PRIMARY KEY, user_address TEXT NOT NULL, amount_nah INTEGER NOT NULL,
operator_fee_nah INTEGER NOT NULL DEFAULT 0, vault_change_nah INTEGER NOT NULL DEFAULT 0,
fee_sats INTEGER NOT NULL, station_fee_sats INTEGER NOT NULL DEFAULT 0, is_sponsored INTEGER NOT NULL DEFAULT 0,
user_sat_outpoints_json TEXT NOT NULL DEFAULT '[]', vault_sat_outpoints_json TEXT NOT NULL DEFAULT '[]',
vault_sat_inputs_meta_json TEXT NOT NULL DEFAULT '[]', vault_outpoints_json TEXT NOT NULL DEFAULT '[]',
vault_inputs_meta_json TEXT NOT NULL DEFAULT '[]', vault_nah_changes_json TEXT NOT NULL DEFAULT '[]',
vault_sat_recycle_json TEXT NOT NULL DEFAULT '', vault_next_depth INTEGER NOT NULL DEFAULT 1,
txid TEXT NOT NULL, inputs_json TEXT NOT NULL DEFAULT '[]', outputs_json TEXT NOT NULL DEFAULT '[]',
sighashes_vault_json TEXT NOT NULL DEFAULT '[]', sighashes_user_json TEXT NOT NULL DEFAULT '[]',
raw_tx_hex TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0,
created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_pending_w_addr_st ON pending_withdrawals(user_address, status);
CREATE INDEX IF NOT EXISTS idx_pending_w_status ON pending_withdrawals(status);
CREATE INDEX IF NOT EXISTS idx_pending_w_txid ON pending_withdrawals(txid);
CREATE TABLE IF NOT EXISTS channels (
channel_id TEXT PRIMARY KEY, user_address TEXT NOT NULL, user_pubkey TEXT NOT NULL,
funding_address TEXT NOT NULL, funding_txid TEXT NOT NULL, funding_vout INTEGER NOT NULL,
funding_sats INTEGER NOT NULL, total_nah INTEGER NOT NULL, inbound_grant_nah INTEGER NOT NULL DEFAULT 0,
cumulative_volume_nah INTEGER NOT NULL DEFAULT 0, fee_ppm INTEGER NOT NULL DEFAULT 1,
close_fee_sats INTEGER NOT NULL DEFAULT 330, state_num INTEGER NOT NULL DEFAULT 0,
user_nah INTEGER NOT NULL, station_nah INTEGER NOT NULL, htlc_direction TEXT NOT NULL DEFAULT '',
htlc_amount_nah INTEGER NOT NULL DEFAULT 0, htlc_hash_hex TEXT NOT NULL DEFAULT '',
htlc_cltv_expiry INTEGER NOT NULL DEFAULT 0, current_user_rev_pub TEXT NOT NULL,
latest_user_txid TEXT NOT NULL DEFAULT '', latest_user_tx_hex TEXT NOT NULL DEFAULT '',
latest_station_txid TEXT NOT NULL DEFAULT '', latest_station_tx_hex TEXT NOT NULL DEFAULT '',
open_draft_json TEXT NOT NULL DEFAULT '', pending_funding_hex TEXT NOT NULL DEFAULT '',
closing_holder TEXT NOT NULL DEFAULT '', closing_txid TEXT NOT NULL DEFAULT '',
closing_tx_hex TEXT NOT NULL DEFAULT '', closing_child_hex TEXT NOT NULL DEFAULT '',
closing_sat_outpoint TEXT NOT NULL DEFAULT '', closing_sat_change_json TEXT NOT NULL DEFAULT '',
closing_sat_reconciled INTEGER NOT NULL DEFAULT 0, closing_last_fee_sats INTEGER NOT NULL DEFAULT 0,
closing_started_at INTEGER NOT NULL DEFAULT 0, last_settle_attempt_at INTEGER NOT NULL DEFAULT 0,
station_delayed_swept_txid TEXT NOT NULL DEFAULT '', station_delayed_last_fee INTEGER NOT NULL DEFAULT 0,
station_delayed_extra_sat_op TEXT NOT NULL DEFAULT '', station_delayed_changes_json TEXT NOT NULL DEFAULT '',
htlc_swept_txid TEXT NOT NULL DEFAULT '', htlc_last_fee_sats INTEGER NOT NULL DEFAULT 0,
htlc_extra_sat_op TEXT NOT NULL DEFAULT '', htlc_changes_json TEXT NOT NULL DEFAULT '',
breach_detected_at INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, created_at INTEGER NOT NULL,
updated_at INTEGER NOT NULL, closed_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_channels_user ON channels(user_address, status);
CREATE INDEX IF NOT EXISTS idx_channels_status ON channels(status);
CREATE INDEX IF NOT EXISTS idx_channels_funding ON channels(funding_txid, funding_vout);
CREATE INDEX IF NOT EXISTS idx_channels_faddr ON channels(funding_address);
CREATE TABLE IF NOT EXISTS revocations (
channel_id TEXT NOT NULL, state_num INTEGER NOT NULL, rev_secret_hex TEXT NOT NULL,
revoked_user_txid TEXT NOT NULL, revoked_outputs_json TEXT NOT NULL,
swept_penalty_txid TEXT NOT NULL DEFAULT '', last_fee_sats INTEGER NOT NULL DEFAULT 0,
extra_sat_outpoint TEXT NOT NULL DEFAULT '', penalty_changes_json TEXT NOT NULL DEFAULT '',
PRIMARY KEY (channel_id, state_num));
CREATE INDEX IF NOT EXISTS idx_revocations_txid ON revocations(channel_id, revoked_user_txid);
CREATE TABLE IF NOT EXISTS htlc_routes (
payment_hash_hex TEXT PRIMARY KEY, route_id TEXT NOT NULL, source_type TEXT NOT NULL,
sender_address TEXT NOT NULL, upstream_channel_id TEXT NOT NULL DEFAULT '',
recipient_channel_id TEXT NOT NULL DEFAULT '', recipient_address TEXT NOT NULL,
dest_station_url TEXT NOT NULL DEFAULT '', amount_nah INTEGER NOT NULL, fee_nah INTEGER NOT NULL DEFAULT 0,
bridge_fee_nah INTEGER NOT NULL DEFAULT 0, upstream_cltv INTEGER NOT NULL,
downstream_cltv INTEGER NOT NULL DEFAULT 0, forward_envelope_json TEXT NOT NULL DEFAULT '',
lock_ack_json TEXT NOT NULL DEFAULT '', lock_ack_issued INTEGER NOT NULL DEFAULT 0,
preimage_hex TEXT NOT NULL DEFAULT '', settled_transfer_id TEXT NOT NULL DEFAULT '',
route_status TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_sender ON htlc_routes(sender_address, route_status);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_recip ON htlc_routes(recipient_address, route_status);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_rcid ON htlc_routes(recipient_channel_id, route_status);
CREATE INDEX IF NOT EXISTS idx_htlc_routes_status ON htlc_routes(route_status);
CREATE TABLE IF NOT EXISTS transfers (
seq INTEGER PRIMARY KEY AUTOINCREMENT, transfer_id TEXT NOT NULL UNIQUE, sender TEXT NOT NULL,
recipient TEXT NOT NULL, amount_nah INTEGER NOT NULL, operator_fee_nah INTEGER NOT NULL DEFAULT 0,
station_fee_sats INTEGER NOT NULL DEFAULT 0, rail TEXT NOT NULL, receipt_sig_hex TEXT NOT NULL,
created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_transfers_sender ON transfers(sender, seq DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_recip ON transfers(recipient, seq DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_created ON transfers(created_at);
CREATE TABLE IF NOT EXISTS vault_txs (
vtx_id TEXT PRIMARY KEY, tx_kind TEXT NOT NULL, txid TEXT NOT NULL, raw_tx_hex TEXT NOT NULL DEFAULT '',
parent_outpoint TEXT NOT NULL DEFAULT '', parent_meta_json TEXT NOT NULL DEFAULT '',
swept_nah INTEGER NOT NULL DEFAULT 0, swept_sats INTEGER NOT NULL DEFAULT 0,
fee_sats INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, created_at INTEGER NOT NULL,
updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_vault_txs_status ON vault_txs(status);
CREATE INDEX IF NOT EXISTS idx_vault_txs_txid ON vault_txs(txid);
CREATE TABLE IF NOT EXISTS peer_stations (
station_url TEXT PRIMARY KEY, channel_pubkey_hex TEXT NOT NULL UNIQUE,
channel_station_address TEXT NOT NULL, vault_address TEXT NOT NULL UNIQUE,
send_fee_ppm INTEGER NOT NULL, dual_open_fee_sats INTEGER NOT NULL DEFAULT 330,
l1_exit_fee_sats INTEGER NOT NULL, free_unallocated_nahs INTEGER NOT NULL DEFAULT 0,
confirmed_bond_nahs INTEGER NOT NULL DEFAULT 0, confirmed_bond_sats INTEGER NOT NULL DEFAULT 0,
por_solvent INTEGER NOT NULL DEFAULT 1, latency_ms REAL NOT NULL DEFAULT 50.0,
is_sticky INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0,
last_announce_ts INTEGER NOT NULL DEFAULT 0, verified_at INTEGER NOT NULL DEFAULT 0,
last_seen_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_peers_seen ON peer_stations(last_seen_at ASC);
CREATE TABLE IF NOT EXISTS bridge_quotes (
bridge_id TEXT PRIMARY KEY, bridge_address TEXT NOT NULL, bridge_pubkey_hex TEXT NOT NULL,
source_station_url TEXT NOT NULL, dest_station_url TEXT NOT NULL, fee_ppm INTEGER NOT NULL,
min_amount_nah INTEGER NOT NULL, max_amount_nah INTEGER NOT NULL, available_nah INTEGER NOT NULL,
timestamp INTEGER NOT NULL, expires_at INTEGER NOT NULL, schnorr_sig_hex TEXT NOT NULL,
updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_bridges_dest ON bridge_quotes(dest_station_url, fee_ppm ASC);
CREATE INDEX IF NOT EXISTS idx_bridges_addr ON bridge_quotes(bridge_address);

CREATE TRIGGER IF NOT EXISTS trg_pockets_ai AFTER INSERT ON pockets BEGIN
UPDATE station_metrics SET nonzero_pockets_count = nonzero_pockets_count + (CASE WHEN NEW.nah_balance > 0 THEN 1 ELSE 0 END) WHERE id = 1;
INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT NEW.address WHERE NEW.nah_balance > 0;
END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_au AFTER UPDATE OF nah_balance ON pockets WHEN OLD.nah_balance != NEW.nah_balance BEGIN
UPDATE station_metrics SET nonzero_pockets_count = MAX(0, nonzero_pockets_count + (CASE WHEN NEW.nah_balance > 0 THEN 1 ELSE 0 END) - (CASE WHEN OLD.nah_balance > 0 THEN 1 ELSE 0 END)) WHERE id = 1;
INSERT OR IGNORE INTO por_dirty_addrs (address) VALUES (NEW.address);
END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_ad AFTER DELETE ON pockets BEGIN
UPDATE station_metrics SET nonzero_pockets_count = MAX(0, nonzero_pockets_count - (CASE WHEN OLD.nah_balance > 0 THEN 1 ELSE 0 END)) WHERE id = 1;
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


# === 1. LOW-LEVEL SQLITE HELPERS, WAL RECOVERY & MULTI-TABLE QUERY ENGINES ===
def sql_int_ro(cur, sql, params=()):
    row = cur.execute(sql, params).fetchone()
    return int(row[0] or 0) if row is not None else 0


def lock_expiry_cutoffs(now_ts, dual_lock_sec):
    ts = int(now_ts)
    return ts, ts - int(dual_lock_sec), ts - PRESIGNED_TTL_SECONDS


def _sum_htlc_routes_ro(cur, expr, where_sql, params=()):
    return sql_int_ro(cur, f"SELECT COALESCE(SUM({expr}), 0) FROM htlc_routes WHERE {where_sql}", params)


def _row_by_pk_ro(cur, table, pk_col, raw_val, *, lower=True, extra_col="", extra_val=""):
    key = str(raw_val or "").strip()
    if lower:
        key = key.lower()
    if not key:
        return None
    if extra_col and extra_val:
        return cur.execute(
            f"SELECT * FROM {table} WHERE {pk_col} = ? AND {extra_col} = ?",
            (key, str(extra_val).strip().upper()),
        ).fetchone()
    return cur.execute(f"SELECT * FROM {table} WHERE {pk_col} = ?", (key,)).fetchone()


def _any_sql_hit(cur, probes):
    return any(cur.execute(sql, params).fetchone() is not None for sql, params in probes)


def _is_vault_coin_outpoint_ro(cur, op):
    return _any_sql_hit(cur, (
        ("SELECT 1 FROM vault_utxos WHERE outpoint = ? LIMIT 1", (op,)),
        ("SELECT 1 FROM sat_utxos WHERE outpoint = ? LIMIT 1", (op,)),
    ))


def _user_outpoint_conflict_ro(cur, outpoint, now_ts, caller_addr="", exclude_cid=""):
    tx_low, vo_i = extract_utxo_txid_vout(outpoint)
    if not tx_low or vo_i < 0:
        return "", "INVALID"
    op = f"{tx_low}:{vo_i}"
    if cur.execute("SELECT 1 FROM blacklisted_outpoints WHERE outpoint = ? LIMIT 1", (op,)).fetchone():
        return op, "BLACKLISTED"
    excl = str(exclude_cid or "").strip()
    if _is_vault_coin_outpoint_ro(cur, op) or _any_sql_hit(cur, (
        ("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (op,)),
        ("SELECT 1 FROM l1_deposits WHERE outpoint = ? AND status != 'FAILED' LIMIT 1", (op,)),
        (
            "SELECT 1 FROM channels WHERE funding_txid = ? AND funding_vout = ? "
            "AND channel_id != ? AND status NOT IN ('PRESIGNED', 'INVALID_FUNDING') LIMIT 1",
            (tx_low, vo_i, excl),
        ),
        ("SELECT 1 FROM vault_txs WHERE tx_kind = 'REFUND' AND parent_outpoint = ? AND status != 'REVERTED' LIMIT 1", (op,)),
    )):
        return op, "BUSY"

    lk = _row_by_pk_ro(cur, "user_outpoint_locks", "outpoint", op)
    if lk is not None and int(lk["locked_until"]) > int(now_ts):
        if excl and lk["channel_id"] == excl:
            return op, ""
        if int(lk["verified_owner"]) == 1 or (caller_addr and lk["user_address"] == caller_addr.strip().lower()):
            return op, "BUSY"
    return op, ""


def _origin_match_clause(origin_id, txid=""):
    orig = str(origin_id or "")
    tx_l = str(txid or "").strip().lower()
    return ("(origin_id = ? OR txid = ?)", (orig, tx_l)) if tx_l else ("origin_id = ?", (orig,))


def _iter_change_json_txids(*raw_jsons):
    for raw_j in raw_jsons:
        for c in parse_change_candidates_json(raw_j):
            yield c["txid"]


def _get_formatted_transfer_ro(cur, tid, station_pubkey_hex=""):
    row = _row_by_pk_ro(cur, "transfers", "transfer_id", tid)
    return format_transfer_record(row, station_pubkey_hex=station_pubkey_hex) if row is not None else None


def _upsert_vault_coin_db(
    cur, table, txid, vout, sats_value, confirmed_l1, origin_id,
    now_ts, skip_if_spent, reset_lock, is_demote, label, *,
    nah_amount=None, mempool_depth=0, trusted_internal=1,
):
    sats_i = int(sats_value)
    if sats_i < INTERNAL_CARRIER_SATS:
        return False
    tx_low = parse_strict_hex(txid, 32, f"{label} transaction ID").hex()
    vo_i = parse_strict_int(vout, f"{label} output number", 0, 65535)
    op = f"{tx_low}:{vo_i}"
    if skip_if_spent and cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ?", (op,)).fetchone():
        return False
    if nah_amount is None and cur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ?", (op,)).fetchone():
        return False

    conf_i = 1 if int(confirmed_l1) else 0
    ex = cur.execute(f"SELECT locked_until, confirmed_l1 FROM {table} WHERE outpoint = ?", (op,)).fetchone()
    eff_conf = (
        conf_i if ex is None
        else (0 if is_demote else (1 if (conf_i or int(ex["confirmed_l1"]) == 1) else 0))
    )
    eff_orig = "" if eff_conf else str(origin_id or "")
    eff_lock = 0 if (ex is None or reset_lock) else int(ex["locked_until"])
    ts = int(now_ts)

    if nah_amount is not None:
        cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op,))
        eff_depth = 0 if eff_conf else max(0, int(mempool_depth))
        eff_trust = 1 if (eff_conf or int(trusted_internal)) else 0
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
    sides = (abs_p + "-wal", abs_p + "-shm", abs_p + ".lock") if include_lock else (abs_p + "-wal", abs_p + "-shm")
    for side in sides:
        if os.path.exists(side):
            assert_not_symlink(side)
    return abs_p


def _peer_filter_params(cfg, now_ts):
    c = cfg_or_default(cfg)
    return (
        PEER_MAX_CONSEC_FAILS,
        int(c.min_peer_bond_nahs),
        int(c.min_peer_bond_sats),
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
            f"SELECT {pk_col} FROM {table}{del_w} ORDER BY {order_sql} LIMIT ?)",
            (*args, cnt - int(cap)),
        )


def _try_passive_offline_wal_recovery(abs_db, timeout=5.0):
    wal_p = abs_db + "-wal"
    if not os.path.exists(wal_p):
        return False
    assert_not_symlink(wal_p)
    lk_p, lk_fd = abs_db + ".lock", None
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
    abs_p = _assert_db_files_not_symlink(db_path, include_lock=False)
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


def _collect_busy_vault_outpoints_ro(cur, include_channel_boosts=True):
    busy = set()

    def _add_op(raw_op):
        s = str(raw_op or "").strip().lower()
        if s:
            busy.add(s)

    for r in cur.execute(
        "SELECT vault_outpoints_json, vault_sat_outpoints_json FROM pending_withdrawals WHERE status IN ('PREPARED', 'BROADCASTING')"
    ).fetchall():
        for col in r:
            for op in json_loads_or(col, ()):
                _add_op(op)

    for (raw_d,) in cur.execute(
        "SELECT open_draft_json FROM channels WHERE status IN ('PRESIGNED_DUAL', 'CONFIRMING_L1') AND open_draft_json != ''"
    ).fetchall():
        d = json_loads_or(raw_d, None)
        if isinstance(d, dict):
            for op in (d.get("vault_outpoints") or ()):
                _add_op(op)
            for m in (d.get("vault_inputs_meta") or ()):
                if isinstance(m, dict):
                    _add_op(m.get("outpoint"))

    for r in cur.execute(
        "SELECT parent_outpoint, parent_meta_json FROM vault_txs WHERE status = 'MEMPOOL' AND tx_kind != 'REFUND'"
    ).fetchall():
        if r[0] and ":" in r[0]:
            _add_op(r[0])
        nah_metas, sat_metas = unpack_treasury_meta_json(r[1])
        for it in (*nah_metas, *sat_metas):
            _add_op(it.get("outpoint"))

    if include_channel_boosts:
        for sql in (
            f"SELECT closing_sat_outpoint, station_delayed_extra_sat_op, htlc_extra_sat_op FROM channels WHERE status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL}",
            f"SELECT r.extra_sat_outpoint FROM revocations r JOIN channels c ON c.channel_id = r.channel_id WHERE r.extra_sat_outpoint != '' AND c.status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL}",
        ):
            for r in cur.execute(sql).fetchall():
                for raw_col in r:
                    for s_tx, s_vo, _ in parse_packed_sat_ops(raw_col):
                        busy.add(f"{s_tx}:{s_vo}")
    return busy


def _is_known_station_tx_ro(cur, tx_low):
    clean_tx = str(tx_low or "").strip().lower()
    if not is_hex64(clean_tx):
        return False
    if _any_sql_hit(cur, (
        ("SELECT 1 FROM vault_txs WHERE txid = ? LIMIT 1", (clean_tx,)),
        ("SELECT 1 FROM pending_withdrawals WHERE txid = ? LIMIT 1", (clean_tx,)),
        (
            "SELECT 1 FROM channels WHERE funding_txid = ? OR closing_txid = ? "
            "OR latest_user_txid = ? OR latest_station_txid = ? "
            "OR station_delayed_swept_txid = ? OR htlc_swept_txid = ? LIMIT 1",
            (clean_tx, clean_tx, clean_tx, clean_tx, clean_tx, clean_tx),
        ),
        ("SELECT 1 FROM revocations WHERE swept_penalty_txid = ? LIMIT 1", (clean_tx,)),
    )):
        return True

    pat = f'%"{clean_tx}"%'
    ch_cols = ", ".join(_CHANNEL_CHANGE_JSON_COLS)
    ch_where = " OR ".join(f"{c} LIKE ?" for c in _CHANNEL_CHANGE_JSON_COLS)
    for sql, params in (
        (f"SELECT {ch_cols} FROM channels WHERE {ch_where}", (pat, pat, pat)),
        ("SELECT penalty_changes_json FROM revocations WHERE penalty_changes_json LIKE ?", (pat,)),
    ):
        if any(tx == clean_tx for r in cur.execute(sql, params).fetchall() for tx in _iter_change_json_txids(*r)):
            return True
    return any(
        c["txid"] == clean_tx
        for r in cur.execute(
            "SELECT parent_meta_json FROM vault_txs WHERE tx_kind = 'REFUND' AND parent_meta_json LIKE ?",
            (pat,),
        ).fetchall()
        for c in parse_refund_candidates_json(r[0])
    )


def _reconcile_and_prune_l1_db(
    db, cur, ts, confirmed_nah, confirmed_sats, spent_nah_ops, spent_sat_ops,
    revived_vault_ops, confirmed_spent_blacklists, checked_unspent_blacklists,
    missing_abandoned_blacklists, transfers_ring_limit, dual_lock_sec,
    micro_tx_threshold_nah, cfg,
):
    db.sweep_expired_locks(cur, ts, dual_lock_sec=dual_lock_sec, cfg=cfg)
    for rop in (revived_vault_ops or ()):
        cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (str(rop).lower(),))

    db.tombstone_outpoints_db(cur, ts, both_vault_ops=(*spent_nah_ops, *spent_sat_ops))
    for _, tx_low, vo_i, n_amt, s_val in (confirmed_nah or ()):
        db.upsert_vault_nah_utxo_db(cur, tx_low, vo_i, n_amt, s_val, confirmed_l1=1, now_ts=ts, skip_if_spent=True)
    for _, tx_low, vo_i, s_val in (confirmed_sats or ()):
        db.upsert_vault_sat_utxo_db(cur, tx_low, vo_i, s_val, confirmed_l1=1, now_ts=ts, skip_if_spent=True)

    for bop in (*confirmed_spent_blacklists, *missing_abandoned_blacklists):
        cur.execute("DELETE FROM blacklisted_outpoints WHERE outpoint = ?", (str(bop).lower(),))
    for uop in (checked_unspent_blacklists or ()):
        cur.execute("UPDATE blacklisted_outpoints SET last_checked_at = ? WHERE outpoint = ?", (ts, str(uop).lower()))

    cur.execute(
        f"UPDATE channels SET latest_user_tx_hex = '', latest_station_tx_hex = '', "
        f"closing_tx_hex = '', closing_child_hex = '', open_draft_json = '', pending_funding_hex = '' "
        f"WHERE status IN {TERMINAL_CHANNEL_STATUSES_SQL} AND closed_at > 0 AND closed_at < ? "
        f"AND (latest_user_tx_hex != '' OR latest_station_tx_hex != '' OR closing_tx_hex != '' OR closing_child_hex != '')",
        (ts - REORG_WATCH_WINDOW_SECONDS,),
    )

    cutoff_30d = ts - TERMINAL_RETENTION_SECONDS
    cur.execute("DELETE FROM bridge_quotes WHERE expires_at <= ?", (ts,))
    cur.execute(
        f"UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
        f"WHERE source_type = 'CHANNEL' AND preimage_hex = '' AND route_status = 'DOWNSTREAM_TIMED_OUT' "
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

    old_ch_where = f"status IN {TERMINAL_CHANNEL_STATUSES_SQL} AND closed_at > 0 AND closed_at < ?"
    for child_tbl in ("revocations", "user_outpoint_locks"):
        cur.execute(
            f"DELETE FROM {child_tbl} WHERE channel_id IN (SELECT channel_id FROM channels WHERE {old_ch_where})",
            (cutoff_30d,),
        )
    cur.execute(f"DELETE FROM channels WHERE {old_ch_where}", (cutoff_30d,))

    cur.execute(
        "DELETE FROM transfers WHERE amount_nah < ? AND station_fee_sats = 0 AND created_at < ?",
        (max(1, int(micro_tx_threshold_nah)), ts - MICRO_RECEIPT_RETENTION_SECONDS),
    )
    min_keep_seq = sql_int_ro(cur, "SELECT COALESCE(MAX(seq), 0) FROM transfers") - max(1_000, int(transfers_ring_limit))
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


def _upsert_verified_peer_row_db(
    cur, peer_record, confirmed_bond_nahs, por_solvent, latency_ms, now_ts,
    confirmed_bond_sats=0, is_signed_announce=False, cfg=None,
):
    c = cfg_or_default(cfg)
    ts = int(now_ts)
    url = peer_record["station_url"]
    ch_pk, ch_addr, v_addr = (
        peer_record["channel_pubkey_hex"],
        peer_record["channel_station_address"],
        peer_record["vault_address"],
    )
    ann_ts = int(peer_record.get("timestamp", ts)) if is_signed_announce else 0
    seed_set = set(c.seed_peers or ())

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
        sticky = 1 if (url in seed_set or inherited_sticky or sticky_cnt < min(4, int(c.max_sticky_peers))) else 0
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
        cur, "peer_stations", "station_url", c.max_tracked_peers,
        "fail_count DESC, confirmed_bond_nahs ASC, verified_at ASC",
        delete_where_sql="WHERE is_sticky = 0",
    )
    return True


def _query_peers_page_rows_ro(
    cur, cfg, now_ts, self_candidate=None,
    limit=DEFAULT_PEERS_PAGE_LIMIT, offset=0, required_amount_nah=0,
):
    params = _peer_filter_params(cfg, now_ts)
    _, min_bn, min_bs, _ = params
    req_amt = max(0, int(required_amount_nah))
    rows = cur.execute(f"SELECT * FROM peer_stations WHERE {_VERIFIED_PEER_SQL.format(p='')}", params).fetchall()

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
        if r["station_url"] not in seen_urls:
            _try_rank(
                project_row(
                    r, _PEER_ROW_STR_KEYS, _PEER_ROW_INT_KEYS,
                    proof_of_reserves_solvent=bool(int(r["por_solvent"])),
                    latency_ms=float(r["latency_ms"]),
                ),
                False,
            )

    ranked.sort(key=lambda x: (-float(x["score"]), -int(x["confirmed_bond_nahs"]), x["station_url"]))
    off, lim = max(0, int(offset)), max(1, int(limit))
    return ranked[off : off + lim], len(ranked)


def _upsert_bridge_quote_row_db(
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
        _trim_table_to_cap_db(cur, "bridge_quotes", "bridge_id", cap_v, order_sql, count_where_sql=where_sql, args=args)
    return bid


def _query_dashboard_stats_ro(db, cur, ts, c, vault_address=""):
    eff_v, tot_l = db.vault_backing_totals_ro(cur, ts, c)
    u_sats = db.usable_vault_sats(cur, ts)
    mem_sats = db.trusted_mempool_vault_sats_ro(cur)
    acc_sats = db.confirmed_accreted_carrier_sats_ro(cur)
    b_sats = db.vault_bond_sats_ro(cur, include_trusted_mempool=False)

    v_cnt = db.count_effective_vault_packets_ro(cur)
    conf_v_cnt = sql_int_ro(cur, f"SELECT COUNT(*) FROM vault_utxos v WHERE {CONFIRMED_VAULT_V_SQL}")
    s_cnt = db.count_confirmed_sat_utxos_ro(cur)
    act_ch, ch_st_nahs = db.open_channels_summary_ro(cur)

    m_row = cur.execute("SELECT * FROM station_metrics WHERE id = 1").fetchone()
    had_activity = True if eff_v > 0 else db.has_prior_user_activity_ro(cur)
    initial_funding_needed = bool(not had_activity and eff_v == 0 and u_sats == 0 and mem_sats == 0)
    st_code, st_note = db.compute_station_status(
        cur, c, ts, eff_v=eff_v, tot_l=tot_l,
        u_sats=u_sats, mem_sats=mem_sats, had_activity=had_activity,
    )

    ver_peers = db.count_verified_peers_ro(cur, c, ts)
    if not c.public_url:
        act_bridges = 0
    else:
        raw_bq_cnt = sql_int_ro(
            cur,
            f"SELECT COUNT(*) FROM bridge_quotes bq "
            f"JOIN peer_stations ps ON ps.station_url = bq.dest_station_url "
            f"WHERE bq.source_station_url = ? AND bq.expires_at > ? AND {_VERIFIED_PEER_SQL.format(p='ps.')}",
            (c.public_url, ts, *_peer_filter_params(c, ts)),
        )
        act_bridges = (
            len(db.list_active_bridges_ro(cur, ts, source_url=c.public_url, cfg=c, limit=64))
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
        "active_pockets": db.nonzero_pockets_count(cur),
        "effective_new_pocket_floor_nah": db.effective_new_pocket_floor_nah(cur, c),
        "verified_peer_stations": ver_peers,
        "active_bridge_quotes": act_bridges,
        "por_lease_headroom": db.query_por_lease_headroom_ro(
            cur, ts, c, eff_v=eff_v, tot_l=tot_l, pkt_cnt=v_cnt
        ),
        "transfers_30d_count": int(tr_30d[0]),
        "volume_30d_nah": int(tr_30d[1]),
        "earned_operator_fees_30d_nah": int(tr_30d[2]),
        "earned_ceremony_sats_30d": int(tr_30d[3]),
        "vault_miner_fees_30d_sats": miner_30d,
        **{k: (int(m_row[k]) if m_row else 0) for k in _LIFETIME_METRIC_KEYS},
        "announced_beacon_url": str(m_row["announced_beacon_url"] or "") if m_row else "",
        "sponsored_surge_bps": db.get_decayed_surge_bps(cur, ts),
        "status": st_code,
        "status_note": st_note,
        "initial_funding_needed": initial_funding_needed,
        "bond_utxo_hints": db.query_bond_utxo_hints(cur),
    }
    if vault_address:
        out["vault_address"] = str(vault_address)
    return out


# === 2. UNIFIED STATIONDB ENGINE ===
class StationDB:
    """Local WAL SQLite engine with trigger-driven MVCC 1-for-1 backing proofs & full Station ledger."""

    def __init__(self, db_path, read_only=False, cfg=None):
        raw_p = str(db_path or ":memory:").strip()
        self.is_memory = (raw_p == ":memory:")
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
                self.db_path, 15.0,
                *wal_pragmas,
                "PRAGMA foreign_keys = ON",
                "PRAGMA temp_store = MEMORY",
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
        fd = _try_lock_db_fd(self.db_path + ".lock", create=True)
        if fd is None:
            raise ValueError(f"Another Station server process is already using {self.db_path}")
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
        c = cfg_or_default(new_cfg)
        self.cfg = c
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

    # === 3. TABLE LOOKUPS, METRICS & VAULT SOLVENCY ACCOUNTING ===
    @staticmethod
    def get_pocket_ro(cur, addr):
        return _row_by_pk_ro(cur, "pockets", "address", addr)

    @classmethod
    def pocket_balance_ro(cls, cur, addr):
        row = cls.get_pocket_ro(cur, addr)
        return int(row["nah_balance"]) if row is not None else 0

    @staticmethod
    def get_channel_ro(cur, channel_id):
        return _row_by_pk_ro(cur, "channels", "channel_id", channel_id, lower=False)

    @staticmethod
    def get_htlc_route_ro(cur, payment_hash_hex):
        return _row_by_pk_ro(cur, "htlc_routes", "payment_hash_hex", payment_hash_hex)

    @staticmethod
    def get_pending_withdrawal_ro(cur, withdrawal_id):
        return _row_by_pk_ro(cur, "pending_withdrawals", "withdrawal_id", withdrawal_id)

    @staticmethod
    def get_vault_tx_ro(cur, vtx_id, tx_kind=""):
        return _row_by_pk_ro(cur, "vault_txs", "vtx_id", vtx_id, extra_col="tx_kind", extra_val=tx_kind)

    @staticmethod
    def get_l1_deposit_ro(cur, deposit_id):
        return _row_by_pk_ro(cur, "l1_deposits", "deposit_id", deposit_id, lower=False)

    @staticmethod
    def get_transfer_ro(cur, transfer_id, station_pubkey_hex=""):
        return _get_formatted_transfer_ro(cur, transfer_id, station_pubkey_hex=station_pubkey_hex)

    @staticmethod
    def cancel_unclaimed_htlc_route_db(cur, payment_hash_hex, now_ts):
        cur.execute(
            "UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
            "WHERE payment_hash_hex = ? AND preimage_hex = '' AND route_status NOT IN ('SETTLED', 'CANCELLED')",
            (int(now_ts), str(payment_hash_hex or "").strip().lower()),
        )
        return cur.rowcount == 1

    def finalize_confirmed_withdrawal_db(self, cur, withdrawal_id, txid=""):
        wid = str(withdrawal_id or "").strip().lower()
        self.promote_origin_vault_coins_db(cur, wid, txid)
        cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
        cur.execute(
            "UPDATE pending_withdrawals SET status = 'CONFIRMED_L1', raw_tx_hex = '' WHERE withdrawal_id = ?",
            (wid,),
        )

    def finalize_vault_tx_status_db(
        self, cur, vtx_id, new_status, now_ts, *, txid="", promote_origin=False
    ):
        vid = str(vtx_id or "").strip().lower()
        cur.execute(
            "UPDATE vault_txs SET status = ?, raw_tx_hex = '', updated_at = ? "
            "WHERE vtx_id = ? AND status = 'MEMPOOL'",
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
        cur.execute(
            "UPDATE station_metrics SET announced_beacon_url = ? WHERE id = 1",
            (str(station_url or "").strip(),),
        )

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

    @staticmethod
    def nonzero_pockets_count(cur):
        row = cur.execute("SELECT nonzero_pockets_count FROM station_metrics WHERE id = 1").fetchone()
        return max(0, int(row[0])) if row is not None else sql_int_ro(cur, "SELECT COUNT(*) FROM pockets WHERE nah_balance > 0")

    @staticmethod
    def count_effective_vault_packets_ro(cur):
        return sql_int_ro(cur, f"SELECT COUNT(*) FROM vault_utxos v WHERE {EFFECTIVE_VAULT_V_SQL}")

    @staticmethod
    def has_prior_user_activity_ro(cur):
        if sql_int_ro(cur, "SELECT lifetime_transfers_count FROM station_metrics WHERE id = 1") > 0:
            return True
        return _any_sql_hit(cur, ((f"SELECT 1 FROM {tbl} LIMIT 1", ()) for tbl in _ACTIVITY_TABLES))

    @staticmethod
    def _pocket_and_outbound_escrow_nah_ro(cur, clean_addr=""):
        arg = (clean_addr,) if clean_addr else ()
        p_w, s_w = ("address = ? AND ", "sender_address = ? AND ") if clean_addr else ("", "")
        return (
            sql_int_ro(cur, f"SELECT COALESCE(SUM(nah_balance), 0) FROM pockets WHERE {p_w}nah_balance > 0", arg),
            _sum_htlc_routes_ro(cur, "amount_nah + fee_nah", f"{s_w}{POR_OUTBOUND_POCKET_HTLC_WHERE}", arg),
        )

    @classmethod
    def _query_por_liability_components_ro(cls, cur, clean_addr=""):
        arg = (clean_addr,) if clean_addr else ()
        r_w = "recipient_address = ? AND " if clean_addr else ""
        return (
            *cls._pocket_and_outbound_escrow_nah_ro(cur, clean_addr),
            _sum_htlc_routes_ro(cur, "amount_nah", f"{r_w}{_POR_INBOUND_CH_TO_POCKET_WHERE}", arg),
        )

    @classmethod
    def total_pocket_liabilities(cls, cur):
        return sum(cls._query_por_liability_components_ro(cur))

    @staticmethod
    def build_full_por_liability_map_ro(cur):
        acc = {}
        for sql in (
            "SELECT address, nah_balance FROM pockets WHERE nah_balance > 0",
            f"SELECT sender_address, COALESCE(SUM(amount_nah + fee_nah), 0) FROM htlc_routes WHERE {POR_OUTBOUND_POCKET_HTLC_WHERE} GROUP BY sender_address",
            f"SELECT recipient_address, COALESCE(SUM(amount_nah), 0) FROM htlc_routes WHERE {_POR_INBOUND_CH_TO_POCKET_WHERE} GROUP BY recipient_address",
        ):
            for addr, amt in cur.execute(sql).fetchall():
                if int(amt) > 0:
                    acc[addr] = acc.get(addr, 0) + int(amt)
        return acc

    @staticmethod
    def pending_dual_open_holds_nah_ro(cur, now_ts, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS):
        return sql_int_ro(
            cur,
            "SELECT COALESCE(SUM(inbound_grant_nah), 0) FROM channels WHERE status = 'PRESIGNED_DUAL' AND created_at >= ?",
            (int(now_ts) - int(dual_lock_sec),),
        )

    @classmethod
    def effective_vault_nah(cls, cur, now_ts, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS):
        v_nah = sql_int_ro(
            cur,
            f"SELECT COALESCE(SUM(v.nah_amount), 0) FROM vault_utxos v WHERE v.mempool_depth < ? AND {NOT_CONFIRMING_V_DEPOSIT_SQL}",
            (REORG_DEMOTED_MEMPOOL_DEPTH,),
        )
        bcast_chg = sql_int_ro(
            cur,
            "SELECT COALESCE(SUM(w.vault_change_nah), 0) FROM pending_withdrawals w WHERE w.status = 'BROADCASTING' "
            "AND NOT EXISTS (SELECT 1 FROM vault_utxos v WHERE v.origin_id = w.withdrawal_id)",
        )
        return max(0, v_nah + bcast_chg - cls.pending_dual_open_holds_nah_ro(cur, now_ts, dual_lock_sec))

    def vault_backing_totals_ro(self, cur, now_ts, cfg=None, *, dual_lock_sec=None, eff_v=None, tot_l=None):
        c = self._cfg(cfg)
        lock_sec = int(c.prep_lock_seconds) if dual_lock_sec is None else int(dual_lock_sec)
        ev = self.effective_vault_nah(cur, now_ts, lock_sec) if eff_v is None else int(eff_v)
        tl = self.total_pocket_liabilities(cur) if tot_l is None else int(tot_l)
        return ev, tl

    def _raw_free_vault_nah_ro(self, cur, now_ts, cfg=None):
        eff_v, tot_l = self.vault_backing_totals_ro(cur, now_ts, cfg)
        return eff_v - tot_l

    def free_vault_nah_ro(self, cur, now_ts, cfg=None):
        return max(0, self._raw_free_vault_nah_ro(cur, now_ts, cfg))

    def assert_vault_por_solvent_ro(
        self, cur, now_ts,
        err_msg="Station Vault does not have enough free nah right now",
        *, cfg=None, dual_lock_sec=None,
    ):
        eff_v, tot_l = self.vault_backing_totals_ro(cur, now_ts, cfg, dual_lock_sec=dual_lock_sec)
        if tot_l > eff_v:
            raise ValueError(err_msg)

    def query_por_lease_headroom_ro(
        self, cur, now_ts, cfg=None, *, eff_v=None, tot_l=None, pkt_cnt=None
    ):
        c = self._cfg(cfg)
        ev, tl = self.vault_backing_totals_ro(cur, now_ts, c, eff_v=eff_v, tot_l=tot_l)
        cnt = self.count_effective_vault_packets_ro(cur) if pkt_cnt is None else int(pkt_cnt)
        return compute_por_lease_headroom_nah(ev, tl, c.min_por_reserve_bps, max(1, cnt))

    @staticmethod
    def collect_busy_vault_outpoints(cur, include_channel_boosts=True):
        return _collect_busy_vault_outpoints_ro(cur, include_channel_boosts)

    def _query_unlocked_coins_ro(
        self, cur, table, alias, now_ts, cond_sql, order_sql, *,
        busy=None, include_channel_boosts=True,
    ):
        eff_busy = (
            self.collect_busy_vault_outpoints(cur, include_channel_boosts=bool(include_channel_boosts))
            if busy is None else busy
        )
        rows = cur.execute(
            f"SELECT {alias}.* FROM {table} {alias} WHERE {alias}.locked_until <= ? AND {cond_sql} ORDER BY {order_sql}",
            (int(now_ts),),
        ).fetchall()
        return [dict(r) for r in rows if r["outpoint"] not in eff_busy]

    def _query_unlocked_sats_ro(
        self, cur, now_ts, cond_sql="s.confirmed_l1 = 1",
        order_sql="s.sats_value ASC", *, busy=None, exclude_nonterminal_channels=True,
    ):
        return self._query_unlocked_coins_ro(
            cur, "sat_utxos", "s", now_ts,
            f"{cond_sql} AND {_VALID_SAT_S_SQL}", order_sql,
            busy=busy, include_channel_boosts=exclude_nonterminal_channels,
        )

    def query_unlocked_confirmed_sats_ro(self, cur, now_ts, exclude_nonterminal_channels=True):
        return self._query_unlocked_sats_ro(cur, now_ts, exclude_nonterminal_channels=exclude_nonterminal_channels)

    def query_unlocked_trusted_mempool_sats_ro(self, cur, now_ts, exclude_nonterminal_channels=True):
        return self._query_unlocked_sats_ro(
            cur, now_ts,
            cond_sql=f"s.confirmed_l1 = 0 AND {_TRUSTED_MEMPOOL_SAT_SQL}",
            exclude_nonterminal_channels=exclude_nonterminal_channels,
        )

    def query_unlocked_vault_nah_ro(
        self, cur, now_ts, *, confirmed_only=False,
        order_sql="v.nah_amount DESC", busy=None,
    ):
        cond_sql = CONFIRMED_VAULT_V_SQL if confirmed_only else EFFECTIVE_VAULT_V_SQL
        return self._query_unlocked_coins_ro(cur, "vault_utxos", "v", now_ts, cond_sql, order_sql, busy=busy)

    @staticmethod
    def upsert_vault_nah_utxo_db(
        cur, txid, vout, nah_amount, sats_value,
        mempool_depth=0, trusted_internal=1, confirmed_l1=0,
        origin_id="", now_ts=0, skip_if_spent=False, reset_lock=False,
    ):
        amt = int(nah_amount)
        if amt <= 0:
            return False
        depth_i = 0 if int(confirmed_l1) else max(0, int(mempool_depth))
        return _upsert_vault_coin_db(
            cur, "vault_utxos", txid, vout, sats_value, confirmed_l1, origin_id,
            now_ts, skip_if_spent, reset_lock,
            (not int(confirmed_l1) and depth_i >= REORG_DEMOTED_MEMPOOL_DEPTH),
            "Vault coin",
            nah_amount=amt, mempool_depth=depth_i, trusted_internal=trusted_internal,
        )

    @staticmethod
    def upsert_vault_sat_utxo_db(
        cur, txid, vout, sats_value, confirmed_l1=0, origin_id="",
        now_ts=0, skip_if_spent=False, reset_lock=False,
    ):
        return _upsert_vault_coin_db(
            cur, "sat_utxos", txid, vout, sats_value, confirmed_l1, origin_id,
            now_ts, skip_if_spent, reset_lock,
            (not int(confirmed_l1) and str(origin_id or "").startswith("reorg_")),
            "Vault fee-coin",
        )

    @staticmethod
    def unlock_vault_outpoints_db(cur, vault_ops=(), sat_ops=()):
        for tbl, ops in (("vault_utxos", vault_ops), ("sat_utxos", sat_ops)):
            for raw_op in (ops or ()):
                cur.execute(f"UPDATE {tbl} SET locked_until = 0 WHERE outpoint = ?", (str(raw_op).strip().lower(),))

    @staticmethod
    def tombstone_outpoints_db(
        cur, now_ts, *, vault_ops=(), sat_ops=(), user_ops=(), both_vault_ops=()
    ):
        ts = int(now_ts)
        for ops, tables in (
            (vault_ops, ("vault_utxos",)),
            (sat_ops, ("sat_utxos",)),
            (both_vault_ops, ("vault_utxos", "sat_utxos")),
            (user_ops, ()),
        ):
            for raw_op in (ops or ()):
                op_l = str(raw_op).strip().lower()
                cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))
                for tbl in tables:
                    cur.execute(f"DELETE FROM {tbl} WHERE outpoint = ?", (op_l,))

    def _upsert_recycled_vault_outputs_db(
        self, cur, tx_low, nah_changes, sat_recycle, *,
        mempool_depth=0, trusted_internal=1, confirmed_l1=0,
        origin_id="", now_ts=0,
    ):
        conf_i = 1 if int(confirmed_l1) else 0
        eff_depth = 0 if conf_i else max(0, int(mempool_depth))
        eff_orig = "" if conf_i else str(origin_id or "")
        ts = int(now_ts)
        chg_list = [nah_changes] if isinstance(nah_changes, dict) else list(nah_changes or ())
        for chg in chg_list:
            if isinstance(chg, dict) and int(chg.get("nah_amount", 0)) > 0:
                self.upsert_vault_nah_utxo_db(
                    cur, tx_low, chg["vout"], chg["nah_amount"], chg["sats_value"],
                    mempool_depth=eff_depth, trusted_internal=trusted_internal,
                    confirmed_l1=conf_i, origin_id=eff_orig, now_ts=ts, skip_if_spent=True,
                )
        if isinstance(sat_recycle, dict) and int(sat_recycle.get("sats_value", 0)) >= INTERNAL_CARRIER_SATS:
            self.upsert_vault_sat_utxo_db(
                cur, tx_low, sat_recycle["vout"], sat_recycle["sats_value"],
                confirmed_l1=conf_i, origin_id=eff_orig, now_ts=ts, skip_if_spent=True,
            )

    def spend_and_recycle_vault_coins_db(
        self, cur, txid, now_ts, vault_ops=(), sat_ops=(), user_ops=(),
        nah_changes=(), sat_recycle=None, next_depth=1,
        trusted_internal=0, confirmed_l1=0, origin_id="",
    ):
        ts = int(now_ts)
        self.tombstone_outpoints_db(cur, ts, vault_ops=vault_ops, sat_ops=sat_ops, user_ops=user_ops)
        self._upsert_recycled_vault_outputs_db(
            cur, str(txid).strip().lower(), nah_changes, sat_recycle,
            mempool_depth=max(1, int(next_depth)),
            trusted_internal=trusted_internal,
            confirmed_l1=confirmed_l1,
            origin_id=origin_id, now_ts=ts,
        )

    @staticmethod
    def purge_unconfirmed_origin_coins_db(cur, origin_id, txid="", *, sats_only=False):
        cond, params = _origin_match_clause(origin_id, txid)
        if not sats_only:
            cur.execute(f"DELETE FROM vault_utxos WHERE confirmed_l1 = 0 AND {cond}", params)
        cur.execute(f"DELETE FROM sat_utxos WHERE confirmed_l1 = 0 AND {cond}", params)

    @staticmethod
    def promote_origin_vault_coins_db(cur, origin_id, txid=""):
        cond, params = _origin_match_clause(origin_id, txid)
        cur.execute(
            f"UPDATE vault_utxos SET confirmed_l1 = 1, mempool_depth = 0, trusted_internal = 1, origin_id = '' "
            f"WHERE {cond} AND mempool_depth < ?",
            (*params, REORG_DEMOTED_MEMPOOL_DEPTH),
        )
        cur.execute(
            f"UPDATE sat_utxos SET confirmed_l1 = 1, origin_id = '' WHERE {cond} AND origin_id NOT LIKE 'reorg_%'",
            params,
        )

    @staticmethod
    def promote_withdrawal_completed_db(cur, withdrawal_id):
        cur.execute(
            "UPDATE pending_withdrawals SET status = 'COMPLETED' WHERE withdrawal_id = ? AND status = 'BROADCASTING'",
            (str(withdrawal_id),),
        )
        return cur.rowcount == 1

    def restore_unspent_vault_coins_db(
        self, cur, now_ts, *, nah_metas=(), sat_metas=(), sat_tuples=(), user_ops=()
    ):
        ts = int(now_ts)

        def _unspend_common(meta):
            tx_l, vo_i = str(meta["txid"]).lower(), int(meta["vout"])
            op = str(meta.get("outpoint") or f"{tx_l}:{vo_i}").lower()
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op,))
            return tx_l, vo_i, int(meta["sats_value"]), int(meta.get("confirmed_l1", 1)), str(meta.get("origin_id", ""))

        for vm in (nah_metas or ()):
            tx_l, vo_i, sats_v, conf_i, orig_s = _unspend_common(vm)
            self.upsert_vault_nah_utxo_db(
                cur, tx_l, vo_i, int(vm["nah_amount"]), sats_v,
                mempool_depth=int(vm.get("mempool_depth", 0)),
                trusted_internal=int(vm.get("trusted_internal", 1)),
                confirmed_l1=conf_i, origin_id=orig_s, now_ts=ts, reset_lock=True,
            )

        all_sat_metas = list(sat_metas or ()) + [
            {"txid": s_tx, "vout": s_vo, "sats_value": s_val} for s_tx, s_vo, s_val in (sat_tuples or ())
        ]
        for sm in all_sat_metas:
            tx_l, vo_i, sats_v, conf_i, orig_s = _unspend_common(sm)
            self.upsert_vault_sat_utxo_db(
                cur, tx_l, vo_i, sats_v,
                confirmed_l1=conf_i, origin_id=orig_s, now_ts=ts, reset_lock=True,
            )

        for uop in (user_ops or ()):
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (str(uop).lower(),))

    @staticmethod
    def get_decayed_surge_bps(cur, now_ts):
        row = cur.execute(
            "SELECT sponsored_surge_bps, sponsored_surge_updated_at FROM station_metrics WHERE id = 1"
        ).fetchone()
        return SURGE_BASE_BPS if row is None else decay_sponsored_surge_bps(row[0], row[1], now_ts)

    def ratchet_surge_bps_db(self, cur, now_ts):
        next_bps = ratchet_sponsored_surge_bps(self.get_decayed_surge_bps(cur, now_ts))
        cur.execute(
            "UPDATE station_metrics SET sponsored_surge_bps = ?, sponsored_surge_updated_at = ? WHERE id = 1",
            (next_bps, int(now_ts)),
        )
        return next_bps

    # === 4. USER COIN LOCKS, DESTINATION GUARDS & 2-OF-2 ACCOUNT USAGE ===
    @staticmethod
    def reject_vault_2of2_destination(cur, addr):
        clean = normalize_p2tr_address(addr, "Recipient address")
        if cur.execute("SELECT 1 FROM channels WHERE funding_address = ? LIMIT 1", (clean,)).fetchone():
            raise ValueError(
                "Destination address is a 2-of-2 account funding address — send to a personal wallet address instead"
            )

    @staticmethod
    def assert_external_inputs_not_station_owned(cur, inputs):
        for item in (inputs or ()):
            tx_low, vo_i = extract_utxo_txid_vout(item)
            if not tx_low or vo_i < 0:
                continue
            op = f"{tx_low}:{vo_i}"
            if _is_vault_coin_outpoint_ro(cur, op) or cur.execute(
                "SELECT 1 FROM channels WHERE funding_txid = ? AND funding_vout = ? AND status != 'PRESIGNED' LIMIT 1",
                (tx_low, vo_i),
            ).fetchone():
                raise ValueError(f"Transaction input {op} belongs to the Station Vault or account key")

    @staticmethod
    def is_user_outpoint_available_ro(cur, outpoint, now_ts, caller_addr="", exclude_cid=""):
        return _user_outpoint_conflict_ro(
            cur, outpoint, now_ts, caller_addr=caller_addr, exclude_cid=exclude_cid
        )[1] == ""

    def assert_user_outpoint_available(self, cur, outpoint, now_ts, caller_addr="", exclude_cid=""):
        op, reason = _user_outpoint_conflict_ro(
            cur, outpoint, now_ts, caller_addr=caller_addr, exclude_cid=exclude_cid
        )
        if reason == "INVALID":
            raise ValueError("Invalid wallet coin reference (expected transaction_id:output_number)")
        if reason == "BLACKLISTED":
            raise ValueError(f"Wallet coin {op} cannot be used because a prior account open or refund used it")
        if reason:
            raise ValueError(f"Wallet coin {op} is already in use or locked")

    @staticmethod
    def lock_user_outpoints_db(
        cur, user_addr, outpoints, locked_until, *,
        channel_id="", withdrawal_id="", verified_owner=0, now_ts=0,
    ):
        clean_u = normalize_p2tr_address(user_addr, "Wallet address")
        exp, ver_i = int(locked_until), (1 if int(verified_owner) else 0)
        cid_s, wid_s, min_active_ts = str(channel_id or ""), str(withdrawal_id or ""), int(now_ts)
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
                "(outpoint, user_address, channel_id, withdrawal_id, verified_owner, locked_until) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (op, clean_u, cid_s, wid_s, ver_i, exp),
            )

    @staticmethod
    def delete_presigned_channel_db(cur, channel_id):
        cid_s = str(channel_id)
        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid_s,))
        cur.execute("DELETE FROM channels WHERE channel_id = ? AND status = 'PRESIGNED'", (cid_s,))

    def filter_available_user_utxos_ro(self, cur, utxo_list, now_ts, caller_addr=""):
        return [
            dict(u) for u in (utxo_list or ())
            if self.is_user_outpoint_available_ro(cur, u.get("outpoint", ""), now_ts, caller_addr=caller_addr)
        ]

    @staticmethod
    def address_channel_usage(
        cur, user_addr, now_ts=0, exclude_cid="", dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS
    ):
        clean = normalize_p2tr_address(user_addr, "Wallet address")
        _, dual_cut, pres_cut = lock_expiry_cutoffs(now_ts, dual_lock_sec)
        row = cur.execute(
            f"SELECT COUNT(*), COALESCE(SUM(total_nah), 0) FROM channels "
            f"WHERE user_address = ? AND channel_id != ? "
            f"AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} AND {ACTIVE_OR_LIVE_DRAFT_SQL}",
            (clean, str(exclude_cid or ""), pres_cut, dual_cut),
        ).fetchone()
        return int(row[0]), int(row[1])

    @staticmethod
    def inbound_reserved_nah(cur, channel_id, exclude_ph_hex=""):
        cid_s = str(channel_id)
        excl = str(exclude_ph_hex or "").strip().lower()
        excl_sql, params = ((" AND payment_hash_hex != ?", (cid_s, excl)) if excl else ("", (cid_s,)))
        return _sum_htlc_routes_ro(
            cur, "amount_nah",
            f"recipient_channel_id = ?{excl_sql} AND route_status = 'UPSTREAM_LOCKED' AND preimage_hex = ''",
            params,
        )

    def available_channel_inbound_nah_ro(
        self, cur, ch_row_or_id, station_nah=None, exclude_ph_hex=""
    ):
        if isinstance(ch_row_or_id, str):
            cid, st_nah = ch_row_or_id, int(station_nah or 0)
        else:
            cid = ch_row_or_id["channel_id"]
            st_nah = int(ch_row_or_id["station_nah"]) if station_nah is None else int(station_nah)
        return max(0, st_nah - self.inbound_reserved_nah(cur, cid, exclude_ph_hex=exclude_ph_hex))

    def assert_channel_can_receive_htlc_ro(
        self, cur, target_ch_id, route_amt, *,
        expected_user_addr="", min_channel_htlc_nah=0,
        exclude_cid="", check_no_active_htlc=False, room_err="",
    ):
        if exclude_cid and target_ch_id == exclude_cid:
            raise ValueError("Cannot route a locked payment back into the same 2-of-2 account")
        rch = self.get_channel_ro(cur, target_ch_id)
        if rch is None or rch["status"] != "ACTIVE":
            raise ValueError(room_err or "Recipient 2-of-2 account is not active")
        if expected_user_addr and rch["user_address"] != expected_user_addr:
            raise ValueError("Recipient 2-of-2 account does not belong to recipient address")
        if check_no_active_htlc and int(rch["htlc_amount_nah"]) > 0:
            raise ValueError("Recipient 2-of-2 account already has an active locked payment in progress")
        if int(min_channel_htlc_nah) > 0 and int(route_amt) < int(min_channel_htlc_nah):
            raise ValueError(f"2-of-2 locked payment must be at least {int(min_channel_htlc_nah):,} nah")
        if self.available_channel_inbound_nah_ro(cur, rch) < int(route_amt):
            raise ValueError(room_err or "Recipient 2-of-2 account does not have enough free receiving room")
        return rch

    @staticmethod
    def has_active_downstream_channel_htlc_ro(cur, payment_hash_hex):
        ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
        return bool(cur.execute(
            f"SELECT 1 FROM channels WHERE htlc_hash_hex = ? AND htlc_direction = 'STATION_TO_USER' "
            f"AND htlc_amount_nah > 0 AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} LIMIT 1",
            (ph,),
        ).fetchone())

    @staticmethod
    def _upstream_channel_timeout_status_ro(cur, upstream_cid):
        up_open = bool(
            upstream_cid
            and cur.execute(
                f"SELECT 1 FROM channels WHERE channel_id = ? AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} LIMIT 1",
                (upstream_cid,),
            ).fetchone()
        )
        return "DOWNSTREAM_TIMED_OUT" if up_open else "CANCELLED"

    # === 5. FLAT-FEE POCKETS, DYNAMIC FLOORS, BOUNDS & SIGNED RECEIPTS ===
    @staticmethod
    def min_inbound_pocket_htlc_nah_ro(cur, clean_addr):
        if not clean_addr:
            return 0
        return sql_int_ro(
            cur,
            f"SELECT COALESCE(MIN(amount_nah), 0) FROM htlc_routes WHERE recipient_address = ? AND {INBOUND_POCKET_HTLC_WHERE}",
            (clean_addr,),
        )

    def effective_new_pocket_floor_nah(self, cur, cfg=None):
        c = self._cfg(cfg)
        return compute_dynamic_pocket_floor_nah(
            self.nonzero_pockets_count(cur),
            c.max_active_pockets,
            base_floor_nah=c.min_pocket_balance_nah,
            max_pocket_nahs=c.max_pocket_nahs,
        )

    def pocket_total_held_nah(self, cur, addr, exclude_deposit_id=""):
        clean = normalize_p2tr_address(addr, "Wallet address")
        p_bal, out_esc = self._pocket_and_outbound_escrow_nah_ro(cur, clean)
        in_htlc = _sum_htlc_routes_ro(
            cur, "amount_nah", f"recipient_address = ? AND {INBOUND_POCKET_HTLC_WHERE}", (clean,)
        )
        pend_dep = sql_int_ro(
            cur,
            "SELECT COALESCE(SUM(amount_nah), 0) FROM l1_deposits "
            "WHERE depositor_address = ? AND status = 'CONFIRMING_L1' AND deposit_id != ?",
            (clean, str(exclude_deposit_id or "")),
        )
        return p_bal + out_esc + in_htlc + pend_dep

    def assert_recipient_pocket_can_receive_ro(self, cur, recip_addr, amount_nah, cfg=None):
        c = self._cfg(cfg)
        clean_r = normalize_p2tr_address(recip_addr, "Recipient address")
        amt = parse_strict_int(amount_nah, "Payment amount", 1, MAX_CIRCULATING_NAHS)
        self.reject_vault_2of2_destination(cur, clean_r)
        r_cur = self.pocket_balance_ro(cur, clean_r)
        self.enforce_pocket_balance_rules(cur, clean_r, r_cur, r_cur + amt, c)
        if self.pocket_total_held_nah(cur, clean_r) + amt > int(c.max_pocket_nahs):
            raise ValueError(
                "Recipient Pocket limit reached — ask them to withdraw or open a 2-of-2 account"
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

    def apply_pocket_cooldown_db(
        self, cur, addr, pause_until, now_ts, *, full_cooldown=False, cfg=None
    ):
        _ = cfg
        ts = int(now_ts)
        pause = max(ts, int(pause_until))
        clean = self.ensure_pocket(cur, addr, ts)
        cd_sql, cd_arg = (("cooldown_until = MAX(cooldown_until, ?), ", (pause,)) if full_cooldown else ("", ()))
        cur.execute(
            f"UPDATE pockets SET {cd_sql}withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), "
            f"updated_at = ? WHERE address = ?",
            (*cd_arg, pause, ts, clean),
        )

    @classmethod
    def assert_no_pocket_cooldown_ro(
        cls, cur, addr="", now_ts=0, *, check_withdraw_cooldown=False, p_row=None
    ):
        row = cls.get_pocket_ro(cur, addr) if p_row is None else p_row
        if row is None:
            return
        ts = int(now_ts)
        cd_until = int(row["cooldown_until"])
        if check_withdraw_cooldown:
            cd_until = max(cd_until, int(row["withdraw_cooldown_until"]))
        if cd_until > ts:
            raise ValueError(
                f"Account cooldown active ({cd_until - ts}s remaining) — please wait a moment and try again"
            )

    def enforce_pocket_balance_rules(
        self, cur, addr, old_bal, new_bal, cfg=None,
        allow_over_cap=False, enforce_floor=True,
    ):
        c = self._cfg(cfg)
        clean = normalize_p2tr_address(addr, "Wallet address")
        ob, nb = int(old_bal), int(new_bal)
        if nb < 0:
            raise ValueError("Not enough nah in your Pocket to cover this transfer")
        if nb > MAX_CIRCULATING_NAHS:
            raise ValueError("Pocket balance cannot exceed total circulating nah supply")

        min_fl, max_cap = int(c.min_pocket_balance_nah), int(c.max_pocket_nahs)
        if not allow_over_cap and nb > ob and nb > max_cap:
            raise ValueError(f"Pocket balance cannot exceed {max_cap:,} nah")
        if not enforce_floor:
            return True

        if nb == 0:
            if ob > 0:
                min_in = self.min_inbound_pocket_htlc_nah_ro(cur, clean)
                if 0 < min_in < min_fl:
                    raise ValueError(
                        f"Remaining Pocket balance cannot drop to zero while a small incoming payment "
                        f"below required floor ({min_in:,} nah) is waiting to be claimed"
                    )
            return True

        if ob == 0:
            dyn_fl = self.effective_new_pocket_floor_nah(cur, c)
            if dyn_fl is None:
                raise ValueError("Station active Pocket slots are full — open a 2-of-2 account instead")
            req_fl = max(min_fl, int(dyn_fl))
            if nb < req_fl:
                raise ValueError(f"Amount ({nb:,} nah) is below the minimum new-Pocket balance ({req_fl:,} nah)")
            return True

        if nb < min_fl:
            raise ValueError(
                f"Remaining Pocket balance ({nb:,} nah) cannot be between 1 and {min_fl - 1:,} nah — "
                f"keep at least {min_fl:,} nah or send your full balance"
            )
        return True

    @classmethod
    def assert_pocket_ready_for_spend(
        cls, cur, addr, min_required_nah, now_ts, auth_nonce=None,
        check_withdraw_cooldown=False, check_inflight_withdrawal=True,
    ):
        clean = normalize_p2tr_address(addr, "Wallet address")
        ts = int(now_ts)
        p_row = cls.get_pocket_ro(cur, clean)
        exp_nonce = int(p_row["next_nonce"]) if p_row is not None else 1
        if auth_nonce is not None and int(auth_nonce) != exp_nonce:
            raise ValueError(
                f"Another payment or withdrawal just updated your Pocket, so your wallet step number changed "
                f"(expected step #{exp_nonce}, got #{int(auth_nonce)}) — refresh your wallet and confirm again"
            )
        if p_row is None or int(p_row["nah_balance"]) < int(min_required_nah):
            raise ValueError("Not enough nah in your Pocket to cover this transfer")
        cls.assert_no_pocket_cooldown_ro(
            cur, now_ts=ts, check_withdraw_cooldown=check_withdraw_cooldown, p_row=p_row
        )
        if check_inflight_withdrawal and cur.execute(
            "SELECT 1 FROM pending_withdrawals WHERE user_address = ? AND status IN ('PREPARED', 'BROADCASTING') LIMIT 1",
            (clean,),
        ).fetchone():
            raise ValueError("A Bitcoin withdrawal is already in progress for this Pocket — finish or cancel it first")
        return dict(p_row)

    def credit_pocket_balance_db(
        self, cur, addr, add_nah, cfg, now_ts,
        enforce_floor=False, allow_over_cap=False,
    ):
        c = self._cfg(cfg)
        add_i = parse_strict_int(add_nah, "Pocket credit amount", 1, MAX_CIRCULATING_NAHS)
        ts = int(now_ts)
        clean = self.ensure_pocket(cur, addr, ts)
        cur_bal = self.pocket_balance_ro(cur, clean)
        new_bal = cur_bal + add_i
        self.enforce_pocket_balance_rules(
            cur, clean, cur_bal, new_bal, c,
            allow_over_cap=allow_over_cap, enforce_floor=enforce_floor,
        )
        cur.execute("UPDATE pockets SET nah_balance = ?, updated_at = ? WHERE address = ?", (new_bal, ts, clean))
        return new_bal

    def debit_pocket_balance_db(self, cur, addr, debit_nah, cfg, now_ts, bump_nonce=False):
        c = self._cfg(cfg)
        clean = normalize_p2tr_address(addr, "Wallet address")
        deb_i = parse_strict_int(debit_nah, "Pocket debit amount", 1, MAX_CIRCULATING_NAHS)
        ts = int(now_ts)
        cur_bal = self.pocket_balance_ro(cur, clean)
        if cur_bal < deb_i:
            raise ValueError("Not enough nah in your Pocket to cover this transfer")

        new_bal = cur_bal - deb_i
        self.enforce_pocket_balance_rules(cur, clean, cur_bal, new_bal, c, allow_over_cap=True)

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
        if p is None:
            return {"pocket_nahs": 0, "next_auth_nonce": 1}
        return {"pocket_nahs": int(p["nah_balance"]), "next_auth_nonce": int(p["next_nonce"])}

    @classmethod
    def record_signed_transfer(
        cls, cur, transfer_id, sender, recipient, amount_nah, operator_fee_nah,
        rail, station_priv32, now_ts, station_fee_sats=0,
    ):
        raw_tid = str(transfer_id or "").strip()
        tid = parse_strict_hex(raw_tid, 16, "Transfer receipt ID").hex() if raw_tid else secrets.token_hex(16)
        s_clean = normalize_p2tr_address(sender, "Sender address")
        r_clean = normalize_p2tr_address(recipient, "Recipient address")
        amt, op_f, st_sats = int(amount_nah), int(operator_fee_nah), max(0, int(station_fee_sats))
        rail_u, ts = str(rail).strip().upper(), int(now_ts)

        ex = _get_formatted_transfer_ro(cur, tid)
        if ex is not None:
            return ex

        rec = sign_ephemeral_receipt(
            tid, s_clean, r_clean, amt, op_f, st_sats, rail_u, ts, station_priv32
        )
        cur.execute(
            "INSERT INTO transfers (transfer_id, sender, recipient, amount_nah, "
            "operator_fee_nah, station_fee_sats, rail, receipt_sig_hex, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (tid, s_clean, r_clean, amt, op_f, st_sats, rail_u, rec["receipt_sig_hex"], ts),
        )
        cls._adjust_transfer_metrics_db(cur, 1, amt, op_f, st_sats)
        return rec

    # === 6. POCKET DEPOSITS, ROUTE SETTLEMENT & 2-OF-2 STATE STEPS ===
    @staticmethod
    def is_known_station_tx_ro(cur, tx_low):
        return _is_known_station_tx_ro(cur, tx_low)

    @staticmethod
    def _release_deposit_input_locks_db(cur, depositor_addr, raw_tx_hex, exclude_deposit_id=""):
        clean_dep = str(depositor_addr or "").strip().lower()
        cand_ops = extract_raw_tx_input_ops(raw_tx_hex) if clean_dep else set()
        if not cand_ops:
            return

        still_used = set()
        for (raw_h,) in cur.execute(
            "SELECT raw_tx_hex FROM l1_deposits WHERE depositor_address = ? "
            "AND status = 'CONFIRMING_L1' AND deposit_id != ? AND raw_tx_hex != ''",
            (clean_dep, str(exclude_deposit_id or "")),
        ).fetchall():
            still_used.update(extract_raw_tx_input_ops(raw_h))

        for op in (cand_ops - still_used):
            cur.execute(
                "DELETE FROM user_outpoint_locks WHERE outpoint = ? AND user_address = ? "
                "AND channel_id = '' AND withdrawal_id = ''",
                (op, clean_dep),
            )

    def credit_confirmed_l1_deposit_db(
        self, cur, dep_row, station_priv32, now_ts,
        dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS, cfg=None, coin_unspent_on_l1=True,
    ):
        dep_id = dep_row["deposit_id"]
        live = self.get_l1_deposit_ro(cur, dep_id)
        if live is None:
            raise ValueError("Deposit record not found")
        if live["status"] == "CREDITED":
            return False
        if live["status"] != "CONFIRMING_L1":
            raise ValueError("Deposit is no longer eligible for crediting")

        c, ts = self._cfg(cfg), int(now_ts)
        dep_addr, prev_raw_hex = live["depositor_address"], live["raw_tx_hex"]
        amt, sats_v = int(live["amount_nah"]), int(live["sats_value"])
        self.reject_vault_2of2_destination(cur, dep_addr)

        if coin_unspent_on_l1:
            self.upsert_vault_nah_utxo_db(
                cur, live["txid"], int(live["vout"]), amt, sats_v,
                confirmed_l1=1, now_ts=ts, skip_if_spent=True,
            )

        cur.execute(
            "UPDATE l1_deposits SET status = 'CREDITED', raw_tx_hex = '', updated_at = ? "
            "WHERE deposit_id = ? AND status = 'CONFIRMING_L1'",
            (ts, dep_id),
        )
        if cur.rowcount != 1:
            return False

        if prev_raw_hex:
            self._release_deposit_input_locks_db(cur, dep_addr, prev_raw_hex, exclude_deposit_id=dep_id)

        self.credit_pocket_balance_db(cur, dep_addr, amt, c, ts, enforce_floor=False, allow_over_cap=True)
        self.assert_vault_por_solvent_ro(cur, ts, dual_lock_sec=dual_lock_sec, cfg=c)
        self.record_signed_transfer(
            cur, dep_id, dep_addr, dep_addr, amt, 0, "POCKET_DEPOSIT", station_priv32, ts
        )
        return True

    def register_l1_deposit_db(
        self, cur, dep_id, dep_info, depositor_addr, raw_hex, cfg, now_ts,
        station_priv32=None, coin_unspent_on_l1=True, confirmed_active=False,
        dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS,
    ):
        c, ts = self._cfg(cfg), int(now_ts)
        clean_dep = normalize_p2tr_address(depositor_addr, "Depositor address")
        self.reject_vault_2of2_destination(cur, clean_dep)
        self.assert_external_inputs_not_station_owned(cur, dep_info["inputs"])

        dep_tx, dep_vo = str(dep_info["txid"]).lower(), int(dep_info["vout"])
        dep_op = f"{dep_tx}:{dep_vo}"
        amt, sats_v = int(dep_info["amount_nah"]), int(dep_info["sats_value"])

        if self.is_known_station_tx_ro(cur, dep_tx):
            raise ValueError("Deposit transaction belongs to an internal Station transaction")

        def _maybe_credit_and_dict(row):
            if row["status"] == "CONFIRMING_L1" and confirmed_active and station_priv32 is not None:
                self.credit_confirmed_l1_deposit_db(
                    cur, row, station_priv32, ts,
                    dual_lock_sec=dual_lock_sec, cfg=c, coin_unspent_on_l1=coin_unspent_on_l1,
                )
                row = self.get_l1_deposit_ro(cur, row["deposit_id"])
            return dict(row)

        ex = _row_by_pk_ro(cur, "l1_deposits", "outpoint", dep_op)
        if ex is not None and ex["status"] in ("CREDITED", "CONFIRMING_L1"):
            if ex["depositor_address"] != clean_dep or int(ex["amount_nah"]) != amt:
                raise ValueError("Deposit coin is already registered with different details")
            return _maybe_credit_and_dict(ex), True

        for in_tx, in_vo, _ in (dep_info.get("inputs") or ()):
            in_op = f"{str(in_tx).lower()}:{int(in_vo)}"
            lk = _row_by_pk_ro(cur, "user_outpoint_locks", "outpoint", in_op)
            if lk is not None and int(lk["locked_until"]) > ts:
                if (lk["user_address"] == clean_dep and (lk["channel_id"] != "" or lk["withdrawal_id"] != "")) or (
                    lk["user_address"] != clean_dep and int(lk["verified_owner"]) == 1
                ):
                    raise ValueError(
                        f"Deposit input coin {in_op} is already locked by an active account open or withdrawal"
                    )

        eff_dep_id = ex["deposit_id"] if ex is not None else parse_strict_hex(dep_id, 16, "Deposit ID").hex()
        cur_bal = self.pocket_balance_ro(cur, clean_dep)
        self.enforce_pocket_balance_rules(cur, clean_dep, cur_bal, cur_bal + amt, c, allow_over_cap=True)

        owner_tx = dep_info.get("owner_input_txid") or dep_info["input0_txid"]
        owner_vo = dep_info["owner_input_vout"] if dep_info.get("owner_input_txid") else dep_info["input0_vout"]
        owner_op = f"{str(owner_tx).lower()}:{int(owner_vo)}"

        if not confirmed_active:
            lock_exp = ts + PRESIGNED_TTL_SECONDS
            self.lock_user_outpoints_db(cur, clean_dep, (owner_op,), lock_exp, verified_owner=1)
            other_ins = [
                (in_tx, in_vo) for in_tx, in_vo, _ in (dep_info.get("inputs") or ())
                if f"{str(in_tx).lower()}:{int(in_vo)}" != owner_op
            ]
            self.lock_user_outpoints_db(cur, clean_dep, other_ins, lock_exp, verified_owner=0, now_ts=ts)
        else:
            cur.execute(
                "DELETE FROM user_outpoint_locks WHERE outpoint = ? AND verified_owner = 0 AND user_address != ?",
                (owner_op, clean_dep),
            )

        store_hex = "" if confirmed_active else str(raw_hex or "")
        cur.execute(
            "INSERT INTO l1_deposits (deposit_id, outpoint, txid, vout, depositor_address, "
            "amount_nah, sats_value, raw_tx_hex, status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'CONFIRMING_L1', ?, ?) "
            "ON CONFLICT(outpoint) DO UPDATE SET depositor_address = excluded.depositor_address, "
            "amount_nah = excluded.amount_nah, sats_value = excluded.sats_value, "
            "raw_tx_hex = excluded.raw_tx_hex, status = 'CONFIRMING_L1', updated_at = excluded.updated_at "
            "WHERE l1_deposits.status = 'FAILED'",
            (eff_dep_id, dep_op, dep_tx, dep_vo, clean_dep, amt, sats_v, store_hex, ts, ts),
        )
        return _maybe_credit_and_dict(self.get_l1_deposit_ro(cur, eff_dep_id)), False

    @classmethod
    def fail_l1_deposit_db(cls, cur, deposit_id, now_ts, delete_row=False):
        prev = cls.get_l1_deposit_ro(cur, deposit_id)
        is_confirming = (prev is not None and prev["status"] == "CONFIRMING_L1")
        if delete_row:
            cur.execute("DELETE FROM l1_deposits WHERE deposit_id = ? AND status = 'CONFIRMING_L1'", (deposit_id,))
        else:
            cur.execute(
                "UPDATE l1_deposits SET status = 'FAILED', raw_tx_hex = '', updated_at = ? "
                "WHERE deposit_id = ? AND status = 'CONFIRMING_L1'",
                (int(now_ts), deposit_id),
            )
        if is_confirming and prev["raw_tx_hex"]:
            cls._release_deposit_input_locks_db(
                cur, prev["depositor_address"], prev["raw_tx_hex"], exclude_deposit_id=deposit_id
            )

    @staticmethod
    def assert_hash_available_ro(cur, payment_hash_hex):
        ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
        if _any_sql_hit(cur, (
            ("SELECT 1 FROM htlc_routes WHERE payment_hash_hex = ? LIMIT 1", (ph,)),
            ("SELECT 1 FROM channels WHERE htlc_hash_hex = ? AND htlc_amount_nah > 0 LIMIT 1", (ph,)),
        )):
            raise ValueError("Payment lock ID was already used — ask the recipient for a fresh payment request")

    def insert_outbound_htlc_route_db(
        self, cur, route_id, source_type, sender_addr, upstream_cid,
        pay_hash_hex, target_ch_id, target_addr, final_recip_addr,
        dest_url, deliver_amount_nah, route_amt, loc_fee, br_fee,
        cltv_expiry, down_cltv, fwd_env_json, emit_ack,
        station_priv32, cfg, now_ts,
    ):
        c, ts = self._cfg(cfg), int(now_ts)
        self.assert_hash_available_ro(cur, pay_hash_hex)
        if target_ch_id:
            self.assert_channel_can_receive_htlc_ro(
                cur, target_ch_id, route_amt,
                room_err="Target account receiving room changed at the same time — try again",
            )
        else:
            self.assert_recipient_pocket_can_receive_ro(cur, target_addr, route_amt, c)
            self.ensure_pocket(cur, target_addr, ts)

        signed_local_ack = None
        if (not dest_url) and bool(c.public_url) and ((not target_ch_id) or bool(emit_ack)):
            ack_cltv = int(down_cltv) if int(down_cltv) > 0 else int(cltv_expiry)
            signed_local_ack = sign_htlc_lock_ack(
                c.public_url, pay_hash_hex, sender_addr, final_recip_addr,
                deliver_amount_nah, ack_cltv, station_priv32, timestamp=ts,
                allow_loopback_http=c.allow_loopback_peers,
            )
        ack_issued = 1 if signed_local_ack is not None else 0
        init_ack_json = compact_json(signed_local_ack) if signed_local_ack is not None else ""
        init_st = "UPSTREAM_LOCKED" if (dest_url or target_ch_id) else "DOWNSTREAM_LOCKED"

        cur.execute(
            "INSERT INTO htlc_routes (payment_hash_hex, route_id, source_type, sender_address, "
            "upstream_channel_id, recipient_channel_id, recipient_address, dest_station_url, "
            "amount_nah, fee_nah, bridge_fee_nah, upstream_cltv, downstream_cltv, "
            "forward_envelope_json, lock_ack_json, lock_ack_issued, preimage_hex, "
            "settled_transfer_id, route_status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, ?, ?)",
            (
                pay_hash_hex, str(route_id), str(source_type).upper(), sender_addr,
                str(upstream_cid or ""), target_ch_id, target_addr, dest_url,
                int(route_amt), int(loc_fee), int(br_fee),
                int(cltv_expiry), int(down_cltv), str(fwd_env_json or ""),
                init_ack_json, ack_issued, init_st, ts, ts,
            ),
        )
        return signed_local_ack, init_st

    def can_credit_bridge_jam_pocket_ro(
        self, cur, bridge_addr, jam_fee_nah, cfg, now_ts, require_free_vault=True
    ):
        jam = int(jam_fee_nah or 0)
        if jam <= 0:
            return False
        c = self._cfg(cfg)
        clean = normalize_p2tr_address(bridge_addr, "Connector address")
        cur_bal = self.pocket_balance_ro(cur, clean)
        try:
            self.reject_vault_2of2_destination(cur, clean)
            self.enforce_pocket_balance_rules(cur, clean, cur_bal, cur_bal + jam, c, allow_over_cap=True)
        except ValueError:
            return False
        return not (require_free_vault and self._raw_free_vault_nah_ro(cur, now_ts, c) < jam)

    def resolve_route_jam_credit_eligibility_ro(self, cur, rt_row, locked_nah, cfg, now_ts):
        if not is_acked_bridge_timeout_route(rt_row):
            return 0, False
        c = self._cfg(cfg)
        raw_jam = int(compute_htlc_cancel_settlement(
            locked_nah, int(rt_row["bridge_fee_nah"]),
            is_acked_bridge_timeout=True,
            hold_fee_nah=c.htlc_hold_fee_nah,
            max_jam_fee_nah=c.max_bridge_jam_fee_nah,
            can_credit_jam_pocket=True,
        )["bridge_jam_fee_nah"])
        if raw_jam <= 0:
            return 0, False
        src_u = str(rt_row["source_type"] or "").strip().upper()
        st_u = str(rt_row["route_status"] or "").strip().upper()
        rcid = str(rt_row["recipient_channel_id"] or "").strip()
        already_backed_in_liab = bool(
            (src_u == "POCKET" and st_u in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED", "DOWNSTREAM_TIMED_OUT"))
            or (src_u == "CHANNEL" and rcid == "" and st_u in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED"))
        )
        return raw_jam, bool(self.can_credit_bridge_jam_pocket_ro(
            cur, rt_row["recipient_address"], raw_jam, c,
            now_ts, require_free_vault=(not already_backed_in_liab),
        ))

    @staticmethod
    def _route_settlement_rail(rt_row, from_onchain=False):
        if rt_row["dest_station_url"]:
            return "BRIDGE_HTLC_CLAIM"
        has_ch_recip = bool(rt_row["recipient_channel_id"] or from_onchain)
        if rt_row["source_type"] == "POCKET":
            return "POCKET_TO_HTLC_CHANNEL" if has_ch_recip else "POCKET_TO_HTLC_POCKET"
        return "HTLC_CHANNEL_TO_CHANNEL" if has_ch_recip else "HTLC_CHANNEL_TO_POCKET"

    def _detach_acked_route_to_pocket_db(
        self, cur, rt_row, now_ts, cfg=None, *,
        statuses_sql="('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')",
        allow_channel_source=True,
    ):
        can_detach = (rt_row["source_type"] == "POCKET") or (
            bool(allow_channel_source)
            and self._raw_free_vault_nah_ro(cur, now_ts, cfg) >= int(rt_row["amount_nah"])
        )
        if not can_detach:
            return False
        cur.execute(
            f"UPDATE htlc_routes SET recipient_channel_id = '', route_status = 'DOWNSTREAM_LOCKED', "
            f"updated_at = ? WHERE payment_hash_hex = ? AND route_status IN {statuses_sql} AND preimage_hex = ''",
            (int(now_ts), rt_row["payment_hash_hex"]),
        )
        return cur.rowcount == 1

    def _transition_channel_route_timeout_db(
        self, cur, rt_row, now_ts, where_status_sql="route_status != 'CANCELLED'"
    ):
        next_st = (
            self._upstream_channel_timeout_status_ro(cur, rt_row["upstream_channel_id"])
            if rt_row["source_type"] == "CHANNEL"
            else "DOWNSTREAM_TIMED_OUT"
        )
        cur.execute(
            f"UPDATE htlc_routes SET route_status = ?, updated_at = ? "
            f"WHERE payment_hash_hex = ? AND preimage_hex = '' AND {where_status_sql}",
            (next_st, int(now_ts), rt_row["payment_hash_hex"]),
        )
        return cur.rowcount == 1

    def mark_route_settled_db(
        self, cur, payment_hash_hex, preimage_val, now_ts, station_priv32,
        cfg=None, btc_tip=0, from_onchain=False, settling_channel_id="",
        *, preimage_verified=False,
    ):
        if preimage_verified:
            ph = str(payment_hash_hex).strip().lower()
            pre_hex = bytes(preimage_val).hex() if isinstance(preimage_val, (bytes, bytearray)) else str(preimage_val).strip().lower()
        else:
            ph, pre_b = verify_htlc_preimage(payment_hash_hex, preimage_val)
            pre_hex = pre_b.hex()

        rt = self.get_htlc_route_ro(cur, ph)
        if rt is None:
            return ""
        if rt["preimage_hex"] != "":
            return rt["settled_transfer_id"]

        c, ts = self._cfg(cfg), int(now_ts)
        if rt["route_status"] == "CANCELLED":
            if from_onchain:
                cur.execute(
                    "UPDATE htlc_routes SET preimage_hex = ?, updated_at = ? WHERE payment_hash_hex = ? AND preimage_hex = ''",
                    (pre_hex, ts, ph),
                )
                return ""
            raise ValueError("Locked payment already expired and was refunded to the sender")

        if not from_onchain:
            if rt["recipient_channel_id"] != "" and str(settling_channel_id or "") != rt["recipient_channel_id"]:
                raise ValueError("Recipient 2-of-2 account must claim this locked payment with the unlock code first")
            if rt["source_type"] == "CHANNEL" and rt["recipient_channel_id"] == "" and rt["route_status"] == "DOWNSTREAM_TIMED_OUT":
                raise ValueError("Locked payment claim window has expired")
            if rt["recipient_channel_id"] == "":
                tip = int(btc_tip or 0)
                eff_down = effective_route_downstream_cltv(rt)
                if tip >= RUNE_BLOCK and eff_down > 0:
                    buf = OFFCHAIN_SETTLE_CLTV_BUFFER if (rt["source_type"] == "CHANNEL" or bool(rt["dest_station_url"])) else 1
                    if (tip + buf) > eff_down:
                        raise ValueError("Locked payment claim window has expired")

        amt, loc_fee = int(rt["amount_nah"]), int(rt["fee_nah"])
        if not from_onchain and rt["recipient_channel_id"] == "":
            self.reject_vault_2of2_destination(cur, rt["recipient_address"])
            self.credit_pocket_balance_db(
                cur, rt["recipient_address"], amt, c, ts, enforce_floor=False, allow_over_cap=True
            )

        tid = rt["route_id"] if is_hex64(rt["route_id"] + rt["route_id"]) else sha256(f"htlc|{ph}".encode("ascii")).hex()[:32]
        rcpt = self.record_signed_transfer(
            cur, tid, rt["sender_address"], rt["recipient_address"], amt, loc_fee,
            self._route_settlement_rail(rt, from_onchain=from_onchain), station_priv32, ts,
        )
        cur.execute(
            "UPDATE htlc_routes SET preimage_hex = ?, settled_transfer_id = ?, route_status = 'SETTLED', updated_at = ? "
            "WHERE payment_hash_hex = ? AND preimage_hex = ''",
            (pre_hex, rcpt["transfer_id"], ts, ph),
        )
        return rcpt["transfer_id"]

    def claim_pocket_htlc_db(
        self, cur, payment_hash_hex, recipient_addr, preimage_bytes,
        station_priv32, now_ts, cfg=None, btc_tip=0, *, preimage_verified=False,
    ):
        c = self._cfg(cfg)
        clean_r = normalize_p2tr_address(recipient_addr, "Recipient address")
        if preimage_verified:
            ph, pre_b = str(payment_hash_hex).strip().lower(), bytes(preimage_bytes)
        else:
            ph, pre_b = verify_htlc_preimage(payment_hash_hex, preimage_bytes)
        no_match_err = "No matching incoming Pocket locked payment found for this wallet address"

        rt = self.get_htlc_route_ro(cur, ph)
        if rt is None or rt["recipient_address"] != clean_r:
            raise ValueError(no_match_err)

        if rt["recipient_channel_id"] != "":
            if rt["preimage_hex"] != "":
                raise ValueError(no_match_err)
            if rt["route_status"] == "CANCELLED":
                raise ValueError("Locked payment already expired and was refunded to the sender")
            ch_t = self.get_channel_ro(cur, rt["recipient_channel_id"])
            onchain_committed = bool(
                ch_t is not None
                and ch_t["status"] not in ("BREACH_CONFIRMED", "INVALID_FUNDING")
                and str(ch_t["htlc_hash_hex"] or "").lower() == ph
                and int(ch_t["htlc_amount_nah"]) > 0
            )
            if not route_has_lock_ack(rt) or (ch_t is not None and ch_t["status"] == "ACTIVE") or onchain_committed:
                raise ValueError(no_match_err)
            if not self._detach_acked_route_to_pocket_db(cur, rt, now_ts, cfg=c):
                raise ValueError(
                    "Station Vault is temporarily unavailable while closed account funds confirm on Bitcoin — retry in a few minutes"
                )
            rt = self.get_htlc_route_ro(cur, ph)

        already = bool(rt["preimage_hex"] != "")
        tid = self.mark_route_settled_db(
            cur, ph, pre_b, now_ts,
            station_priv32=station_priv32, cfg=c, btc_tip=btc_tip,
            preimage_verified=True,
        )
        rec = _get_formatted_transfer_ro(cur, tid)
        if rec is None:
            rec = sign_ephemeral_receipt(
                tid, rt["sender_address"], clean_r,
                int(rt["amount_nah"]), int(rt["fee_nah"]), 0,
                self._route_settlement_rail(rt),
                int(rt["updated_at"] or now_ts), station_priv32,
            )
        return {**rec, "already_claimed": already}

    def _compute_htlc_cancel_terms_ro(
        self, cur, rt_row, locked_nah, is_acked_to, cfg, ts, can_credit_jam_pocket=None
    ):
        c = self._cfg(cfg)
        eff_can_jam = (
            self.resolve_route_jam_credit_eligibility_ro(cur, rt_row, locked_nah, c, ts)[1]
            if can_credit_jam_pocket is None else bool(can_credit_jam_pocket)
        )
        return compute_htlc_cancel_settlement(
            locked_nah, int(rt_row["bridge_fee_nah"]),
            is_acked_bridge_timeout=bool(is_acked_to),
            hold_fee_nah=c.htlc_hold_fee_nah,
            max_jam_fee_nah=c.max_bridge_jam_fee_nah,
            can_credit_jam_pocket=eff_can_jam,
        )

    def _apply_htlc_hold_and_jam_fees_db(self, cur, recipient_addr, terms, cfg, ts):
        jam_nah = int(terms["bridge_jam_fee_nah"])
        if jam_nah > 0:
            self.credit_pocket_balance_db(
                cur, recipient_addr, jam_nah, cfg, ts, enforce_floor=False, allow_over_cap=True
            )
        st_hold = int(terms["station_hold_fee_nah"])
        if st_hold > 0:
            self._adjust_transfer_metrics_db(cur, 0, 0, st_hold, 0)

    def refund_pocket_route_db(self, cur, rt_row, now_ts, cfg=None, out_terms=None):
        ph = rt_row["payment_hash_hex"]
        live = self.get_htlc_route_ro(cur, ph)
        if (
            live is None or live["source_type"] != "POCKET"
            or live["preimage_hex"] != "" or live["route_status"] in ("SETTLED", "CANCELLED")
        ):
            return False

        c, ts = self._cfg(cfg), int(now_ts)
        terms = self._compute_htlc_cancel_terms_ro(
            cur, live, int(live["amount_nah"]) + int(live["fee_nah"]),
            is_acked_bridge_timeout_route(live), c, ts,
        )
        if not self.cancel_unclaimed_htlc_route_db(cur, ph, ts):
            return False

        ref_nah = int(terms["sender_refund_nah"])
        if ref_nah > 0:
            self.credit_pocket_balance_db(
                cur, live["sender_address"], ref_nah, c, ts, enforce_floor=False, allow_over_cap=True
            )
        self._apply_htlc_hold_and_jam_fees_db(cur, live["recipient_address"], terms, c, ts)
        if isinstance(out_terms, dict):
            out_terms.update(terms)
        return True

    def apply_channel_htlc_hold_fees_db(
        self, cur, ch_row, rt_row, resolution, cfg, now_ts, can_credit_jam_pocket=None
    ):
        c, ts = self._cfg(cfg), int(now_ts)
        terms = self._compute_htlc_cancel_terms_ro(
            cur, rt_row, int(ch_row["htlc_amount_nah"]),
            is_acked_bridge_timeout_route(rt_row, resolution), c, ts,
            can_credit_jam_pocket=can_credit_jam_pocket,
        )
        self._apply_htlc_hold_and_jam_fees_db(cur, rt_row["recipient_address"], terms, c, ts)
        return terms

    def timeout_downstream_htlc_route_db(self, cur, payment_hash_hex, btc_tip, now_ts, cfg=None):
        ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
        rt_live = self.get_htlc_route_ro(cur, ph)
        if rt_live is None or rt_live["preimage_hex"] != "" or rt_live["route_status"] in ("SETTLED", "CANCELLED"):
            return False

        ts = int(now_ts)
        self._transition_channel_route_timeout_db(cur, rt_live, ts)
        if rt_live["source_type"] == "POCKET":
            tip = int(btc_tip or 0)
            if not route_has_lock_ack(rt_live) or (tip >= RUNE_BLOCK and tip >= int(rt_live["upstream_cltv"])):
                self.refund_pocket_route_db(cur, rt_live, ts, cfg=cfg)
        return True

    @staticmethod
    def commit_step_db(cur, ch_snap, art, now_ts, volume_delta_nah=0):
        cid = ch_snap["channel_id"]
        cur_st, next_st = int(ch_snap["state_num"]), int(art["next_state"])
        h_spec = art["new_htlc_spec"]
        if h_spec is not None:
            h_dir, h_amt = h_spec["direction"], int(h_spec["amount_nah"])
            h_hash, h_cltv = bytes(h_spec["payment_hash32"]).hex(), int(h_spec["cltv_expiry"])
        else:
            h_dir, h_amt, h_hash, h_cltv = "", 0, "", 0

        cur.execute(
            "INSERT INTO revocations (channel_id, state_num, rev_secret_hex, revoked_user_txid, revoked_outputs_json) "
            "VALUES (?, ?, ?, ?, ?)",
            (cid, cur_st, art["prev_u_rev_hex"], str(ch_snap["latest_user_txid"]).lower(), art["rev_outs_json"]),
        )
        cur.execute(
            "UPDATE channels SET state_num = ?, user_nah = ?, station_nah = ?, "
            "cumulative_volume_nah = cumulative_volume_nah + ?, "
            "htlc_direction = ?, htlc_amount_nah = ?, htlc_hash_hex = ?, htlc_cltv_expiry = ?, "
            "current_user_rev_pub = ?, latest_user_txid = ?, latest_user_tx_hex = ?, "
            "latest_station_txid = ?, latest_station_tx_hex = ?, updated_at = ? "
            "WHERE channel_id = ? AND status = 'ACTIVE' AND state_num = ?",
            (
                next_st, int(art["new_u_nah"]), int(art["new_st_nah"]),
                max(0, int(volume_delta_nah)),
                h_dir, h_amt, h_hash, h_cltv,
                art["next_u_rev_hex"], art["new_u_txid"], art["signed_u_hex"],
                art["new_s_txid"], art["signed_s_hex"], int(now_ts), cid, cur_st,
            ),
        )
        if cur.rowcount != 1:
            raise ValueError("2-of-2 account state changed at the same time — refresh your wallet")

    # === 7. LOCK SWEEPS, OPEN/CLOSE/WITHDRAWAL/VAULT ROLLBACKS & REORGS ===
    def abort_prepared_withdrawal_db(self, cur, pw_row):
        wid = pw_row["withdrawal_id"]
        self.unlock_vault_outpoints_db(
            cur,
            json_loads_or(pw_row["vault_outpoints_json"], ()),
            json_loads_or(pw_row["vault_sat_outpoints_json"], ()),
        )
        cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
        cur.execute("DELETE FROM pending_withdrawals WHERE withdrawal_id = ? AND status = 'PREPARED'", (wid,))

    def abort_presigned_dual_open_db(
        self, cur, cid, ch_row, draft, pause_until, now_ts,
        apply_eviction_cooldown=False, cfg=None,
    ):
        ts = int(now_ts)
        pause = max(ts, int(pause_until))
        self.unlock_vault_outpoints_db(cur, (draft or {}).get("vault_outpoints") or ())
        cur.execute(
            "UPDATE user_outpoint_locks SET channel_id = '', locked_until = MAX(locked_until, ?) WHERE channel_id = ?",
            (pause, str(cid)),
        )
        self.apply_pocket_cooldown_db(
            cur, ch_row["user_address"], pause, ts, full_cooldown=bool(apply_eviction_cooldown), cfg=cfg
        )
        cur.execute("DELETE FROM channels WHERE channel_id = ? AND status = 'PRESIGNED_DUAL'", (str(cid),))

    def sweep_expired_locks(self, cur, now_ts, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS, cfg=None):
        ts, dual_cut, pres_cut = lock_expiry_cutoffs(now_ts, dual_lock_sec)

        for r in cur.execute(
            "SELECT * FROM channels WHERE status = 'PRESIGNED_DUAL' AND created_at <= ?", (dual_cut,)
        ).fetchall():
            self.abort_presigned_dual_open_db(
                cur, r["channel_id"], r, json_loads_or(r["open_draft_json"], {}),
                ts, ts, apply_eviction_cooldown=False, cfg=cfg,
            )

        for (cid,) in cur.execute(
            "SELECT channel_id FROM channels WHERE status = 'PRESIGNED' AND created_at <= ?", (pres_cut,)
        ).fetchall():
            self.delete_presigned_channel_db(cur, cid)

        for pw in cur.execute(
            "SELECT withdrawal_id, vault_outpoints_json, vault_sat_outpoints_json "
            "FROM pending_withdrawals WHERE status = 'PREPARED' AND expires_at <= ?",
            (ts,),
        ).fetchall():
            self.abort_prepared_withdrawal_db(cur, pw)

        for tbl in ("vault_utxos", "sat_utxos"):
            cur.execute(f"UPDATE {tbl} SET locked_until = 0 WHERE locked_until > 0 AND locked_until <= ?", (ts,))
        cur.execute(
            "DELETE FROM user_outpoint_locks WHERE locked_until <= ? "
            "AND NOT EXISTS (SELECT 1 FROM channels c WHERE c.channel_id = user_outpoint_locks.channel_id AND c.status IN ('PRESIGNED', 'PRESIGNED_DUAL')) "
            "AND NOT EXISTS (SELECT 1 FROM pending_withdrawals w WHERE w.withdrawal_id = user_outpoint_locks.withdrawal_id AND w.status = 'PREPARED')",
            (ts,),
        )

    def sweep_expired_locks_committed(self, now_ts, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS, cfg=None):
        if getattr(self, "read_only", False):
            return
        ts, dual_cut, pres_cut = lock_expiry_cutoffs(now_ts, dual_lock_sec)
        with self.read_cursor() as rcur:
            has_expired = _any_sql_hit(rcur, (
                *((f"SELECT 1 FROM {t} WHERE locked_until > 0 AND locked_until <= ? LIMIT 1", (ts,)) for t in ("vault_utxos", "sat_utxos")),
                ("SELECT 1 FROM user_outpoint_locks WHERE locked_until <= ? LIMIT 1", (ts,)),
                ("SELECT 1 FROM channels WHERE status = 'PRESIGNED_DUAL' AND created_at <= ? LIMIT 1", (dual_cut,)),
                ("SELECT 1 FROM channels WHERE status = 'PRESIGNED' AND created_at <= ? LIMIT 1", (pres_cut,)),
                ("SELECT 1 FROM pending_withdrawals WHERE status = 'PREPARED' AND expires_at <= ? LIMIT 1", (ts,)),
            ))
        if has_expired:
            with self.write_tx() as cur:
                self.sweep_expired_locks(cur, ts, dual_lock_sec=dual_lock_sec, cfg=cfg)

    def finalize_confirmed_channel_open_db(
        self, cur, ch_row, station_priv32, now_ts, activate_channel=False
    ):
        cid, ts = ch_row["channel_id"], int(now_ts)
        is_dual = int(ch_row["inbound_grant_nah"]) > 0
        if is_dual:
            self.promote_origin_vault_coins_db(cur, cid, str(ch_row["funding_txid"]).lower())
        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))

        live = self.get_channel_ro(cur, cid)
        raw_draft = (
            live["open_draft_json"]
            if (live is not None and live["open_draft_json"])
            else ch_row["open_draft_json"]
        )
        activated = False
        if activate_channel:
            cur.execute(
                "UPDATE channels SET status = 'ACTIVE', open_draft_json = '', pending_funding_hex = '', updated_at = ? "
                "WHERE channel_id = ? AND status = 'CONFIRMING_L1'",
                (ts, cid),
            )
            activated = (cur.rowcount == 1)
        elif live is not None and live["open_draft_json"]:
            cur.execute(
                "UPDATE channels SET open_draft_json = '', pending_funding_hex = '' "
                "WHERE channel_id = ? AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL')",
                (cid,),
            )

        if is_dual and raw_draft:
            dmeta = json_loads_or(raw_draft, {})
            st_fee = clamp_carrier_fee_sats(dmeta.get("station_fee_sats", 0) if isinstance(dmeta, dict) else 0)
            user_dep_nah = max(0, int(ch_row["total_nah"]) - int(ch_row["inbound_grant_nah"]))
            if st_fee > 0 or user_dep_nah > 0:
                self.record_signed_transfer(
                    cur, cid, ch_row["user_address"], ch_row["user_address"],
                    user_dep_nah, 0, "DUAL_OPEN", station_priv32, ts, station_fee_sats=st_fee,
                )
        elif not is_dual and activated and int(ch_row["user_nah"]) > 0:
            self.record_signed_transfer(
                cur, cid, ch_row["user_address"], ch_row["user_address"],
                int(ch_row["user_nah"]), 0, "SINGLE_OPEN", station_priv32, ts,
            )

    def _release_routes_and_invalidate_channel_db(self, cur, cid, statuses_sql, ts, cfg):
        self.release_unpulled_channel_routes(cur, cid, ts, cfg=cfg, include_downstream_locked=True)
        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))
        cur.execute(
            f"UPDATE channels SET status = 'INVALID_FUNDING', open_draft_json = '', "
            f"pending_funding_hex = '', closed_at = ?, updated_at = ? "
            f"WHERE channel_id = ? AND status IN {statuses_sql}",
            (ts, ts, cid),
        )
        return cur.rowcount == 1

    def rollback_single_open_db(self, cur, cid, now_ts, cfg=None):
        cid_s = str(cid or "").strip()
        live = self.get_channel_ro(cur, cid_s)
        if live is None or int(live["inbound_grant_nah"]) > 0 or live["status"] not in ("PRESIGNED", "CONFIRMING_L1"):
            return False
        return self._release_routes_and_invalidate_channel_db(
            cur, cid_s, "('PRESIGNED', 'CONFIRMING_L1')", int(now_ts), cfg
        )

    def rollback_dual_open_db(
        self, cur, ch_row, user_rbf_evicted, now_ts, unspent_vault_meta=(), cfg=None
    ):
        cid = ch_row["channel_id"]
        live = self.get_channel_ro(cur, cid)
        if live is None or live["status"] not in ("PRESIGNED", "PRESIGNED_DUAL", "CONFIRMING_L1"):
            return False

        f_tx, f_vo, ts = str(ch_row["funding_txid"]).lower(), int(ch_row["funding_vout"]), int(now_ts)
        self.purge_unconfirmed_origin_coins_db(cur, cid, f_tx)
        self.restore_unspent_vault_coins_db(cur, ts, nah_metas=unspent_vault_meta)

        if int(ch_row["inbound_grant_nah"]) > 0:
            cur.execute(
                "INSERT OR IGNORE INTO blacklisted_outpoints (outpoint, reason, created_at) VALUES (?, 'INVALID_FUNDING', ?)",
                (f"{f_tx}:{f_vo}", ts),
            )
            if user_rbf_evicted:
                self.apply_pocket_cooldown_db(
                    cur, ch_row["user_address"], ts + EVICTION_PENALTY_SECONDS, ts, full_cooldown=True, cfg=cfg
                )

        return self._release_routes_and_invalidate_channel_db(
            cur, cid, "('PRESIGNED', 'PRESIGNED_DUAL', 'CONFIRMING_L1')", ts, cfg
        )

    def release_unpulled_channel_routes(
        self, cur, cid, now_ts, cfg=None,
        include_downstream_locked=False, allow_channel_source_detach=True,
    ):
        ts = int(now_ts)
        st_sql = "('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')" if include_downstream_locked else "('UPSTREAM_LOCKED')"
        rows = cur.execute(
            f"SELECT * FROM htlc_routes WHERE recipient_channel_id = ? AND route_status IN {st_sql} AND preimage_hex = ''",
            (str(cid),),
        ).fetchall()

        for rt in rows:
            ph, cur_st = rt["payment_hash_hex"], rt["route_status"]
            if route_has_lock_ack(rt):
                if not self._detach_acked_route_to_pocket_db(
                    cur, rt, ts, cfg=cfg, statuses_sql=st_sql, allow_channel_source=allow_channel_source_detach
                ) and cur_st == "DOWNSTREAM_LOCKED":
                    cur.execute(
                        "UPDATE htlc_routes SET route_status = 'UPSTREAM_LOCKED', updated_at = ? "
                        "WHERE payment_hash_hex = ? AND route_status = 'DOWNSTREAM_LOCKED' AND preimage_hex = ''",
                        (ts, ph),
                    )
                continue

            if rt["source_type"] == "POCKET":
                self.refund_pocket_route_db(cur, rt, ts, cfg=cfg)
            else:
                self._transition_channel_route_timeout_db(cur, rt, ts, where_status_sql=f"route_status IN {st_sql}")

    def reclaim_unspent_closing_sats_db(self, cur, ch_row, unspent_ops, now_ts):
        cid, ts = ch_row["channel_id"], int(now_ts)
        self.purge_unconfirmed_origin_coins_db(cur, cid, sats_only=True)
        self.purge_unconfirmed_origin_coins_db(cur, f"1p1c_{cid}", sats_only=True)
        self.restore_unspent_vault_coins_db(cur, ts, sat_tuples=unspent_ops)
        cur.execute(
            "UPDATE channels SET closing_sat_reconciled = 1, closing_sat_outpoint = '', updated_at = ? WHERE channel_id = ?",
            (ts, cid),
        )

    def register_recycled_close_outputs_db(
        self, cur, origin_tag, txid, v_nah_out, v_sat_out,
        confirmed_l1=1, now_ts=0, purge_siblings=True,
    ):
        tag = str(origin_tag or "")
        if purge_siblings and tag:
            self.purge_unconfirmed_origin_coins_db(cur, tag)
        self._upsert_recycled_vault_outputs_db(
            cur, str(txid).strip().lower(), v_nah_out, v_sat_out,
            mempool_depth=0, trusted_internal=1, confirmed_l1=confirmed_l1,
            origin_id=tag, now_ts=now_ts,
        )

    @staticmethod
    def demote_reorged_channel_sats_db(cur, ch_row):
        cid = ch_row["channel_id"]
        txids = {
            str(ch_row[col]).lower()
            for col in ("closing_txid", "station_delayed_swept_txid", "htlc_swept_txid")
            if is_hex64(ch_row[col])
        }
        txids.update(_iter_change_json_txids(*(ch_row[c] for c in _CHANNEL_CHANGE_JSON_COLS)))
        for rev in cur.execute(
            "SELECT swept_penalty_txid, penalty_changes_json FROM revocations WHERE channel_id = ?", (cid,)
        ).fetchall():
            if is_hex64(rev[0]):
                txids.add(str(rev[0]).lower())
            txids.update(_iter_change_json_txids(rev[1]))

        reorg_tag = f"reorg_{cid}"
        for tx_l in txids:
            cur.execute(
                "UPDATE vault_utxos SET confirmed_l1 = 0, mempool_depth = ?, origin_id = ? WHERE txid = ?",
                (REORG_DEMOTED_MEMPOOL_DEPTH, reorg_tag, tx_l),
            )
            cur.execute("UPDATE sat_utxos SET confirmed_l1 = 0, origin_id = ? WHERE txid = ?", (reorg_tag, tx_l))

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

        self.purge_unconfirmed_origin_coins_db(cur, wid, w_tx)
        self.restore_unspent_vault_coins_db(
            cur, ts, nah_metas=unspent_vault_meta, sat_metas=unspent_vault_sat_meta, user_ops=unspent_user_sat_ops
        )

        tot_ref = int(live["amount_nah"]) + int(live["operator_fee_nah"])
        if tot_ref > 0:
            self.credit_pocket_balance_db(cur, u_addr, tot_ref, c, ts, enforce_floor=False, allow_over_cap=True)

        if int(live["is_sponsored"]):
            self.adjust_vault_miner_fees_sats_db(cur, -(EXTERNAL_CARRIER_SATS + max(0, int(live["fee_sats"]))))

        tr = _row_by_pk_ro(cur, "transfers", "transfer_id", wid)
        if tr is not None:
            cur.execute("DELETE FROM transfers WHERE transfer_id = ?", (wid,))
            self._adjust_transfer_metrics_db(
                cur, -1, -int(tr["amount_nah"]), -int(tr["operator_fee_nah"]), -int(tr["station_fee_sats"])
            )

        if user_conflict:
            self.apply_pocket_cooldown_db(cur, u_addr, ts + EVICTION_PENALTY_SECONDS, ts, full_cooldown=True, cfg=c)
        return True

    def commit_vault_tx_db(
        self, cur, vtx_id, tx_kind, plan, meta_json, now_ts,
        dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS, announced_url="",
    ):
        ts = int(now_ts)
        kind = str(tx_kind).strip().upper()
        vid, tx_l = str(vtx_id).strip().lower(), str(plan["txid"]).strip().lower()
        spent_ops = list(plan.get("spent_outpoints") or ())

        nah_outs = list(plan.get("split_packets") or ()) + [
            plan[k] for k in ("nah_change_output", "merged_nah_packet") if isinstance(plan.get(k), dict)
        ]
        self.spend_and_recycle_vault_coins_db(
            cur, tx_l, ts,
            vault_ops=spent_ops, sat_ops=spent_ops,
            nah_changes=nah_outs, sat_recycle=plan.get("sat_change_output"),
            next_depth=1, trusted_internal=1, confirmed_l1=0, origin_id=vid,
        )
        for so in (plan.get("sat_outputs") or ()):
            self.upsert_vault_sat_utxo_db(
                cur, tx_l, so["vout"], so["sats_value"],
                confirmed_l1=0, origin_id=vid, now_ts=ts, skip_if_spent=True,
            )

        swept_n = max(0, int(plan.get("swept_nah", 0)))
        swept_s = max(0, int(plan.get("swept_sats", 0))) + max(0, int(plan.get("cold_nah_carrier_sats", 0)))
        fee_s = max(0, int(plan.get("fee_sats", 0)))

        cur.execute(
            "INSERT INTO vault_txs (vtx_id, tx_kind, txid, raw_tx_hex, parent_outpoint, "
            "parent_meta_json, swept_nah, swept_sats, fee_sats, status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'MEMPOOL', ?, ?)",
            (
                vid, kind, tx_l, str(plan.get("raw_hex", "")),
                (spent_ops[0] if spent_ops else ""), str(meta_json or ""),
                swept_n, swept_s, fee_s, ts, ts,
            ),
        )
        self._adjust_treasury_metrics_db(cur, swept_n, swept_s, fee_s)
        if kind == "BEACON_ANNOUNCE" and str(announced_url or "").strip():
            self.set_announced_beacon_url_db(cur, announced_url)
        self.assert_vault_por_solvent_ro(
            cur, ts,
            "Station Vault maintenance transaction would reduce Vault nah below 1-for-1 user Pocket balances",
            dual_lock_sec=dual_lock_sec,
        )

    def revert_vault_tx_db(self, cur, vtx_row, now_ts, unspent_ops_set=()):
        vid = vtx_row["vtx_id"]
        live = self.get_vault_tx_ro(cur, vid)
        if live is None or live["status"] != "MEMPOOL":
            return False

        ts = int(now_ts)
        if not self.finalize_vault_tx_status_db(cur, vid, "REVERTED", ts):
            return False

        self.purge_unconfirmed_origin_coins_db(cur, vid, str(live["txid"]).lower())
        if live["tx_kind"] != "REFUND":
            self._adjust_treasury_metrics_db(
                cur, -int(live["swept_nah"]), -int(live["swept_sats"]), -int(live["fee_sats"])
            )
        if live["tx_kind"] == "BEACON_ANNOUNCE":
            self.set_announced_beacon_url_db(cur, "")

        unspent_low = {str(op).lower() for op in (unspent_ops_set or ())}
        if unspent_low:
            nah_cands, sat_cands = unpack_treasury_meta_json(live["parent_meta_json"])
            self.restore_unspent_vault_coins_db(
                cur, ts,
                nah_metas=[nm for nm in nah_cands if str(nm.get("outpoint") or "").lower() in unspent_low],
                sat_metas=[sm for sm in sat_cands if str(sm.get("outpoint") or "").lower() in unspent_low],
            )
        return True

    @classmethod
    def record_refund_broadcast_db(
        cls, cur, vtx_id, parent_op, ref_txid, raw_ref_hex, fee_sats, accepted,
        now_ts, funding_address="",
    ):
        ts = int(now_ts)
        vid, tx_l = str(vtx_id).strip().lower(), str(ref_txid).strip().lower()
        ex = cls.get_vault_tx_ro(cur, vid)
        next_meta = append_refund_candidate_json(
            (ex["parent_meta_json"] if ex is not None else ""), tx_l, int(fee_sats),
            funding_address=funding_address,
        )
        raw_store = "" if not accepted and ex is not None else str(raw_ref_hex or "")
        cur.execute(
            "INSERT INTO vault_txs (vtx_id, tx_kind, txid, raw_tx_hex, parent_outpoint, "
            "parent_meta_json, swept_nah, swept_sats, fee_sats, status, created_at, updated_at) "
            "VALUES (?, 'REFUND', ?, ?, ?, ?, 0, 0, ?, 'MEMPOOL', ?, ?) "
            "ON CONFLICT(vtx_id) DO UPDATE SET txid = excluded.txid, raw_tx_hex = excluded.raw_tx_hex, "
            "parent_meta_json = excluded.parent_meta_json, fee_sats = excluded.fee_sats, "
            "status = 'MEMPOOL', updated_at = excluded.updated_at",
            (vid, tx_l, raw_store, str(parent_op).lower(), next_meta, int(fee_sats), ts, ts),
        )

    # === 8. MVCC BACKING TREE VIEWS & 30-DAY L1 RECONCILIATION ===
    def query_por_account_breakdown(self, cur, addr):
        clean = normalize_p2tr_address(addr, "Wallet address")
        p_nah, out_esc, ch_in = self._query_por_liability_components_ro(cur, clean)
        return {
            "pocket_nahs": p_nah,
            "outbound_pocket_htlc_nah": out_esc,
            "inbound_channel_to_pocket_htlc_nah": ch_in,
            "por_account_liability_nah": p_nah + out_esc + ch_in,
        }

    def init_por_tree(self, rev_seed32, station_priv32, vault_address, vault_priv32=None):
        c = self._cfg()
        with self.read_cursor() as rcur:
            new_tree = IncrementalPorMerkleTree(
                rev_seed32, station_priv32, vault_address=vault_address,
                initial_map=self.build_full_por_liability_map_ro(rcur),
                initial_seq=self._por_seq_ro(rcur), vault_priv32=vault_priv32,
                public_url=c.public_url, allow_loopback_http=c.allow_loopback_peers,
            )
        with self._write_lock:
            old_tree, self._por_tree = self._por_tree, new_tree
        close_quietly(old_tree)

    def _resolve_por_view_ro(
        self, rcur, rev_seed32, station_priv32, vault_address, *,
        address="", expected_nah=None, now_ts=None, vault_priv32=None,
    ):
        c = self._cfg()
        return resolve_por_tree_view(
            self._por_tree, self._por_seq_ro(rcur),
            lambda: self.build_full_por_liability_map_ro(rcur),
            rev_seed32, station_priv32, vault_address,
            address=address, expected_nah=expected_nah, now_ts=now_ts,
            vault_priv32=vault_priv32, public_url=c.public_url,
            allow_loopback_http=c.allow_loopback_peers,
        )

    def get_por_snapshot_for_cursor(
        self, rcur, rev_seed32, station_priv32, vault_address,
        expected_total_nah=None, now_ts=None, vault_priv32=None,
    ):
        return self._resolve_por_view_ro(
            rcur, rev_seed32, station_priv32, vault_address,
            expected_nah=expected_total_nah, now_ts=now_ts, vault_priv32=vault_priv32,
        )

    def get_por_account_proof(
        self, rcur, addr, rev_seed32, station_priv32, vault_address,
        now_ts=None, expected_account_nah=None, vault_priv32=None,
    ):
        return self._resolve_por_view_ro(
            rcur, rev_seed32, station_priv32, vault_address,
            address=addr, expected_nah=expected_account_nah,
            now_ts=now_ts, vault_priv32=vault_priv32,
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
            _reconcile_and_prune_l1_db(
                self, cur, int(now_ts), confirmed_nah, confirmed_sats,
                spent_nah_ops, spent_sat_ops, revived_vault_ops,
                confirmed_spent_blacklists, checked_unspent_blacklists,
                missing_abandoned_blacklists, transfers_ring_limit,
                dual_lock_sec, micro_tx_threshold_nah, cfg,
            )

    # === 9. PEER DIRECTORY (1-BOND ANTI-SYBIL) & CROSS-STATION CONNECTORS ===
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
        return _upsert_verified_peer_row_db(
            cur, peer_record, confirmed_bond_nahs, por_solvent, latency_ms, now_ts,
            confirmed_bond_sats=confirmed_bond_sats, is_signed_announce=is_signed_announce, cfg=cfg,
        )

    @staticmethod
    def record_peer_probe_failure_db(
        cur, peer_url, now_ts, mark_insolvent=False,
        confirmed_bond_nahs=None, confirmed_bond_sats=None,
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

    @staticmethod
    def get_verified_peer_ro(cur, station_url, cfg, now_ts, *, allow_solvent_fallback=False):
        c = cfg_or_default(cfg)
        try:
            norm_u = normalize_peer_station_url(station_url, allow_loopback_http=c.allow_loopback_peers)
        except ValueError:
            return None
        row = cur.execute(
            f"SELECT * FROM peer_stations WHERE station_url = ? AND {_VERIFIED_PEER_SQL.format(p='')}",
            (norm_u, *_peer_filter_params(c, now_ts)),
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
        return _query_peers_page_rows_ro(
            cur, cfg, now_ts, self_candidate=self_candidate,
            limit=limit, offset=offset, required_amount_nah=required_amount_nah,
        )

    @staticmethod
    def list_seed_and_sticky_peer_urls_ro(cur, cfg=None):
        c = cfg_or_default(cfg)
        out = append_unique_urls([], c.seed_peers, exclude_url=c.public_url)
        sticky_rows = cur.execute(
            "SELECT station_url FROM peer_stations WHERE is_sticky = 1 AND fail_count < ? ORDER BY verified_at DESC LIMIT 16",
            (PEER_MAX_CONSEC_FAILS,),
        ).fetchall()
        return append_unique_urls(out, (u for (u,) in sticky_rows), exclude_url=c.public_url)

    def compute_bridge_account_room_ro(
        self, cur, bridge_addr, cfg, now_ts, exclude_cid="", require_free_vault=False
    ):
        c = self._cfg(cfg)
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

        max_cap = int(c.max_pocket_nahs)
        rem_cap = max(0, max_cap - self.pocket_total_held_nah(cur, clean_b))
        if p_bal == 0:
            dyn_fl = self.effective_new_pocket_floor_nah(cur, c)
            if dyn_fl is None:
                rem_cap, pk_min = 0, max_cap + 1
            else:
                pk_min = max(1, int(dyn_fl))
        else:
            pk_min = 1

        if require_free_vault:
            rem_cap = min(rem_cap, self.free_vault_nah_ro(cur, now_ts, c))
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
        return _upsert_bridge_quote_row_db(
            cur, q_info, available_nah, now_ts,
            max_per_address=max_per_address, max_per_dest=max_per_dest, max_tracked=max_tracked,
        )

    def list_active_bridges_ro(
        self, cur, now_ts, source_url="", dest_url="", amount_nah=0,
        cfg=None, bridge_address="", limit=DEFAULT_PEERS_PAGE_LIMIT,
        exclude_cid="", require_free_vault=False,
    ):
        c, ts = self._cfg(cfg), int(now_ts)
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

        min_ch_fl = effective_min_channel_htlc_nah(c)
        req_amt, cap = max(0, int(amount_nah)), max(1, int(limit))
        verified_dests, room_by_addr, out = {}, {}, []

        for r in rows:
            d_url = r["dest_station_url"]
            if d_url not in verified_dests:
                verified_dests[d_url] = self.get_verified_peer_ro(cur, d_url, c, ts) is not None
            if not verified_dests[d_url]:
                continue

            b_addr = r["bridge_address"]
            rm = room_by_addr.get(b_addr)
            if rm is None:
                rm = self.compute_bridge_account_room_ro(
                    cur, b_addr, c, ts, exclude_cid=exclude_cid, require_free_vault=require_free_vault
                )
                room_by_addr[b_addr] = rm

            win = evaluate_bridge_quote_window(
                r["min_amount_nah"], r["max_amount_nah"], r["max_amount_nah"],
                r["fee_ppm"], rm, min_channel_htlc_nah=min_ch_fl, requested_deliver_nah=req_amt,
            )
            if not win["eligible"]:
                continue

            out.append(project_row(
                r, _BRIDGE_QUOTE_STR_KEYS, _BRIDGE_QUOTE_INT_KEYS,
                available_nah=int(win["max_deliver_nah"]),
                best_bridge_channel_id=(rm["best_bridge_channel_id"] if win["channel_ok"] else ""),
            ))
            if len(out) >= cap:
                break

        out.sort(key=lambda x: (int(x["fee_ppm"]), -int(x["available_nah"]), x["bridge_id"]))
        return out

    @classmethod
    def accept_bridge_htlc_db(cls, cur, ph_hex, bridge_addr, ack_info, down_req, now_ts):
        """Records a destination lock receipt funded by the assigned connector, arming lock_ack_issued=1."""
        ph = parse_strict_hex(ph_hex, 32, "Payment lock ID").hex()
        clean_b = normalize_p2tr_address(bridge_addr, "Connector address")
        rt = cls.get_htlc_route_ro(cur, ph)
        eff_down, next_st, idempotent = validate_bridge_lock_ack_for_route(
            rt, ph, clean_b, ack_info, down_req
        )
        if idempotent:
            return dict(rt), True

        cur.execute(
            "UPDATE htlc_routes SET lock_ack_json = ?, lock_ack_issued = 1, "
            "downstream_cltv = ?, route_status = ?, updated_at = ? "
            "WHERE payment_hash_hex = ? AND preimage_hex = '' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')",
            (compact_json(ack_info), eff_down, next_st, int(now_ts), ph),
        )
        if cur.rowcount != 1:
            raise ValueError("Cross-Station locked payment state changed at the same time — refresh and retry")
        return dict(cls.get_htlc_route_ro(cur, ph)), False

    # === 10. VAULT HEALTH, BOND HINTS & UNIFIED HARVEST OVERVIEW QUERIES ===
    def usable_vault_sats(self, cur, now_ts):
        return sum(
            int(s["sats_value"])
            for s in self.query_unlocked_confirmed_sats_ro(cur, now_ts, exclude_nonterminal_channels=True)
        )

    @staticmethod
    def count_confirmed_sat_utxos_ro(cur):
        return sql_int_ro(
            cur, "SELECT COUNT(*) FROM sat_utxos WHERE confirmed_l1 = 1 AND origin_id NOT LIKE 'reorg_%'"
        )

    @staticmethod
    def open_channels_summary_ro(cur):
        row = cur.execute(
            f"SELECT COUNT(*), COALESCE(SUM(station_nah), 0) FROM channels WHERE {OPEN_CHANNELS_WHERE_SQL}"
        ).fetchone()
        return int(row[0]), int(row[1])

    @staticmethod
    def trusted_mempool_vault_sats_ro(cur):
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
        return sql_int_ro(cur, f"SELECT COALESCE(SUM(v.nah_amount), 0) FROM vault_utxos v WHERE {EFFECTIVE_VAULT_V_SQL}")

    @staticmethod
    def vault_bond_sats_ro(cur, include_trusted_mempool=False):
        v_where = EFFECTIVE_VAULT_V_SQL if include_trusted_mempool else CONFIRMED_VAULT_V_SQL
        s_where = _EFFECTIVE_SAT_S_SQL if include_trusted_mempool else _CONFIRMED_SAT_S_SQL
        return (
            sql_int_ro(cur, f"SELECT COALESCE(SUM(v.sats_value), 0) FROM vault_utxos v WHERE {v_where}")
            + sql_int_ro(cur, f"SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s WHERE {s_where}")
        )

    @staticmethod
    def query_bond_utxo_hints(cur, limit=MAX_BOND_UTXO_HINTS):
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
        return append_unique_urls(list(v_ops[:half]), (*s_ops, *v_ops[half:]), max_total=cap)

    def query_confirmed_sweepable_utxos(
        self, cur, now_ts, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS
    ):
        ts = int(now_ts)
        busy = self.collect_busy_vault_outpoints(cur, include_channel_boosts=True)
        return (
            self.query_unlocked_vault_nah_ro(cur, ts, confirmed_only=True, busy=busy),
            self._query_unlocked_sats_ro(cur, ts, order_sql="s.sats_value DESC", busy=busy),
            self.total_pocket_liabilities(cur),
            self.pending_dual_open_holds_nah_ro(cur, ts, dual_lock_sec),
        )

    def compute_station_status(
        self, cur, cfg, now_ts, *,
        eff_v=None, tot_l=None, u_sats=None, mem_sats=None, had_activity=None,
    ):
        c, ts = self._cfg(cfg), int(now_ts)
        ev, tl = self.vault_backing_totals_ro(cur, ts, c, eff_v=eff_v, tot_l=tot_l)
        if ev < tl:
            return evaluate_vault_reserve_status(ev, tl, 0, 0, c)

        eff_u = self.usable_vault_sats(cur, ts) if u_sats is None else int(u_sats)
        eff_m = self.trusted_mempool_vault_sats_ro(cur) if mem_sats is None else int(mem_sats)
        return evaluate_vault_reserve_status(
            ev, tl, eff_u, eff_m, c,
            had_activity_fn=(
                (lambda: self.has_prior_user_activity_ro(cur))
                if had_activity is None else (lambda: bool(had_activity))
            ),
        )

    def query_health_status_ro(self, cur, cfg, now_ts):
        c, ts = self._cfg(cfg), int(now_ts)
        eff_v, tot_l = self.vault_backing_totals_ro(cur, ts, c)
        st_code, st_note = self.compute_station_status(cur, c, ts, eff_v=eff_v, tot_l=tot_l)
        return eff_v, tot_l, st_code, st_note

    def query_dashboard_stats(self, cur, now_ts, cfg=None, vault_address=""):
        return _query_dashboard_stats_ro(
            self, cur, int(now_ts), self._cfg(cfg), vault_address=vault_address
        )


if __name__ == "__main__":
    print(f"nah_back_data.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
