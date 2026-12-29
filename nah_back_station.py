#!/usr/bin/env python3
"""nah_back_station.py (v8.0 — Exclusive-Locked WAL/RO StationDB & Autonomous StationWorker)

LLM Architectural Contract:
- DAG Layer: 4 (imports only Python stdlib + nah_back_keys, nah_back_bank).
- Enforced Invariants:
  1. Exclusive-locked 0600 SQLite WAL + synchronous=FULL durability with pooled read-only snapshot cursors.
  2. O(1) SQLite trigger-maintained total_pocket_nah_balance synced atomically to the MVCC Sparse Merkle-Sum PoR tree on COMMIT.
  3. Strict 1-for-1 solvency circuit-breaker (assert_vault_por_solvent_ro), broadcast-staged Vault change & descendant unconfirmed-output purge on parent revert.
  4. Chainstate-verified pruned L1 finalization probing Vault and external outputs without blind 0-change confirmation.
  5. 20-bit PoW 150,000-nah starter Faucet (1/IP + /48-/24 subnet cap, 100M-nah Vault floor) + Proof-of-Zap Free-Speech Forum (50k-char posts, 17k-char threaded comments, Earned-Zap topic unlock & permalinks).
"""

import contextlib
import ipaddress
import os
import secrets
import sqlite3
import sys
import threading
import time

from nah_back_keys import (
    CONFIRMING_DEPOSIT_TTL_SECONDS, DEFAULT_COLD_ADDRESS,
    DEPOSIT_LOCK_TTL_SECONDS, DEPOSIT_MISSING_TTL_SECONDS,
    EVICTION_PENALTY_SECONDS, EXPIRED_PREP_COOLDOWN_SECONDS,
    EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS,
    MAX_CONFIRMING_DEPOSITS_PER_WALLET, MAX_DEPOSIT_TX_HEX_BYTES,
    MAX_VAULT_MEMPOOL_DEPTH, MICRO_RECEIPT_RETENTION_SECONDS,
    MIN_L1_CONFIRMATIONS, RUNE_BLOCK, SQLITE_SCHEMA_VERSION, STATION_VERSION,
    SURGE_BASE_BPS, TERMINAL_RETENTION_SECONDS, assert_db_files_not_symlink,
    cfg_or_default, clean_hex64, close_quietly, confirmed_utxo_confs,
    decode_p2tr_address, ensure_0600_db_files, exec_pragmas, exec_sql,
    extract_raw_tx_input_ops, extract_utxo_txid_vout, fcntl,
    format_transfer_record, json_loads_or, normalize_p2tr_address,
    open_readonly_sqlite_conn, open_sqlite_with_pragmas, p2tr_spk,
    parse_hex_str, parse_strict_int, parse_tx_hex_or_none,
    reload_station_config, resolve_safe_path, row_get, sanitize_log_str,
    sign_ephemeral_receipt, sql_int_ro, try_lock_db_fd, unix_ts,
    unlock_and_close_fd, yield_snapshot_cursor,
)
from nah_back_bank import (
    IncrementalPorMerkleTree, compute_dynamic_pocket_floor_nah,
    decay_sponsored_surge_bps, evaluate_vault_reserve_status, iter_dict_items,
    parse_vault_coin_triple, plan_evacuation_sweep_batch,
    plan_next_treasury_upkeep, ratchet_sponsored_surge_bps, sum_coin_sats,
    unpack_treasury_meta_json, validate_pocket_balance_transition,
)

READONLY_POOL_MAX = 8

DEFAULT_TREASURY_INTERVAL_SEC, WORKER_HEALTH_MAX_AGE_SEC = 20.0, 180.0
VAULT_RECONCILE_INTERVAL_SEC, HOURLY_MAINTENANCE_INTERVAL_SEC = 60.0, 3_600.0
WITHDRAW_MISSING_REVERT_GRACE_SEC = 60

DEPOSIT_OVERLAP_ERR = "Deposit input coin is already used by an active pending deposit"

FAUCET_CLAIM_AMOUNT_NAH = 150_000
FAUCET_MIN_SURPLUS_FLOOR_NAH = 100_000_000
FAUCET_MAX_CLAIMS_PER_IP_24H = 1
FAUCET_MAX_CLAIMS_PER_SUBNET_24H = 3
FAUCET_MAX_CLAIMS_PER_HOUR = 30
FAUCET_POW_DIFFICULTY_BITS = 20
FAUCET_CHALLENGE_TTL_SEC = 120
FAUCET_RETENTION_SECONDS = 90 * 86_400

SIGNAL_POST_MIN_ZAP_NAH = 100_000
SIGNAL_COMMENT_MIN_ZAP_NAH = 1_000
SIGNAL_POST_MAX_BODY_CHARS = 50_000
SIGNAL_COMMENT_MAX_BODY_CHARS = 17_000
SIGNAL_POST_PREVIEW_CHARS = 2_400
SIGNAL_POST_COOLDOWN_SECONDS = 600
SIGNAL_POST_MAX_PER_HOUR = 12
SIGNAL_COMMENT_COOLDOWN_SECONDS = 15
SIGNAL_COMMENT_MAX_PER_HOUR = 180
SIGNAL_BOARD_MAX_POSTS = 60
SIGNAL_THREAD_MAX_COMMENTS = 500
SIGNAL_MAX_COMMENT_DEPTH = 6
SIGNAL_POST_RECEIPT_MAX_AGE_SEC = 900

_SIGNAL_POST_FEED_COLS_SQL = (
    f"post_id, episode_num, title, summary, "
    f"SUBSTR(body_md, 1, {SIGNAL_POST_PREVIEW_CHARS + 1}) AS body_md, "
    f"LENGTH(body_md) AS body_char_len, "
    f"ext_url, author_address, author_tag, is_seeded, total_zapped_nah, "
    f"zap_count, comment_count, last_zap_transfer_id, created_at, last_zapped_at, last_activity_at"
)

_SEEDED_SIGNAL_POSTS = (
    (
        "ep0-timechain-micro-zaps",
        0,
        "Instant sub-sat micro-zaps that settle directly on the Bitcoin timechain",
        "Why sub-satoshi zapping hits a physical dust wall on Bitcoin, and how pairing Cold sat with Hot nah clears <0.1s zaps backed 1-for-1 on the Bitcoin timechain.",
        (
            "On the Bitcoin timechain, 1 sat is atomic and a standard Taproot (bc1p) output requires at least 330 sats to clear relay dust rules. "
            "Off-chain Lightning millisats work well inside bilateral channels, yet sub-dust HTLCs cannot be enforced on-chain during a force-close and sub-sat remainders round down at settlement.\n\n"
            "Across all 21,000,000 bitcoins, roughly 2 quadrillion reachable sats remain. Etched permanently at Bitcoin Block 946,855:118 (NAH•SOVEREIGN•DIAMOND), nah fixes its circulating supply at 85.3 trillion whole-number nahs (0 decimals, 0% inflation, 63T locked at the 2009 Genesis coinbase address)—keeping ~2 quadrillion sats + 85.3 trillion nahs = ~2.0853 quadrillion total units strictly inside Bitcoin's 2.1 quadrillion ceiling and exact 53-bit/64-bit integers.\n\n"
            "Cold sats stay offline on paper and pay Bitcoin miners for timechain security; Hot nahs clear in <0.1s inside independent SQLite WAL Stations verified 1-for-1 in your browser via a dual-signed 256-bit Sparse Merkle-Sum Proof-of-Reserves tree."
        ),
        "https://stacker.news/items/1637114",
        1_766_750_000,
    ),
    (
        "ep1-hot-vault-fee-collision",
        1,
        "Why sub-dust zaps and fee surges collide in single-asset hot vaults",
        "In a sats-only pooled hot vault, customer balances and Bitcoin miner fees draw from the same unit during 150+ sat/vB spikes. Orthogonal accounting isolates 1-for-1 backing.",
        (
            "Sub-second (<0.1s) community zaps and counter checkouts require a live signing key in server memory. In a sats-only pooled vault, maintaining UTXO splits, consolidations, or withdrawals draws miner fees from the exact same sats denomination meant to back user balances 1-for-1.\n\n"
            "When mempool feerates jump from 2 sat/vB to 150+ sat/vB, operators either hold a large surplus sats treasury on an internet-facing server (creating a honeypot) or watch fee surges erode the reserve ratio below 100%.\n\n"
            "Separating miner-fee sats from 1-for-1 nah Pocket liabilities removes the collision: a Station keeps only ~50,000–100,000 plain sats online as operational miner fuel (guarded by a hard 50,000-sat emergency floor), while Vault nah UTXOs remain untouched by mempool fee swings."
        ),
        "https://stacker.news/items/1637341",
        1_766_765_000,
    ),
    (
        "ep2-sparse-merkle-sum-por",
        2,
        "Verifying 1-for-1 zap reserves with a 256-bit Sparse Merkle-Sum tree",
        "How blinded 256-bit leaves, strict non-negative branch sums, 512-snapshot MVCC reads, and dual BIP-340 Vault signatures prevent silent fractional reserve.",
        (
            "Plain Merkle trees hide total liabilities, blinded Chaumian mints prevent external reserve summation altogether, and naive sum trees fail if an operator injects a negative sibling leaf to cancel real balances.\n\n"
            "IncrementalPorMerkleTree maps each bc1p Pocket to a deterministically blinded 256-bit path, enforces strict non-negative integer sum propagation up every branch, and stages updates into a lock-free 512-snapshot MVCC ring so concurrent browsers verify proofs without blocking SQLite WAL writes.\n\n"
            "Every root carries two BIP-340 Schnorr signatures: por_sig_hex (Station key) and vault_bind_sig_hex (on-chain bc1p Hot Vault key binding the Station URL and Merkle root). On any 1-nah shortfall or root equivocation, the browser triggers an asymmetric circuit-breaker—halting deposits and local sends while keeping Bitcoin timechain withdrawals open."
        ),
        "https://stacker.news/items/1637713",
        1_766_780_000,
    ),
    (
        "ep3-scaling-past-visa",
        3,
        "How the Bitcoin timechain scales past Visa without global block bloat",
        "VisaNet clears ~8,900 tx/sec by separating instant authorization from batched settlement. 20,000 independent SQLite WAL registers exceed Visa while keeping pruned nodes under 15 GB.",
        (
            "VisaNet (~281.3 billion annual transactions, ~8,900 tx/sec average) does not wire individual central-bank settlements on every card tap—it clears local authorizations in milliseconds and settles net batches later, while charging 1.5%–3.5% + fixed swipe fees that make sub-cent zaps impossible.\n\n"
            "Sub-0.1s latency only matters inside a live conversation thread or at a physical shop counter. Cross-Station or remote purchases settle directly in one hop on the Bitcoin timechain (~10–30 minutes) to the recipient's offline bc1p Cold Wallet, eliminating global routing graphs and liquidity lockups.\n\n"
            "A single pure-stdlib Python Station running SQLite WAL (synchronous=FULL) in ~25 MB RAM commits ~85–350 durable fsync signed zaps/sec on commodity SSDs. 100 independent Stations pass Visa's daily average; 20,000 independent Stations process millions of zaps/sec while compressing thousands of micro-events into compact Taproot batches that pay Bitcoin miners in sats."
        ),
        "https://stacker.news/items/1637786",
        1_766_795_000,
    ),
)

_UNSET = object()
_LIFETIME_METRIC_KEYS = (
    "lifetime_transfers_count", "lifetime_volume_nah", "lifetime_earned_fee_nah",
    "lifetime_earned_fee_sats", "lifetime_vault_miner_fees_sats",
    "total_cold_swept_nahs", "total_cold_swept_sats",
)
_EMPTY_INPUT_CLASS = {
    "all_3conf_spent": False, "all_3conf_any_spender": True,
    "has_confirmed_l1_input": False, "can_revert": True, "unspent": [],
    "spent_elsewhere": False, "has_3conf_spend": False, "has_explicit_conflict": False,
}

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

_ACTIVITY_TABLES = ("l1_deposits", "pockets", "pending_withdrawals", "transfers")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS station_metrics (id INTEGER PRIMARY KEY CHECK (id = 1), por_seq INTEGER NOT NULL DEFAULT 1, nonzero_pockets_count INTEGER NOT NULL DEFAULT 0, total_pocket_nah_balance INTEGER NOT NULL DEFAULT 0, sponsored_surge_bps INTEGER NOT NULL DEFAULT 10000, sponsored_surge_updated_at INTEGER NOT NULL DEFAULT 0, lifetime_transfers_count INTEGER NOT NULL DEFAULT 0, lifetime_volume_nah INTEGER NOT NULL DEFAULT 0, lifetime_earned_fee_nah INTEGER NOT NULL DEFAULT 0, lifetime_earned_fee_sats INTEGER NOT NULL DEFAULT 0, lifetime_vault_miner_fees_sats INTEGER NOT NULL DEFAULT 0, total_cold_swept_nahs INTEGER NOT NULL DEFAULT 0, total_cold_swept_sats INTEGER NOT NULL DEFAULT 0);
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
CREATE TABLE IF NOT EXISTS faucet_claims (address TEXT PRIMARY KEY, ip_key TEXT NOT NULL, amount_nah INTEGER NOT NULL, transfer_id TEXT NOT NULL, claimed_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_faucet_claims_ip_ts ON faucet_claims(ip_key, claimed_at);
CREATE INDEX IF NOT EXISTS idx_faucet_claims_ts ON faucet_claims(claimed_at);
CREATE TABLE IF NOT EXISTS signal_posts (post_id TEXT PRIMARY KEY, episode_num INTEGER, title TEXT NOT NULL, summary TEXT NOT NULL, body_md TEXT NOT NULL DEFAULT '', ext_url TEXT NOT NULL DEFAULT '', author_address TEXT NOT NULL, author_tag TEXT NOT NULL DEFAULT '@anon', is_seeded INTEGER NOT NULL DEFAULT 0, total_zapped_nah INTEGER NOT NULL DEFAULT 0, zap_count INTEGER NOT NULL DEFAULT 0, comment_count INTEGER NOT NULL DEFAULT 0, last_zap_transfer_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, last_zapped_at INTEGER NOT NULL DEFAULT 0, last_activity_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_signal_posts_rank ON signal_posts(is_seeded DESC, total_zapped_nah DESC, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_signal_posts_author ON signal_posts(author_address, created_at DESC);
CREATE TABLE IF NOT EXISTS signal_comments (comment_id TEXT PRIMARY KEY, post_id TEXT NOT NULL, parent_id TEXT NOT NULL DEFAULT '', depth INTEGER NOT NULL DEFAULT 0, body_md TEXT NOT NULL, author_address TEXT NOT NULL, author_tag TEXT NOT NULL DEFAULT '@anon', total_zapped_nah INTEGER NOT NULL DEFAULT 0, zap_count INTEGER NOT NULL DEFAULT 0, last_zap_transfer_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, last_zapped_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_signal_comments_post ON signal_comments(post_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_signal_comments_author ON signal_comments(author_address, created_at DESC);
CREATE TABLE IF NOT EXISTS signal_zaps (transfer_id TEXT PRIMARY KEY, post_id TEXT NOT NULL, comment_id TEXT NOT NULL DEFAULT '', sender_address TEXT NOT NULL, recipient_address TEXT NOT NULL, amount_nah INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_signal_zaps_post ON signal_zaps(post_id, created_at DESC);
CREATE TRIGGER IF NOT EXISTS trg_pockets_ai AFTER INSERT ON pockets BEGIN UPDATE station_metrics SET nonzero_pockets_count = nonzero_pockets_count + (NEW.nah_balance > 0), total_pocket_nah_balance = total_pocket_nah_balance + MAX(0, NEW.nah_balance) WHERE id = 1; INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT NEW.address WHERE NEW.nah_balance > 0; END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_au AFTER UPDATE OF nah_balance ON pockets WHEN OLD.nah_balance != NEW.nah_balance BEGIN UPDATE station_metrics SET nonzero_pockets_count = MAX(0, nonzero_pockets_count + (NEW.nah_balance > 0) - (OLD.nah_balance > 0)), total_pocket_nah_balance = MAX(0, total_pocket_nah_balance + NEW.nah_balance - OLD.nah_balance) WHERE id = 1; INSERT OR IGNORE INTO por_dirty_addrs (address) VALUES (NEW.address); END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_ad AFTER DELETE ON pockets BEGIN UPDATE station_metrics SET nonzero_pockets_count = MAX(0, nonzero_pockets_count - (OLD.nah_balance > 0)), total_pocket_nah_balance = MAX(0, total_pocket_nah_balance - OLD.nah_balance) WHERE id = 1; INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT OLD.address WHERE OLD.nah_balance > 0; END;
"""


# === 1. SHARED VAULT QUERY, SUBNET BUCKET, ORIGIN-META & PRUNED FINALIZATION HELPERS ===
def _faucet_subnet_bucket(ip_key):
    raw = str(ip_key or "").strip().lower()
    if not raw or raw in ("unknown", "local"):
        return ""
    addr_part = raw.split("/", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(addr_part)
    except ValueError:
        return ""
    if ip_obj.is_loopback:
        return ""
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return str(ipaddress.IPv4Network((ip_obj, 24), strict=False))
    return str(ipaddress.IPv6Network((ip_obj, 48), strict=False))


def _count_faucet_ip_and_subnet_ro(cur, ip_key, since_ts):
    clean_ip = str(ip_key or "").strip()
    if not clean_ip:
        return 0, 0
    ip_cnt = sql_int_ro(
        cur, "SELECT COUNT(*) FROM faucet_claims WHERE ip_key = ? AND claimed_at >= ?",
        (clean_ip, int(since_ts)),
    )
    bucket = _faucet_subnet_bucket(clean_ip)
    if not bucket:
        return ip_cnt, ip_cnt
    rows = cur.execute(
        "SELECT ip_key, COUNT(*) FROM faucet_claims WHERE claimed_at >= ? GROUP BY ip_key",
        (int(since_ts),),
    ).fetchall()
    sub_cnt = sum(int(r[1]) for r in rows if _faucet_subnet_bucket(r[0]) == bucket)
    return ip_cnt, sub_cnt


def _op_str(item):
    tl, vi = extract_utxo_txid_vout(item)
    return f"{tl}:{vi}" if (tl and vi >= 0) else ""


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
    if not (op := _op_str(outpoint)):
        return "", "INVALID"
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


def _migrate_forum_schema_columns(cur):
    post_cols = {str(r[1]) for r in cur.execute("PRAGMA table_info(signal_posts)").fetchall()}
    if "comment_count" not in post_cols:
        cur.execute("ALTER TABLE signal_posts ADD COLUMN comment_count INTEGER NOT NULL DEFAULT 0")
    if "last_activity_at" not in post_cols:
        cur.execute("ALTER TABLE signal_posts ADD COLUMN last_activity_at INTEGER NOT NULL DEFAULT 0")

    zap_cols = {str(r[1]) for r in cur.execute("PRAGMA table_info(signal_zaps)").fetchall()}
    if "comment_id" not in zap_cols:
        cur.execute("ALTER TABLE signal_zaps ADD COLUMN comment_id TEXT NOT NULL DEFAULT ''")

    cur.execute(
        "UPDATE signal_posts SET last_activity_at = MAX(created_at, last_zapped_at) "
        "WHERE last_activity_at <= 0"
    )
    cur.execute("CREATE INDEX IF NOT EXISTS idx_signal_posts_new ON signal_posts(is_seeded ASC, created_at DESC)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_signal_posts_activity ON signal_posts(is_seeded ASC, last_activity_at DESC)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_signal_posts_author ON signal_posts(author_address, created_at DESC)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_signal_zaps_comment ON signal_zaps(comment_id, created_at DESC)")


def format_bcast_reject(prefix, b_res):
    return f"{prefix}: {b_res.get('error') or 'rejected'}"


def _origin_reverted_pred(rev_origs):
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


def _extract_withdrawal_vault_vouts(w_row):
    nah_chgs = iter_dict_items(json_loads_or(row_get(w_row, "vault_nah_changes_json", ""), ()))
    sat_chg = iter_dict_items(json_loads_or(row_get(w_row, "vault_sat_recycle_json", ""), None))
    return [int(c["vout"]) for c in (*nah_chgs, *sat_chg) if "vout" in c]


def _extract_withdrawal_external_vouts(w_row, vault_vouts=()):
    v_set = {int(v) for v in (vault_vouts or ())}
    if isinstance(raw_outs := json_loads_or(row_get(w_row, "outputs_json", ""), None), list) and raw_outs:
        return [
            idx for idx, item in enumerate(raw_outs)
            if idx not in v_set
            and isinstance(item, (list, tuple)) and len(item) >= 2
            and not str(item[1]).strip().lower().startswith("6a")
        ]
    if (parsed := parse_tx_hex_or_none(row_get(w_row, "raw_tx_hex", ""))) is not None:
        return [
            idx for idx, (_, spk) in enumerate(parsed["outputs"])
            if idx not in v_set and not bytes(spk).startswith(b"\x6a")
        ]
    return [1] if 1 not in v_set else []


def _extract_vault_tx_vouts(db, vtx_row, vault_spk):
    if (parsed := parse_tx_hex_or_none(row_get(vtx_row, "raw_tx_hex", ""))) is not None:
        v_spk_b = bytes(vault_spk)
        return [idx for idx, (_, spk) in enumerate(parsed["outputs"]) if bytes(spk) == v_spk_b]
    if not (v_tx := clean_hex64(row_get(vtx_row, "txid", ""))):
        return []
    rows = db.fetch_rows_ro(
        "SELECT vout FROM vault_utxos WHERE txid = ? UNION SELECT vout FROM sat_utxos WHERE txid = ?",
        (v_tx, v_tx),
    )
    return [int(r["vout"]) for r in rows]


def _extract_vault_tx_external_vouts(vtx_row, vault_spk):
    if (parsed := parse_tx_hex_or_none(row_get(vtx_row, "raw_tx_hex", ""))) is not None:
        v_spk_b = bytes(vault_spk)
        return [
            idx for idx, (_, spk) in enumerate(parsed["outputs"])
            if not bytes(spk).startswith(b"\x6a") and bytes(spk) != v_spk_b
        ]
    if int(row_get(vtx_row, "swept_nah", 0) or 0) > 0:
        return [1]
    return [0, 1] if int(row_get(vtx_row, "swept_sats", 0) or 0) > 0 else []


def _probe_outpoint_exists_on_l1(node, tx_l, vo):
    if (live := node.get_live_outpoint(tx_l, vo, include_mempool=True)) is None:
        return "UNKNOWN"
    if live.get("unspent"):
        return "CONFIRMED"
    nrec = node.lookup_nah_outpoint_raw(tx_l, vo)
    if isinstance(nrec, dict) and int(nrec.get("block_height") or 0) >= RUNE_BLOCK:
        return "CONFIRMED"
    if (sp := node.get_outpoint_spend(tx_l, vo)) is None:
        return "UNKNOWN"
    return "CONFIRMED" if (sp.get("spent") or sp.get("parent_seen")) else "MISSING"


def verify_pruned_3conf_finalization(db, node, txid, expected_vault_vouts, external_vouts=()):
    """Disambiguates pruned >48/>144-block 3-conf spends (spending_txid == '') via unpruned chainstate."""
    if not (tx_l := clean_hex64(txid)):
        return "UNKNOWN"
    vouts = sorted({int(v) for v in (expected_vault_vouts or ()) if int(v) >= 0})
    v_set = set(vouts)

    if vouts:
        unspent_in_db, chained_ops, has_conf_child = [], [], False
        with db.read_cursor() as rcur:
            for vo in vouts:
                op = f"{tx_l}:{vo}"
                if rcur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (op,)).fetchone() is None:
                    unspent_in_db.append(vo)
                else:
                    chained_ops.append(op)
            if chained_ops and not unspent_in_db:
                has_conf_child = any(
                    _any_sql_hit(rcur, (
                        ("SELECT 1 FROM vault_txs WHERE status = 'CONFIRMED_L1' AND parent_meta_json LIKE ? LIMIT 1", (pat,)),
                        (
                            "SELECT 1 FROM pending_withdrawals WHERE status = 'CONFIRMED_L1' "
                            "AND (vault_inputs_meta_json LIKE ? OR vault_sat_inputs_meta_json LIKE ?) LIMIT 1",
                            (pat, pat),
                        ),
                    ))
                    for op in chained_ops
                    for pat in (f'%"{op}"%',)
                )

        for vo in unspent_in_db:
            probe = _probe_outpoint_exists_on_l1(node, tx_l, vo)
            return "CONFLICT" if probe == "MISSING" else probe
        if has_conf_child:
            return "CONFIRMED"

    for evo in sorted({int(v) for v in (external_vouts or ()) if int(v) >= 0 and int(v) not in v_set}):
        probe = _probe_outpoint_exists_on_l1(node, tx_l, evo)
        if probe == "UNKNOWN":
            return "UNKNOWN"
        if probe == "CONFIRMED":
            return "CONFIRMED"
    return "UNKNOWN"


def _resolve_pruned_missing_verdict(
    db, node, txid, groups, rev_origs, expected_vouts_fn, *,
    external_vouts_fn=None, has_conf_vault_input, check_pruned=True,
    check_tx_status=False, eff_tip=None,
):
    if not groups:
        return "WAIT", False, False
    if all(g["all_3conf_spent"] for g in groups):
        return "CONFIRMED", False, False

    any_unspent = any(bool(g["unspent"]) for g in groups)
    any_explicit = any(g["has_explicit_conflict"] for g in groups)
    any_3conf_spend = any(g["has_3conf_spend"] for g in groups)
    all_3conf_any = all(g["all_3conf_any_spender"] and not g["unspent"] for g in groups)

    pruned_conflict = False
    if check_pruned and not any_explicit and not any_unspent and all_3conf_any and not rev_origs:
        if check_tx_status:
            if (tx_st := node.get_tx_status(txid)) is None:
                return "WAIT", False, any_unspent
            if tx_st.get("seen"):
                tip = node.get_consensus_tip() if eff_tip is None else int(eff_tip)
                verdict = "CONFIRMED" if confirmed_utxo_confs(tx_st, tip) >= MIN_L1_CONFIRMATIONS else "WAIT"
                return verdict, False, any_unspent
        if has_conf_vault_input:
            v_vouts = expected_vouts_fn()
            ext_vouts = external_vouts_fn(v_vouts) if external_vouts_fn is not None else ()
            p_verdict = verify_pruned_3conf_finalization(db, node, txid, v_vouts, external_vouts=ext_vouts)
            if p_verdict == "CONFIRMED":
                return "CONFIRMED", False, any_unspent
            pruned_conflict = p_verdict == "CONFLICT"

    if not all(g.get("can_revert", True) for g in groups):
        return "WAIT", False, any_unspent
    perm_conflict = bool(any_explicit or pruned_conflict or (any_unspent and any_3conf_spend))
    return "MISSING", perm_conflict, any_unspent


def resolve_missing_withdrawal_l1_action(
    db, node, w_row, *, allow_unbroadcast_revert=False, eff_tip=None
):
    v_metas = resolve_vault_input_metas_ro(db, json_loads_or(row_get(w_row, "vault_inputs_meta_json", ""), ()))
    if not v_metas:
        return "WAIT", None
    vs_metas = resolve_vault_input_metas_ro(db, json_loads_or(row_get(w_row, "vault_sat_inputs_meta_json", ""), ()))
    u_ops = list(json_loads_or(row_get(w_row, "user_sat_outpoints_json", ""), ()) or ())
    tgt_tx = str(w_row["txid"]).lower()

    rev_origs = reverted_origins_for_metas_ro(db, (*v_metas, *vs_metas))
    is_orig_rev = _origin_reverted_pred(rev_origs)

    groups, active_groups = [], []
    for items, is_user in ((v_metas, False), (vs_metas, False), (u_ops, True)):
        if not items:
            groups.append(_EMPTY_INPUT_CLASS)
            continue
        cls_res = node.classify_missing_tx_inputs(
            items, target_txid=tgt_tx, eff_tip=eff_tip,
            keep_raw_items=(not is_user), is_user_inputs=is_user,
            allow_unbroadcast_revert=allow_unbroadcast_revert,
            origin_reverted_fn=(None if is_user else is_orig_rev),
        )
        if cls_res is None:
            return "WAIT", None
        groups.append(cls_res)
        active_groups.append(cls_res)

    vn_cls, vs_cls, uo_cls = groups
    verdict, perm_conflict, any_unspent = _resolve_pruned_missing_verdict(
        db, node, tgt_tx, active_groups, rev_origs,
        lambda: _extract_withdrawal_vault_vouts(w_row),
        external_vouts_fn=lambda v_vo: _extract_withdrawal_external_vouts(w_row, v_vo),
        has_conf_vault_input=(vn_cls["has_confirmed_l1_input"] or vs_cls["has_confirmed_l1_input"]),
        check_pruned=(not allow_unbroadcast_revert),
        check_tx_status=True,
        eff_tip=eff_tip,
    )
    if verdict != "MISSING":
        return verdict, None
    if (not allow_unbroadcast_revert and not perm_conflict) or not (any_unspent or perm_conflict):
        return "WAIT", None

    return "REVERT", {
        "all_vault_metas": (*v_metas, *vs_metas),
        "rev_origs": rev_origs,
        "unspent_vault_meta": vn_cls["unspent"],
        "unspent_vault_sat_meta": vs_cls["unspent"],
        "unspent_user_sat_ops": uo_cls["unspent"],
        "user_conflict": bool(u_ops and uo_cls["spent_elsewhere"]),
    }


def settle_missing_withdrawal_db(
    db, node, w_row, *, now_ts=None, cfg=None,
    allow_unbroadcast_revert=False, eff_tip=None,
):
    action, rev = resolve_missing_withdrawal_l1_action(
        db, node, w_row, allow_unbroadcast_revert=allow_unbroadcast_revert, eff_tip=eff_tip
    )
    if action == "CONFIRMED":
        with db.write_tx() as cur:
            confirmed = db.finalize_confirmed_withdrawal_db(
                cur, w_row["withdrawal_id"], str(w_row["txid"]).lower()
            )
        return "CONFIRMED" if confirmed else "WAIT"
    if action != "REVERT" or rev is None:
        return "WAIT"

    ts = unix_ts(now_ts)
    with db.write_tx() as cur:
        if rev["rev_origs"] and reverted_origins_for_metas_ro(db, rev["all_vault_metas"], cur=cur) != rev["rev_origs"]:
            return "WAIT"
        reverted = bool(db.revert_evicted_withdrawal_db(
            cur, w_row, rev["unspent_vault_meta"], rev["user_conflict"], ts,
            unspent_vault_sat_meta=rev["unspent_vault_sat_meta"], cfg=cfg,
            unspent_user_sat_ops=rev["unspent_user_sat_ops"],
        ))
    return "REVERTED" if reverted else "WAIT"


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
            if not self.is_memory:
                ensure_0600_db_files(self.db_path, precreate=True)
            self._conn = open_sqlite_with_pragmas(
                self.db_path, 15.0, *wal_pragmas, "PRAGMA foreign_keys = ON", "PRAGMA temp_store = MEMORY"
            )
            self._init_or_verify_schema()
            if not self.is_memory:
                ensure_0600_db_files(self.db_path)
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
            _migrate_forum_schema_columns(cur)
            cur.execute("INSERT OR IGNORE INTO station_metrics (id) VALUES (1)")
            cnt, tot = cur.execute("SELECT COUNT(*), COALESCE(SUM(nah_balance), 0) FROM pockets WHERE nah_balance > 0").fetchone()
            cur.execute(
                "UPDATE station_metrics SET nonzero_pockets_count = ?, total_pocket_nah_balance = ?, "
                "por_seq = por_seq + ? WHERE id = 1",
                (int(cnt), int(tot or 0), (1 if int(cnt) > 0 else 0)),
            )
            cur.execute("DELETE FROM por_dirty_addrs")

    def update_config(self, new_cfg):
        c = self.cfg = cfg_or_default(new_cfg)
        if self._por_tree is not None:
            self._por_tree.set_public_url(c.public_url, allow_loopback_http=c.allow_loopback_http)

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

    def quick_check_ro(self):
        with self.read_cursor() as rcur:
            row = rcur.execute("PRAGMA quick_check(1)").fetchone()
            return str(row[0] or "").strip().lower() == "ok" if row is not None else False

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
    def _metric_int_ro(cur, col):
        return max(0, sql_int_ro(cur, f"SELECT {col} FROM station_metrics WHERE id = 1"))

    @classmethod
    def _por_seq_ro(cls, cur):
        return cls._metric_int_ro(cur, "por_seq") or 1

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
                        staged_seq = tree.stage_updates(updates, next_seq=next_seq)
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
    get_signal_post_ro = _pk_getter("signal_posts", "post_id")
    get_signal_comment_ro = _pk_getter("signal_comments", "comment_id")

    @classmethod
    def _resolve_pocket_row_ro(cls, cur, addr="", p_row=_UNSET):
        return cls.get_pocket_ro(cur, normalize_p2tr_address(addr, "Wallet address")) if p_row is _UNSET else p_row

    @staticmethod
    def get_transfer_ro(cur, tid, station_pubkey_hex=""):
        row = _row_by_pk_ro(cur, "transfers", "transfer_id", tid)
        return format_transfer_record(row, station_pubkey_hex=station_pubkey_hex) if row is not None else None

    @staticmethod
    def has_wallet_station_state_ro(cur, clean_addr):
        addr = str(clean_addr or "").strip().lower()
        return bool(addr) and _any_sql_hit(cur, (
            ("SELECT 1 FROM pockets WHERE address = ? AND nah_balance > 0 LIMIT 1", (addr,)),
            ("SELECT 1 FROM l1_deposits WHERE depositor_address = ? AND status != 'FAILED' LIMIT 1", (addr,)),
            ("SELECT 1 FROM pending_withdrawals WHERE user_address = ? LIMIT 1", (addr,)),
        ))

    @staticmethod
    def has_active_hot_pocket_ro(cur, clean_addr):
        addr = str(clean_addr or "").strip().lower()
        return bool(addr) and _any_sql_hit(cur, (
            ("SELECT 1 FROM pockets WHERE address = ? AND nah_balance > 0 LIMIT 1", (addr,)),
            ("SELECT 1 FROM l1_deposits WHERE depositor_address = ? AND status = 'CONFIRMING_L1' LIMIT 1", (addr,)),
            (
                "SELECT 1 FROM pending_withdrawals WHERE user_address = ? "
                "AND status IN ('PREPARED', 'BROADCASTING', 'COMPLETED') LIMIT 1",
                (addr,),
            ),
        ))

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
        cur.execute(
            "UPDATE pending_withdrawals SET status = 'CONFIRMED_L1', raw_tx_hex = '' "
            "WHERE withdrawal_id = ? AND status IN ('BROADCASTING', 'COMPLETED')",
            (wid,),
        )
        if cur.rowcount != 1:
            return False
        self.promote_origin_vault_coins_db(cur, wid, txid)
        cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
        return True

    @staticmethod
    def disarm_withdrawal_rebroadcast_db(cur, withdrawal_id):
        cur.execute(
            "UPDATE pending_withdrawals SET raw_tx_hex = '' WHERE withdrawal_id = ? AND status = 'BROADCASTING'",
            (str(withdrawal_id or "").strip().lower(),),
        )
        return cur.rowcount == 1

    @staticmethod
    def promote_vault_tx_mempool_db(cur, vtx_id, now_ts=None):
        cur.execute(
            "UPDATE vault_txs SET status = 'MEMPOOL', updated_at = ? WHERE vtx_id = ? AND status = 'BROADCASTING'",
            (unix_ts(now_ts), str(vtx_id or "").strip().lower()),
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
    def adjust_treasury_metrics_db(cur, swept_nah_d=0, swept_sats_d=0, miner_fees_sats_d=0):
        cur.execute(
            "UPDATE station_metrics SET "
            "total_cold_swept_nahs = MAX(0, total_cold_swept_nahs + ?), "
            "total_cold_swept_sats = MAX(0, total_cold_swept_sats + ?), "
            "lifetime_vault_miner_fees_sats = MAX(0, lifetime_vault_miner_fees_sats + ?) WHERE id = 1",
            (int(swept_nah_d), int(swept_sats_d), int(miner_fees_sats_d)),
        )

    @classmethod
    def nonzero_pockets_count(cls, cur):
        return cls._metric_int_ro(cur, "nonzero_pockets_count")

    @classmethod
    def has_prior_user_activity_ro(cls, cur):
        return (
            cls._metric_int_ro(cur, "lifetime_transfers_count") > 0
            or _any_sql_hit(cur, ((f"SELECT 1 FROM {tbl} LIMIT 1", ()) for tbl in _ACTIVITY_TABLES))
        )

    @classmethod
    def total_pocket_liabilities(cls, cur):
        return cls._metric_int_ro(cur, "total_pocket_nah_balance")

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

    def assert_vault_por_solvent_ro(
        self, cur, err_msg="Station does not have enough available nah right now — try a smaller amount or retry shortly"
    ):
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

    def spend_and_recycle_vault_coins_db(
        self, cur, txid, now_ts, *, vault_ops=(), user_ops=(),
        nah_changes=(), sat_changes=None, next_depth=1,
        trusted_internal=0, confirmed_l1=0, origin_id="",
    ):
        ts, tx_low = int(now_ts), str(txid).strip().lower()
        self.tombstone_outpoints_db(cur, ts, vault_ops=vault_ops, user_ops=user_ops)
        conf_i = 1 if int(confirmed_l1) else 0
        eff_depth = 0 if conf_i else max(1, int(next_depth))
        eff_orig = "" if conf_i else str(origin_id or "")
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

    def _is_reverted_unconfirmed_meta_ro(self, cur, meta):
        return (
            int(meta.get("confirmed_l1", 1)) != 1
            and bool(orig := str(meta.get("origin_id") or "").strip().lower())
            and self.get_vault_origin_status_ro(cur, orig) in ("REVERTED", "EVICTED_REVERTED")
        )

    def restore_unspent_vault_coins_db(self, cur, now_ts, *, nah_metas=(), sat_metas=(), user_ops=()):
        ts = int(now_ts)
        valid_nah = [vm for vm in (nah_metas or ()) if not self._is_reverted_unconfirmed_meta_ro(cur, vm)]
        valid_sat = [sm for sm in (sat_metas or ()) if not self._is_reverted_unconfirmed_meta_ro(cur, sm)]
        for it in (*valid_nah, *valid_sat, *(user_ops or ())):
            if op_l := _op_str(it):
                cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op_l,))
        for vm in valid_nah:
            self.upsert_vault_nah_utxo_db(
                cur, str(vm["txid"]).lower(), int(vm["vout"]), int(vm["nah_amount"]), int(vm["sats_value"]),
                mempool_depth=int(vm.get("mempool_depth", 0)),
                trusted_internal=int(vm.get("trusted_internal", 1)),
                confirmed_l1=int(vm.get("confirmed_l1", 1)), origin_id=str(vm.get("origin_id", "")),
                now_ts=ts, reset_lock=True,
            )
        for sm in valid_sat:
            self.upsert_vault_sat_utxo_db(
                cur, str(sm["txid"]).lower(), int(sm["vout"]), int(sm["sats_value"]),
                confirmed_l1=int(sm.get("confirmed_l1", 1)), origin_id=str(sm.get("origin_id", "")),
                now_ts=ts, reset_lock=True,
            )

    def _quarantine_descendant_withdrawals_db(self, cur, dead_origin_id, dead_txid):
        dead_origs = {s} if (s := str(dead_origin_id or "").strip().lower()) else set()
        dead_txs = {t} if (t := clean_hex64(dead_txid)) else set()
        if not dead_origs and not dead_txs:
            return
        pending = list(cur.execute(
            "SELECT * FROM pending_withdrawals "
            "WHERE status IN ('PREPARED', 'BROADCASTING', 'COMPLETED') "
            "ORDER BY vault_next_depth ASC, created_at ASC"
        ).fetchall())
        changed = True
        while changed and pending:
            changed, rem = False, []
            for pw in pending:
                nah_metas = iter_dict_items(json_loads_or(pw["vault_inputs_meta_json"], ()))
                sat_metas = iter_dict_items(json_loads_or(pw["vault_sat_inputs_meta_json"], ()))
                is_dead = lambda m: (
                    (int(m.get("confirmed_l1", 1)) != 1 and str(m.get("origin_id") or "").strip().lower() in dead_origs)
                    or (clean_hex64(m.get("txid")) in dead_txs)
                )
                if not any(is_dead(m) for m in (*nah_metas, *sat_metas)):
                    rem.append(pw)
                    continue
                changed = True
                wid, w_tx = str(pw["withdrawal_id"]).strip().lower(), clean_hex64(pw["txid"])
                if wid:
                    dead_origs.add(wid)
                if w_tx:
                    dead_txs.add(w_tx)
                if pw["status"] == "PREPARED":
                    self.abort_prepared_withdrawal_db(cur, pw)
                else:
                    cur.execute(
                        "UPDATE pending_withdrawals SET raw_tx_hex = '' "
                        "WHERE withdrawal_id = ? AND status IN ('BROADCASTING', 'COMPLETED')",
                        (wid,),
                    )
                    self.purge_unconfirmed_origin_coins_db(cur, wid, w_tx)
            pending = rem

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
            if (op := _op_str(item)) and _is_vault_coin_outpoint_ro(cur, op):
                raise ValueError(f"Transaction input {op} belongs to the Station Vault")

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
            if not (op := _op_str(item)):
                continue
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

    def effective_new_pocket_floor_nah(self, cur, cfg=None):
        c = self._cfg(cfg)
        return compute_dynamic_pocket_floor_nah(
            self.nonzero_pockets_count(cur), c.max_active_pockets,
            base_floor_nah=c.min_pocket_balance_nah, max_pocket_nahs=c.max_pocket_nahs,
        )

    @staticmethod
    def _pending_deposit_nah_ro(cur, clean_addr, exclude_deposit_id=""):
        return sql_int_ro(
            cur,
            "SELECT COALESCE(SUM(amount_nah), 0) FROM l1_deposits "
            "WHERE depositor_address = ? AND status = 'CONFIRMING_L1' AND deposit_id != ?",
            (clean_addr, str(exclude_deposit_id or "")),
        )

    def assert_recipient_pocket_can_receive_ro(self, cur, recip_addr, amount_nah, cfg=None, now_ts=None):
        c, ts = self._cfg(cfg), unix_ts(now_ts)
        clean_r = normalize_p2tr_address(recip_addr, "Recipient address")
        amt = parse_strict_int(amount_nah, "Payment amount", 1, MAX_CIRCULATING_NAHS)
        r_cur = self.pocket_balance_ro(cur, clean_r)
        self.enforce_pocket_balance_rules(cur, r_cur, r_cur + amt, c)
        if r_cur + self._pending_deposit_nah_ro(cur, clean_r) + amt > int(c.max_pocket_nahs):
            raise ValueError(
                f"Recipient Pocket limit ({int(c.max_pocket_nahs):,} nah) reached — "
                f"ask them to withdraw to direct Bitcoin Cold Self-Custody ({c.cold_wallet_url})"
            )
        prep_row = cur.execute(
            "SELECT amount_nah FROM pending_withdrawals "
            "WHERE user_address = ? AND status = 'PREPARED' AND expires_at > ? LIMIT 1",
            (clean_r, ts),
        ).fetchone()
        if prep_row is not None and 0 < (r_cur + amt - int(prep_row[0])) < int(c.min_pocket_balance_nah):
            raise ValueError(
                "Recipient is finishing a full-balance Bitcoin withdrawal — try sending again in a moment"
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
            raise ValueError(f"Please wait {cd_until - ts}s before starting your next action")

    def enforce_pocket_balance_rules(self, cur, old_bal, new_bal, cfg=None, allow_over_cap=False, enforce_floor=True):
        c = self._cfg(cfg)
        ob, nb = int(old_bal), int(new_bal)
        new_fl = self.effective_new_pocket_floor_nah(cur, c) if (enforce_floor and ob == 0 and nb > 0) else c.min_pocket_balance_nah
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
                f"Your Pocket balance just updated on another device or tab "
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
        self.enforce_pocket_balance_rules(cur, cur_bal, new_bal, c, allow_over_cap=allow_over_cap, enforce_floor=enforce_floor)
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
        self.enforce_pocket_balance_rules(cur, cur_bal, new_bal, c, allow_over_cap=True)
        cur.execute(
            "UPDATE pockets SET nah_balance = ?, next_nonce = next_nonce + ?, updated_at = ? "
            "WHERE address = ? AND nah_balance = ?",
            (new_bal, (1 if bump_nonce else 0), ts, clean, cur_bal),
        )
        if cur.rowcount != 1:
            raise ValueError("Another transfer updated your Pocket balance at the same time — refresh your wallet and try again")
        return new_bal

    @classmethod
    def read_pocket_sync_state(cls, cur, addr="", *, p_row=_UNSET):
        p = cls._resolve_pocket_row_ro(cur, addr, p_row)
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
            raise ValueError(DEPOSIT_OVERLAP_ERR)

        sup_locks = {
            (op, str(ov["depositor_address"]).lower())
            for ov in overlaps
            for op in ov["input_ops"]
        }
        for in_tx, in_vo, _ in (dep_info.get("inputs") or ()):
            in_op = f"{str(in_tx).lower()}:{int(in_vo)}"
            if not confirmed_active and cur.execute(
                "SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (in_op,)
            ).fetchone() is not None:
                raise ValueError(f"Deposit input coin {in_op} is already spent by a Station transaction")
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
                    f"wait for 3 Bitcoin confirmations before submitting more"
                )

        cur_bal = self.pocket_balance_ro(cur, clean_dep)
        self.enforce_pocket_balance_rules(cur, cur_bal, cur_bal + amt, c, allow_over_cap=False)
        ex_id = ex["deposit_id"] if ex is not None else ""
        own_sup_amt = sum(int(ov["amount_nah"]) for ov in own_sup if ov["deposit_id"] != ex_id)
        if cur_bal + self._pending_deposit_nah_ro(cur, clean_dep, exclude_deposit_id=ex_id) - own_sup_amt + amt > int(c.max_pocket_nahs):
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
                "raw_tx_hex = ?, status = 'CONFIRMING_L1', created_at = ?, updated_at = ? "
                "WHERE deposit_id = ? AND status = 'FAILED'",
                (clean_dep, amt, sats_v, stored_raw, ts, ts, eff_dep_id),
            )
            if cur.rowcount != 1:
                raise ValueError("Deposit coin state changed at the same time — please try again")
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
        if self.read_only:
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
        self._quarantine_descendant_withdrawals_db(cur, wid, w_tx)
        if (tot_ref := int(live["amount_nah"]) + int(live["operator_fee_nah"])) > 0:
            self.credit_pocket_balance_db(cur, u_addr, tot_ref, c, ts, enforce_floor=False, allow_over_cap=True)
        if int(live["is_sponsored"]):
            self.adjust_treasury_metrics_db(cur, miner_fees_sats_d=-(EXTERNAL_CARRIER_SATS + max(0, int(live["fee_sats"]))))

        if (tr := _row_by_pk_ro(cur, "transfers", "transfer_id", wid)) is not None:
            cur.execute("DELETE FROM transfers WHERE transfer_id = ?", (wid,))
            self._adjust_transfer_metrics_db(
                cur, -1, -int(tr["amount_nah"]), -int(tr["operator_fee_nah"]), -int(tr["station_fee_sats"])
            )
        if user_conflict:
            self.apply_pocket_cooldown_db(cur, u_addr, ts + EVICTION_PENALTY_SECONDS, ts, full_cooldown=True)
        return True

    def commit_vault_tx_db(self, cur, vtx_id, tx_kind, plan, meta_json, now_ts):
        ts, kind, vid = int(now_ts), str(tx_kind).strip().upper(), str(vtx_id).strip().lower()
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
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'BROADCASTING', ?, ?)",
            (vid, kind, tx_l, str(plan.get("raw_hex", "")), str(meta_json or ""), swept_nah, swept_sats, fee_sats, ts, ts),
        )
        self.adjust_treasury_metrics_db(cur, swept_nah, swept_sats, fee_sats)
        self.assert_vault_por_solvent_ro(
            cur, "Station Vault maintenance transaction would reduce Vault nah below 1-for-1 customer Pocket balances"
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

        ts, v_tx = int(now_ts), str(live["txid"]).lower()
        self.purge_unconfirmed_origin_coins_db(cur, vid, v_tx)
        self.adjust_treasury_metrics_db(cur, -int(live["swept_nah"]), -int(live["swept_sats"]), -int(live["fee_sats"]))

        if unspent_low := {_op_str(op) for op in (unspent_ops_set or ()) if _op_str(op)}:
            nah_cands, sat_cands = unpack_treasury_meta_json(live["parent_meta_json"])
            self.restore_unspent_vault_coins_db(
                cur, ts,
                nah_metas=[nm for nm in nah_cands if _op_str(nm) in unspent_low],
                sat_metas=[sm for sm in sat_cands if _op_str(sm) in unspent_low],
            )
        self._quarantine_descendant_withdrawals_db(cur, vid, v_tx)
        return True

    # --- C. MVCC Backing Tree Views, 30-Day L1 Reconciliation & Dashboard Queries ---
    def _build_por_tree_from_cursor(self, rcur, blind_seed32, station_priv32, vault_address, vault_priv32=None, *, root_ts=None):
        c = self._cfg()
        return IncrementalPorMerkleTree(
            blind_seed32, station_priv32, vault_address=vault_address,
            initial_map=self.build_full_por_liability_map_ro(rcur), root_ts=root_ts,
            initial_seq=self._por_seq_ro(rcur), vault_priv32=vault_priv32,
            public_url=c.public_url, allow_loopback_http=c.allow_loopback_http,
        )

    @classmethod
    def query_por_account_breakdown(cls, cur, addr="", *, p_row=_UNSET):
        p = cls._resolve_pocket_row_ro(cur, addr, p_row)
        p_nah = max(0, int(p["nah_balance"])) if p is not None else 0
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

        with contextlib.closing(
            self._build_por_tree_from_cursor(rcur, blind_seed32, station_priv32, vault_address, vault_priv32, root_ts=now_ts)
        ) as eph:
            return query_tree(eph)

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
            active_spent = set(live_busy)
            for (u_json,) in cur.execute(
                "SELECT user_sat_outpoints_json FROM pending_withdrawals WHERE status IN ('BROADCASTING', 'COMPLETED')"
            ).fetchall():
                for it in (json_loads_or(u_json, ()) or ()):
                    if op_u := _op_str(it):
                        active_spent.add(op_u)
            for op_s in active_spent:
                cur.execute(
                    "UPDATE spent_outpoints SET spent_at = ? WHERE outpoint = ? AND spent_at < ?",
                    (ts, op_s, cutoff_30d),
                )

            for prune_sql in (
                "DELETE FROM spent_outpoints WHERE spent_at < ?",
                "DELETE FROM l1_deposits WHERE status = 'FAILED' AND updated_at < ?",
                "DELETE FROM pending_withdrawals WHERE status IN ('CONFIRMED_L1', 'EVICTED_REVERTED') AND created_at < ?",
                "DELETE FROM vault_txs WHERE status IN ('CONFIRMED_L1', 'REVERTED') AND updated_at < ?",
            ):
                cur.execute(prune_sql, (cutoff_30d,))
            cur.execute("DELETE FROM faucet_claims WHERE claimed_at < ?", (ts - FAUCET_RETENTION_SECONDS,))

            cur.execute(
                "DELETE FROM transfers WHERE amount_nah < ? AND station_fee_sats = 0 AND created_at < ? "
                "AND NOT EXISTS (SELECT 1 FROM signal_zaps sz WHERE sz.transfer_id = transfers.transfer_id)",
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

    def query_confirmed_sweepable_utxos(self, cur, now_ts):
        ts, busy = int(now_ts), self.collect_busy_vault_outpoints(cur)
        quarantined_nah = sql_int_ro(
            cur,
            "SELECT COALESCE(SUM(amount_nah + operator_fee_nah), 0) FROM pending_withdrawals "
            "WHERE status IN ('BROADCASTING', 'COMPLETED') AND raw_tx_hex = ''",
        )
        return (
            self.query_unlocked_vault_nah_ro(cur, ts, confirmed_only=True, busy=busy),
            self.query_unlocked_confirmed_sats_ro(cur, ts, order_sql="s.sats_value DESC", busy=busy),
            self.total_pocket_liabilities(cur) + quarantined_nah,
        )

    def _eval_reserve_metrics_ro(self, cur, cfg, now_ts):
        c, ts = self._cfg(cfg), int(now_ts)
        eff_v, tot_l = self.vault_backing_and_trusted_ro(cur)
        u_sats = self.usable_vault_sats(cur, ts)
        mem_sats = self.trusted_mempool_vault_sats_ro(cur)
        had_act = True if eff_v > 0 else self.has_prior_user_activity_ro(cur)
        st_code, st_note = evaluate_vault_reserve_status(eff_v, tot_l, u_sats, mem_sats, c, had_activity=had_act)
        init_needed = bool(not had_act and u_sats == 0 and mem_sats == 0)
        return c, ts, eff_v, tot_l, u_sats, mem_sats, init_needed, st_code, st_note

    def query_health_status_ro(self, cur, cfg, now_ts):
        _, _, eff_v, tot_l, _, _, _, st_code, st_note = self._eval_reserve_metrics_ro(cur, cfg, now_ts)
        return eff_v, tot_l, st_code, st_note

    def query_dashboard_stats(self, cur, now_ts, cfg=None):
        c, ts, eff_v, tot_l, u_sats, mem_sats, init_needed, st_code, st_note = self._eval_reserve_metrics_ro(cur, cfg, now_ts)
        acc_sats = self.confirmed_accreted_carrier_sats_ro(cur)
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

        return {
            "vault_nahs": int(eff_v),
            "pocket_liabilities_nahs": int(tot_l),
            "free_unallocated_nahs": max(0, int(eff_v) - int(tot_l)),
            "usable_sats": int(u_sats),
            "trusted_mempool_sats": int(mem_sats),
            "accreted_carrier_sats": int(acc_sats),
            "confirmed_vault_packets": int(conf_v_cnt),
            "confirmed_sat_utxos": int(s_cnt),
            "active_pockets": self.nonzero_pockets_count(cur),
            "effective_new_pocket_floor_nah": self.effective_new_pocket_floor_nah(cur, c),
            "transfers_30d_count": int(tr_30d[0]),
            "volume_30d_nah": int(tr_30d[1]),
            "earned_operator_fees_30d_nah": int(tr_30d[2]),
            "earned_ceremony_sats_30d": int(tr_30d[3]),
            "vault_miner_fees_30d_sats": int(vtx_miner_30d) + int(spons_row[0]) * EXTERNAL_CARRIER_SATS + int(spons_row[1]),
            **{k: (int(m_row[k]) if m_row else 0) for k in _LIFETIME_METRIC_KEYS},
            "sponsored_surge_bps": self.get_decayed_surge_bps(cur, ts),
            "status": str(st_code),
            "status_note": str(st_note),
            "initial_funding_needed": init_needed,
        }

    # --- D. PoW Starter Faucet & Free-Speech Proof-of-Zap Forum ---
    @staticmethod
    def format_signal_post_row(row, *, truncate_body=False):
        ep_raw = row_get(row, "episode_num")
        full_body = str(row_get(row, "body_md", ""))
        raw_char_len = row_get(row, "body_char_len")
        body_len = max(len(full_body), int(raw_char_len)) if raw_char_len is not None else len(full_body)
        is_trunc = bool(truncate_body and body_len > SIGNAL_POST_PREVIEW_CHARS)
        shown_body = (full_body[:SIGNAL_POST_PREVIEW_CHARS].rstrip() + "…") if is_trunc else full_body
        created_ts = int(row["created_at"])
        return {
            "post_id": str(row["post_id"]),
            "episode_num": (int(ep_raw) if ep_raw is not None else None),
            "title": str(row["title"]),
            "summary": str(row["summary"]),
            "body_md": shown_body,
            "body_truncated": is_trunc,
            "body_char_len": body_len,
            "ext_url": str(row_get(row, "ext_url", "")),
            "author_address": str(row["author_address"]),
            "author_tag": str(row_get(row, "author_tag", "@anon")),
            "is_seeded": bool(int(row_get(row, "is_seeded", 0))),
            "total_zapped_nah": int(row_get(row, "total_zapped_nah", 0)),
            "zap_count": int(row_get(row, "zap_count", 0)),
            "comment_count": int(row_get(row, "comment_count", 0)),
            "last_zap_transfer_id": str(row_get(row, "last_zap_transfer_id", "")),
            "created_at": created_ts,
            "last_zapped_at": int(row_get(row, "last_zapped_at", 0)),
            "last_activity_at": int(row_get(row, "last_activity_at", 0) or created_ts),
        }

    @staticmethod
    def format_signal_comment_row(row):
        return {
            "comment_id": str(row["comment_id"]),
            "post_id": str(row["post_id"]),
            "parent_id": str(row_get(row, "parent_id", "")),
            "depth": int(row_get(row, "depth", 0)),
            "body_md": str(row_get(row, "body_md", "")),
            "author_address": str(row["author_address"]),
            "author_tag": str(row_get(row, "author_tag", "@anon")),
            "total_zapped_nah": int(row_get(row, "total_zapped_nah", 0)),
            "zap_count": int(row_get(row, "zap_count", 0)),
            "last_zap_transfer_id": str(row_get(row, "last_zap_transfer_id", "")),
            "created_at": int(row["created_at"]),
            "last_zapped_at": int(row_get(row, "last_zapped_at", 0)),
        }

    @staticmethod
    def query_forum_refs_ro(cur, transfer_ids):
        tids, seen = [], set()
        for raw_tid in (transfer_ids or ()):
            t = str(raw_tid or "").strip().lower()
            if len(t) == 32 and t not in seen:
                seen.add(t)
                tids.append(t)
        if not tids:
            return {}
        placeholders = ",".join("?" for _ in tids)
        rows = cur.execute(
            f"SELECT sz.transfer_id, sz.post_id, sz.comment_id, COALESCE(sp.title, '') AS post_title "
            f"FROM signal_zaps sz LEFT JOIN signal_posts sp ON sp.post_id = sz.post_id "
            f"WHERE sz.transfer_id IN ({placeholders})",
            tuple(tids),
        ).fetchall()
        return {
            str(r["transfer_id"]): {
                "post_id": str(r["post_id"]),
                "comment_id": str(row_get(r, "comment_id", "")),
                "post_title": str(row_get(r, "post_title", "")),
            }
            for r in rows
            if r["post_id"]
        }

    def ensure_seeded_signal_posts_db(self, cold_address=""):
        if self.read_only:
            return
        raw_c = str(cold_address or "").strip().lower()
        eff_author = raw_c if (raw_c and decode_p2tr_address(raw_c) is not None) else DEFAULT_COLD_ADDRESS
        with self.read_cursor() as rcur:
            seeded_rows = rcur.execute(
                "SELECT post_id, author_address FROM signal_posts WHERE is_seeded = 1"
            ).fetchall()
            have_map = {str(r[0]): str(r[1]) for r in seeded_rows}
            if len(have_map) >= len(_SEEDED_SIGNAL_POSTS) and all(
                have_map.get(spec[0]) == eff_author for spec in _SEEDED_SIGNAL_POSTS
            ):
                return

        with self.write_tx() as cur:
            for pid, ep_num, title, summary, body_md, ext_url, created_ts in _SEEDED_SIGNAL_POSTS:
                ts_i = int(created_ts)
                cur.execute(
                    "INSERT OR IGNORE INTO signal_posts "
                    "(post_id, episode_num, title, summary, body_md, ext_url, author_address, "
                    "author_tag, is_seeded, total_zapped_nah, zap_count, comment_count, "
                    "last_zap_transfer_id, created_at, last_zapped_at, last_activity_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, 'Genesis Series', 1, 0, 0, 0, '', ?, 0, ?)",
                    (pid, int(ep_num), title, summary, body_md, ext_url, eff_author, ts_i, ts_i),
                )
            cur.execute(
                "UPDATE signal_posts SET author_address = ? WHERE is_seeded = 1 AND author_address != ?",
                (eff_author, eff_author),
            )

    def query_signal_board_ro(
        self, cur, *, sort_mode="hot", search_query="", author_address="", limit=30, offset=0, now_ts=None
    ):
        ts = unix_ts(now_ts)
        sort_key = str(sort_mode or "hot").strip().lower()
        if sort_key not in ("hot", "new", "top", "genesis"):
            sort_key = "hot"
        cap = max(1, min(SIGNAL_BOARD_MAX_POSTS, int(limit)))
        off = max(0, min(100_000, int(offset)))
        q_clean = " ".join(str(search_query or "").strip().split())[:120]
        raw_author = str(author_address or "").strip()
        clean_author = normalize_p2tr_address(raw_author, "Author address") if raw_author else ""

        pinned_rows = cur.execute(
            "SELECT * FROM signal_posts WHERE is_seeded = 1 "
            "ORDER BY COALESCE(episode_num, 9999) ASC, created_at ASC"
        ).fetchall()
        pinned_posts = [self.format_signal_post_row(r, truncate_body=False) for r in pinned_rows]

        where_parts, params = [], []
        if sort_key == "genesis":
            where_parts.append("is_seeded = 1")
        elif not q_clean and not clean_author:
            where_parts.append("is_seeded = 0")

        if clean_author:
            where_parts.append("author_address = ?")
            params.append(clean_author)

        if q_clean:
            esc_q = q_clean.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            pat = f"%{esc_q}%"
            where_parts.append(
                "(LOWER(title) LIKE ? ESCAPE '\\' OR LOWER(summary) LIKE ? ESCAPE '\\' "
                "OR LOWER(body_md) LIKE ? ESCAPE '\\' OR LOWER(author_tag) LIKE ? ESCAPE '\\' "
                "OR LOWER(author_address) LIKE ? ESCAPE '\\')"
            )
            params.extend((pat, pat, pat, pat, pat))

        where_sql = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""
        total_posts = sql_int_ro(cur, f"SELECT COUNT(*) FROM signal_posts {where_sql}", tuple(params))

        if sort_key == "genesis":
            order_sql, order_params = "COALESCE(episode_num, 9999) ASC, created_at ASC", ()
        elif sort_key == "new":
            order_sql, order_params = "created_at DESC, rowid DESC", ()
        elif sort_key == "top":
            order_sql, order_params = "total_zapped_nah DESC, comment_count DESC, created_at DESC", ()
        else:
            order_sql = (
                "((total_zapped_nah / 1000.0 + comment_count * 15.0 + 20.0) / "
                "((MAX(0, ? - created_at) / 3600.0 + 2.0) * (MAX(0, ? - created_at) / 3600.0 + 2.0))) DESC, "
                "last_activity_at DESC, created_at DESC"
            )
            order_params = (ts, ts)

        rows = cur.execute(
            f"SELECT {_SIGNAL_POST_FEED_COLS_SQL} FROM signal_posts {where_sql} "
            f"ORDER BY {order_sql} LIMIT ? OFFSET ?",
            (*params, *order_params, cap, off),
        ).fetchall()
        posts = [self.format_signal_post_row(r, truncate_body=True) for r in rows]

        return {
            "sort": sort_key,
            "query": q_clean,
            "author_address": clean_author,
            "offset": off,
            "limit": cap,
            "total_posts": total_posts,
            "has_more": (off + len(posts)) < total_posts,
            "pinned_posts": pinned_posts,
            "posts": posts,
        }

    def get_signal_thread_ro(
        self, cur, post_id, comment_limit=SIGNAL_THREAD_MAX_COMMENTS, comment_offset=0
    ):
        pid = str(post_id or "").strip().lower()
        if not pid or (post_row := self.get_signal_post_ro(cur, pid)) is None:
            return None
        cap = max(1, min(SIGNAL_THREAD_MAX_COMMENTS, int(comment_limit)))
        off = max(0, min(100_000, int(comment_offset)))
        total_comments = sql_int_ro(
            cur, "SELECT COUNT(*) FROM signal_comments WHERE post_id = ?", (pid,)
        )
        c_rows = cur.execute(
            "SELECT * FROM signal_comments WHERE post_id = ? "
            "ORDER BY created_at ASC, rowid ASC LIMIT ? OFFSET ?",
            (pid, cap, off),
        ).fetchall()
        comments = [self.format_signal_comment_row(r) for r in c_rows]
        return {
            "post": self.format_signal_post_row(post_row, truncate_body=False),
            "comments": comments,
            "comment_offset": off,
            "comment_limit": cap,
            "total_comments": total_comments,
            "has_more_comments": (off + len(comments)) < total_comments,
        }

    def get_topic_unlock_status_ro(self, cur, address, cold_address="", *, cfg=None):
        req_nah = int(SIGNAL_POST_MIN_ZAP_NAH)
        clean_a = str(address or "").strip().lower()
        if not clean_a or decode_p2tr_address(clean_a) is None:
            return {
                "can_post": False,
                "has_l1_topup": False,
                "earned_l1_zaps_nah": 0,
                "topic_unlock_zaps_required_nah": req_nah,
            }

        raw_cold = str(cold_address or self._cfg(cfg).cold_address or "").strip().lower()
        eff_cold = (
            raw_cold
            if (raw_cold and raw_cold != DEFAULT_COLD_ADDRESS and decode_p2tr_address(raw_cold) is not None)
            else ""
        )
        has_l1 = cur.execute(
            "SELECT 1 FROM l1_deposits WHERE depositor_address = ? AND status = 'CREDITED' LIMIT 1",
            (clean_a,),
        ).fetchone() is not None

        earned_from_l1 = sql_int_ro(
            cur,
            "SELECT COALESCE(SUM(t.amount_nah), 0) FROM transfers t "
            "WHERE t.recipient = ? AND t.rail = 'POCKET_TO_POCKET' AND t.sender != ? "
            "AND EXISTS (SELECT 1 FROM l1_deposits d WHERE d.depositor_address = t.sender AND d.status = 'CREDITED')",
            (clean_a, clean_a),
        )
        outflows_non_cold = sql_int_ro(
            cur,
            "SELECT COALESCE(SUM(t.amount_nah), 0) FROM transfers t "
            "WHERE t.sender = ? AND t.rail IN ('POCKET_TO_POCKET', 'POCKET_WITHDRAW', 'SPONSORED_WITHDRAW') "
            "AND NOT (t.rail = 'POCKET_TO_POCKET' AND ? != '' AND t.recipient = ?)",
            (clean_a, eff_cold, eff_cold),
        )
        net_earned = max(0, earned_from_l1 - outflows_non_cold)
        return {
            "can_post": bool(has_l1 or net_earned >= req_nah),
            "has_l1_topup": bool(has_l1),
            "earned_l1_zaps_nah": int(net_earned),
            "topic_unlock_zaps_required_nah": req_nah,
        }

    def _is_fresh_faucet_pocket_ro(self, cur, clean_addr):
        p_row = self.get_pocket_ro(cur, clean_addr)
        if p_row is not None and (int(p_row["nah_balance"]) > 0 or int(p_row["next_nonce"]) > 1):
            return False
        if self.has_wallet_station_state_ro(cur, clean_addr):
            return False
        return cur.execute(
            "SELECT 1 FROM transfers WHERE sender = ? OR recipient = ? LIMIT 1",
            (clean_addr, clean_addr),
        ).fetchone() is None

    def get_faucet_status_ro(self, cur, cfg=None, now_ts=None, *, address="", ip_key=""):
        c, ts = self._cfg(cfg), unix_ts(now_ts)
        eff_v, tot_l = self.vault_backing_and_trusted_ro(cur)
        min_keep = max(FAUCET_MIN_SURPLUS_FLOOR_NAH, int(c.low_free_nahs_alert))
        pool_avail = max(0, (eff_v - tot_l) - min_keep)
        grant = int(FAUCET_CLAIM_AMOUNT_NAH)
        eff_floor = self.effective_new_pocket_floor_nah(cur, c)
        hourly_cnt = sql_int_ro(cur, "SELECT COUNT(*) FROM faucet_claims WHERE claimed_at >= ?", (ts - 3_600,))
        ip_cnt, sub_cnt = _count_faucet_ip_and_subnet_ro(cur, ip_key, ts - 86_400) if ip_key else (0, 0)

        already, fresh_pocket = False, True
        unlock = {
            "can_post": False,
            "has_l1_topup": False,
            "earned_l1_zaps_nah": 0,
            "topic_unlock_zaps_required_nah": int(SIGNAL_POST_MIN_ZAP_NAH),
        }
        if clean_a := (str(address).strip().lower() if address and decode_p2tr_address(address) is not None else ""):
            already = cur.execute("SELECT 1 FROM faucet_claims WHERE address = ? LIMIT 1", (clean_a,)).fetchone() is not None
            unlock = self.get_topic_unlock_status_ro(cur, clean_a, cfg=c)
            fresh_pocket = self._is_fresh_faucet_pocket_ro(cur, clean_a)

        capacity_ok = eff_floor is not None and grant >= int(eff_floor)
        pool_ok = pool_avail >= grant and hourly_cnt < FAUCET_MAX_CLAIMS_PER_HOUR
        ip_ok = ip_cnt < FAUCET_MAX_CLAIMS_PER_IP_24H and sub_cnt < FAUCET_MAX_CLAIMS_PER_SUBNET_24H
        return {
            "enabled": bool(capacity_ok and pool_ok),
            "claim_amount_nah": grant,
            "pow_difficulty_bits": int(FAUCET_POW_DIFFICULTY_BITS),
            "claims_available_estimate": int(pool_avail // grant) if capacity_ok else 0,
            "already_claimed": bool(already),
            "can_publish_board_post": bool(unlock["can_post"]),
            "has_l1_topup": bool(unlock["has_l1_topup"]),
            "earned_l1_zaps_nah": int(unlock["earned_l1_zaps_nah"]),
            "topic_unlock_zaps_required_nah": int(unlock["topic_unlock_zaps_required_nah"]),
            "eligible": bool(capacity_ok and pool_ok and ip_ok and not already and fresh_pocket),
        }

    def claim_faucet_grant_db(
        self, cur, recipient_addr, ip_key, station_address,
        station_priv32, cfg=None, now_ts=None, grant_nah=FAUCET_CLAIM_AMOUNT_NAH,
    ):
        c, ts = self._cfg(cfg), unix_ts(now_ts)
        clean_r = normalize_p2tr_address(recipient_addr, "Wallet address")
        clean_ip = str(ip_key or "unknown").strip()[:96] or "unknown"
        grant = parse_strict_int(grant_nah, "Faucet claim amount", 1, MAX_CIRCULATING_NAHS)

        if cur.execute("SELECT 1 FROM faucet_claims WHERE address = ? LIMIT 1", (clean_r,)).fetchone() is not None:
            raise ValueError("This bc1p wallet has already claimed its starter nahs")
        if not self._is_fresh_faucet_pocket_ro(cur, clean_r):
            raise ValueError("Starter faucet is only for brand-new 0-balance Pockets")

        ip_recent, sub_recent = _count_faucet_ip_and_subnet_ro(cur, clean_ip, ts - 86_400)
        if ip_recent >= FAUCET_MAX_CLAIMS_PER_IP_24H or sub_recent >= FAUCET_MAX_CLAIMS_PER_SUBNET_24H:
            raise ValueError(
                f"Starter faucet limit reached for your network ({FAUCET_MAX_CLAIMS_PER_IP_24H} claim per 24h) — "
                f"use your unlocked Pocket or try again tomorrow"
            )

        hr_recent = sql_int_ro(cur, "SELECT COUNT(*) FROM faucet_claims WHERE claimed_at >= ?", (ts - 3_600,))
        if hr_recent >= FAUCET_MAX_CLAIMS_PER_HOUR:
            raise ValueError("Starter faucet hourly limit reached — wait a few minutes and retry")

        eff_floor = self.effective_new_pocket_floor_nah(cur, c)
        if eff_floor is None or grant < int(eff_floor):
            raise ValueError("Starter faucet is temporarily paused while active Pocket capacity is full")

        eff_v, tot_l = self.vault_backing_and_trusted_ro(cur)
        min_keep = max(FAUCET_MIN_SURPLUS_FLOOR_NAH, int(c.low_free_nahs_alert))
        if (eff_v - (tot_l + grant)) < min_keep:
            raise ValueError("Starter faucet pool is temporarily empty — community zaps on the Signal Board replenish it automatically")

        new_bal = self.credit_pocket_balance_db(cur, clean_r, grant, c, ts, enforce_floor=True, allow_over_cap=False)
        self.assert_vault_por_solvent_ro(cur)
        rcpt = self.record_signed_transfer(
            cur, "", station_address, clean_r, grant, 0, "POCKET_FAUCET", station_priv32, ts
        )
        cur.execute(
            "INSERT INTO faucet_claims (address, ip_key, amount_nah, transfer_id, claimed_at) VALUES (?, ?, ?, ?, ?)",
            (clean_r, clean_ip, grant, rcpt["transfer_id"], ts),
        )
        return {
            "receipt": rcpt,
            "amount_nah": grant,
            "pocket_balance_nah": new_bal,
            "pocket_sync": self.read_pocket_sync_state(cur, clean_r),
        }

    @staticmethod
    def _validate_cold_register_stamp_ro(cur, transfer_id, clean_author, clean_cold, min_amount_nah, now_ts, label):
        tid = parse_hex_str(transfer_id, 16, f"{label} zap receipt ID")
        tr = _row_by_pk_ro(cur, "transfers", "transfer_id", tid)
        if tr is None:
            raise ValueError(f"{label} zap receipt was not found on this Station")
        if (
            str(tr["rail"]).strip().upper() != "POCKET_TO_POCKET"
            or str(tr["sender"]).strip().lower() != clean_author
            or str(tr["recipient"]).strip().lower() != clean_cold
        ):
            raise ValueError(f"{label} zap receipt must be a local Pocket payment from your address to this Station's Cold Register")
        amt = int(tr["amount_nah"])
        if amt < int(min_amount_nah):
            raise ValueError(f"Publishing a {label.lower()} requires a {int(min_amount_nah):,}+ nah zap receipt")
        if int(tr["created_at"]) < (int(now_ts) - SIGNAL_POST_RECEIPT_MAX_AGE_SEC):
            raise ValueError(f"{label} zap receipt is older than 15 minutes — send a fresh zap")
        if cur.execute("SELECT 1 FROM signal_zaps WHERE transfer_id = ? LIMIT 1", (tid,)).fetchone() is not None:
            raise ValueError("This zap receipt has already been used on the forum")
        return tid, amt

    def _record_forum_zap_db(
        self, cur, *, post_id="", comment_id="", transfer_id,
        sender_addr, recipient_addr, amount_nah, now_ts,
    ):
        is_comment = bool(comment_id)
        if is_comment:
            cid = str(comment_id or "").strip().lower()
            target = self.get_signal_comment_ro(cur, cid)
            if target is None:
                raise ValueError("Forum comment was not found")
            pid, label = str(target["post_id"]), "comment"
            fmt_fn = self.format_signal_comment_row
            refetch_fn = lambda: self.get_signal_comment_ro(cur, cid)
        else:
            cid, pid = "", str(post_id or "").strip().lower()
            target = self.get_signal_post_ro(cur, pid)
            if target is None:
                raise ValueError("Forum post was not found")
            label = "post"
            fmt_fn = lambda r: self.format_signal_post_row(r, truncate_body=False)
            refetch_fn = lambda: self.get_signal_post_ro(cur, pid)

        target_author = str(target["author_address"]).strip().lower()
        clean_r = normalize_p2tr_address(recipient_addr, "Recipient address")
        if not target_author or target_author == DEFAULT_COLD_ADDRESS or clean_r != target_author:
            raise ValueError(f"Zap recipient address does not match this {label}'s author address")

        tid = parse_hex_str(transfer_id, 16, "Transfer receipt ID")
        if cur.execute("SELECT 1 FROM signal_zaps WHERE transfer_id = ? LIMIT 1", (tid,)).fetchone() is not None:
            return fmt_fn(target)

        clean_s = normalize_p2tr_address(sender_addr, "Sender address")
        amt = parse_strict_int(amount_nah, "Zap amount", 1, MAX_CIRCULATING_NAHS)
        ts = unix_ts(now_ts)
        cur.execute(
            "INSERT INTO signal_zaps (transfer_id, post_id, comment_id, sender_address, recipient_address, amount_nah, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (tid, pid, cid, clean_s, clean_r, amt, ts),
        )
        if is_comment:
            cur.execute(
                "UPDATE signal_comments SET total_zapped_nah = total_zapped_nah + ?, zap_count = zap_count + 1, "
                "last_zap_transfer_id = ?, last_zapped_at = ? WHERE comment_id = ?",
                (amt, tid, ts, cid),
            )
            cur.execute(
                "UPDATE signal_posts SET last_activity_at = MAX(last_activity_at, ?) WHERE post_id = ?",
                (ts, pid),
            )
        else:
            cur.execute(
                "UPDATE signal_posts SET total_zapped_nah = total_zapped_nah + ?, zap_count = zap_count + 1, "
                "last_zap_transfer_id = ?, last_zapped_at = ?, last_activity_at = MAX(last_activity_at, ?) "
                "WHERE post_id = ?",
                (amt, tid, ts, ts, pid),
            )
        return fmt_fn(refetch_fn())

    def record_signal_zap_db(self, cur, post_id, transfer_id, sender_addr, recipient_addr, amount_nah, now_ts):
        return self._record_forum_zap_db(
            cur, post_id=post_id, transfer_id=transfer_id,
            sender_addr=sender_addr, recipient_addr=recipient_addr, amount_nah=amount_nah, now_ts=now_ts,
        )

    def record_signal_comment_zap_db(self, cur, comment_id, transfer_id, sender_addr, recipient_addr, amount_nah, now_ts):
        return self._record_forum_zap_db(
            cur, comment_id=comment_id, transfer_id=transfer_id,
            sender_addr=sender_addr, recipient_addr=recipient_addr, amount_nah=amount_nah, now_ts=now_ts,
        )

    def validate_signal_post_rules_ro(self, cur, author_addr, title, body_md, expected_cold_addr, now_ts):
        ts = unix_ts(now_ts)
        clean_a = normalize_p2tr_address(author_addr, "Author address")
        clean_cold = normalize_p2tr_address(expected_cold_addr, "Station Cold Wallet address")
        title_s = str(title or "").strip()
        if not (6 <= len(title_s) <= 120):
            raise ValueError("Post title must be between 6 and 120 characters")
        body_s = str(body_md or "")
        if len(body_s) > SIGNAL_POST_MAX_BODY_CHARS:
            raise ValueError(f"Post body cannot exceed {SIGNAL_POST_MAX_BODY_CHARS:,} characters")

        unlock = self.get_topic_unlock_status_ro(cur, clean_a, cold_address=clean_cold)
        if not unlock["can_post"]:
            earned_i = int(unlock["earned_l1_zaps_nah"])
            req_i = int(SIGNAL_POST_MIN_ZAP_NAH)
            rem_i = max(1, req_i - earned_i)
            raise ValueError(
                f"Publishing a new topic requires either 1 confirmed Bitcoin timechain Top-Up (3+ blocks) "
                f"or {req_i:,}+ nahs in earned zaps from L1-backed members "
                f"({earned_i:,}/{req_i:,} earned; {rem_i:,} more needed) — "
                f"starter Faucet Pockets can comment on and zap any existing thread right away"
            )

        last_post_ts = sql_int_ro(
            cur, "SELECT COALESCE(MAX(created_at), 0) FROM signal_posts WHERE author_address = ? AND is_seeded = 0",
            (clean_a,),
        )
        if last_post_ts > 0 and (ts - last_post_ts) < SIGNAL_POST_COOLDOWN_SECONDS:
            wait_s = SIGNAL_POST_COOLDOWN_SECONDS - (ts - last_post_ts)
            raise ValueError(f"Please wait {wait_s}s before publishing another forum topic")

        hr_posts = sql_int_ro(
            cur, "SELECT COUNT(*) FROM signal_posts WHERE is_seeded = 0 AND created_at >= ?",
            (ts - 3_600,),
        )
        if hr_posts >= SIGNAL_POST_MAX_PER_HOUR:
            raise ValueError("Forum hourly new-topic limit reached — try again shortly")

        if cur.execute(
            "SELECT 1 FROM signal_posts WHERE LOWER(title) = LOWER(?) LIMIT 1", (title_s,),
        ).fetchone() is not None:
            raise ValueError("A forum topic with this title already exists")

        return clean_a, clean_cold, title_s, body_s, ts

    def insert_signal_post_record_db(
        self, cur, post_id, clean_a, clean_cold, transfer_id, amount_nah,
        title, summary, body_md, ext_url, author_tag, now_ts,
    ):
        ts = unix_ts(now_ts)
        tid = parse_hex_str(transfer_id, 16, "Post zap receipt ID")
        amt = parse_strict_int(amount_nah, "Post stamp amount", SIGNAL_POST_MIN_ZAP_NAH, MAX_CIRCULATING_NAHS)
        pid = str(post_id or "").strip().lower() or f"post-{secrets.token_hex(6)}"
        cur.execute(
            "INSERT INTO signal_posts "
            "(post_id, episode_num, title, summary, body_md, ext_url, author_address, "
            "author_tag, is_seeded, total_zapped_nah, zap_count, comment_count, "
            "last_zap_transfer_id, created_at, last_zapped_at, last_activity_at) "
            "VALUES (?, NULL, ?, ?, ?, ?, ?, ?, 0, ?, 1, 0, ?, ?, ?, ?)",
            (pid, title, summary, body_md, ext_url, clean_a, author_tag, amt, tid, ts, ts, ts),
        )
        cur.execute(
            "INSERT INTO signal_zaps (transfer_id, post_id, comment_id, sender_address, recipient_address, amount_nah, created_at) "
            "VALUES (?, ?, '', ?, ?, ?, ?)",
            (tid, pid, clean_a, clean_cold, amt, ts),
        )
        return self.format_signal_post_row(self.get_signal_post_ro(cur, pid), truncate_body=False)

    def create_signal_post_db(
        self, cur, post_id, author_addr, transfer_id, title, summary,
        body_md, ext_url, author_tag, expected_cold_addr, now_ts,
    ):
        clean_a, clean_cold, title_s, body_s, ts = self.validate_signal_post_rules_ro(
            cur, author_addr, title, body_md, expected_cold_addr, now_ts
        )
        tid, amt = self._validate_cold_register_stamp_ro(
            cur, transfer_id, clean_a, clean_cold, SIGNAL_POST_MIN_ZAP_NAH, ts, "Post"
        )
        return self.insert_signal_post_record_db(
            cur, post_id, clean_a, clean_cold, tid, amt,
            title_s, summary, body_s, ext_url, author_tag, ts,
        )

    def validate_signal_comment_rules_ro(
        self, cur, post_id, parent_id, author_addr, body_md, expected_cold_addr, now_ts
    ):
        ts = unix_ts(now_ts)
        clean_a = normalize_p2tr_address(author_addr, "Author address")
        clean_cold = normalize_p2tr_address(expected_cold_addr, "Station Cold Wallet address")
        pid = str(post_id or "").strip().lower()
        if not pid or self.get_signal_post_ro(cur, pid) is None:
            raise ValueError("Forum post was not found")

        par_id = str(parent_id or "").strip().lower()
        depth = 0
        if par_id:
            parent_row = self.get_signal_comment_ro(cur, par_id)
            if parent_row is None or str(parent_row["post_id"]) != pid:
                raise ValueError("Parent comment was not found in this thread")
            depth = min(SIGNAL_MAX_COMMENT_DEPTH, int(row_get(parent_row, "depth", 0)) + 1)

        body_s = str(body_md or "").strip()
        if len(body_s) < 2:
            raise ValueError("Comment must be at least 2 characters")
        if len(body_s) > SIGNAL_COMMENT_MAX_BODY_CHARS:
            raise ValueError(f"Comment cannot exceed {SIGNAL_COMMENT_MAX_BODY_CHARS:,} characters")

        last_cmt_ts = sql_int_ro(
            cur, "SELECT COALESCE(MAX(created_at), 0) FROM signal_comments WHERE author_address = ?",
            (clean_a,),
        )
        if last_cmt_ts > 0 and (ts - last_cmt_ts) < SIGNAL_COMMENT_COOLDOWN_SECONDS:
            wait_s = SIGNAL_COMMENT_COOLDOWN_SECONDS - (ts - last_cmt_ts)
            raise ValueError(f"Please wait {wait_s}s before posting another comment")

        hr_cmts = sql_int_ro(
            cur, "SELECT COUNT(*) FROM signal_comments WHERE created_at >= ?",
            (ts - 3_600,),
        )
        if hr_cmts >= SIGNAL_COMMENT_MAX_PER_HOUR:
            raise ValueError("Forum hourly comment limit reached — try again shortly")

        return clean_a, clean_cold, pid, par_id, depth, body_s, ts

    def insert_signal_comment_record_db(
        self, cur, comment_id, pid, par_id, depth, clean_a, clean_cold,
        transfer_id, amount_nah, body_s, author_tag, now_ts,
    ):
        ts = unix_ts(now_ts)
        tid = parse_hex_str(transfer_id, 16, "Comment zap receipt ID")
        amt = parse_strict_int(amount_nah, "Comment stamp amount", SIGNAL_COMMENT_MIN_ZAP_NAH, MAX_CIRCULATING_NAHS)
        cid = str(comment_id or "").strip().lower() or f"cmt-{secrets.token_hex(6)}"
        cur.execute(
            "INSERT INTO signal_comments "
            "(comment_id, post_id, parent_id, depth, body_md, author_address, author_tag, "
            "total_zapped_nah, zap_count, last_zap_transfer_id, created_at, last_zapped_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, '', ?, 0)",
            (cid, pid, par_id, int(depth), body_s, clean_a, author_tag, ts),
        )
        cur.execute(
            "INSERT INTO signal_zaps (transfer_id, post_id, comment_id, sender_address, recipient_address, amount_nah, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (tid, pid, cid, clean_a, clean_cold, amt, ts),
        )
        cur.execute(
            "UPDATE signal_posts SET comment_count = comment_count + 1, "
            "last_activity_at = MAX(last_activity_at, ?) WHERE post_id = ?",
            (ts, pid),
        )
        return self.format_signal_comment_row(self.get_signal_comment_ro(cur, cid))

    def create_signal_comment_db(
        self, cur, comment_id, post_id, parent_id, author_addr,
        transfer_id, body_md, author_tag, expected_cold_addr, now_ts,
    ):
        clean_a, clean_cold, pid, par_id, depth, body_s, ts = self.validate_signal_comment_rules_ro(
            cur, post_id, parent_id, author_addr, body_md, expected_cold_addr, now_ts
        )
        tid, amt = self._validate_cold_register_stamp_ro(
            cur, transfer_id, clean_a, clean_cold, SIGNAL_COMMENT_MIN_ZAP_NAH, ts, "Comment"
        )
        return self.insert_signal_comment_record_db(
            cur, comment_id, pid, par_id, depth, clean_a, clean_cold,
            tid, amt, body_s, author_tag, ts,
        )


# === 3. SINGLE-THREAD STATION WORKER (HOT-RELOAD, 3-CONF HEALER, RECONCILE & TREASURY) ===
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

        self._env_path = str(env_path or bank.cfg.env_path or "").strip()
        self._last_env_sig = self._stat_env_sig(self._env_path)
        self._last_reload_ts, self._last_reload_error, self._reload_count = 0, "", 0

        self._treasury_lock = threading.Lock()
        self._treasury_thread = None

        self._last_reconcile_mono = 0.0
        self._last_hourly_mono = self._last_ok_mono
        self._treasury_cycles = 0

    def _mark_ok(self, ts=None, clear_error=True):
        self._last_ok_mono = time.monotonic()
        if ts is not None:
            self._last_ok_ts = int(ts)
        if clear_error:
            self._last_error = ""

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
        if self._treasury_thread is not None and self._treasury_thread.is_alive():
            return
        self._stop_evt.clear()
        self._last_ok_mono = time.monotonic()

        def _loop():
            while not self._stop_evt.is_set():
                try:
                    self.run_treasury_cycle()
                except Exception as exc:
                    self._last_error = sanitize_log_str(exc, 140)
                self._stop_evt.wait(self.treasury_interval_sec)

        self._treasury_thread = threading.Thread(target=_loop, name="nah-station-treasury", daemon=True)
        self._treasury_thread.start()

    def stop(self, timeout=8.0):
        self._stop_evt.set()
        th = self._treasury_thread
        if th is not None and th.is_alive() and th is not threading.current_thread():
            th.join(timeout=max(0.5, float(timeout)))
        self._treasury_thread = None

    def close(self):
        self.stop()
        with self._treasury_lock:
            self._closed = True

    def is_healthy(self):
        if self._closed:
            return False
        if self._treasury_thread is not None:
            return self._treasury_thread.is_alive() and (time.monotonic() - self._last_ok_mono) <= float(WORKER_HEALTH_MAX_AGE_SEC)
        return True

    def health_snapshot(self):
        return {
            "workers_healthy": self.is_healthy(),
            "treasury_cycles": int(self._treasury_cycles),
            "last_treasury_ok_unix_time": int(self._last_ok_ts),
            "hot_reload_count": int(self._reload_count),
            "last_reload_unix_time": int(self._last_reload_ts),
            "last_reload_error": str(self._last_reload_error),
            "last_error": str(self._last_error),
        }

    def check_hot_reload(self, force=False):
        cur_cfg = self.bank.cfg
        noop = {"reloaded": False, "changed_keys": []}
        if not (raw_path := str(self._env_path or cur_cfg.env_path or "").strip()):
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
            new_cfg, changed_keys = (self._config_loader or reload_station_config)(path, cur_cfg)
            changed = list(changed_keys or ())
            if changed or force:
                self.bank.update_config(new_cfg)
                self._reload_count += 1
                self._last_reload_ts = unix_ts()
                if changed:
                    self._log_note(f"Hot-reloaded {os.path.basename(path)} ({', '.join(changed[:10])})")
            self._last_reload_error = ""
            return {"reloaded": bool(changed or force), "changed_keys": changed}
        except (ValueError, OSError) as exc:
            return self._fail_hot_reload(exc, log_skip=True)

    def heal_inflight_l1(self, eff_tip=None, now_ts=None):
        ts, cfg = unix_ts(now_ts), self.bank.cfg
        tip = self.bank.node.get_consensus_tip() if eff_tip is None else int(eff_tip)
        if tip < RUNE_BLOCK:
            return 0
        return (
            self._heal_confirming_deposits(tip, ts, cfg)
            + self._heal_mempool_vault_txs(tip, ts)
            + self._heal_pending_withdrawals(tip, ts, cfg)
        )

    def run_treasury_cycle(self, now_ts=None):
        if self._closed or not self._treasury_lock.acquire(blocking=False):
            return {"skipped": True}
        try:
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

            healed = self.heal_inflight_l1(eff_tip=eff_tip, now_ts=ts)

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
        except Exception as exc:
            self._last_error = sanitize_log_str(exc, 140)
            raise
        finally:
            self._treasury_lock.release()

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
        rev_origs = reverted_origins_for_metas_ro(self.bank.db, metas) if classify_revert else set()
        cls_res = self.bank.node.classify_missing_tx_inputs(
            metas, target_txid=txid, eff_tip=eff_tip,
            origin_reverted_fn=(_origin_reverted_pred(rev_origs) if classify_revert else None),
            only_3conf=(not classify_revert),
        )
        if cls_res and cls_res["all_3conf_spent"]:
            self._last_reconcile_mono = 0.0
            return "CONFIRMED", False, metas, rev_origs, None
        return "MISSING", b_conflict, metas, rev_origs, (cls_res if classify_revert else None)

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
                elif sp_ver == "MISMATCH" or (sp_ver == "UNCONFIRMED" and age_sec >= CONFIRMING_DEPOSIT_TTL_SECONDS):
                    healed += _fail_dep(dep)
            elif state == "CONFIRMED_MISMATCH" or (state == "CONFIRMING" and age_sec >= CONFIRMING_DEPOSIT_TTL_SECONDS):
                healed += _fail_dep(dep)
            elif state == "MISSING":
                r_st, conflict = self._rebroadcast_missing_tx(dep["raw_tx_hex"])
                if r_st == "MISSING" and (conflict or age_sec >= DEPOSIT_MISSING_TTL_SECONDS):
                    healed += _fail_dep(dep)
        return healed

    def _heal_pending_withdrawals(self, eff_tip, now_ts, cfg):
        db, node = self.bank.db, self.bank.node
        rows = db.fetch_rows_ro(
            "SELECT * FROM pending_withdrawals WHERE status IN ('BROADCASTING', 'COMPLETED') "
            "ORDER BY vault_next_depth ASC, created_at ASC"
        )
        healed = 0
        for w in rows:
            wid, w_tx = w["withdrawal_id"], str(w["txid"]).lower()
            raw_metas = (*json_loads_or(w["vault_inputs_meta_json"], ()), *json_loads_or(w["vault_sat_inputs_meta_json"], ()))
            has_rev_origin = bool(reverted_origins_for_metas_ro(db, raw_metas))
            eff_raw_hex = "" if has_rev_origin else w["raw_tx_hex"]
            is_disarmed = (w["status"] == "BROADCASTING" and not w["raw_tx_hex"])
            state, b_conflict, _, _, _ = self._classify_inflight_vault_tx(w_tx, eff_raw_hex, raw_metas, eff_tip)
            if state == "CONFIRMED":
                with db.write_tx() as cur:
                    healed += int(db.finalize_confirmed_withdrawal_db(cur, wid, w_tx))
            elif state in ("SEEN", "REBCAST_ACCEPTED"):
                if w["status"] == "BROADCASTING":
                    with db.write_tx() as cur:
                        healed += int(db.promote_withdrawal_completed_db(cur, wid))
            elif state == "MISSING" and (
                b_conflict
                or has_rev_origin
                or not eff_raw_hex
                or (now_ts - int(w["created_at"])) >= WITHDRAW_MISSING_REVERT_GRACE_SEC
            ):
                outcome = settle_missing_withdrawal_db(
                    db, node, w, now_ts=now_ts, cfg=cfg,
                    allow_unbroadcast_revert=is_disarmed, eff_tip=eff_tip,
                )
                if outcome in ("CONFIRMED", "REVERTED"):
                    if outcome == "CONFIRMED":
                        self._last_reconcile_mono = 0.0
                    healed += 1
        return healed

    def _heal_mempool_vault_txs(self, eff_tip, now_ts):
        db, node = self.bank.db, self.bank.node
        vault_spk = p2tr_spk(self.bank.vault_pubkey32)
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
            elif state == "MISSING" and cls_res is not None:
                verdict, perm_conflict, any_unspent = _resolve_pruned_missing_verdict(
                    db, node, v_tx, (cls_res,), rev_origs,
                    lambda v_row=vtx: _extract_vault_tx_vouts(db, v_row, vault_spk),
                    external_vouts_fn=lambda _vv, v_row=vtx: _extract_vault_tx_external_vouts(v_row, vault_spk),
                    has_conf_vault_input=bool(cls_res["has_confirmed_l1_input"]),
                )
                if verdict == "CONFIRMED":
                    with db.write_tx() as cur:
                        healed += int(db.finalize_vault_tx_status_db(cur, vid, "CONFIRMED_L1", now_ts, txid=v_tx, promote_origin=True))
                    self._last_reconcile_mono = 0.0
                elif verdict == "MISSING":
                    age_expired = (int(now_ts) - int(vtx["created_at"])) >= DEPOSIT_MISSING_TTL_SECONDS
                    if perm_conflict or (age_expired and any_unspent):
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
        allow_parallel_mempool=False, require_accepted=False, reject_label="Treasury transaction",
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
            db.commit_vault_tx_db(cur, vid, tx_kind, plan, meta_json, now_ts)

        b_res = self.bank.node.broadcast_raw_tx(plan["raw_hex"])
        if b_res["accepted"]:
            with db.write_tx() as cur:
                db.promote_vault_tx_mempool_db(cur, vid, unix_ts())
            return tx_kind
        if b_res["transient"]:
            if require_accepted:
                raise ValueError(
                    f"{reject_label} is taking longer than usual to reach the Bitcoin node — "
                    f"saved in-flight ({plan['txid']}) for automatic confirmation; check --status before retrying"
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

    def _run_treasury_upkeep(self, now_ts, cfg):
        db = self.bank.db
        with db.read_cursor() as rcur:
            if self._has_inflight_treasury_tx_ro(rcur):
                return ""
            conf_vault, conf_sats, tot_liab = db.query_confirmed_sweepable_utxos(rcur, now_ts)
        if not conf_vault and not conf_sats:
            return ""

        econ_rate = float(self.bank.node.get_fee_estimates()["economy_sat_vb"])
        tx_kind, plan, meta_j = plan_next_treasury_upkeep(
            conf_vault, conf_sats, tot_liab, econ_rate, cfg, self.bank._vault_priv32
        )
        return self.commit_and_broadcast_treasury_plan(tx_kind, plan, meta_j, now_ts) if plan is not None else ""
