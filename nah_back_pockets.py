#!/usr/bin/env python3
"""
nah_back_pockets.py (v8.0 — Pocket Ledger, Vault Coins, Deposits & Route Escrow)
SQLite ledger mixin (StationPocketsMixin) inherited by StationRecoveryMixin and
StationDB: manages 1-for-1 Vault solvency accounting, carrier-accreting Vault
nah and plain-BTC coin upserts and recycling, zero-BTC surge ratcheting,
squatter-proof user coin locks, dynamic Pocket occupancy floors, appreciation-
safe Pocket balance bounds, unit-pure grandfathered fee slices, Station-signed
transfer receipts, RBF-candidate-aware and hold-exempt-aware 7-day-protected
0s/3-conf replay-immune Pocket deposits, recipient-deadline-accurate lock
receipts, onchain-double-pay-immune and acked-connector-safe locked-payment
route settlements and refunds, atomic 2-of-2 state steps, and indexed
single-snapshot wallet activity queries.
Requires Files 1 and 2 (nah_back_keys, nah_back_rules).
"""

import json
import time

from nah_back_keys import (
    BACKUP_CHANNEL_FIELDS, DEFAULT_HTLC_HOLD_FEE_NAH, DEFAULT_L1_EXIT_FEE_SATS,
    DEFAULT_MAX_ACTIVE_POCKETS, DEFAULT_MAX_BRIDGE_JAM_FEE_NAH,
    DEFAULT_MAX_PAYMENT_NAHS, DEFAULT_MAX_POCKET_NAHS,
    DEFAULT_MIN_POCKET_BALANCE_NAH, DEFAULT_MIN_TRANSFER_NAH,
    DEFAULT_PREP_LOCK_SECONDS, DEFAULT_SEND_FEE_PPM, INTERNAL_CARRIER_SATS,
    MAX_CIRCULATING_NAHS, MAX_VAULT_MEMPOOL_DEPTH, OFFCHAIN_SETTLE_CLTV_BUFFER,
    PUBLIC_CHANNEL_FIELDS, REORG_DEMOTED_MEMPOOL_DEPTH, RUNE_BLOCK,
    STATION_VERSION, SURGE_BASE_BPS, TERMINAL_CHANNEL_STATUSES_SQL,
    UNCLAIMED_INFLOW_SWEEP_HOLD_SECONDS, is_hex64, normalize_p2tr_address,
    parse_raw_segwit_tx, parse_strict_hex, parse_strict_int, sha256,
)
from nah_back_rules import (
    compute_dynamic_pocket_floor_nah, compute_fee_summary,
    compute_full_sweep_send_terms, compute_htlc_cancel_settlement,
    compute_pocket_escrow_slice, compute_pocket_grandfather_after_credit,
    compute_pocket_grandfather_after_debit, decay_sponsored_surge_bps,
    extract_utxo_txid_vout, max_send_for_budget,
    parse_change_candidates_json, parse_packed_sat_ops,
    parse_refund_candidates_json, project_channel_fields,
    ratchet_sponsored_surge_bps, route_has_lock_ack, sign_htlc_lock_ack,
    sign_payment_receipt,
)

# ==============================================================================
# IMMUTABLE & TIMING CONSTANTS
# ==============================================================================
PRESIGNED_TTL_SECONDS = 900
DUAL_OPEN_LOCK_SECONDS = DEFAULT_PREP_LOCK_SECONDS
EVICTION_PENALTY_SECONDS = 900
CANCEL_WITHDRAW_COOLDOWN_SECONDS = 30
MICRO_RECEIPT_RETENTION_SECONDS = 7 * 86_400


def _format_transfer_record(row, station_pubkey_hex=""):
    s_addr = str(row["sender"])
    r_addr = str(row["recipient"])
    out = {
        "transfer_id": str(row["transfer_id"]),
        "sender": s_addr,
        "sender_address": s_addr,
        "recipient": r_addr,
        "recipient_address": r_addr,
        "amount_nah": int(row["amount_nah"]),
        "operator_fee_nah": int(row["operator_fee_nah"]),
        "station_fee_sats": int(row["station_fee_sats"]),
        "rail": str(row["rail"]),
        "receipt_sig_hex": str(row["receipt_sig_hex"]),
        "created_at": int(row["created_at"]),
    }
    if station_pubkey_hex:
        out["station_pubkey_hex"] = str(station_pubkey_hex)
    return out


class StationPocketsMixin:
    """Core SQLite ledger operations for Vault coins, Pockets, deposits & routes."""

    # === 1. VAULT SOLVENCY, SURGE RATCHETING & TREASURY UTXO ACCOUNTING ===
    @staticmethod
    def nonzero_pockets_count(cur):
        row = cur.execute("SELECT nonzero_pockets_count FROM station_metrics WHERE id = 1").fetchone()
        if row is not None:
            return max(0, int(row[0]))
        return int(cur.execute("SELECT COUNT(*) FROM pockets WHERE nah_balance > 0").fetchone()[0])

    @staticmethod
    def count_effective_vault_packets_ro(cur):
        return int(cur.execute(
            "SELECT COUNT(*) FROM vault_utxos v "
            "WHERE (v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= ?)) "
            "AND v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
            (MAX_VAULT_MEMPOOL_DEPTH, REORG_DEMOTED_MEMPOOL_DEPTH),
        ).fetchone()[0])

    @staticmethod
    def has_prior_user_activity_ro(cur):
        m_lt = cur.execute("SELECT lifetime_transfers_count FROM station_metrics WHERE id = 1").fetchone()
        return bool(
            (m_lt is not None and int(m_lt[0]) > 0)
            or cur.execute("SELECT 1 FROM l1_deposits LIMIT 1").fetchone()
            or cur.execute("SELECT 1 FROM pockets LIMIT 1").fetchone()
            or cur.execute("SELECT 1 FROM channels LIMIT 1").fetchone()
            or cur.execute("SELECT 1 FROM pending_withdrawals LIMIT 1").fetchone()
            or cur.execute("SELECT 1 FROM htlc_routes LIMIT 1").fetchone()
            or cur.execute("SELECT 1 FROM transfers LIMIT 1").fetchone()
        )

    @staticmethod
    def total_pocket_liabilities(cur):
        p_sum = int(cur.execute(
            "SELECT COALESCE(SUM(nah_balance), 0) FROM pockets WHERE nah_balance > 0"
        ).fetchone()[0])
        p_esc = int(cur.execute(
            "SELECT COALESCE(SUM(amount_nah + fee_nah), 0) FROM htlc_routes "
            "WHERE source_type = 'POCKET' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')"
        ).fetchone()[0])
        ch_in = int(cur.execute(
            "SELECT COALESCE(SUM(amount_nah), 0) FROM htlc_routes "
            "WHERE source_type = 'CHANNEL' AND recipient_channel_id = '' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')"
        ).fetchone()[0])
        return p_sum + p_esc + ch_in

    @staticmethod
    def effective_vault_nah(cur, now_ts, dual_lock_sec=DUAL_OPEN_LOCK_SECONDS):
        """Returns live Vault nah backing user Pockets (including in-flight withdrawal change, minus dual-open holds)."""
        v_nah = int(cur.execute(
            "SELECT COALESCE(SUM(v.nah_amount), 0) FROM vault_utxos v "
            "WHERE v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
            (REORG_DEMOTED_MEMPOOL_DEPTH,),
        ).fetchone()[0])
        bcast_chg = int(cur.execute(
            "SELECT COALESCE(SUM(w.vault_change_nah), 0) FROM pending_withdrawals w "
            "WHERE w.status = 'BROADCASTING' "
            "AND NOT EXISTS (SELECT 1 FROM vault_utxos v WHERE v.origin_id = w.withdrawal_id)"
        ).fetchone()[0])
        dual_hold = int(cur.execute(
            "SELECT COALESCE(SUM(inbound_grant_nah), 0) FROM channels "
            "WHERE status = 'PRESIGNED_DUAL' AND created_at >= ?",
            (int(now_ts) - int(dual_lock_sec),),
        ).fetchone()[0])
        return max(0, v_nah + bcast_chg - dual_hold)

    @staticmethod
    def unclaimed_inflow_hold_nah(cur, now_ts):
        """Holds non-exempt 7-day unattributed external Vault nah inflows across fungible rollovers."""
        cutoff = int(now_ts) - UNCLAIMED_INFLOW_SWEEP_HOLD_SECONDS
        return int(cur.execute(
            "SELECT COALESCE(SUM(e.nah_amount), 0) FROM external_vault_inflows e "
            "WHERE e.claimed_deposit_id = '' AND e.hold_exempt = 0 AND e.discovered_at >= ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = e.outpoint "
            "AND d.status IN ('CONFIRMING_L1', 'CREDITED'))",
            (cutoff,),
        ).fetchone()[0])

    @staticmethod
    def collect_busy_vault_outpoints(cur, include_channel_boosts=True):
        busy = set()
        for r in cur.execute(
            "SELECT vault_outpoints_json, vault_sat_outpoints_json FROM pending_withdrawals "
            "WHERE status IN ('PREPARED', 'BROADCASTING')"
        ).fetchall():
            for col in (r[0], r[1]):
                if col:
                    for op in json.loads(col):
                        busy.add(str(op).strip().lower())

        for r in cur.execute(
            "SELECT open_draft_json FROM channels "
            "WHERE status IN ('PRESIGNED_DUAL', 'CONFIRMING_L1') AND open_draft_json != ''"
        ).fetchall():
            try:
                d = json.loads(r[0])
            except ValueError:
                continue
            for op in (d.get("vault_outpoints") or ()):
                busy.add(str(op).strip().lower())
            for m in (d.get("vault_inputs_meta") or ()):
                if isinstance(m, dict) and m.get("outpoint"):
                    busy.add(str(m["outpoint"]).strip().lower())

        for r in cur.execute(
            "SELECT parent_outpoint, parent_meta_json FROM vault_txs "
            "WHERE status = 'MEMPOOL' AND tx_kind != 'REFUND'"
        ).fetchall():
            if r[0] and ":" in r[0]:
                busy.add(str(r[0]).strip().lower())
            if r[1]:
                try:
                    pm = json.loads(r[1])
                except ValueError:
                    pm = {}
                if isinstance(pm, dict):
                    lump = pm.get("lump")
                    if isinstance(lump, dict) and lump.get("outpoint"):
                        busy.add(str(lump["outpoint"]).strip().lower())
                    for arr_k in ("nah_inputs", "sats"):
                        for it in (pm.get(arr_k) or ()):
                            if isinstance(it, dict) and it.get("outpoint"):
                                busy.add(str(it["outpoint"]).strip().lower())

        if include_channel_boosts:
            for r in cur.execute(
                f"SELECT channel_id, closing_sat_outpoint, station_delayed_extra_sat_op, htlc_extra_sat_op "
                f"FROM channels WHERE status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL}"
            ).fetchall():
                for raw_col in (r[1], r[2], r[3]):
                    for s_tx, s_vo, _ in parse_packed_sat_ops(raw_col):
                        busy.add(f"{s_tx}:{s_vo}")
                for rev_r in cur.execute(
                    "SELECT extra_sat_outpoint FROM revocations WHERE channel_id = ? AND extra_sat_outpoint != ''",
                    (r[0],),
                ).fetchall():
                    for s_tx, s_vo, _ in parse_packed_sat_ops(rev_r[0]):
                        busy.add(f"{s_tx}:{s_vo}")
        return busy

    def query_unlocked_confirmed_sats_ro(self, cur, now_ts, exclude_nonterminal_channels=True):
        busy = self.collect_busy_vault_outpoints(cur, include_channel_boosts=bool(exclude_nonterminal_channels))
        rows = cur.execute(
            "SELECT * FROM sat_utxos s "
            "WHERE s.confirmed_l1 = 1 AND s.locked_until <= ? AND s.origin_id NOT LIKE 'reorg_%' "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = s.outpoint AND d.status = 'CONFIRMING_L1') "
            "ORDER BY s.sats_value ASC",
            (int(now_ts),),
        ).fetchall()
        return [dict(r) for r in rows if r["outpoint"] not in busy]

    @staticmethod
    def upsert_vault_nah_utxo_db(
        cur, txid, vout, nah_amount, sats_value,
        mempool_depth=0, trusted_internal=1, confirmed_l1=0,
        origin_id="", now_ts=0, skip_if_spent=False, reset_lock=False,
    ):
        amt = int(nah_amount)
        sats_i = int(sats_value)
        if amt <= 0 or sats_i < INTERNAL_CARRIER_SATS:
            return False
        tx_low = parse_strict_hex(txid, 32, "Vault coin transaction ID").hex()
        vo_i = parse_strict_int(vout, "Vault coin output number", 0, 65535)
        op = f"{tx_low}:{vo_i}"

        if skip_if_spent and cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ?", (op,)).fetchone():
            return False

        cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op,))
        conf_i = 1 if int(confirmed_l1) else 0
        depth_i = 0 if conf_i else max(0, int(mempool_depth))
        trust_i = 1 if (conf_i or int(trusted_internal)) else 0
        orig_s = "" if conf_i else str(origin_id or "")
        ts = int(now_ts)

        ex = cur.execute("SELECT locked_until, confirmed_l1 FROM vault_utxos WHERE outpoint = ?", (op,)).fetchone()
        if ex is None:
            cur.execute(
                "INSERT INTO vault_utxos (outpoint, txid, vout, nah_amount, sats_value, "
                "locked_until, mempool_depth, trusted_internal, confirmed_l1, origin_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
                (op, tx_low, vo_i, amt, sats_i, depth_i, trust_i, conf_i, orig_s, ts),
            )
        else:
            eff_conf = 1 if (conf_i or (int(ex["confirmed_l1"]) == 1 and depth_i < REORG_DEMOTED_MEMPOOL_DEPTH)) else 0
            eff_depth = 0 if eff_conf else depth_i
            eff_trust = 1 if eff_conf else trust_i
            eff_orig = "" if eff_conf else orig_s
            eff_lock = 0 if reset_lock else int(ex["locked_until"])
            cur.execute(
                "UPDATE vault_utxos SET nah_amount = ?, sats_value = ?, locked_until = ?, "
                "mempool_depth = ?, trusted_internal = ?, confirmed_l1 = ?, origin_id = ? "
                "WHERE outpoint = ?",
                (amt, sats_i, eff_lock, eff_depth, eff_trust, eff_conf, eff_orig, op),
            )
        return True

    @staticmethod
    def upsert_vault_sat_utxo_db(
        cur, txid, vout, sats_value, confirmed_l1=0, origin_id="",
        now_ts=0, skip_if_spent=False, reset_lock=False,
    ):
        sats_i = int(sats_value)
        if sats_i < INTERNAL_CARRIER_SATS:
            return False
        tx_low = parse_strict_hex(txid, 32, "Vault fee-coin transaction ID").hex()
        vo_i = parse_strict_int(vout, "Vault fee-coin output number", 0, 65535)
        op = f"{tx_low}:{vo_i}"

        if skip_if_spent and cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ?", (op,)).fetchone():
            return False
        if cur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ?", (op,)).fetchone():
            return False

        conf_i = 1 if int(confirmed_l1) else 0
        orig_s = "" if conf_i else str(origin_id or "")
        ts = int(now_ts)
        ex = cur.execute("SELECT locked_until, confirmed_l1 FROM sat_utxos WHERE outpoint = ?", (op,)).fetchone()
        if ex is None:
            cur.execute(
                "INSERT INTO sat_utxos (outpoint, txid, vout, sats_value, locked_until, confirmed_l1, origin_id, created_at) "
                "VALUES (?, ?, ?, ?, 0, ?, ?, ?)",
                (op, tx_low, vo_i, sats_i, conf_i, orig_s, ts),
            )
        else:
            is_demote = orig_s.startswith("reorg_")
            eff_conf = 0 if is_demote else (1 if (conf_i or int(ex["confirmed_l1"]) == 1) else 0)
            eff_orig = "" if eff_conf else orig_s
            eff_lock = 0 if reset_lock else int(ex["locked_until"])
            cur.execute(
                "UPDATE sat_utxos SET sats_value = ?, locked_until = ?, confirmed_l1 = ?, origin_id = ? WHERE outpoint = ?",
                (sats_i, eff_lock, eff_conf, eff_orig, op),
            )
        return True

    @staticmethod
    def unlock_vault_outpoints_db(cur, vault_ops=(), sat_ops=()):
        for vop in (vault_ops or ()):
            cur.execute("UPDATE vault_utxos SET locked_until = 0 WHERE outpoint = ?", (str(vop).strip().lower(),))
        for sop in (sat_ops or ()):
            cur.execute("UPDATE sat_utxos SET locked_until = 0 WHERE outpoint = ?", (str(sop).strip().lower(),))

    def spend_and_recycle_vault_coins_db(
        self, cur, txid, now_ts, vault_ops=(), sat_ops=(), user_ops=(),
        nah_changes=(), sat_recycle=None, next_depth=1,
        trusted_internal=0, confirmed_l1=0, origin_id="",
    ):
        """Atomically tombstones spent Vault/user inputs & registers carrier-accreting Vault change outputs."""
        ts = int(now_ts)
        tx_low = str(txid).strip().lower()
        for vop in (vault_ops or ()):
            op_l = str(vop).strip().lower()
            cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))
            cur.execute("DELETE FROM vault_utxos WHERE outpoint = ?", (op_l,))
        for sop in (sat_ops or ()):
            op_l = str(sop).strip().lower()
            cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))
            cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op_l,))
        for uop in (user_ops or ()):
            op_l = str(uop).strip().lower()
            cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))

        conf_i = 1 if int(confirmed_l1) else 0
        eff_depth = 0 if conf_i else max(1, int(next_depth))
        eff_orig = "" if conf_i else str(origin_id or "")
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

    @staticmethod
    def get_decayed_surge_bps(cur, now_ts):
        row = cur.execute(
            "SELECT sponsored_surge_bps, sponsored_surge_updated_at FROM station_metrics WHERE id = 1"
        ).fetchone()
        if row is None:
            return SURGE_BASE_BPS
        return decay_sponsored_surge_bps(row[0], row[1], now_ts)

    def ratchet_surge_bps_db(self, cur, now_ts):
        cur_bps = self.get_decayed_surge_bps(cur, now_ts)
        next_bps = ratchet_sponsored_surge_bps(cur_bps)
        cur.execute(
            "UPDATE station_metrics SET sponsored_surge_bps = ?, sponsored_surge_updated_at = ? WHERE id = 1",
            (next_bps, int(now_ts)),
        )
        return next_bps

    # === 2. USER COIN LOCKS, DESTINATION GUARDS & 2-OF-2 ACCOUNT USAGE ===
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
            if (
                cur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
                or cur.execute("SELECT 1 FROM sat_utxos WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
                or cur.execute(
                    "SELECT 1 FROM channels WHERE funding_txid = ? AND funding_vout = ? AND status != 'PRESIGNED' LIMIT 1",
                    (tx_low, vo_i),
                ).fetchone()
            ):
                raise ValueError(f"Transaction input {op} belongs to the Station Vault or account key")

    @staticmethod
    def is_user_outpoint_available_ro(cur, outpoint, now_ts, caller_addr="", exclude_cid=""):
        tx_low, vo_i = extract_utxo_txid_vout(outpoint)
        if not tx_low or vo_i < 0:
            return False
        op = f"{tx_low}:{vo_i}"
        ts = int(now_ts)
        excl = str(exclude_cid or "").strip()
        if (
            cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
            or cur.execute("SELECT 1 FROM blacklisted_outpoints WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
            or cur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
            or cur.execute("SELECT 1 FROM sat_utxos WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
            or cur.execute("SELECT 1 FROM l1_deposits WHERE outpoint = ? AND status != 'FAILED' LIMIT 1", (op,)).fetchone()
            or cur.execute(
                "SELECT 1 FROM channels WHERE funding_txid = ? AND funding_vout = ? "
                "AND channel_id != ? AND status NOT IN ('PRESIGNED', 'INVALID_FUNDING') LIMIT 1",
                (tx_low, vo_i, excl),
            ).fetchone()
            or cur.execute(
                "SELECT 1 FROM vault_txs WHERE tx_kind = 'REFUND' AND parent_outpoint = ? AND status != 'REVERTED' LIMIT 1",
                (op,),
            ).fetchone()
        ):
            return False

        lk = cur.execute("SELECT * FROM user_outpoint_locks WHERE outpoint = ?", (op,)).fetchone()
        if lk is not None and int(lk["locked_until"]) > ts:
            if excl and lk["channel_id"] == excl:
                return True
            if int(lk["verified_owner"]) == 1:
                return False
            if caller_addr and lk["user_address"] == caller_addr.strip().lower():
                return False
        return True

    def assert_user_outpoint_available(self, cur, outpoint, now_ts, caller_addr="", exclude_cid=""):
        tx_low, vo_i = extract_utxo_txid_vout(outpoint)
        if not tx_low or vo_i < 0:
            raise ValueError("Invalid wallet coin reference (expected transaction_id:output_number)")
        op = f"{tx_low}:{vo_i}"
        if cur.execute("SELECT 1 FROM blacklisted_outpoints WHERE outpoint = ? LIMIT 1", (op,)).fetchone():
            raise ValueError(f"Wallet coin {op} cannot be used because a prior account open or refund used it")
        if not self.is_user_outpoint_available_ro(cur, op, now_ts, caller_addr=caller_addr, exclude_cid=exclude_cid):
            raise ValueError(f"Wallet coin {op} is already in use or locked")

    @staticmethod
    def lock_channel_user_inputs_db(cur, cid, user_addr, outpoint_pairs, locked_until, verified_owner=0):
        clean_u = normalize_p2tr_address(user_addr, "Wallet address")
        exp = int(locked_until)
        ver_i = 1 if int(verified_owner) else 0
        for tx_raw, vo_raw in (outpoint_pairs or ()):
            op = f"{str(tx_raw).strip().lower()}:{int(vo_raw)}"
            if not ver_i:
                ex = cur.execute("SELECT verified_owner, locked_until FROM user_outpoint_locks WHERE outpoint = ?", (op,)).fetchone()
                if ex is not None and int(ex["verified_owner"]) == 1 and int(ex["locked_until"]) > 0:
                    continue
            cur.execute(
                "INSERT OR REPLACE INTO user_outpoint_locks "
                "(outpoint, user_address, channel_id, withdrawal_id, verified_owner, locked_until) "
                "VALUES (?, ?, ?, '', ?, ?)",
                (op, clean_u, str(cid), ver_i, exp),
            )

    def filter_available_user_utxos_ro(self, cur, utxo_list, now_ts, caller_addr=""):
        return [
            dict(u) for u in (utxo_list or ())
            if self.is_user_outpoint_available_ro(
                cur, u.get("outpoint", ""), now_ts, caller_addr=caller_addr
            )
        ]

    @staticmethod
    def address_channel_usage(
        cur, user_addr, now_ts=0, exclude_cid="", dual_lock_sec=DUAL_OPEN_LOCK_SECONDS
    ):
        clean = normalize_p2tr_address(user_addr, "Wallet address")
        ts = int(now_ts)
        row = cur.execute(
            f"SELECT COUNT(*), COALESCE(SUM(total_nah), 0) FROM channels "
            f"WHERE user_address = ? AND channel_id != ? "
            f"AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} "
            f"AND NOT (status = 'PRESIGNED' AND created_at < ?) "
            f"AND NOT (status = 'PRESIGNED_DUAL' AND created_at < ?)",
            (clean, str(exclude_cid or ""), ts - PRESIGNED_TTL_SECONDS, ts - int(dual_lock_sec)),
        ).fetchone()
        return int(row[0]), int(row[1])

    @staticmethod
    def inbound_reserved_nah(cur, channel_id):
        return int(cur.execute(
            "SELECT COALESCE(SUM(amount_nah), 0) FROM htlc_routes "
            "WHERE recipient_channel_id = ? AND route_status = 'UPSTREAM_LOCKED' AND preimage_hex = ''",
            (str(channel_id),),
        ).fetchone()[0])

    @staticmethod
    def has_active_downstream_channel_htlc_ro(cur, payment_hash_hex):
        ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
        return bool(
            cur.execute(
                f"SELECT 1 FROM channels WHERE htlc_hash_hex = ? "
                f"AND htlc_direction = 'STATION_TO_USER' AND htlc_amount_nah > 0 "
                f"AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} LIMIT 1",
                (ph,),
            ).fetchone()
        )

    # === 3. POCKET BALANCES, DYNAMIC FLOORS, BOUNDS & SIGNED RECEIPTS ===
    def effective_new_pocket_floor_nah(self, cur, cfg):
        cnt = self.nonzero_pockets_count(cur)
        max_p = int(getattr(cfg, "max_active_pockets", DEFAULT_MAX_ACTIVE_POCKETS)) if cfg is not None else DEFAULT_MAX_ACTIVE_POCKETS
        base_f = int(getattr(cfg, "min_pocket_balance_nah", DEFAULT_MIN_POCKET_BALANCE_NAH)) if cfg is not None else DEFAULT_MIN_POCKET_BALANCE_NAH
        max_n = int(getattr(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS)) if cfg is not None else DEFAULT_MAX_POCKET_NAHS
        return compute_dynamic_pocket_floor_nah(cnt, max_p, base_floor_nah=base_f, max_pocket_nahs=max_n)

    @staticmethod
    def pocket_total_held_nah(cur, addr, exclude_deposit_id=""):
        clean = normalize_p2tr_address(addr, "Wallet address")
        p_row = cur.execute("SELECT nah_balance FROM pockets WHERE address = ?", (clean,)).fetchone()
        p_bal = int(p_row[0]) if p_row is not None else 0
        out_esc = int(cur.execute(
            "SELECT COALESCE(SUM(amount_nah + fee_nah), 0) FROM htlc_routes "
            "WHERE sender_address = ? AND source_type = 'POCKET' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')",
            (clean,),
        ).fetchone()[0])
        in_htlc = int(cur.execute(
            "SELECT COALESCE(SUM(amount_nah), 0) FROM htlc_routes "
            "WHERE recipient_address = ? AND recipient_channel_id = '' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')",
            (clean,),
        ).fetchone()[0])
        pend_dep = int(cur.execute(
            "SELECT COALESCE(SUM(amount_nah), 0) FROM l1_deposits "
            "WHERE depositor_address = ? AND status = 'CONFIRMING_L1' AND deposit_id != ?",
            (clean, str(exclude_deposit_id or "")),
        ).fetchone()[0])
        return p_bal + out_esc + in_htlc + pend_dep

    def assert_recipient_pocket_can_receive_ro(self, cur, recip_addr, amount_nah, cfg):
        """Read-only check verifying recipient address, new-Pocket floor & total held Pocket cap."""
        clean_r = normalize_p2tr_address(recip_addr, "Recipient address")
        amt = parse_strict_int(amount_nah, "Payment amount", 1, MAX_CIRCULATING_NAHS)
        self.reject_vault_2of2_destination(cur, clean_r)
        rp = cur.execute("SELECT nah_balance FROM pockets WHERE address = ?", (clean_r,)).fetchone()
        r_cur = int(rp[0]) if rp is not None else 0
        self.enforce_pocket_balance_rules(cur, clean_r, r_cur, r_cur + amt, cfg)
        max_cap = (
            int(getattr(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS))
            if cfg is not None else DEFAULT_MAX_POCKET_NAHS
        )
        if self.pocket_total_held_nah(cur, clean_r) + amt > max_cap:
            raise ValueError(
                "Recipient Pocket limit reached — ask them to withdraw or open a 2-of-2 account"
            )
        return clean_r

    @staticmethod
    def ensure_pocket(cur, addr, now_ts, cfg=None):
        clean = normalize_p2tr_address(addr, "Wallet address")
        ppm = int(getattr(cfg, "send_fee_ppm", DEFAULT_SEND_FEE_PPM)) if cfg is not None else DEFAULT_SEND_FEE_PPM
        ex_s = int(getattr(cfg, "l1_exit_fee_sats", DEFAULT_L1_EXIT_FEE_SATS)) if cfg is not None else DEFAULT_L1_EXIT_FEE_SATS
        cur.execute(
            "INSERT OR IGNORE INTO pockets (address, nah_balance, locked_send_fee_ppm, "
            "locked_exit_fee_sats, grandfathered_nah, next_nonce, cooldown_until, "
            "withdraw_cooldown_until, updated_at) VALUES (?, 0, ?, ?, 0, 1, 0, 0, ?)",
            (clean, ppm, ex_s, int(now_ts)),
        )

    def enforce_pocket_balance_rules(self, cur, addr, old_bal, new_bal, cfg, allow_over_cap=False):
        """Enforces Pocket occupancy floors & off-chain caps without blocking debits or on-chain deposits."""
        clean = normalize_p2tr_address(addr, "Wallet address")
        ob, nb = int(old_bal), int(new_bal)
        if nb < 0:
            raise ValueError("Not enough nah in your Pocket to cover this transfer")
        if nb > MAX_CIRCULATING_NAHS:
            raise ValueError("Pocket balance cannot exceed total circulating nah supply")

        min_fl = int(getattr(cfg, "min_pocket_balance_nah", DEFAULT_MIN_POCKET_BALANCE_NAH)) if cfg is not None else DEFAULT_MIN_POCKET_BALANCE_NAH
        max_cap = int(getattr(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS)) if cfg is not None else DEFAULT_MAX_POCKET_NAHS
        if not allow_over_cap and nb > ob and nb > max_cap:
            raise ValueError(f"Pocket balance cannot exceed {max_cap:,} nah")

        if nb == 0:
            if ob > 0:
                min_in = int(cur.execute(
                    "SELECT COALESCE(MIN(amount_nah), 0) FROM htlc_routes "
                    "WHERE recipient_address = ? AND recipient_channel_id = '' "
                    "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')",
                    (clean,),
                ).fetchone()[0])
                if 0 < min_in < min_fl:
                    raise ValueError(
                        f"Remaining Pocket balance cannot drop to zero while a small incoming payment "
                        f"below required floor ({min_in:,} nah) is waiting to be claimed"
                    )
            return True

        if ob == 0:
            dyn_fl = self.effective_new_pocket_floor_nah(cur, cfg)
            if dyn_fl is None:
                raise ValueError("Station active Pocket slots are full — open a 2-of-2 account instead")
            req_fl = max(min_fl, int(dyn_fl))
            if nb < req_fl:
                raise ValueError(
                    f"Amount ({nb:,} nah) is below the minimum new-Pocket balance ({req_fl:,} nah)"
                )
            return True

        if nb < min_fl:
            raise ValueError(
                f"Remaining Pocket balance ({nb:,} nah) cannot be between 1 and {min_fl - 1:,} nah — "
                f"keep at least {min_fl:,} nah or send your full balance"
            )
        return True

    @staticmethod
    def assert_pocket_ready_for_spend(
        cur, addr, min_required_nah, now_ts, auth_nonce=None,
        check_withdraw_cooldown=False, check_inflight_withdrawal=True,
    ):
        clean = normalize_p2tr_address(addr, "Wallet address")
        ts = int(now_ts)
        p_row = cur.execute("SELECT * FROM pockets WHERE address = ?", (clean,)).fetchone()
        exp_nonce = int(p_row["next_nonce"]) if p_row is not None else 1
        if auth_nonce is not None and int(auth_nonce) != exp_nonce:
            raise ValueError(
                f"Another payment or withdrawal just updated your Pocket, so your wallet step number changed "
                f"(expected step #{exp_nonce}, got #{int(auth_nonce)}) — refresh your wallet and confirm again"
            )
        if p_row is None or int(p_row["nah_balance"]) < int(min_required_nah):
            raise ValueError("Not enough nah in your Pocket to cover this transfer")
        if int(p_row["cooldown_until"]) > ts:
            rem = int(p_row["cooldown_until"]) - ts
            raise ValueError(f"Account cooldown active ({rem}s remaining) — please wait a moment and try again")
        if check_withdraw_cooldown and int(p_row["withdraw_cooldown_until"]) > ts:
            rem = int(p_row["withdraw_cooldown_until"]) - ts
            raise ValueError(f"Account cooldown active ({rem}s remaining) — please wait a moment and try again")
        if check_inflight_withdrawal and cur.execute(
            "SELECT 1 FROM pending_withdrawals WHERE user_address = ? AND status IN ('PREPARED', 'BROADCASTING') LIMIT 1",
            (clean,),
        ).fetchone():
            raise ValueError("A Bitcoin withdrawal is already in progress for this Pocket — finish or cancel it first")
        return dict(p_row)

    def credit_pocket_balance_db(
        self, cur, addr, add_nah, cfg, now_ts, enforce_floor=False,
        allow_over_cap=False, restore_grandfathered=False,
        restored_gf_nah=None, restored_ppm=None, restored_exit_sats=None,
    ):
        clean = normalize_p2tr_address(addr, "Wallet address")
        add_i = parse_strict_int(add_nah, "Pocket credit amount", 1, MAX_CIRCULATING_NAHS)
        ts = int(now_ts)
        self.ensure_pocket(cur, clean, ts, cfg=cfg)
        p_row = cur.execute("SELECT * FROM pockets WHERE address = ?", (clean,)).fetchone()
        cur_bal = int(p_row["nah_balance"])
        new_bal = cur_bal + add_i
        if new_bal > MAX_CIRCULATING_NAHS:
            raise ValueError("Pocket balance cannot exceed total circulating nah supply")

        if enforce_floor:
            self.enforce_pocket_balance_rules(
                cur, clean, cur_bal, new_bal, cfg, allow_over_cap=allow_over_cap
            )
        elif not allow_over_cap:
            max_cap = int(getattr(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS)) if cfg is not None else DEFAULT_MAX_POCKET_NAHS
            if new_bal > max_cap:
                raise ValueError(f"Pocket balance cannot exceed {max_cap:,} nah")

        st_ppm = int(getattr(cfg, "send_fee_ppm", DEFAULT_SEND_FEE_PPM)) if cfg is not None else DEFAULT_SEND_FEE_PPM
        st_ex = int(getattr(cfg, "l1_exit_fee_sats", DEFAULT_L1_EXIT_FEE_SATS)) if cfg is not None else DEFAULT_L1_EXIT_FEE_SATS
        new_ppm, new_ex, new_gf = compute_pocket_grandfather_after_credit(
            cur_bal, p_row["locked_send_fee_ppm"], p_row["locked_exit_fee_sats"],
            p_row["grandfathered_nah"], add_i, st_ppm, st_ex,
            restore_grandfathered=bool(restore_grandfathered),
            restored_gf_nah=restored_gf_nah, restored_ppm=restored_ppm,
            restored_exit_sats=restored_exit_sats,
        )
        cur.execute(
            "UPDATE pockets SET nah_balance = ?, locked_send_fee_ppm = ?, "
            "locked_exit_fee_sats = ?, grandfathered_nah = ?, updated_at = ? WHERE address = ?",
            (new_bal, new_ppm, new_ex, new_gf, ts, clean),
        )
        return new_bal

    def debit_pocket_balance_db(self, cur, addr, debit_nah, cfg, now_ts, bump_nonce=False):
        clean = normalize_p2tr_address(addr, "Wallet address")
        deb_i = parse_strict_int(debit_nah, "Pocket debit amount", 1, MAX_CIRCULATING_NAHS)
        ts = int(now_ts)
        p_row = cur.execute("SELECT * FROM pockets WHERE address = ?", (clean,)).fetchone()
        if p_row is None or int(p_row["nah_balance"]) < deb_i:
            raise ValueError("Not enough nah in your Pocket to cover this transfer")

        cur_bal = int(p_row["nah_balance"])
        new_bal = cur_bal - deb_i
        self.enforce_pocket_balance_rules(cur, clean, cur_bal, new_bal, cfg, allow_over_cap=True)

        st_ppm = int(getattr(cfg, "send_fee_ppm", DEFAULT_SEND_FEE_PPM)) if cfg is not None else DEFAULT_SEND_FEE_PPM
        st_ex = int(getattr(cfg, "l1_exit_fee_sats", DEFAULT_L1_EXIT_FEE_SATS)) if cfg is not None else DEFAULT_L1_EXIT_FEE_SATS
        gf_used, gf_ppm, gf_ex = compute_pocket_escrow_slice(
            cur_bal, p_row["locked_send_fee_ppm"], p_row["locked_exit_fee_sats"],
            p_row["grandfathered_nah"], deb_i, st_ppm, st_ex,
        )
        new_ppm, new_ex, new_gf = compute_pocket_grandfather_after_debit(
            new_bal, p_row["locked_send_fee_ppm"], p_row["locked_exit_fee_sats"],
            p_row["grandfathered_nah"], deb_i, st_ppm, st_ex,
        )
        nonce_inc = 1 if bump_nonce else 0
        cur.execute(
            "UPDATE pockets SET nah_balance = ?, locked_send_fee_ppm = ?, locked_exit_fee_sats = ?, "
            "grandfathered_nah = ?, next_nonce = next_nonce + ?, updated_at = ? "
            "WHERE address = ? AND nah_balance = ?",
            (new_bal, new_ppm, new_ex, new_gf, nonce_inc, ts, clean, cur_bal),
        )
        if cur.rowcount != 1:
            raise ValueError("Another transfer updated your Pocket balance at the same time — refresh your wallet and try again")
        return gf_used, gf_ppm, gf_ex

    @staticmethod
    def read_pocket_sync_state(cur, addr):
        clean = normalize_p2tr_address(addr, "Wallet address")
        p = cur.execute("SELECT * FROM pockets WHERE address = ?", (clean,)).fetchone()
        if p is None:
            return {
                "pocket_nahs": 0,
                "next_auth_nonce": 1,
                "locked_send_fee_ppm": DEFAULT_SEND_FEE_PPM,
                "locked_exit_fee_sats": DEFAULT_L1_EXIT_FEE_SATS,
                "grandfathered_nah": 0,
            }
        return {
            "pocket_nahs": int(p["nah_balance"]),
            "next_auth_nonce": int(p["next_nonce"]),
            "locked_send_fee_ppm": int(p["locked_send_fee_ppm"]),
            "locked_exit_fee_sats": int(p["locked_exit_fee_sats"]),
            "grandfathered_nah": int(p["grandfathered_nah"]),
        }

    @staticmethod
    def compute_pocket_spendable_bounds(cur, addr, pocket_row_or_bal, current_fee_ppm, cfg, bridge_fee_ppm=0):
        cur_ppm = int(getattr(cfg, "send_fee_ppm", current_fee_ppm)) if cfg is not None else int(current_fee_ppm)
        cur_ex = int(getattr(cfg, "l1_exit_fee_sats", DEFAULT_L1_EXIT_FEE_SATS)) if cfg is not None else DEFAULT_L1_EXIT_FEE_SATS
        min_fl = int(getattr(cfg, "min_pocket_balance_nah", DEFAULT_MIN_POCKET_BALANCE_NAH)) if cfg is not None else DEFAULT_MIN_POCKET_BALANCE_NAH
        min_tr = int(getattr(cfg, "min_transfer_nah", DEFAULT_MIN_TRANSFER_NAH)) if cfg is not None else DEFAULT_MIN_TRANSFER_NAH
        max_pay = int(getattr(cfg, "max_payment_nahs", DEFAULT_MAX_PAYMENT_NAHS)) if cfg is not None else DEFAULT_MAX_PAYMENT_NAHS

        if pocket_row_or_bal is None or isinstance(pocket_row_or_bal, int):
            p_bal = max(0, int(pocket_row_or_bal or 0))
            lk_ppm, lk_ex, gf_nah = cur_ppm, cur_ex, 0
        else:
            p_bal = max(0, int(pocket_row_or_bal["nah_balance"]))
            gf_nah = min(p_bal, max(0, int(pocket_row_or_bal["grandfathered_nah"])))
            if gf_nah > 0:
                lk_ppm = min(cur_ppm, max(0, int(pocket_row_or_bal["locked_send_fee_ppm"])))
                lk_ex = min(cur_ex, max(0, int(pocket_row_or_bal["locked_exit_fee_sats"])))
            else:
                lk_ppm, lk_ex = cur_ppm, cur_ex

        clean = normalize_p2tr_address(addr, "Wallet address") if addr else ""
        min_in = int(cur.execute(
            "SELECT COALESCE(MIN(amount_nah), 0) FROM htlc_routes "
            "WHERE recipient_address = ? AND recipient_channel_id = '' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')",
            (clean,),
        ).fetchone()[0]) if clean else 0
        sub_hold = bool(0 < min_in < min_fl)

        if p_bal < min_tr:
            max_send, part_max, fs_send, fs_fee = 0, 0, 0, 0
        else:
            part_bgt = max(0, p_bal - min_fl)
            part_max = max_send_for_budget(
                part_bgt, cur_ppm, bridge_fee_ppm, min_tr, max_pay,
                locked_fee_ppm=lk_ppm, grandfathered_nah=gf_nah,
            )
            if sub_hold:
                fs_send, fs_fee = 0, 0
                max_send = part_max
            else:
                sw = compute_full_sweep_send_terms(
                    p_bal, cur_ppm, bridge_fee_ppm, min_tr, max_pay,
                    locked_fee_ppm=lk_ppm, grandfathered_nah=gf_nah,
                )
                fs_send = int(sw["full_sweep_send_nah"])
                fs_fee = int(sw["full_sweep_fee_nah"])
                max_send = max(part_max, fs_send)

        return {
            "pocket_nahs": p_bal,
            "locked_send_fee_ppm": lk_ppm,
            "locked_exit_fee_sats": lk_ex,
            "grandfathered_nah": gf_nah,
            "max_spendable_send_nah": max_send,
            "max_partial_send_nah": part_max,
            "full_sweep_send_nah": fs_send,
            "full_sweep_fee_nah": fs_fee,
            "sub_floor_inbound_htlc_hold": sub_hold,
        }

    @staticmethod
    def record_signed_transfer(
        cur, transfer_id, sender, recipient, amount_nah, operator_fee_nah,
        rail, station_priv32, now_ts, station_fee_sats=0,
    ):
        tid = parse_strict_hex(transfer_id, 16, "Transfer receipt ID").hex()
        s_clean = normalize_p2tr_address(sender, "Sender address")
        r_clean = normalize_p2tr_address(recipient, "Recipient address")
        amt = int(amount_nah)
        op_f = int(operator_fee_nah)
        st_sats = max(0, int(station_fee_sats))
        rail_u = str(rail).strip().upper()
        ts = int(now_ts)

        ex = cur.execute("SELECT * FROM transfers WHERE transfer_id = ? LIMIT 1", (tid,)).fetchone()
        if ex is not None:
            return _format_transfer_record(ex)

        sig_hex = sign_payment_receipt(tid, s_clean, r_clean, amt, op_f, rail_u, ts, station_priv32)
        cur.execute(
            "INSERT INTO transfers (transfer_id, sender, recipient, amount_nah, "
            "operator_fee_nah, station_fee_sats, rail, receipt_sig_hex, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (tid, s_clean, r_clean, amt, op_f, st_sats, rail_u, sig_hex, ts),
        )
        cur.execute(
            "UPDATE station_metrics SET "
            "lifetime_transfers_count = lifetime_transfers_count + 1, "
            "lifetime_volume_nah = lifetime_volume_nah + ?, "
            "lifetime_earned_fee_nah = lifetime_earned_fee_nah + ?, "
            "lifetime_earned_fee_sats = lifetime_earned_fee_sats + ? "
            "WHERE id = 1",
            (amt, op_f, st_sats),
        )
        return _format_transfer_record({
            "transfer_id": tid,
            "sender": s_clean,
            "recipient": r_clean,
            "amount_nah": amt,
            "operator_fee_nah": op_f,
            "station_fee_sats": st_sats,
            "rail": rail_u,
            "receipt_sig_hex": sig_hex,
            "created_at": ts,
        })

    @staticmethod
    def resolve_or_sign_transfer_receipt_ro(cur, raw_transfer_id, station_pubkey32, station_priv32=None):
        tid = parse_strict_hex(raw_transfer_id, 16, "Transfer receipt ID").hex()
        st_pk_hex = bytes(station_pubkey32).hex()
        row = cur.execute(
            "SELECT transfer_id, sender, recipient, amount_nah, operator_fee_nah, "
            "station_fee_sats, rail, receipt_sig_hex, created_at "
            "FROM transfers WHERE transfer_id = ? ORDER BY seq DESC LIMIT 1",
            (tid,),
        ).fetchone()
        if row is not None:
            return _format_transfer_record(row, station_pubkey_hex=st_pk_hex)

        dep = cur.execute(
            "SELECT * FROM l1_deposits WHERE deposit_id = ? AND status = 'CREDITED' LIMIT 1",
            (tid,),
        ).fetchone()
        if dep is not None and station_priv32 is not None:
            ts = int(dep["updated_at"] or dep["created_at"])
            addr = dep["depositor_address"]
            amt = int(dep["amount_nah"])
            sig_hex = sign_payment_receipt(tid, addr, addr, amt, 0, "POCKET_DEPOSIT", ts, station_priv32)
            return _format_transfer_record({
                "transfer_id": tid,
                "sender": addr,
                "recipient": addr,
                "amount_nah": amt,
                "operator_fee_nah": 0,
                "station_fee_sats": 0,
                "rail": "POCKET_DEPOSIT",
                "receipt_sig_hex": sig_hex,
                "created_at": ts,
            }, station_pubkey_hex=st_pk_hex)

        wd = cur.execute(
            "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ? "
            "AND status IN ('COMPLETED', 'CONFIRMED_L1') LIMIT 1",
            (tid,),
        ).fetchone()
        if wd is not None and station_priv32 is not None:
            ts = int(wd["created_at"])
            addr = wd["user_address"]
            amt = int(wd["amount_nah"])
            op_f = int(wd["operator_fee_nah"])
            st_sats = 0 if int(wd["is_sponsored"]) else int(wd["station_fee_sats"])
            rail_u = "SPONSORED_WITHDRAW" if int(wd["is_sponsored"]) else "POCKET_WITHDRAW"
            sig_hex = sign_payment_receipt(tid, addr, addr, amt, op_f, rail_u, ts, station_priv32)
            return _format_transfer_record({
                "transfer_id": tid,
                "sender": addr,
                "recipient": addr,
                "amount_nah": amt,
                "operator_fee_nah": op_f,
                "station_fee_sats": st_sats,
                "rail": rail_u,
                "receipt_sig_hex": sig_hex,
                "created_at": ts,
            }, station_pubkey_hex=st_pk_hex)
        return None

    # === 4. POCKET DEPOSITS, UNCLAIMED INFLOWS, ROUTE SETTLEMENT & STEPS ===
    @staticmethod
    def collect_known_station_txids_ro(cur):
        """Collects all known internal Station txids (including commitment, RBF sweep & refund histories)."""
        known = set()
        for q in (
            "SELECT txid FROM pending_withdrawals WHERE status != 'CANCELLED'",
            "SELECT txid FROM vault_txs WHERE status != 'REVERTED'",
            "SELECT swept_penalty_txid FROM revocations WHERE swept_penalty_txid != ''",
        ):
            for r in cur.execute(q).fetchall():
                tl = str(r[0] or "").strip().lower()
                if is_hex64(tl):
                    known.add(tl)

        for r in cur.execute(
            "SELECT funding_txid, closing_txid, latest_user_txid, latest_station_txid, "
            "station_delayed_swept_txid, htlc_swept_txid, "
            "closing_sat_change_json, station_delayed_changes_json, htlc_changes_json "
            "FROM channels WHERE status != 'INVALID_FUNDING'"
        ).fetchall():
            for col_i in range(6):
                tl = str(r[col_i] or "").strip().lower()
                if is_hex64(tl):
                    known.add(tl)
            for j_i in range(6, 9):
                if r[j_i]:
                    for c in parse_change_candidates_json(r[j_i]):
                        known.add(c["txid"])

        for r in cur.execute(
            "SELECT penalty_changes_json FROM revocations WHERE penalty_changes_json != ''"
        ).fetchall():
            for c in parse_change_candidates_json(r[0]):
                known.add(c["txid"])

        for r in cur.execute(
            "SELECT parent_meta_json FROM vault_txs WHERE tx_kind = 'REFUND' AND parent_meta_json != ''"
        ).fetchall():
            for c in parse_refund_candidates_json(r[0]):
                known.add(c["txid"])
        return known

    @staticmethod
    def is_known_station_tx_ro(cur, tx_low):
        """Checks active columns plus RBF close, breach, CSV, HTLC & refund candidate JSON histories."""
        clean_tx = str(tx_low or "").strip().lower()
        if not is_hex64(clean_tx):
            return False
        if (
            cur.execute("SELECT 1 FROM vault_txs WHERE txid = ? LIMIT 1", (clean_tx,)).fetchone()
            or cur.execute("SELECT 1 FROM pending_withdrawals WHERE txid = ? LIMIT 1", (clean_tx,)).fetchone()
            or cur.execute(
                "SELECT 1 FROM channels WHERE funding_txid = ? OR closing_txid = ? "
                "OR latest_user_txid = ? OR latest_station_txid = ? "
                "OR station_delayed_swept_txid = ? OR htlc_swept_txid = ? LIMIT 1",
                (clean_tx, clean_tx, clean_tx, clean_tx, clean_tx, clean_tx),
            ).fetchone()
            or cur.execute("SELECT 1 FROM revocations WHERE swept_penalty_txid = ? LIMIT 1", (clean_tx,)).fetchone()
        ):
            return True

        like_pat = f'%"{clean_tx}"%'
        for r in cur.execute(
            "SELECT closing_sat_change_json, station_delayed_changes_json, htlc_changes_json "
            "FROM channels WHERE closing_sat_change_json LIKE ? "
            "OR station_delayed_changes_json LIKE ? OR htlc_changes_json LIKE ?",
            (like_pat, like_pat, like_pat),
        ).fetchall():
            for jcol in (r[0], r[1], r[2]):
                if any(c["txid"] == clean_tx for c in parse_change_candidates_json(jcol)):
                    return True
        for r in cur.execute(
            "SELECT penalty_changes_json FROM revocations WHERE penalty_changes_json LIKE ?",
            (like_pat,),
        ).fetchall():
            if any(c["txid"] == clean_tx for c in parse_change_candidates_json(r[0])):
                return True
        for r in cur.execute(
            "SELECT parent_meta_json FROM vault_txs WHERE tx_kind = 'REFUND' AND parent_meta_json LIKE ?",
            (like_pat,),
        ).fetchall():
            if any(c["txid"] == clean_tx for c in parse_refund_candidates_json(r[0])):
                return True
        return False

    @staticmethod
    def record_external_vault_inflow_if_unattributed_db(
        cur, tx_low, vo_i, nah_amount, sats_value, now_ts,
        is_operator_funding=False, hold_exempt=False, cfg=None,
    ):
        clean_tx = str(tx_low).strip().lower()
        vo = int(vo_i)
        op = f"{clean_tx}:{vo}"
        if (
            cur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
            or cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
            or cur.execute("SELECT 1 FROM external_vault_inflows WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
            or StationPocketsMixin.is_known_station_tx_ro(cur, clean_tx)
        ):
            return False

        max_cap = int(getattr(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS)) if cfg is not None else DEFAULT_MAX_POCKET_NAHS
        dep = cur.execute("SELECT deposit_id, status FROM l1_deposits WHERE outpoint = ?", (op,)).fetchone()
        if dep is not None and dep["status"] == "CREDITED":
            claimed_id = dep["deposit_id"]
            exempt_i = 1
        elif is_operator_funding:
            claimed_id = "OPERATOR_FUNDING"
            exempt_i = 1
        else:
            claimed_id = ""
            exempt_i = 1 if (bool(hold_exempt) or int(nah_amount) > max_cap) else 0

        cur.execute(
            "INSERT OR IGNORE INTO external_vault_inflows "
            "(outpoint, txid, vout, nah_amount, sats_value, claimed_deposit_id, hold_exempt, discovered_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (op, clean_tx, vo, int(nah_amount), int(sats_value), claimed_id, exempt_i, int(now_ts)),
        )
        return True

    @staticmethod
    def is_verified_unclaimed_vault_inflow_ro(cur, outpoint, amount_nah, sats_value):
        row = cur.execute(
            "SELECT nah_amount, sats_value, claimed_deposit_id "
            "FROM external_vault_inflows WHERE outpoint = ?",
            (str(outpoint).strip().lower(),),
        ).fetchone()
        return bool(
            row is not None
            and row["claimed_deposit_id"] == ""
            and int(row["nah_amount"]) == int(amount_nah)
            and int(row["sats_value"]) == int(sats_value)
        )

    @staticmethod
    def _release_deposit_input_locks_db(cur, depositor_addr, raw_tx_hex, exclude_deposit_id=""):
        """Releases deposit-only user_outpoint_locks once a 0-conf deposit fails or finishes crediting."""
        raw_h = str(raw_tx_hex or "").strip()
        clean_dep = str(depositor_addr or "").strip().lower()
        if not raw_h or not clean_dep:
            return
        try:
            parsed = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
        except ValueError:
            return
        cand_ops = {
            f"{str(it).lower()}:{int(iv)}"
            for it, iv, _ in (parsed.get("inputs") or ())
        }
        if not cand_ops:
            return

        still_used = set()
        for r in cur.execute(
            "SELECT raw_tx_hex FROM l1_deposits "
            "WHERE depositor_address = ? AND status = 'CONFIRMING_L1' "
            "AND deposit_id != ? AND raw_tx_hex != ''",
            (clean_dep, str(exclude_deposit_id or "")),
        ).fetchall():
            try:
                p_other = parse_raw_segwit_tx(r[0], consensus_permissive=True)
                for it, iv, _ in (p_other.get("inputs") or ()):
                    still_used.add(f"{str(it).lower()}:{int(iv)}")
            except ValueError:
                continue

        for op in (cand_ops - still_used):
            cur.execute(
                "DELETE FROM user_outpoint_locks WHERE outpoint = ? AND user_address = ? "
                "AND channel_id = '' AND withdrawal_id = ''",
                (op, clean_dep),
            )

    def credit_confirmed_l1_deposit_db(
        self, cur, dep_row, station_priv32, now_ts,
        dual_lock_sec=DUAL_OPEN_LOCK_SECONDS, cfg=None, coin_unspent_on_l1=True,
    ):
        """Credits a 3-conf deposit without stranding on-chain funds on soft cap or post-registration floor rises."""
        dep_id = dep_row["deposit_id"]
        live = cur.execute("SELECT * FROM l1_deposits WHERE deposit_id = ?", (dep_id,)).fetchone()
        if live is None:
            raise ValueError("Deposit record not found")
        if live["status"] == "CREDITED":
            return False
        if live["status"] != "CONFIRMING_L1":
            raise ValueError("Deposit is no longer eligible for crediting")

        ts = int(now_ts)
        dep_op = live["outpoint"]
        dep_addr = live["depositor_address"]
        prev_raw_hex = live["raw_tx_hex"]
        amt = int(live["amount_nah"])
        sats_v = int(live["sats_value"])
        self.reject_vault_2of2_destination(cur, dep_addr)

        inflow = cur.execute(
            "SELECT claimed_deposit_id FROM external_vault_inflows WHERE outpoint = ?",
            (dep_op,),
        ).fetchone()
        if inflow is not None:
            if inflow["claimed_deposit_id"] not in ("", dep_id):
                raise ValueError("Deposit coin was already credited")
            cur.execute(
                "UPDATE external_vault_inflows SET claimed_deposit_id = ?, hold_exempt = 1 WHERE outpoint = ?",
                (dep_id, dep_op),
            )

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
            self._release_deposit_input_locks_db(
                cur, dep_addr, prev_raw_hex, exclude_deposit_id=dep_id
            )

        self.credit_pocket_balance_db(
            cur, dep_addr, amt, cfg, ts, enforce_floor=False, allow_over_cap=True
        )
        if self.total_pocket_liabilities(cur) > self.effective_vault_nah(cur, ts, dual_lock_sec):
            raise ValueError("Station Vault does not have enough free nah right now")

        self.record_signed_transfer(
            cur, dep_id, dep_addr, dep_addr, amt, 0, "POCKET_DEPOSIT", station_priv32, ts
        )
        return True

    def register_l1_deposit_db(
        self, cur, dep_id, dep_info, depositor_addr, raw_hex, cfg, now_ts,
        station_priv32=None, coin_unspent_on_l1=True, confirmed_active=False,
        dual_lock_sec=DUAL_OPEN_LOCK_SECONDS,
    ):
        """Registers a Pocket deposit (exempt from soft off-chain MAX_POCKET_NAHS & unverified squatter locks) & credits 3-conf coins in 0s."""
        ts = int(now_ts)
        clean_dep = normalize_p2tr_address(depositor_addr, "Depositor address")
        self.reject_vault_2of2_destination(cur, clean_dep)
        self.assert_external_inputs_not_station_owned(cur, dep_info["inputs"])

        dep_tx = str(dep_info["txid"]).lower()
        dep_vo = int(dep_info["vout"])
        dep_op = f"{dep_tx}:{dep_vo}"
        amt = int(dep_info["amount_nah"])
        sats_v = int(dep_info["sats_value"])

        if self.is_known_station_tx_ro(cur, dep_tx):
            raise ValueError("Deposit transaction belongs to an internal Station transaction")

        inflow = cur.execute(
            "SELECT claimed_deposit_id FROM external_vault_inflows WHERE outpoint = ?", (dep_op,)
        ).fetchone()
        if inflow is not None and inflow["claimed_deposit_id"] != "":
            if inflow["claimed_deposit_id"] == "OPERATOR_FUNDING":
                raise ValueError("Deposit coin belongs to Station operator Vault funding")
            ex_cr = cur.execute("SELECT * FROM l1_deposits WHERE deposit_id = ?", (inflow["claimed_deposit_id"],)).fetchone()
            if ex_cr is not None and ex_cr["depositor_address"] == clean_dep and int(ex_cr["amount_nah"]) == amt:
                return dict(ex_cr), True
            raise ValueError("Deposit coin was already credited")

        ex = cur.execute("SELECT * FROM l1_deposits WHERE outpoint = ?", (dep_op,)).fetchone()
        if ex is not None and ex["status"] in ("CREDITED", "CONFIRMING_L1"):
            if ex["depositor_address"] != clean_dep or int(ex["amount_nah"]) != amt:
                raise ValueError("Deposit coin is already registered with different details")
            if ex["status"] == "CONFIRMING_L1" and confirmed_active and station_priv32 is not None:
                self.credit_confirmed_l1_deposit_db(
                    cur, ex, station_priv32, ts,
                    dual_lock_sec=dual_lock_sec, cfg=cfg, coin_unspent_on_l1=coin_unspent_on_l1,
                )
                ex = cur.execute("SELECT * FROM l1_deposits WHERE deposit_id = ?", (ex["deposit_id"],)).fetchone()
            return dict(ex), True

        for in_tx, in_vo, _ in (dep_info.get("inputs") or ()):
            in_op = f"{str(in_tx).lower()}:{int(in_vo)}"
            lk = cur.execute("SELECT * FROM user_outpoint_locks WHERE outpoint = ?", (in_op,)).fetchone()
            if lk is not None and int(lk["locked_until"]) > ts:
                if lk["user_address"] == clean_dep:
                    if lk["channel_id"] != "" or lk["withdrawal_id"] != "":
                        raise ValueError(
                            f"Deposit input coin {in_op} is already locked by an active account open or withdrawal"
                        )
                elif int(lk["verified_owner"]) == 1:
                    raise ValueError(
                        f"Deposit input coin {in_op} is already locked by an active account open or withdrawal"
                    )

        eff_dep_id = ex["deposit_id"] if ex is not None else parse_strict_hex(dep_id, 16, "Deposit ID").hex()
        p_row = cur.execute("SELECT nah_balance FROM pockets WHERE address = ?", (clean_dep,)).fetchone()
        cur_bal = int(p_row[0]) if p_row is not None else 0
        self.enforce_pocket_balance_rules(
            cur, clean_dep, cur_bal, cur_bal + amt, cfg, allow_over_cap=True
        )

        if dep_info.get("owner_input_txid"):
            owner_tx = str(dep_info["owner_input_txid"]).lower()
            owner_vo = int(dep_info["owner_input_vout"])
        else:
            owner_tx = str(dep_info["input0_txid"]).lower()
            owner_vo = int(dep_info["input0_vout"])
        owner_op = f"{owner_tx}:{owner_vo}"

        if not confirmed_active:
            lock_exp = ts + PRESIGNED_TTL_SECONDS
            cur.execute(
                "INSERT OR REPLACE INTO user_outpoint_locks "
                "(outpoint, user_address, channel_id, withdrawal_id, verified_owner, locked_until) "
                "VALUES (?, ?, '', '', 1, ?)",
                (owner_op, clean_dep, lock_exp),
            )
            for in_tx, in_vo, _ in (dep_info.get("inputs") or ()):
                in_op = f"{str(in_tx).lower()}:{int(in_vo)}"
                if in_op == owner_op:
                    continue
                ex_lk = cur.execute(
                    "SELECT verified_owner, locked_until FROM user_outpoint_locks WHERE outpoint = ?",
                    (in_op,),
                ).fetchone()
                if ex_lk is not None and int(ex_lk["verified_owner"]) == 1 and int(ex_lk["locked_until"]) > ts:
                    continue
                cur.execute(
                    "INSERT OR REPLACE INTO user_outpoint_locks "
                    "(outpoint, user_address, channel_id, withdrawal_id, verified_owner, locked_until) "
                    "VALUES (?, ?, '', '', 0, ?)",
                    (in_op, clean_dep, lock_exp),
                )
        else:
            cur.execute(
                "DELETE FROM user_outpoint_locks WHERE outpoint = ? AND verified_owner = 0 AND user_address != ?",
                (owner_op, clean_dep),
            )

        store_hex = "" if confirmed_active else str(raw_hex or "")
        if ex is None:
            cur.execute(
                "INSERT INTO l1_deposits (deposit_id, outpoint, txid, vout, depositor_address, "
                "amount_nah, sats_value, raw_tx_hex, status, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'CONFIRMING_L1', ?, ?)",
                (eff_dep_id, dep_op, dep_tx, dep_vo, clean_dep, amt, sats_v, store_hex, ts, ts),
            )
        else:
            cur.execute(
                "UPDATE l1_deposits SET depositor_address = ?, amount_nah = ?, sats_value = ?, "
                "raw_tx_hex = ?, status = 'CONFIRMING_L1', updated_at = ? "
                "WHERE deposit_id = ? AND status = 'FAILED'",
                (clean_dep, amt, sats_v, store_hex, ts, eff_dep_id),
            )

        dep_row = dict(cur.execute("SELECT * FROM l1_deposits WHERE deposit_id = ?", (eff_dep_id,)).fetchone())
        if confirmed_active and station_priv32 is not None:
            self.credit_confirmed_l1_deposit_db(
                cur, dep_row, station_priv32, ts,
                dual_lock_sec=dual_lock_sec, cfg=cfg, coin_unspent_on_l1=coin_unspent_on_l1,
            )
            dep_row = dict(cur.execute("SELECT * FROM l1_deposits WHERE deposit_id = ?", (eff_dep_id,)).fetchone())
        return dep_row, False

    @staticmethod
    def fail_l1_deposit_db(cur, deposit_id, now_ts, delete_row=False):
        prev = cur.execute(
            "SELECT depositor_address, raw_tx_hex FROM l1_deposits "
            "WHERE deposit_id = ? AND status = 'CONFIRMING_L1'",
            (deposit_id,),
        ).fetchone()
        if delete_row:
            cur.execute("DELETE FROM l1_deposits WHERE deposit_id = ? AND status = 'CONFIRMING_L1'", (deposit_id,))
        else:
            cur.execute(
                "UPDATE l1_deposits SET status = 'FAILED', raw_tx_hex = '', updated_at = ? "
                "WHERE deposit_id = ? AND status = 'CONFIRMING_L1'",
                (int(now_ts), deposit_id),
            )
        if prev is not None and prev["raw_tx_hex"]:
            StationPocketsMixin._release_deposit_input_locks_db(
                cur, prev["depositor_address"], prev["raw_tx_hex"],
                exclude_deposit_id=deposit_id,
            )

    @staticmethod
    def assert_hash_available_ro(cur, payment_hash_hex):
        ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
        if (
            cur.execute("SELECT 1 FROM htlc_routes WHERE payment_hash_hex = ? LIMIT 1", (ph,)).fetchone()
            or cur.execute("SELECT 1 FROM channels WHERE htlc_hash_hex = ? AND htlc_amount_nah > 0 LIMIT 1", (ph,)).fetchone()
        ):
            raise ValueError("Payment lock ID was already used — ask the recipient for a fresh payment request")

    def claim_hash_slot_rw(self, cur, payment_hash_hex):
        self.assert_hash_available_ro(cur, payment_hash_hex)

    def insert_outbound_htlc_route_db(
        self, cur, route_id, source_type, sender_addr, upstream_cid,
        pay_hash_hex, target_ch_id, target_addr, final_recip_addr,
        dest_url, deliver_amount_nah, route_amt, loc_fee, br_fee,
        gf_used, gf_ppm, gf_ex, cltv_expiry, down_cltv, fwd_env_json,
        emit_ack, station_priv32, cfg, now_ts,
    ):
        """Validates target Pocket/2-of-2 room, signs recipient-deadline-accurate lock receipt & inserts htlc_routes."""
        ts = int(now_ts)
        self.claim_hash_slot_rw(cur, pay_hash_hex)
        if target_ch_id:
            rch_live = cur.execute(
                "SELECT status, station_nah FROM channels WHERE channel_id = ?", (target_ch_id,)
            ).fetchone()
            if (
                rch_live is None
                or rch_live["status"] != "ACTIVE"
                or (int(rch_live["station_nah"]) - self.inbound_reserved_nah(cur, target_ch_id)) < int(route_amt)
            ):
                raise ValueError("Target account receiving room changed at the same time — try again")
        else:
            self.assert_recipient_pocket_can_receive_ro(cur, target_addr, route_amt, cfg)
            self.ensure_pocket(cur, target_addr, ts, cfg=cfg)

        signed_local_ack = None
        pub_url = str(getattr(cfg, "public_url", "") or "") if cfg is not None else ""
        if (not dest_url) and bool(pub_url) and ((not target_ch_id) or bool(emit_ack)):
            # Sign recipient down_cltv so destination lock receipts attest to the true recipient claim deadline
            ack_cltv = int(down_cltv) if int(down_cltv) > 0 else int(cltv_expiry)
            signed_local_ack = sign_htlc_lock_ack(
                pub_url, pay_hash_hex, sender_addr, final_recip_addr,
                deliver_amount_nah, ack_cltv, station_priv32, timestamp=ts,
                allow_loopback_http=bool(getattr(cfg, "allow_loopback_peers", False)),
            )
        ack_issued = 1 if signed_local_ack is not None else 0
        init_ack_json = json.dumps(signed_local_ack, separators=(",", ":")) if signed_local_ack is not None else ""
        init_st = "UPSTREAM_LOCKED" if (dest_url or target_ch_id) else "DOWNSTREAM_LOCKED"

        cur.execute(
            "INSERT INTO htlc_routes (payment_hash_hex, route_id, source_type, sender_address, "
            "upstream_channel_id, recipient_channel_id, recipient_address, dest_station_url, "
            "amount_nah, fee_nah, bridge_fee_nah, gf_nah_locked, gf_send_ppm, gf_exit_sats, "
            "upstream_cltv, downstream_cltv, forward_envelope_json, lock_ack_json, "
            "lock_ack_issued, preimage_hex, settled_transfer_id, route_status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, ?, ?)",
            (
                pay_hash_hex, str(route_id), str(source_type).upper(), sender_addr,
                str(upstream_cid or ""), target_ch_id, target_addr, dest_url,
                int(route_amt), int(loc_fee), int(br_fee),
                int(gf_used), int(gf_ppm), int(gf_ex),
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
        clean = normalize_p2tr_address(bridge_addr, "Connector address")
        if cur.execute("SELECT 1 FROM channels WHERE funding_address = ? LIMIT 1", (clean,)).fetchone():
            return False
        p_row = cur.execute("SELECT nah_balance FROM pockets WHERE address = ?", (clean,)).fetchone()
        cur_bal = int(p_row[0]) if p_row is not None else 0
        try:
            self.enforce_pocket_balance_rules(cur, clean, cur_bal, cur_bal + jam, cfg, allow_over_cap=True)
        except ValueError:
            return False
        if require_free_vault:
            lock_sec = int(getattr(cfg, "prep_lock_seconds", DUAL_OPEN_LOCK_SECONDS)) if cfg is not None else DUAL_OPEN_LOCK_SECONDS
            free_v = self.effective_vault_nah(cur, now_ts, lock_sec) - self.total_pocket_liabilities(cur)
            if free_v < jam:
                return False
        return True

    def resolve_route_jam_credit_eligibility_ro(self, cur, rt_row, locked_nah, cfg, now_ts):
        """Computes (raw_jam_nah, can_credit_jam_bool) requiring free Vault nah only when adding net new Pocket liability."""
        if rt_row is None or not (rt_row["dest_station_url"] and rt_row["lock_ack_json"]):
            return 0, False
        hold_f = (
            int(getattr(cfg, "htlc_hold_fee_nah", DEFAULT_HTLC_HOLD_FEE_NAH))
            if cfg is not None else DEFAULT_HTLC_HOLD_FEE_NAH
        )
        max_jam = (
            int(getattr(cfg, "max_bridge_jam_fee_nah", DEFAULT_MAX_BRIDGE_JAM_JAM_NAH))
            if (cfg is not None and hasattr(cfg, "max_bridge_jam_fee_nah")) else DEFAULT_MAX_BRIDGE_JAM_FEE_NAH
        )
        tot = max(0, int(locked_nah))
        st_hold = min(tot, max(0, hold_f))
        raw_jam = min(
            max(0, tot - st_hold),
            max(0, int(rt_row["bridge_fee_nah"])),
            max(0, max_jam),
        )
        if raw_jam <= 0:
            return 0, False
        src_u = str(rt_row["source_type"] or "").strip().upper()
        st_u = str(rt_row["route_status"] or "").strip().upper()
        rcid = str(rt_row["recipient_channel_id"] or "").strip()
        already_backed_in_liab = bool(
            (src_u == "POCKET" and st_u in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED", "DOWNSTREAM_TIMED_OUT"))
            or (src_u == "CHANNEL" and rcid == "" and st_u in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED"))
        )
        can_jam = self.can_credit_bridge_jam_pocket_ro(
            cur, rt_row["recipient_address"], raw_jam, cfg,
            now_ts, require_free_vault=(not already_backed_in_liab),
        )
        return raw_jam, bool(can_jam)

    @staticmethod
    def _route_settlement_rail(rt_row, from_onchain=False):
        if rt_row["dest_station_url"]:
            return "BRIDGE_HTLC_CLAIM"
        has_ch_recip = bool(rt_row["recipient_channel_id"] or from_onchain)
        if rt_row["source_type"] == "POCKET":
            return "POCKET_TO_HTLC_CHANNEL" if has_ch_recip else "POCKET_TO_HTLC_POCKET"
        return "HTLC_CHANNEL_TO_CHANNEL" if has_ch_recip else "HTLC_CHANNEL_TO_POCKET"

    def mark_route_settled_db(
        self, cur, payment_hash_hex, preimage_hex, now_ts, station_priv32,
        cfg=None, btc_tip=0, from_onchain=False, settling_channel_id="",
    ):
        """Settles an HTLC route with live block-height, on-chain double-pay & downstream-delivery guards."""
        ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
        pre_b = parse_strict_hex(preimage_hex, 32, "Payment unlock code")
        if sha256(pre_b).hex() != ph:
            raise ValueError("Payment unlock code does not match this locked payment")

        rt = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph,)).fetchone()
        if rt is None:
            return ""
        if rt["preimage_hex"] != "":
            return rt["settled_transfer_id"]

        ts = int(now_ts)
        if rt["route_status"] == "CANCELLED":
            if from_onchain:
                # Record extracted L1 preimage without crashing Guard or double-paying an already-refunded route
                cur.execute(
                    "UPDATE htlc_routes SET preimage_hex = ?, updated_at = ? "
                    "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                    (pre_b.hex(), ts, ph),
                )
                return ""
            raise ValueError("Locked payment already expired and was refunded to the sender")

        if not from_onchain:
            if rt["recipient_channel_id"] != "" and str(settling_channel_id or "") != rt["recipient_channel_id"]:
                raise ValueError("Recipient 2-of-2 account must claim this locked payment with the unlock code first")
            if (
                rt["source_type"] == "CHANNEL"
                and rt["recipient_channel_id"] == ""
                and rt["route_status"] == "DOWNSTREAM_TIMED_OUT"
            ):
                raise ValueError("Locked payment claim window has expired")
            if rt["recipient_channel_id"] == "":
                tip = int(btc_tip or 0)
                eff_down = int(rt["downstream_cltv"]) if int(rt["downstream_cltv"]) > 0 else int(rt["upstream_cltv"])
                if tip >= RUNE_BLOCK and eff_down > 0:
                    if rt["source_type"] == "CHANNEL" or bool(rt["dest_station_url"]):
                        if (tip + OFFCHAIN_SETTLE_CLTV_BUFFER) > eff_down:
                            raise ValueError("Locked payment claim window has expired")
                    elif tip >= eff_down:
                        raise ValueError("Locked payment claim window has expired")

        amt = int(rt["amount_nah"])
        loc_fee = int(rt["fee_nah"])
        # Never credit a Pocket when from_onchain=True (recipient already swept the HTLC output on Bitcoin L1)
        if not from_onchain and rt["recipient_channel_id"] == "":
            self.reject_vault_2of2_destination(cur, rt["recipient_address"])
            self.credit_pocket_balance_db(
                cur, rt["recipient_address"], amt, cfg, ts,
                enforce_floor=False, allow_over_cap=True,
            )

        tid = rt["route_id"] if is_hex64(rt["route_id"] + rt["route_id"]) else sha256(f"htlc|{ph}".encode("ascii")).hex()[:32]
        rail_name = self._route_settlement_rail(rt, from_onchain=from_onchain)
        rcpt = self.record_signed_transfer(
            cur, tid, rt["sender_address"], rt["recipient_address"],
            amt, loc_fee, rail_name, station_priv32, ts,
        )
        cur.execute(
            "UPDATE htlc_routes SET preimage_hex = ?, settled_transfer_id = ?, "
            "route_status = 'SETTLED', updated_at = ? "
            "WHERE payment_hash_hex = ? AND preimage_hex = ''",
            (pre_b.hex(), rcpt["transfer_id"], ts, ph),
        )
        return rcpt["transfer_id"]

    def claim_pocket_htlc_db(
        self, cur, payment_hash_hex, recipient_addr, preimage_bytes,
        station_priv32, now_ts, cfg=None, btc_tip=0,
    ):
        ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
        clean_r = normalize_p2tr_address(recipient_addr, "Recipient address")
        pre_b = bytes(preimage_bytes)
        if len(pre_b) != 32 or sha256(pre_b).hex() != ph:
            raise ValueError("Payment unlock code does not match this locked payment")

        rt = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph,)).fetchone()
        if rt is None or rt["recipient_address"] != clean_r:
            raise ValueError("No matching incoming Pocket locked payment found for this wallet address")

        if rt["recipient_channel_id"] != "" and rt["preimage_hex"] == "":
            has_ack = route_has_lock_ack(rt)
            ch_t = cur.execute(
                "SELECT status, htlc_hash_hex, htlc_amount_nah FROM channels WHERE channel_id = ?",
                (rt["recipient_channel_id"],),
            ).fetchone()
            onchain_committed = bool(
                ch_t is not None
                and ch_t["status"] not in ("BREACH_CONFIRMED", "INVALID_FUNDING")
                and str(ch_t["htlc_hash_hex"] or "").lower() == ph
                and int(ch_t["htlc_amount_nah"]) > 0
            )
            if not has_ack or (ch_t is not None and ch_t["status"] == "ACTIVE") or onchain_committed:
                raise ValueError("No matching incoming Pocket locked payment found for this wallet address")
            if rt["source_type"] == "CHANNEL":
                lock_sec = int(getattr(cfg, "prep_lock_seconds", DUAL_OPEN_LOCK_SECONDS)) if cfg is not None else DUAL_OPEN_LOCK_SECONDS
                free_v = self.effective_vault_nah(cur, now_ts, lock_sec) - self.total_pocket_liabilities(cur)
                if free_v < int(rt["amount_nah"]):
                    raise ValueError(
                        "Station Vault is temporarily unavailable while closed account funds confirm on Bitcoin — retry in a few minutes"
                    )
            cur.execute(
                "UPDATE htlc_routes SET recipient_channel_id = '', route_status = 'DOWNSTREAM_LOCKED', updated_at = ? "
                "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                (int(now_ts), ph),
            )
            rt = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph,)).fetchone()
        elif rt["recipient_channel_id"] != "":
            raise ValueError("No matching incoming Pocket locked payment found for this wallet address")

        already = bool(rt["preimage_hex"] != "")
        tid = self.mark_route_settled_db(
            cur, ph, pre_b.hex(), now_ts,
            station_priv32=station_priv32, cfg=cfg, btc_tip=btc_tip,
        )
        tr = cur.execute("SELECT * FROM transfers WHERE transfer_id = ? LIMIT 1", (tid,)).fetchone()
        amt = int(rt["amount_nah"])
        loc_fee = int(rt["fee_nah"])
        rail_name = tr["rail"] if tr is not None else self._route_settlement_rail(rt)
        created_at = int(tr["created_at"]) if tr is not None else int(rt["updated_at"] or now_ts)
        sig_hex = (
            tr["receipt_sig_hex"] if tr is not None
            else sign_payment_receipt(tid, rt["sender_address"], clean_r, amt, loc_fee, rail_name, created_at, station_priv32)
        )
        return {
            "transfer_id": tid,
            "sender": rt["sender_address"],
            "sender_address": rt["sender_address"],
            "recipient": clean_r,
            "recipient_address": clean_r,
            "amount_nah": amt,
            "operator_fee_nah": loc_fee,
            "station_fee_sats": 0,
            "rail": rail_name,
            "created_at": created_at,
            "receipt_sig_hex": sig_hex,
            "already_claimed": already,
            "fee_summary": compute_fee_summary(amt, loc_fee, 0, 0, rail_name),
        }

    def refund_pocket_route_db(self, cur, rt_row, now_ts, cfg=None, out_terms=None):
        ph = rt_row["payment_hash_hex"]
        live = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph,)).fetchone()
        if (
            live is None or live["source_type"] != "POCKET"
            or live["preimage_hex"] != "" or live["route_status"] in ("SETTLED", "CANCELLED")
        ):
            return False

        ts = int(now_ts)
        tot_locked = int(live["amount_nah"]) + int(live["fee_nah"])
        is_acked_to = bool(live["dest_station_url"] and live["lock_ack_json"])
        hold_f = int(getattr(cfg, "htlc_hold_fee_nah", DEFAULT_HTLC_HOLD_FEE_NAH)) if cfg is not None else DEFAULT_HTLC_HOLD_FEE_NAH
        max_jam = int(getattr(cfg, "max_bridge_jam_fee_nah", DEFAULT_MAX_BRIDGE_JAM_FEE_NAH)) if cfg is not None else DEFAULT_MAX_BRIDGE_JAM_FEE_NAH
        _, can_jam = self.resolve_route_jam_credit_eligibility_ro(
            cur, live, tot_locked, cfg, ts
        )
        terms = compute_htlc_cancel_settlement(
            tot_locked, int(live["bridge_fee_nah"]),
            is_acked_bridge_timeout=is_acked_to,
            hold_fee_nah=hold_f, max_jam_fee_nah=max_jam,
            can_credit_jam_pocket=can_jam,
        )

        cur.execute(
            "UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
            "WHERE payment_hash_hex = ? AND preimage_hex = '' AND route_status != 'CANCELLED'",
            (ts, ph),
        )
        if cur.rowcount != 1:
            return False

        ref_nah = int(terms["sender_refund_nah"])
        if ref_nah > 0:
            self.credit_pocket_balance_db(
                cur, live["sender_address"], ref_nah, cfg, ts,
                enforce_floor=False, allow_over_cap=True, restore_grandfathered=True,
                restored_gf_nah=min(ref_nah, int(live["gf_nah_locked"])),
                restored_ppm=int(live["gf_send_ppm"]),
                restored_exit_sats=int(live["gf_exit_sats"]),
            )
        jam_nah = int(terms["bridge_jam_fee_nah"])
        if jam_nah > 0:
            self.credit_pocket_balance_db(
                cur, live["recipient_address"], jam_nah, cfg, ts,
                enforce_floor=False, allow_over_cap=True,
            )
        st_hold = int(terms["station_hold_fee_nah"])
        if st_hold > 0:
            cur.execute(
                "UPDATE station_metrics SET lifetime_earned_fee_nah = lifetime_earned_fee_nah + ? WHERE id = 1",
                (st_hold,),
            )
        if isinstance(out_terms, dict):
            out_terms.update(terms)
        return True

    def apply_channel_htlc_hold_fees_db(
        self, cur, ch_row, rt_row, resolution, cfg, now_ts, can_credit_jam_pocket=None
    ):
        h_amt = int(ch_row["htlc_amount_nah"])
        is_acked_to = bool(
            rt_row["dest_station_url"] and rt_row["lock_ack_json"]
            and (str(resolution).upper() == "TIMEOUT" or rt_row["route_status"] == "DOWNSTREAM_TIMED_OUT")
        )
        if can_credit_jam_pocket is None:
            _, eff_can_jam = self.resolve_route_jam_credit_eligibility_ro(
                cur, rt_row, h_amt, cfg, now_ts
            )
        else:
            eff_can_jam = bool(can_credit_jam_pocket)
        hold_f = int(getattr(cfg, "htlc_hold_fee_nah", DEFAULT_HTLC_HOLD_FEE_NAH)) if cfg is not None else DEFAULT_HTLC_HOLD_FEE_NAH
        max_jam = int(getattr(cfg, "max_bridge_jam_fee_nah", DEFAULT_MAX_BRIDGE_JAM_FEE_NAH)) if cfg is not None else DEFAULT_MAX_BRIDGE_JAM_FEE_NAH
        terms = compute_htlc_cancel_settlement(
            h_amt, int(rt_row["bridge_fee_nah"]),
            is_acked_bridge_timeout=is_acked_to,
            hold_fee_nah=hold_f, max_jam_fee_nah=max_jam,
            can_credit_jam_pocket=eff_can_jam,
        )
        jam_nah = int(terms["bridge_jam_fee_nah"])
        if jam_nah > 0:
            self.credit_pocket_balance_db(
                cur, rt_row["recipient_address"], jam_nah, cfg, int(now_ts),
                enforce_floor=False, allow_over_cap=True,
            )
        st_hold = int(terms["station_hold_fee_nah"])
        if st_hold > 0:
            cur.execute(
                "UPDATE station_metrics SET lifetime_earned_fee_nah = lifetime_earned_fee_nah + ? WHERE id = 1",
                (st_hold,),
            )
        return terms

    @staticmethod
    def commit_step_db(cur, ch_snap, art, now_ts, volume_delta_nah=0):
        cid = ch_snap["channel_id"]
        cur_st = int(ch_snap["state_num"])
        next_st = int(art["next_state"])
        h_spec = art["new_htlc_spec"]
        if h_spec is not None:
            h_dir = h_spec["direction"]
            h_amt = int(h_spec["amount_nah"])
            h_hash = bytes(h_spec["payment_hash32"]).hex()
            h_cltv = int(h_spec["cltv_expiry"])
        else:
            h_dir, h_amt, h_hash, h_cltv = "", 0, "", 0

        cur.execute(
            "INSERT INTO revocations (channel_id, state_num, rev_secret_hex, "
            "revoked_user_txid, revoked_outputs_json) VALUES (?, ?, ?, ?, ?)",
            (
                cid, cur_st, art["prev_u_rev_hex"],
                str(ch_snap["latest_user_txid"]).lower(), art["rev_outs_json"],
            ),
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
                art["new_s_txid"], art["signed_s_hex"], int(now_ts),
                cid, cur_st,
            ),
        )
        if cur.rowcount != 1:
            raise ValueError("2-of-2 account state changed at the same time — refresh your wallet")

    # === 5. WALLET ACTIVITY, ACCOUNT VIEWS & 1-FOR-1 BACKING BREAKDOWN ===
    @staticmethod
    def query_por_account_breakdown(cur, addr):
        clean = normalize_p2tr_address(addr, "Wallet address")
        p_row = cur.execute("SELECT nah_balance FROM pockets WHERE address = ?", (clean,)).fetchone()
        p_nah = int(p_row[0]) if p_row is not None else 0
        out_esc = int(cur.execute(
            "SELECT COALESCE(SUM(amount_nah + fee_nah), 0) FROM htlc_routes "
            "WHERE sender_address = ? AND source_type = 'POCKET' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')",
            (clean,),
        ).fetchone()[0])
        ch_in = int(cur.execute(
            "SELECT COALESCE(SUM(amount_nah), 0) FROM htlc_routes "
            "WHERE recipient_address = ? AND source_type = 'CHANNEL' AND recipient_channel_id = '' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')",
            (clean,),
        ).fetchone()[0])
        return {
            "pocket_nahs": p_nah,
            "outbound_pocket_htlc_nah": out_esc,
            "inbound_channel_to_pocket_htlc_nah": ch_in,
            "por_account_liability_nah": p_nah + out_esc + ch_in,
        }

    @staticmethod
    def query_address_activity(cur, addr, now_ts=None):
        clean = normalize_p2tr_address(addr, "Wallet address")
        eff_now = int(time.time()) if now_ts is None else int(now_ts)
        p_row = cur.execute("SELECT * FROM pockets WHERE address = ?", (clean,)).fetchone()
        pocket = dict(p_row) if p_row is not None else None

        escrows = [
            {
                "route_id": r["route_id"],
                "payment_hash_hex": r["payment_hash_hex"],
                "recipient_address": r["recipient_address"],
                "recipient_channel_id": r["recipient_channel_id"],
                "dest_station_url": r["dest_station_url"],
                "amount_nah": int(r["amount_nah"]),
                "operator_fee_nah": int(r["fee_nah"]),
                "upstream_cltv": int(r["upstream_cltv"]),
                "downstream_cltv": int(r["downstream_cltv"]),
                "lock_ack_issued": route_has_lock_ack(r),
                "route_status": r["route_status"],
                "created_at": int(r["created_at"]),
            }
            for r in cur.execute(
                "SELECT * FROM htlc_routes WHERE sender_address = ? AND source_type = 'POCKET' "
                "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT') "
                "ORDER BY created_at DESC LIMIT 50",
                (clean,),
            ).fetchall()
        ]

        pend_w = []
        for r in cur.execute(
            "SELECT * FROM pending_withdrawals WHERE user_address = ? "
            "AND status IN ('PREPARED', 'BROADCASTING', 'COMPLETED') "
            "ORDER BY created_at DESC LIMIT 20",
            (clean,),
        ).fetchall():
            exp_at = int(r["expires_at"])
            pend_w.append({
                "withdrawal_id": r["withdrawal_id"],
                "txid": r["txid"],
                "amount_nah": int(r["amount_nah"]),
                "operator_fee_nah": int(r["operator_fee_nah"]),
                "fee_sats": int(r["fee_sats"]),
                "station_fee_sats": int(r["station_fee_sats"]),
                "is_sponsored": bool(int(r["is_sponsored"])),
                "status": r["status"],
                "expires_at": exp_at,
                "expires_in_seconds": (max(0, exp_at - eff_now) if exp_at > 0 else 0),
                "created_at": int(r["created_at"]),
            })

        txs = [
            _format_transfer_record(r)
            for r in cur.execute(
                "SELECT * FROM ("
                "SELECT * FROM (SELECT * FROM transfers WHERE sender = ? ORDER BY seq DESC LIMIT 50) "
                "UNION ALL "
                "SELECT * FROM (SELECT * FROM transfers WHERE recipient = ? AND sender != ? ORDER BY seq DESC LIMIT 50)"
                ") ORDER BY seq DESC LIMIT 50",
                (clean, clean, clean),
            ).fetchall()
        ]
        return pocket, escrows, pend_w, txs

    @staticmethod
    def query_inbound_pocket_htlcs_and_deposits(cur, addr):
        clean = normalize_p2tr_address(addr, "Wallet address")
        in_htlcs = []
        for r in cur.execute(
            "SELECT * FROM htlc_routes WHERE recipient_address = ? "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED') "
            "ORDER BY created_at DESC LIMIT 50",
            (clean,),
        ).fetchall():
            item = {
                "route_id": r["route_id"],
                "payment_hash_hex": r["payment_hash_hex"],
                "sender_address": r["sender_address"],
                "recipient_channel_id": r["recipient_channel_id"],
                "dest_station_url": r["dest_station_url"],
                "amount_nah": int(r["amount_nah"]),
                "cltv_expiry": int(r["downstream_cltv"] or r["upstream_cltv"]),
                "lock_ack_issued": route_has_lock_ack(r),
                "route_status": r["route_status"],
                "created_at": int(r["created_at"]),
            }
            if r["forward_envelope_json"]:
                item["forward_envelope"] = json.loads(r["forward_envelope_json"])
            in_htlcs.append(item)

        pend_deps = [
            {
                "deposit_id": r["deposit_id"],
                "outpoint": r["outpoint"],
                "txid": r["txid"],
                "vout": int(r["vout"]),
                "amount_nah": int(r["amount_nah"]),
                "sats_value": int(r["sats_value"]),
                "status": r["status"],
                "created_at": int(r["created_at"]),
            }
            for r in cur.execute(
                "SELECT * FROM l1_deposits WHERE depositor_address = ? AND status = 'CONFIRMING_L1' "
                "ORDER BY created_at DESC LIMIT 20",
                (clean,),
            ).fetchall()
        ]
        return in_htlcs, pend_deps

    @staticmethod
    def query_channel_views_for_address(cur, addr, now_ts, backup_mode=False, cfg=None):
        clean = normalize_p2tr_address(addr, "Wallet address")
        ts = int(now_ts)
        lock_sec = int(getattr(cfg, "prep_lock_seconds", DUAL_OPEN_LOCK_SECONDS)) if cfg is not None else DUAL_OPEN_LOCK_SECONDS
        fields = BACKUP_CHANNEL_FIELDS if backup_mode else PUBLIC_CHANNEL_FIELDS

        if backup_mode:
            rows = cur.execute(
                f"SELECT * FROM channels WHERE user_address = ? "
                f"AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} "
                f"AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL') "
                f"AND latest_user_tx_hex != '' ORDER BY created_at DESC",
                (clean,),
            ).fetchall()
        else:
            rows = cur.execute(
                "SELECT * FROM channels WHERE user_address = ? "
                "AND NOT (status = 'PRESIGNED' AND created_at < ?) "
                "AND NOT (status = 'PRESIGNED_DUAL' AND created_at < ?) "
                "ORDER BY created_at DESC LIMIT 50",
                (clean, ts - PRESIGNED_TTL_SECONDS, ts - lock_sec),
            ).fetchall()

        return [project_channel_fields(r, fields=fields) for r in rows]


__all__ = [
    "CANCEL_WITHDRAW_COOLDOWN_SECONDS", "DUAL_OPEN_LOCK_SECONDS",
    "EVICTION_PENALTY_SECONDS", "MICRO_RECEIPT_RETENTION_SECONDS",
    "PRESIGNED_TTL_SECONDS", "StationPocketsMixin",
]


if __name__ == "__main__":
    print(f"nah_back_pockets.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
