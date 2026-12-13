#!/usr/bin/env python3
"""
nah_back_pockets.py (v8.0 — Pocket Ledger, Vault Coins, Deposits, Routes & Rollbacks)
SQLite ledger and L1 rollback mixin (StationPocketsMixin) inherited by StationDB:
manages 1-for-1 Vault solvency accounting, carrier-accreting Vault nah and
plain-BTC coin upserts, tombstoning, promotion, restoration, and recycling,
zero-BTC surge ratcheting, squatter-proof user coin locks, dynamic Pocket
occupancy floors, appreciation-ready flat-fee Pocket balance bounds,
Station-signed transfer receipts, 0s/3-conf replay-immune Pocket deposits,
recipient-deadline-accurate lock receipts, onchain-double-pay-immune and
acked-connector-safe locked-payment route settlements and refunds, atomic
2-of-2 state steps, race-safe open/withdrawal/treasury L1 rollbacks, reorg coin
demotions, and indexed single-snapshot wallet activity queries.
Requires Files 1 and 2 (nah_back_keys, nah_back_rules).
"""

import json
import secrets
import time

from nah_back_keys import (
    BACKUP_CHANNEL_FIELDS, DEFAULT_HTLC_HOLD_FEE_NAH, DEFAULT_L1_EXIT_FEE_SATS,
    DEFAULT_MAX_ACTIVE_POCKETS, DEFAULT_MAX_BRIDGE_JAM_FEE_NAH,
    DEFAULT_MAX_PAYMENT_NAHS, DEFAULT_MAX_POCKET_NAHS,
    DEFAULT_MIN_POCKET_BALANCE_NAH, DEFAULT_MIN_TRANSFER_NAH,
    DEFAULT_PREP_LOCK_SECONDS, DEFAULT_SEND_FEE_PPM, EXTERNAL_CARRIER_SATS,
    INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS, MAX_VAULT_MEMPOOL_DEPTH,
    OFFCHAIN_SETTLE_CLTV_BUFFER, PUBLIC_CHANNEL_FIELDS,
    REORG_DEMOTED_MEMPOOL_DEPTH, RUNE_BLOCK, STATION_VERSION, SURGE_BASE_BPS,
    TERMINAL_CHANNEL_STATUSES_SQL, is_hex64, normalize_p2tr_address,
    parse_raw_segwit_tx, parse_strict_hex, parse_strict_int, sha256,
)
from nah_back_rules import (
    append_refund_candidate_json, compute_dynamic_pocket_floor_nah,
    compute_full_sweep_send_terms, compute_htlc_cancel_settlement,
    decay_sponsored_surge_bps, effective_pocket_exit_fee_sats,
    extract_utxo_txid_vout, max_send_for_budget, parse_change_candidates_json,
    parse_packed_sat_ops, parse_refund_candidates_json, project_channel_fields,
    ratchet_sponsored_surge_bps, route_has_lock_ack, sign_htlc_lock_ack,
    sign_payment_receipt,
)

# ==============================================================================
# IMMUTABLE LEDGER, ROLLBACK & RETENTION CONSTANTS
# ==============================================================================
PRESIGNED_TTL_SECONDS = 900
EVICTION_PENALTY_SECONDS = 900
CANCEL_WITHDRAW_COOLDOWN_SECONDS = 30
CANCEL_DUAL_OPEN_COOLDOWN_SECONDS = 30
SINGLE_OPEN_MISSING_TTL_SECONDS = 1_800
REORG_WATCH_WINDOW_SECONDS = 7_200
BLACKLIST_RECHECK_INTERVAL_SECONDS = 3_600
BLACKLIST_CHECK_BATCH_LIMIT = 64
ABANDONED_BLACKLIST_PRUNE_SECONDS = 7 * 86_400
MICRO_RECEIPT_RETENTION_SECONDS = 7 * 86_400
TERMINAL_RETENTION_SECONDS = 30 * 86_400

NOT_CONFIRMING_V_DEPOSIT_SQL = (
    "NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')"
)
NOT_CONFIRMING_S_DEPOSIT_SQL = (
    "NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = s.outpoint AND d.status = 'CONFIRMING_L1')"
)
_POR_OUTBOUND_POCKET_HTLC_WHERE = (
    "source_type = 'POCKET' "
    "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')"
)
_POR_INBOUND_CH_TO_POCKET_WHERE = (
    "source_type = 'CHANNEL' AND recipient_channel_id = '' "
    "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')"
)


def _cfg_val(cfg, attr, default):
    if cfg is None:
        return default
    val = getattr(cfg, attr, None)
    if val is None:
        return default
    if isinstance(default, bool):
        return bool(val)
    if isinstance(default, int):
        return int(val)
    if isinstance(default, str):
        return str(val)
    return val


def _format_transfer_record(row, station_pubkey_hex=""):
    keys = row.keys() if hasattr(row, "keys") else ()
    s_addr = str(row["sender"] if "sender" in keys else row["sender_address"])
    r_addr = str(row["recipient"] if "recipient" in keys else row["recipient_address"])
    out = {
        "transfer_id": str(row["transfer_id"]),
        "sender_address": s_addr,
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


def _sign_ephemeral_receipt(
    tid, sender_addr, recipient_addr, amount_nah, operator_fee_nah,
    station_fee_sats, rail, created_at, station_priv32, station_pubkey_hex="",
):
    sig_hex = sign_payment_receipt(
        tid, sender_addr, recipient_addr, amount_nah,
        operator_fee_nah, rail, created_at, station_priv32,
    )
    return _format_transfer_record(
        {
            "transfer_id": tid,
            "sender_address": sender_addr,
            "recipient_address": recipient_addr,
            "amount_nah": amount_nah,
            "operator_fee_nah": operator_fee_nah,
            "station_fee_sats": station_fee_sats,
            "rail": rail,
            "receipt_sig_hex": sig_hex,
            "created_at": created_at,
        },
        station_pubkey_hex=station_pubkey_hex,
    )


class StationPocketsMixin:
    """Core SQLite ledger operations for Vault coins, Pockets, deposits, routes & L1 rollbacks."""

    _cfg_val = staticmethod(_cfg_val)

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
            f"SELECT COUNT(*) FROM vault_utxos v "
            f"WHERE (v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= ?)) "
            f"AND v.mempool_depth < ? AND {NOT_CONFIRMING_V_DEPOSIT_SQL}",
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
    def _query_por_liability_components_ro(cur, clean_addr=""):
        if clean_addr:
            p_nah = int(cur.execute(
                "SELECT COALESCE(SUM(nah_balance), 0) FROM pockets WHERE address = ? AND nah_balance > 0",
                (clean_addr,),
            ).fetchone()[0])
            out_esc = int(cur.execute(
                f"SELECT COALESCE(SUM(amount_nah + fee_nah), 0) FROM htlc_routes "
                f"WHERE sender_address = ? AND {_POR_OUTBOUND_POCKET_HTLC_WHERE}",
                (clean_addr,),
            ).fetchone()[0])
            ch_in = int(cur.execute(
                f"SELECT COALESCE(SUM(amount_nah), 0) FROM htlc_routes "
                f"WHERE recipient_address = ? AND {_POR_INBOUND_CH_TO_POCKET_WHERE}",
                (clean_addr,),
            ).fetchone()[0])
            return p_nah, out_esc, ch_in

        p_sum = int(cur.execute(
            "SELECT COALESCE(SUM(nah_balance), 0) FROM pockets WHERE nah_balance > 0"
        ).fetchone()[0])
        p_esc = int(cur.execute(
            f"SELECT COALESCE(SUM(amount_nah + fee_nah), 0) FROM htlc_routes WHERE {_POR_OUTBOUND_POCKET_HTLC_WHERE}"
        ).fetchone()[0])
        ch_in = int(cur.execute(
            f"SELECT COALESCE(SUM(amount_nah), 0) FROM htlc_routes WHERE {_POR_INBOUND_CH_TO_POCKET_WHERE}"
        ).fetchone()[0])
        return p_sum, p_esc, ch_in

    @staticmethod
    def total_pocket_liabilities(cur):
        p_sum, p_esc, ch_in = StationPocketsMixin._query_por_liability_components_ro(cur)
        return p_sum + p_esc + ch_in

    @staticmethod
    def build_full_por_liability_map_ro(cur):
        acc = {}
        for r in cur.execute("SELECT address, nah_balance FROM pockets WHERE nah_balance > 0").fetchall():
            acc[r[0]] = acc.get(r[0], 0) + int(r[1])
        for r in cur.execute(
            f"SELECT sender_address, COALESCE(SUM(amount_nah + fee_nah), 0) FROM htlc_routes "
            f"WHERE {_POR_OUTBOUND_POCKET_HTLC_WHERE} GROUP BY sender_address"
        ).fetchall():
            if int(r[1]) > 0:
                acc[r[0]] = acc.get(r[0], 0) + int(r[1])
        for r in cur.execute(
            f"SELECT recipient_address, COALESCE(SUM(amount_nah), 0) FROM htlc_routes "
            f"WHERE {_POR_INBOUND_CH_TO_POCKET_WHERE} GROUP BY recipient_address"
        ).fetchall():
            if int(r[1]) > 0:
                acc[r[0]] = acc.get(r[0], 0) + int(r[1])
        return acc

    @staticmethod
    def effective_vault_nah(cur, now_ts, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS):
        """Returns live Vault nah backing user Pockets (including in-flight withdrawal change, minus dual-open holds)."""
        v_nah = int(cur.execute(
            f"SELECT COALESCE(SUM(v.nah_amount), 0) FROM vault_utxos v "
            f"WHERE v.mempool_depth < ? AND {NOT_CONFIRMING_V_DEPOSIT_SQL}",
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
            f"SELECT * FROM sat_utxos s "
            f"WHERE s.confirmed_l1 = 1 AND s.locked_until <= ? AND s.origin_id NOT LIKE 'reorg_%' "
            f"AND {NOT_CONFIRMING_S_DEPOSIT_SQL} ORDER BY s.sats_value ASC",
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

    @staticmethod
    def tombstone_outpoints_db(
        cur, now_ts, *, vault_ops=(), sat_ops=(), user_ops=(), both_vault_ops=()
    ):
        """Atomically tombstones spent outpoints and removes matching Vault nah/BTC coin rows."""
        ts = int(now_ts)
        for vop in (vault_ops or ()):
            op_l = str(vop).strip().lower()
            cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))
            cur.execute("DELETE FROM vault_utxos WHERE outpoint = ?", (op_l,))
        for sop in (sat_ops or ()):
            op_l = str(sop).strip().lower()
            cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))
            cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op_l,))
        for bop in (both_vault_ops or ()):
            op_l = str(bop).strip().lower()
            cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))
            cur.execute("DELETE FROM vault_utxos WHERE outpoint = ?", (op_l,))
            cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op_l,))
        for uop in (user_ops or ()):
            op_l = str(uop).strip().lower()
            cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))

    def spend_and_recycle_vault_coins_db(
        self, cur, txid, now_ts, vault_ops=(), sat_ops=(), user_ops=(),
        nah_changes=(), sat_recycle=None, next_depth=1,
        trusted_internal=0, confirmed_l1=0, origin_id="",
    ):
        """Atomically tombstones spent Vault/user inputs & registers carrier-accreting Vault change outputs."""
        ts = int(now_ts)
        tx_low = str(txid).strip().lower()
        self.tombstone_outpoints_db(
            cur, ts, vault_ops=vault_ops, sat_ops=sat_ops, user_ops=user_ops
        )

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
    def purge_unconfirmed_origin_coins_db(cur, origin_id, txid="", *, sats_only=False):
        """Deletes unconfirmed recycled Vault nah and/or plain-BTC outputs matching origin_id (and optional txid)."""
        orig = str(origin_id or "")
        tx_l = str(txid or "").strip().lower()
        if tx_l:
            if not sats_only:
                cur.execute(
                    "DELETE FROM vault_utxos WHERE confirmed_l1 = 0 AND (origin_id = ? OR txid = ?)",
                    (orig, tx_l),
                )
            cur.execute(
                "DELETE FROM sat_utxos WHERE confirmed_l1 = 0 AND (origin_id = ? OR txid = ?)",
                (orig, tx_l),
            )
        else:
            if not sats_only:
                cur.execute("DELETE FROM vault_utxos WHERE confirmed_l1 = 0 AND origin_id = ?", (orig,))
            cur.execute("DELETE FROM sat_utxos WHERE confirmed_l1 = 0 AND origin_id = ?", (orig,))

    @staticmethod
    def promote_origin_vault_coins_db(cur, origin_id, txid=""):
        """Promotes unconfirmed recycled Vault nah & plain-BTC outputs to 3-confirmation L1 status."""
        orig = str(origin_id or "")
        tx_l = str(txid or "").strip().lower()
        if tx_l:
            cur.execute(
                "UPDATE vault_utxos SET confirmed_l1 = 1, mempool_depth = 0, "
                "trusted_internal = 1, origin_id = '' "
                "WHERE (origin_id = ? OR txid = ?) AND mempool_depth < ?",
                (orig, tx_l, REORG_DEMOTED_MEMPOOL_DEPTH),
            )
            cur.execute(
                "UPDATE sat_utxos SET confirmed_l1 = 1, origin_id = '' "
                "WHERE (origin_id = ? OR txid = ?) AND origin_id NOT LIKE 'reorg_%'",
                (orig, tx_l),
            )
        else:
            cur.execute(
                "UPDATE vault_utxos SET confirmed_l1 = 1, mempool_depth = 0, "
                "trusted_internal = 1, origin_id = '' "
                "WHERE origin_id = ? AND mempool_depth < ?",
                (orig, REORG_DEMOTED_MEMPOOL_DEPTH),
            )
            cur.execute(
                "UPDATE sat_utxos SET confirmed_l1 = 1, origin_id = '' "
                "WHERE origin_id = ? AND origin_id NOT LIKE 'reorg_%'",
                (orig,),
            )

    def restore_unspent_vault_coins_db(
        self, cur, now_ts, *, nah_metas=(), sat_metas=(), sat_tuples=(), user_ops=()
    ):
        """Clears spent_outpoints tombstones and restores verified unspent Vault nah/BTC coins."""
        ts = int(now_ts)
        for vm in (nah_metas or ()):
            tx_l = str(vm["txid"]).lower()
            vo_i = int(vm["vout"])
            op_v = str(vm.get("outpoint") or f"{tx_l}:{vo_i}").lower()
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op_v,))
            self.upsert_vault_nah_utxo_db(
                cur, tx_l, vo_i, int(vm["nah_amount"]), int(vm["sats_value"]),
                mempool_depth=int(vm.get("mempool_depth", 0)),
                trusted_internal=int(vm.get("trusted_internal", 1)),
                confirmed_l1=int(vm.get("confirmed_l1", 1)),
                origin_id=str(vm.get("origin_id", "")),
                now_ts=ts, reset_lock=True,
            )
        for sm in (sat_metas or ()):
            tx_l = str(sm["txid"]).lower()
            vo_i = int(sm["vout"])
            op_s = str(sm.get("outpoint") or f"{tx_l}:{vo_i}").lower()
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op_s,))
            self.upsert_vault_sat_utxo_db(
                cur, tx_l, vo_i, int(sm["sats_value"]),
                confirmed_l1=int(sm.get("confirmed_l1", 1)),
                origin_id=str(sm.get("origin_id", "")),
                now_ts=ts, reset_lock=True,
            )
        for s_tx, s_vo, s_val in (sat_tuples or ()):
            tx_l = str(s_tx).lower()
            vo_i = int(s_vo)
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (f"{tx_l}:{vo_i}",))
            self.upsert_vault_sat_utxo_db(
                cur, tx_l, vo_i, int(s_val),
                confirmed_l1=1, now_ts=ts, reset_lock=True,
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
    def lock_user_outpoints_db(
        cur, user_addr, outpoints, locked_until, *,
        channel_id="", withdrawal_id="", verified_owner=0, now_ts=0,
    ):
        """Locks user wallet coins for an account open, withdrawal, or deposit without overwriting verified owners."""
        clean_u = normalize_p2tr_address(user_addr, "Wallet address")
        exp = int(locked_until)
        ver_i = 1 if int(verified_owner) else 0
        cid_s = str(channel_id or "")
        wid_s = str(withdrawal_id or "")
        min_active_ts = int(now_ts)
        for item in (outpoints or ()):
            tx_l, vo_i = extract_utxo_txid_vout(item)
            if not tx_l or vo_i < 0:
                continue
            op = f"{tx_l}:{vo_i}"
            if not ver_i:
                ex = cur.execute(
                    "SELECT verified_owner, locked_until FROM user_outpoint_locks WHERE outpoint = ?",
                    (op,),
                ).fetchone()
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
            if self.is_user_outpoint_available_ro(
                cur, u.get("outpoint", ""), now_ts, caller_addr=caller_addr
            )
        ]

    @staticmethod
    def address_channel_usage(
        cur, user_addr, now_ts=0, exclude_cid="", dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS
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

    def available_channel_inbound_nah_ro(self, cur, ch_row_or_id, station_nah=None):
        if isinstance(ch_row_or_id, str):
            cid = ch_row_or_id
            st_nah = int(station_nah or 0)
        else:
            cid = ch_row_or_id["channel_id"]
            st_nah = int(ch_row_or_id["station_nah"]) if station_nah is None else int(station_nah)
        return max(0, st_nah - self.inbound_reserved_nah(cur, cid))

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

    # === 3. FLAT-FEE POCKETS, DYNAMIC FLOORS, BOUNDS & SIGNED RECEIPTS ===
    @staticmethod
    def _min_inbound_pocket_htlc_nah_ro(cur, clean_addr):
        if not clean_addr:
            return 0
        return int(cur.execute(
            "SELECT COALESCE(MIN(amount_nah), 0) FROM htlc_routes "
            "WHERE recipient_address = ? AND recipient_channel_id = '' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')",
            (clean_addr,),
        ).fetchone()[0])

    def effective_new_pocket_floor_nah(self, cur, cfg):
        return compute_dynamic_pocket_floor_nah(
            self.nonzero_pockets_count(cur),
            _cfg_val(cfg, "max_active_pockets", DEFAULT_MAX_ACTIVE_POCKETS),
            base_floor_nah=_cfg_val(cfg, "min_pocket_balance_nah", DEFAULT_MIN_POCKET_BALANCE_NAH),
            max_pocket_nahs=_cfg_val(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS),
        )

    def pocket_total_held_nah(self, cur, addr, exclude_deposit_id=""):
        clean = normalize_p2tr_address(addr, "Wallet address")
        p_bal, out_esc, _ = self._query_por_liability_components_ro(cur, clean)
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
        max_cap = _cfg_val(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS)
        if self.pocket_total_held_nah(cur, clean_r) + amt > max_cap:
            raise ValueError(
                "Recipient Pocket limit reached — ask them to withdraw or open a 2-of-2 account"
            )
        return clean_r

    @staticmethod
    def ensure_pocket(cur, addr, now_ts, cfg=None):
        _ = cfg
        clean = normalize_p2tr_address(addr, "Wallet address")
        cur.execute(
            "INSERT OR IGNORE INTO pockets (address, nah_balance, next_nonce, "
            "cooldown_until, withdraw_cooldown_until, updated_at) "
            "VALUES (?, 0, 1, 0, 0, ?)",
            (clean, int(now_ts)),
        )

    def apply_pocket_cooldown_db(
        self, cur, addr, pause_until, now_ts, *, full_cooldown=False, cfg=None
    ):
        """Applies a withdrawal-only or full Pocket + ceremony cooldown on addr."""
        ts = int(now_ts)
        pause = max(ts, int(pause_until))
        self.ensure_pocket(cur, addr, ts, cfg=cfg)
        if full_cooldown:
            cur.execute(
                "UPDATE pockets SET cooldown_until = MAX(cooldown_until, ?), "
                "withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), updated_at = ? "
                "WHERE address = ?",
                (pause, pause, ts, addr),
            )
        else:
            cur.execute(
                "UPDATE pockets SET withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), updated_at = ? "
                "WHERE address = ?",
                (pause, ts, addr),
            )

    def enforce_pocket_balance_rules(self, cur, addr, old_bal, new_bal, cfg, allow_over_cap=False):
        """Enforces Pocket occupancy floors & off-chain caps without blocking debits or on-chain deposits."""
        clean = normalize_p2tr_address(addr, "Wallet address")
        ob, nb = int(old_bal), int(new_bal)
        if nb < 0:
            raise ValueError("Not enough nah in your Pocket to cover this transfer")
        if nb > MAX_CIRCULATING_NAHS:
            raise ValueError("Pocket balance cannot exceed total circulating nah supply")

        min_fl = _cfg_val(cfg, "min_pocket_balance_nah", DEFAULT_MIN_POCKET_BALANCE_NAH)
        max_cap = _cfg_val(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS)
        if not allow_over_cap and nb > ob and nb > max_cap:
            raise ValueError(f"Pocket balance cannot exceed {max_cap:,} nah")

        if nb == 0:
            if ob > 0:
                min_in = self._min_inbound_pocket_htlc_nah_ro(cur, clean)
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
        cd_until = int(p_row["cooldown_until"])
        if check_withdraw_cooldown:
            cd_until = max(cd_until, int(p_row["withdraw_cooldown_until"]))
        if cd_until > ts:
            raise ValueError(f"Account cooldown active ({cd_until - ts}s remaining) — please wait a moment and try again")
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
        clean = normalize_p2tr_address(addr, "Wallet address")
        add_i = parse_strict_int(add_nah, "Pocket credit amount", 1, MAX_CIRCULATING_NAHS)
        ts = int(now_ts)
        self.ensure_pocket(cur, clean, ts, cfg=cfg)
        p_row = cur.execute("SELECT nah_balance FROM pockets WHERE address = ?", (clean,)).fetchone()
        cur_bal = int(p_row[0])
        new_bal = cur_bal + add_i
        if new_bal > MAX_CIRCULATING_NAHS:
            raise ValueError("Pocket balance cannot exceed total circulating nah supply")

        if enforce_floor:
            self.enforce_pocket_balance_rules(
                cur, clean, cur_bal, new_bal, cfg, allow_over_cap=allow_over_cap
            )
        elif not allow_over_cap:
            max_cap = _cfg_val(cfg, "max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS)
            if new_bal > max_cap:
                raise ValueError(f"Pocket balance cannot exceed {max_cap:,} nah")

        cur.execute(
            "UPDATE pockets SET nah_balance = ?, updated_at = ? WHERE address = ?",
            (new_bal, ts, clean),
        )
        return new_bal

    def debit_pocket_balance_db(self, cur, addr, debit_nah, cfg, now_ts, bump_nonce=False):
        clean = normalize_p2tr_address(addr, "Wallet address")
        deb_i = parse_strict_int(debit_nah, "Pocket debit amount", 1, MAX_CIRCULATING_NAHS)
        ts = int(now_ts)
        p_row = cur.execute("SELECT nah_balance FROM pockets WHERE address = ?", (clean,)).fetchone()
        if p_row is None or int(p_row[0]) < deb_i:
            raise ValueError("Not enough nah in your Pocket to cover this transfer")

        cur_bal = int(p_row[0])
        new_bal = cur_bal - deb_i
        self.enforce_pocket_balance_rules(cur, clean, cur_bal, new_bal, cfg, allow_over_cap=True)

        nonce_inc = 1 if bump_nonce else 0
        cur.execute(
            "UPDATE pockets SET nah_balance = ?, next_nonce = next_nonce + ?, updated_at = ? "
            "WHERE address = ? AND nah_balance = ?",
            (new_bal, nonce_inc, ts, clean, cur_bal),
        )
        if cur.rowcount != 1:
            raise ValueError("Another transfer updated your Pocket balance at the same time — refresh your wallet and try again")
        return new_bal

    @staticmethod
    def read_pocket_sync_state(cur, addr):
        clean = normalize_p2tr_address(addr, "Wallet address")
        p = cur.execute("SELECT nah_balance, next_nonce FROM pockets WHERE address = ?", (clean,)).fetchone()
        if p is None:
            return {"pocket_nahs": 0, "next_auth_nonce": 1}
        return {
            "pocket_nahs": int(p["nah_balance"]),
            "next_auth_nonce": int(p["next_nonce"]),
        }

    def compute_pocket_spendable_bounds(self, cur, addr, pocket_row_or_bal, current_fee_ppm, cfg, bridge_fee_ppm=0):
        cur_ppm = _cfg_val(cfg, "send_fee_ppm", int(current_fee_ppm))
        cur_ex = effective_pocket_exit_fee_sats(cfg)
        min_fl = _cfg_val(cfg, "min_pocket_balance_nah", DEFAULT_MIN_POCKET_BALANCE_NAH)
        min_tr = _cfg_val(cfg, "min_transfer_nah", DEFAULT_MIN_TRANSFER_NAH)
        max_pay = _cfg_val(cfg, "max_payment_nahs", DEFAULT_MAX_PAYMENT_NAHS)

        if pocket_row_or_bal is None or isinstance(pocket_row_or_bal, int):
            p_bal = max(0, int(pocket_row_or_bal or 0))
        else:
            p_bal = max(0, int(pocket_row_or_bal["nah_balance"]))

        clean = normalize_p2tr_address(addr, "Wallet address") if addr else ""
        min_in = self._min_inbound_pocket_htlc_nah_ro(cur, clean)
        sub_hold = bool(0 < min_in < min_fl)

        if p_bal < min_tr:
            max_send, part_max, fs_send, fs_fee = 0, 0, 0, 0
        else:
            part_bgt = max(0, p_bal - min_fl)
            part_max = max_send_for_budget(
                part_bgt, cur_ppm, bridge_fee_ppm, min_tr, max_pay
            )
            if sub_hold:
                fs_send, fs_fee = 0, 0
                max_send = part_max
            else:
                sw = compute_full_sweep_send_terms(
                    p_bal, cur_ppm, bridge_fee_ppm, min_tr, max_pay
                )
                fs_send = int(sw["full_sweep_send_nah"])
                fs_fee = int(sw["full_sweep_fee_nah"])
                max_send = max(part_max, fs_send)

        return {
            "pocket_nahs": p_bal,
            "send_fee_ppm": cur_ppm,
            "exit_fee_sats": cur_ex,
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
        raw_tid = str(transfer_id or "").strip()
        tid = (
            parse_strict_hex(raw_tid, 16, "Transfer receipt ID").hex()
            if raw_tid else secrets.token_hex(16)
        )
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

        rec = _sign_ephemeral_receipt(
            tid, s_clean, r_clean, amt, op_f, st_sats, rail_u, ts, station_priv32
        )
        cur.execute(
            "INSERT INTO transfers (transfer_id, sender, recipient, amount_nah, "
            "operator_fee_nah, station_fee_sats, rail, receipt_sig_hex, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (tid, s_clean, r_clean, amt, op_f, st_sats, rail_u, rec["receipt_sig_hex"], ts),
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
        return rec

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
        if station_priv32 is None:
            return None

        dep = cur.execute(
            "SELECT * FROM l1_deposits WHERE deposit_id = ? AND status = 'CREDITED' LIMIT 1",
            (tid,),
        ).fetchone()
        if dep is not None:
            addr = dep["depositor_address"]
            return _sign_ephemeral_receipt(
                tid, addr, addr, int(dep["amount_nah"]), 0, 0,
                "POCKET_DEPOSIT", int(dep["updated_at"] or dep["created_at"]),
                station_priv32, station_pubkey_hex=st_pk_hex,
            )

        wd = cur.execute(
            "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ? "
            "AND status IN ('COMPLETED', 'CONFIRMED_L1') LIMIT 1",
            (tid,),
        ).fetchone()
        if wd is not None:
            addr = wd["user_address"]
            is_spons = bool(int(wd["is_sponsored"]))
            return _sign_ephemeral_receipt(
                tid, addr, addr, int(wd["amount_nah"]), int(wd["operator_fee_nah"]),
                (0 if is_spons else int(wd["station_fee_sats"])),
                ("SPONSORED_WITHDRAW" if is_spons else "POCKET_WITHDRAW"),
                int(wd["created_at"]), station_priv32, station_pubkey_hex=st_pk_hex,
            )
        return None

    # === 4. POCKET DEPOSITS, ROUTE SETTLEMENT & 2-OF-2 STATE STEPS ===
    @staticmethod
    def _iter_station_candidate_txids_ro(cur, like_tx=""):
        pat = f'%"{like_tx}"%'
        ch_rows = cur.execute(
            "SELECT closing_sat_change_json, station_delayed_changes_json, htlc_changes_json "
            "FROM channels WHERE closing_sat_change_json LIKE ? "
            "OR station_delayed_changes_json LIKE ? OR htlc_changes_json LIKE ?",
            (pat, pat, pat),
        ).fetchall()
        rev_rows = cur.execute(
            "SELECT penalty_changes_json FROM revocations WHERE penalty_changes_json LIKE ?",
            (pat,),
        ).fetchall()
        ref_rows = cur.execute(
            "SELECT parent_meta_json FROM vault_txs WHERE tx_kind = 'REFUND' AND parent_meta_json LIKE ?",
            (pat,),
        ).fetchall()
        for r in ch_rows:
            for jcol in (r[0], r[1], r[2]):
                for c in parse_change_candidates_json(jcol):
                    yield c["txid"]
        for r in rev_rows:
            for c in parse_change_candidates_json(r[0]):
                yield c["txid"]
        for r in ref_rows:
            for c in parse_refund_candidates_json(r[0]):
                yield c["txid"]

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
        return any(
            tx == clean_tx
            for tx in StationPocketsMixin._iter_station_candidate_txids_ro(cur, like_tx=clean_tx)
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
        dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS, cfg=None, coin_unspent_on_l1=True,
    ):
        """Credits a 3-conf deposit while strictly enforcing 1-for-1 Vault solvency."""
        dep_id = dep_row["deposit_id"]
        live = cur.execute("SELECT * FROM l1_deposits WHERE deposit_id = ?", (dep_id,)).fetchone()
        if live is None:
            raise ValueError("Deposit record not found")
        if live["status"] == "CREDITED":
            return False
        if live["status"] != "CONFIRMING_L1":
            raise ValueError("Deposit is no longer eligible for crediting")

        ts = int(now_ts)
        dep_addr = live["depositor_address"]
        prev_raw_hex = live["raw_tx_hex"]
        amt = int(live["amount_nah"])
        sats_v = int(live["sats_value"])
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
        dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS,
    ):
        """Registers a Pocket deposit & credits 3-conf coins immediately in 0s."""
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
                if (lk["user_address"] == clean_dep and (lk["channel_id"] != "" or lk["withdrawal_id"] != "")) or (
                    lk["user_address"] != clean_dep and int(lk["verified_owner"]) == 1
                ):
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
            owner_op = f"{str(dep_info['owner_input_txid']).lower()}:{int(dep_info['owner_input_vout'])}"
        else:
            owner_op = f"{str(dep_info['input0_txid']).lower()}:{int(dep_info['input0_vout'])}"

        if not confirmed_active:
            lock_exp = ts + PRESIGNED_TTL_SECONDS
            self.lock_user_outpoints_db(cur, clean_dep, (owner_op,), lock_exp, verified_owner=1)
            other_ins = [
                (in_tx, in_vo) for in_tx, in_vo, _ in (dep_info.get("inputs") or ())
                if f"{str(in_tx).lower()}:{int(in_vo)}" != owner_op
            ]
            self.lock_user_outpoints_db(
                cur, clean_dep, other_ins, lock_exp, verified_owner=0, now_ts=ts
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

    def insert_outbound_htlc_route_db(
        self, cur, route_id, source_type, sender_addr, upstream_cid,
        pay_hash_hex, target_ch_id, target_addr, final_recip_addr,
        dest_url, deliver_amount_nah, route_amt, loc_fee, br_fee,
        cltv_expiry, down_cltv, fwd_env_json, emit_ack,
        station_priv32, cfg, now_ts,
    ):
        """Validates target Pocket/2-of-2 room, signs recipient-deadline-accurate lock receipt & inserts htlc_routes."""
        ts = int(now_ts)
        self.assert_hash_available_ro(cur, pay_hash_hex)
        if target_ch_id:
            rch_live = cur.execute(
                "SELECT channel_id, status, station_nah FROM channels WHERE channel_id = ?",
                (target_ch_id,),
            ).fetchone()
            if (
                rch_live is None
                or rch_live["status"] != "ACTIVE"
                or self.available_channel_inbound_nah_ro(cur, rch_live) < int(route_amt)
            ):
                raise ValueError("Target account receiving room changed at the same time — try again")
        else:
            self.assert_recipient_pocket_can_receive_ro(cur, target_addr, route_amt, cfg)
            self.ensure_pocket(cur, target_addr, ts, cfg=cfg)

        signed_local_ack = None
        pub_url = _cfg_val(cfg, "public_url", "")
        if (not dest_url) and bool(pub_url) and ((not target_ch_id) or bool(emit_ack)):
            ack_cltv = int(down_cltv) if int(down_cltv) > 0 else int(cltv_expiry)
            signed_local_ack = sign_htlc_lock_ack(
                pub_url, pay_hash_hex, sender_addr, final_recip_addr,
                deliver_amount_nah, ack_cltv, station_priv32, timestamp=ts,
                allow_loopback_http=_cfg_val(cfg, "allow_loopback_peers", False),
            )
        ack_issued = 1 if signed_local_ack is not None else 0
        init_ack_json = json.dumps(signed_local_ack, separators=(",", ":")) if signed_local_ack is not None else ""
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
            lock_sec = _cfg_val(cfg, "prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS)
            free_v = self.effective_vault_nah(cur, now_ts, lock_sec) - self.total_pocket_liabilities(cur)
            if free_v < jam:
                return False
        return True

    def resolve_route_jam_credit_eligibility_ro(self, cur, rt_row, locked_nah, cfg, now_ts):
        """Computes (raw_jam_nah, can_credit_jam_bool) requiring free Vault nah only when adding net new Pocket liability."""
        if rt_row is None or not (rt_row["dest_station_url"] and rt_row["lock_ack_json"]):
            return 0, False
        hold_f = _cfg_val(cfg, "htlc_hold_fee_nah", DEFAULT_HTLC_HOLD_FEE_NAH)
        max_jam = _cfg_val(cfg, "max_bridge_jam_fee_nah", DEFAULT_MAX_BRIDGE_JAM_FEE_NAH)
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
                lock_sec = _cfg_val(cfg, "prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS)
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
        if tr is not None:
            rec = _format_transfer_record(tr)
        else:
            rec = _sign_ephemeral_receipt(
                tid, rt["sender_address"], clean_r,
                int(rt["amount_nah"]), int(rt["fee_nah"]), 0,
                self._route_settlement_rail(rt),
                int(rt["updated_at"] or now_ts), station_priv32,
            )
        return {**rec, "already_claimed": already}

    def _compute_htlc_cancel_terms_ro(
        self, cur, rt_row, locked_nah, is_acked_to, cfg, ts, can_credit_jam_pocket=None
    ):
        if can_credit_jam_pocket is None:
            _, eff_can_jam = self.resolve_route_jam_credit_eligibility_ro(
                cur, rt_row, locked_nah, cfg, ts
            )
        else:
            eff_can_jam = bool(can_credit_jam_pocket)
        return compute_htlc_cancel_settlement(
            locked_nah, int(rt_row["bridge_fee_nah"]),
            is_acked_bridge_timeout=bool(is_acked_to),
            hold_fee_nah=_cfg_val(cfg, "htlc_hold_fee_nah", DEFAULT_HTLC_HOLD_FEE_NAH),
            max_jam_fee_nah=_cfg_val(cfg, "max_bridge_jam_fee_nah", DEFAULT_MAX_BRIDGE_JAM_FEE_NAH),
            can_credit_jam_pocket=eff_can_jam,
        )

    def _apply_htlc_hold_and_jam_fees_db(self, cur, recipient_addr, terms, cfg, ts):
        jam_nah = int(terms["bridge_jam_fee_nah"])
        if jam_nah > 0:
            self.credit_pocket_balance_db(
                cur, recipient_addr, jam_nah, cfg, ts,
                enforce_floor=False, allow_over_cap=True,
            )
        st_hold = int(terms["station_hold_fee_nah"])
        if st_hold > 0:
            cur.execute(
                "UPDATE station_metrics SET lifetime_earned_fee_nah = lifetime_earned_fee_nah + ? WHERE id = 1",
                (st_hold,),
            )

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
        terms = self._compute_htlc_cancel_terms_ro(
            cur, live, tot_locked, is_acked_to, cfg, ts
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
                enforce_floor=False, allow_over_cap=True,
            )
        self._apply_htlc_hold_and_jam_fees_db(cur, live["recipient_address"], terms, cfg, ts)
        if isinstance(out_terms, dict):
            out_terms.update(terms)
        return True

    def apply_channel_htlc_hold_fees_db(
        self, cur, ch_row, rt_row, resolution, cfg, now_ts, can_credit_jam_pocket=None
    ):
        ts = int(now_ts)
        is_acked_to = bool(
            rt_row["dest_station_url"] and rt_row["lock_ack_json"]
            and (str(resolution).upper() == "TIMEOUT" or rt_row["route_status"] == "DOWNSTREAM_TIMED_OUT")
        )
        terms = self._compute_htlc_cancel_terms_ro(
            cur, rt_row, int(ch_row["htlc_amount_nah"]), is_acked_to, cfg, ts,
            can_credit_jam_pocket=can_credit_jam_pocket,
        )
        self._apply_htlc_hold_and_jam_fees_db(cur, rt_row["recipient_address"], terms, cfg, ts)
        return terms

    def timeout_downstream_htlc_route_db(self, cur, payment_hash_hex, btc_tip, now_ts, cfg=None):
        """Marks a downstream-released or L1-timed-out HTLC route and refunds eligible Pocket senders."""
        ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
        rt_live = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph,)).fetchone()
        if rt_live is None or rt_live["preimage_hex"] != "" or rt_live["route_status"] in ("SETTLED", "CANCELLED"):
            return False

        ts = int(now_ts)
        if rt_live["source_type"] == "CHANNEL":
            up_open = bool(
                rt_live["upstream_channel_id"]
                and cur.execute(
                    f"SELECT 1 FROM channels WHERE channel_id = ? "
                    f"AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} LIMIT 1",
                    (rt_live["upstream_channel_id"],),
                ).fetchone()
            )
            next_rt_st = "DOWNSTREAM_TIMED_OUT" if up_open else "CANCELLED"
        else:
            next_rt_st = "DOWNSTREAM_TIMED_OUT"

        cur.execute(
            "UPDATE htlc_routes SET route_status = ?, updated_at = ? "
            "WHERE payment_hash_hex = ? AND preimage_hex = '' AND route_status != 'CANCELLED'",
            (next_rt_st, ts, ph),
        )
        if rt_live["source_type"] == "POCKET":
            tip = int(btc_tip or 0)
            if not route_has_lock_ack(rt_live) or (tip >= RUNE_BLOCK and tip >= int(rt_live["upstream_cltv"])):
                self.refund_pocket_route_db(cur, rt_live, ts, cfg=cfg)
        return True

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

    # === 5. LOCK SWEEPS, OPEN/CLOSE/WITHDRAWAL/VAULT ROLLBACKS & REORGS ===
    def _abort_prepared_withdrawals_db(self, cur, max_expires_at=None):
        if max_expires_at is None:
            rows = cur.execute(
                "SELECT withdrawal_id, vault_outpoints_json, vault_sat_outpoints_json "
                "FROM pending_withdrawals WHERE status = 'PREPARED'"
            ).fetchall()
        else:
            rows = cur.execute(
                "SELECT withdrawal_id, vault_outpoints_json, vault_sat_outpoints_json "
                "FROM pending_withdrawals WHERE status = 'PREPARED' AND expires_at <= ?",
                (int(max_expires_at),),
            ).fetchall()
        for pw in rows:
            wid = pw["withdrawal_id"]
            self.unlock_vault_outpoints_db(
                cur,
                json.loads(pw["vault_outpoints_json"] or "[]"),
                json.loads(pw["vault_sat_outpoints_json"] or "[]"),
            )
            cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
            cur.execute(
                "DELETE FROM pending_withdrawals WHERE withdrawal_id = ? AND status = 'PREPARED'",
                (wid,),
            )

    def abort_presigned_dual_open_db(
        self, cur, cid, ch_row, draft, pause_until, now_ts,
        apply_eviction_cooldown=False, cfg=None,
    ):
        ts = int(now_ts)
        pause = max(ts, int(pause_until))
        self.unlock_vault_outpoints_db(cur, (draft or {}).get("vault_outpoints") or ())
        cur.execute(
            "UPDATE user_outpoint_locks SET channel_id = '', locked_until = MAX(locked_until, ?) "
            "WHERE channel_id = ?",
            (pause, str(cid)),
        )
        self.apply_pocket_cooldown_db(
            cur, ch_row["user_address"], pause, ts,
            full_cooldown=bool(apply_eviction_cooldown), cfg=cfg,
        )
        cur.execute("DELETE FROM channels WHERE channel_id = ? AND status = 'PRESIGNED_DUAL'", (str(cid),))

    def sweep_expired_locks(self, cur, now_ts, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS, cfg=None):
        ts = int(now_ts)
        dual_cut = ts - int(dual_lock_sec)
        pres_cut = ts - PRESIGNED_TTL_SECONDS

        for r in cur.execute(
            "SELECT * FROM channels WHERE status = 'PRESIGNED_DUAL' AND created_at <= ?",
            (dual_cut,),
        ).fetchall():
            draft = json.loads(r["open_draft_json"] or "{}") if r["open_draft_json"] else {}
            self.abort_presigned_dual_open_db(
                cur, r["channel_id"], r, draft, ts, ts, apply_eviction_cooldown=False, cfg=cfg
            )

        for r in cur.execute(
            "SELECT channel_id FROM channels WHERE status = 'PRESIGNED' AND created_at <= ?",
            (pres_cut,),
        ).fetchall():
            self.delete_presigned_channel_db(cur, r["channel_id"])

        self._abort_prepared_withdrawals_db(cur, max_expires_at=ts)

        cur.execute("UPDATE vault_utxos SET locked_until = 0 WHERE locked_until > 0 AND locked_until <= ?", (ts,))
        cur.execute("UPDATE sat_utxos SET locked_until = 0 WHERE locked_until > 0 AND locked_until <= ?", (ts,))
        cur.execute(
            "DELETE FROM user_outpoint_locks WHERE locked_until <= ? "
            "AND NOT EXISTS (SELECT 1 FROM channels c WHERE c.channel_id = user_outpoint_locks.channel_id "
            "AND c.status IN ('PRESIGNED', 'PRESIGNED_DUAL')) "
            "AND NOT EXISTS (SELECT 1 FROM pending_withdrawals w WHERE w.withdrawal_id = user_outpoint_locks.withdrawal_id "
            "AND w.status = 'PREPARED')",
            (ts,),
        )

    def sweep_expired_locks_committed(self, now_ts, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS, cfg=None):
        if getattr(self, "read_only", False):
            return
        ts = int(now_ts)
        with self.read_cursor() as rcur:
            has_expired = bool(
                rcur.execute("SELECT 1 FROM vault_utxos WHERE locked_until > 0 AND locked_until <= ? LIMIT 1", (ts,)).fetchone()
                or rcur.execute("SELECT 1 FROM sat_utxos WHERE locked_until > 0 AND locked_until <= ? LIMIT 1", (ts,)).fetchone()
                or rcur.execute("SELECT 1 FROM user_outpoint_locks WHERE locked_until <= ? LIMIT 1", (ts,)).fetchone()
                or rcur.execute("SELECT 1 FROM channels WHERE status = 'PRESIGNED_DUAL' AND created_at <= ? LIMIT 1", (ts - int(dual_lock_sec),)).fetchone()
                or rcur.execute("SELECT 1 FROM channels WHERE status = 'PRESIGNED' AND created_at <= ? LIMIT 1", (ts - PRESIGNED_TTL_SECONDS,)).fetchone()
                or rcur.execute("SELECT 1 FROM pending_withdrawals WHERE status = 'PREPARED' AND expires_at <= ? LIMIT 1", (ts,)).fetchone()
            )
        if not has_expired:
            return
        with self.write_tx() as cur:
            self.sweep_expired_locks(cur, ts, dual_lock_sec=dual_lock_sec, cfg=cfg)

    def finalize_confirmed_dual_open_db(
        self, cur, ch_row, station_priv32, now_ts, activate_channel=False
    ):
        """Promotes shared-open Vault change, clears open_draft_json & records DUAL_OPEN harvest receipt."""
        cid = ch_row["channel_id"]
        f_tx = str(ch_row["funding_txid"]).lower()
        ts = int(now_ts)
        self.promote_origin_vault_coins_db(cur, cid, f_tx)
        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))

        live = cur.execute("SELECT status, open_draft_json FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        raw_draft = (
            live["open_draft_json"]
            if (live is not None and live["open_draft_json"])
            else ch_row["open_draft_json"]
        )
        if activate_channel:
            cur.execute(
                "UPDATE channels SET status = 'ACTIVE', open_draft_json = '', "
                "pending_funding_hex = '', updated_at = ? "
                "WHERE channel_id = ? AND status = 'CONFIRMING_L1'",
                (ts, cid),
            )
        elif live is not None and live["open_draft_json"]:
            cur.execute(
                "UPDATE channels SET open_draft_json = '', pending_funding_hex = '' "
                "WHERE channel_id = ? AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL')",
                (cid,),
            )

        if int(ch_row["inbound_grant_nah"]) > 0 and raw_draft:
            try:
                dmeta = json.loads(raw_draft)
            except ValueError:
                dmeta = {}
            raw_fee = max(0, int(dmeta.get("station_fee_sats", 0)))
            st_fee = raw_fee if raw_fee >= INTERNAL_CARRIER_SATS else 0
            user_dep_nah = max(0, int(ch_row["total_nah"]) - int(ch_row["inbound_grant_nah"]))
            if st_fee > 0 or user_dep_nah > 0:
                self.record_signed_transfer(
                    cur, cid, ch_row["user_address"], ch_row["user_address"],
                    user_dep_nah, 0, "DUAL_OPEN", station_priv32, ts,
                    station_fee_sats=st_fee,
                )

    def rollback_single_open_db(self, cur, cid, now_ts, cfg=None):
        """Rolls back a failed single-funded PRESIGNED or CONFIRMING_L1 open without blacklisting the user coin."""
        cid_s = str(cid or "").strip()
        live = cur.execute(
            "SELECT status, inbound_grant_nah FROM channels WHERE channel_id = ?",
            (cid_s,),
        ).fetchone()
        if (
            live is None
            or int(live["inbound_grant_nah"]) > 0
            or live["status"] not in ("PRESIGNED", "CONFIRMING_L1")
        ):
            return False

        ts = int(now_ts)
        self.release_unpulled_channel_routes(
            cur, cid_s, ts, cfg=cfg, include_downstream_locked=True
        )
        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid_s,))
        cur.execute(
            "UPDATE channels SET status = 'INVALID_FUNDING', open_draft_json = '', "
            "pending_funding_hex = '', closed_at = ?, updated_at = ? "
            "WHERE channel_id = ? AND status IN ('PRESIGNED', 'CONFIRMING_L1')",
            (ts, ts, cid_s),
        )
        return cur.rowcount == 1

    def rollback_dual_open_db(
        self, cur, ch_row, user_rbf_evicted, now_ts, unspent_vault_meta=(), cfg=None
    ):
        """Rolls back a failed CONFIRMING_L1 shared open without overwriting active/closed accounts."""
        cid = ch_row["channel_id"]
        live = cur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        if live is None or live["status"] not in ("PRESIGNED", "PRESIGNED_DUAL", "CONFIRMING_L1"):
            return False

        f_tx = str(ch_row["funding_txid"]).lower()
        f_vo = int(ch_row["funding_vout"])
        ts = int(now_ts)

        self.release_unpulled_channel_routes(cur, cid, ts, cfg=cfg, include_downstream_locked=True)
        self.purge_unconfirmed_origin_coins_db(cur, cid, f_tx)
        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))
        self.restore_unspent_vault_coins_db(cur, ts, nah_metas=unspent_vault_meta)

        if int(ch_row["inbound_grant_nah"]) > 0:
            cur.execute(
                "INSERT OR IGNORE INTO blacklisted_outpoints (outpoint, reason, created_at) "
                "VALUES (?, 'INVALID_FUNDING', ?)",
                (f"{f_tx}:{f_vo}", ts),
            )
            if user_rbf_evicted:
                self.apply_pocket_cooldown_db(
                    cur, ch_row["user_address"], ts + EVICTION_PENALTY_SECONDS,
                    ts, full_cooldown=True, cfg=cfg,
                )

        cur.execute(
            "UPDATE channels SET status = 'INVALID_FUNDING', open_draft_json = '', "
            "pending_funding_hex = '', closed_at = ?, updated_at = ? "
            "WHERE channel_id = ? AND status IN ('PRESIGNED', 'PRESIGNED_DUAL', 'CONFIRMING_L1')",
            (ts, ts, cid),
        )
        return cur.rowcount == 1

    def release_unpulled_channel_routes(
        self, cur, cid, now_ts, cfg=None,
        include_downstream_locked=False, allow_channel_source_detach=True,
    ):
        """Releases un-acked routes targeting cid; detaches or holds lock-receipt-backed routes until expiry."""
        ts = int(now_ts)
        st_sql = "('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')" if include_downstream_locked else "('UPSTREAM_LOCKED')"
        rows = cur.execute(
            f"SELECT * FROM htlc_routes WHERE recipient_channel_id = ? "
            f"AND route_status IN {st_sql} AND preimage_hex = ''",
            (str(cid),),
        ).fetchall()

        lock_sec = _cfg_val(cfg, "prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS)

        for rt in rows:
            ph = rt["payment_hash_hex"]
            cur_st = rt["route_status"]
            if route_has_lock_ack(rt):
                can_detach = (rt["source_type"] == "POCKET")
                if not can_detach and bool(allow_channel_source_detach):
                    free_v = self.effective_vault_nah(cur, ts, lock_sec) - self.total_pocket_liabilities(cur)
                    can_detach = (free_v >= int(rt["amount_nah"]))
                if can_detach:
                    cur.execute(
                        f"UPDATE htlc_routes SET recipient_channel_id = '', route_status = 'DOWNSTREAM_LOCKED', "
                        f"updated_at = ? WHERE payment_hash_hex = ? AND route_status IN {st_sql} AND preimage_hex = ''",
                        (ts, ph),
                    )
                elif cur_st == "DOWNSTREAM_LOCKED":
                    cur.execute(
                        "UPDATE htlc_routes SET route_status = 'UPSTREAM_LOCKED', updated_at = ? "
                        "WHERE payment_hash_hex = ? AND route_status = 'DOWNSTREAM_LOCKED' AND preimage_hex = ''",
                        (ts, ph),
                    )
                continue

            if rt["source_type"] == "POCKET":
                self.refund_pocket_route_db(cur, rt, ts, cfg=cfg)
            else:
                up_open = cur.execute(
                    f"SELECT 1 FROM channels WHERE channel_id = ? "
                    f"AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} LIMIT 1",
                    (rt["upstream_channel_id"],),
                ).fetchone()
                next_st = "DOWNSTREAM_TIMED_OUT" if up_open is not None else "CANCELLED"
                cur.execute(
                    f"UPDATE htlc_routes SET route_status = ?, updated_at = ? "
                    f"WHERE payment_hash_hex = ? AND route_status IN {st_sql} AND preimage_hex = ''",
                    (next_st, ts, ph),
                )

    def reclaim_unspent_closing_sats_db(self, cur, ch_row, unspent_ops, now_ts):
        cid = ch_row["channel_id"]
        ts = int(now_ts)
        self.purge_unconfirmed_origin_coins_db(cur, cid, sats_only=True)
        self.purge_unconfirmed_origin_coins_db(cur, f"1p1c_{cid}", sats_only=True)
        self.restore_unspent_vault_coins_db(cur, ts, sat_tuples=unspent_ops)
        cur.execute(
            "UPDATE channels SET closing_sat_reconciled = 1, closing_sat_outpoint = '', updated_at = ? "
            "WHERE channel_id = ?",
            (ts, cid),
        )

    def register_recycled_close_outputs_db(
        self, cur, origin_tag, txid, v_nah_out, v_sat_out,
        confirmed_l1=1, now_ts=0, purge_siblings=True,
    ):
        tag = str(origin_tag or "")
        tx_low = str(txid).strip().lower()
        ts = int(now_ts)
        conf_i = 1 if confirmed_l1 else 0
        if purge_siblings and tag:
            self.purge_unconfirmed_origin_coins_db(cur, tag)

        if isinstance(v_nah_out, dict) and int(v_nah_out.get("nah_amount", 0)) > 0:
            self.upsert_vault_nah_utxo_db(
                cur, tx_low, int(v_nah_out["vout"]),
                int(v_nah_out["nah_amount"]), int(v_nah_out["sats_value"]),
                confirmed_l1=conf_i, origin_id=("" if conf_i else tag),
                now_ts=ts, skip_if_spent=True,
            )
        if isinstance(v_sat_out, dict) and int(v_sat_out.get("sats_value", 0)) >= INTERNAL_CARRIER_SATS:
            self.upsert_vault_sat_utxo_db(
                cur, tx_low, int(v_sat_out["vout"]), int(v_sat_out["sats_value"]),
                confirmed_l1=conf_i, origin_id=("" if conf_i else tag),
                now_ts=ts, skip_if_spent=True,
            )

    @staticmethod
    def demote_reorged_channel_sats_db(cur, ch_row):
        cid = ch_row["channel_id"]
        txids = {
            str(ch_row[col]).lower()
            for col in ("closing_txid", "station_delayed_swept_txid", "htlc_swept_txid")
            if is_hex64(ch_row[col])
        }
        for jcol in ("closing_sat_change_json", "station_delayed_changes_json", "htlc_changes_json"):
            for c in parse_change_candidates_json(ch_row[jcol]):
                txids.add(c["txid"])
        for rev in cur.execute(
            "SELECT swept_penalty_txid, penalty_changes_json FROM revocations WHERE channel_id = ?",
            (cid,),
        ).fetchall():
            if is_hex64(rev[0]):
                txids.add(str(rev[0]).lower())
            for c in parse_change_candidates_json(rev[1]):
                txids.add(c["txid"])

        reorg_tag = f"reorg_{cid}"
        for tx_l in txids:
            cur.execute(
                "UPDATE vault_utxos SET confirmed_l1 = 0, mempool_depth = ?, origin_id = ? WHERE txid = ?",
                (REORG_DEMOTED_MEMPOOL_DEPTH, reorg_tag, tx_l),
            )
            cur.execute(
                "UPDATE sat_utxos SET confirmed_l1 = 0, origin_id = ? WHERE txid = ?",
                (reorg_tag, tx_l),
            )

    @staticmethod
    def is_origin_reverted_ro(cur, origin_id, txid=""):
        orig = str(origin_id or "").strip()
        tx_l = str(txid or "").strip().lower()
        checks = (
            ("vault_txs", "vtx_id", "txid", "status = 'REVERTED'"),
            ("pending_withdrawals", "withdrawal_id", "txid", "status IN ('EVICTED_REVERTED', 'FAILED')"),
            ("channels", "channel_id", "funding_txid", "status = 'INVALID_FUNDING'"),
        )
        for tbl, id_col, tx_col, st_sql in checks:
            if orig and cur.execute(f"SELECT 1 FROM {tbl} WHERE {id_col} = ? AND {st_sql} LIMIT 1", (orig,)).fetchone():
                return True
            if is_hex64(tx_l) and cur.execute(f"SELECT 1 FROM {tbl} WHERE {tx_col} = ? AND {st_sql} LIMIT 1", (tx_l,)).fetchone():
                return True
        return False

    def revert_evicted_withdrawal_db(
        self, cur, w_row, unspent_vault_meta, user_conflict, now_ts,
        unspent_vault_sat_meta=(), cfg=None, unspent_user_sat_ops=(),
    ):
        wid = w_row["withdrawal_id"]
        live = cur.execute("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)).fetchone()
        if live is None or live["status"] not in ("BROADCASTING", "COMPLETED"):
            return False

        ts = int(now_ts)
        w_tx = str(live["txid"]).lower()
        u_addr = live["user_address"]

        cur.execute(
            "UPDATE pending_withdrawals SET status = 'EVICTED_REVERTED', raw_tx_hex = '' "
            "WHERE withdrawal_id = ? AND status IN ('BROADCASTING', 'COMPLETED')",
            (wid,),
        )
        if cur.rowcount != 1:
            return False

        self.purge_unconfirmed_origin_coins_db(cur, wid, w_tx)
        self.restore_unspent_vault_coins_db(
            cur, ts,
            nah_metas=unspent_vault_meta,
            sat_metas=unspent_vault_sat_meta,
            user_ops=unspent_user_sat_ops,
        )

        tot_ref = int(live["amount_nah"]) + int(live["operator_fee_nah"])
        if tot_ref > 0:
            self.credit_pocket_balance_db(
                cur, u_addr, tot_ref, cfg, ts,
                enforce_floor=False, allow_over_cap=True,
            )

        if int(live["is_sponsored"]):
            spons_drain = EXTERNAL_CARRIER_SATS + max(0, int(live["fee_sats"]))
            cur.execute(
                "UPDATE station_metrics SET "
                "lifetime_vault_miner_fees_sats = MAX(0, lifetime_vault_miner_fees_sats - ?) "
                "WHERE id = 1",
                (spons_drain,),
            )

        tr = cur.execute("SELECT * FROM transfers WHERE transfer_id = ? LIMIT 1", (wid,)).fetchone()
        if tr is not None:
            cur.execute("DELETE FROM transfers WHERE transfer_id = ?", (wid,))
            cur.execute(
                "UPDATE station_metrics SET "
                "lifetime_transfers_count = MAX(0, lifetime_transfers_count - 1), "
                "lifetime_volume_nah = MAX(0, lifetime_volume_nah - ?), "
                "lifetime_earned_fee_nah = MAX(0, lifetime_earned_fee_nah - ?), "
                "lifetime_earned_fee_sats = MAX(0, lifetime_earned_fee_sats - ?) "
                "WHERE id = 1",
                (int(tr["amount_nah"]), int(tr["operator_fee_nah"]), int(tr["station_fee_sats"])),
            )

        if user_conflict:
            self.apply_pocket_cooldown_db(
                cur, u_addr, ts + EVICTION_PENALTY_SECONDS, ts, full_cooldown=True, cfg=cfg
            )
        return True

    def commit_vault_tx_db(
        self, cur, vtx_id, tx_kind, plan, meta_json, now_ts,
        dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS, announced_url="",
    ):
        ts = int(now_ts)
        kind = str(tx_kind).strip().upper()
        vid = str(vtx_id).strip().lower()
        tx_l = str(plan["txid"]).strip().lower()
        spent_ops = list(
            plan.get("spent_outpoints")
            or ([plan["spent_sat_outpoint"]] if plan.get("spent_sat_outpoint") else ())
        )

        nah_outs = list(plan.get("split_packets") or ())
        for single_k in ("nah_change_output", "merged_nah_packet"):
            if isinstance(plan.get(single_k), dict):
                nah_outs.append(plan[single_k])

        self.spend_and_recycle_vault_coins_db(
            cur, tx_l, ts,
            vault_ops=spent_ops, sat_ops=spent_ops,
            nah_changes=nah_outs,
            sat_recycle=plan.get("sat_change_output"),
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
        cur.execute(
            "UPDATE station_metrics SET "
            "total_cold_swept_nahs = total_cold_swept_nahs + ?, "
            "total_cold_swept_sats = total_cold_swept_sats + ?, "
            "lifetime_vault_miner_fees_sats = lifetime_vault_miner_fees_sats + ? "
            "WHERE id = 1",
            (swept_n, swept_s, fee_s),
        )
        if kind == "BEACON_ANNOUNCE" and str(announced_url or "").strip():
            cur.execute(
                "UPDATE station_metrics SET announced_beacon_url = ? WHERE id = 1",
                (str(announced_url).strip(),),
            )
        if self.effective_vault_nah(cur, ts, dual_lock_sec) < self.total_pocket_liabilities(cur):
            raise ValueError("Station Vault maintenance transaction would reduce Vault nah below 1-for-1 user Pocket balances")

    def revert_vault_tx_db(self, cur, vtx_row, now_ts, unspent_ops_set=()):
        vid = vtx_row["vtx_id"]
        live = cur.execute("SELECT * FROM vault_txs WHERE vtx_id = ?", (vid,)).fetchone()
        if live is None or live["status"] != "MEMPOOL":
            return False

        ts = int(now_ts)
        v_tx = str(live["txid"]).lower()
        cur.execute(
            "UPDATE vault_txs SET status = 'REVERTED', raw_tx_hex = '', updated_at = ? "
            "WHERE vtx_id = ? AND status = 'MEMPOOL'",
            (ts, vid),
        )
        if cur.rowcount != 1:
            return False

        self.purge_unconfirmed_origin_coins_db(cur, vid, v_tx)
        if live["tx_kind"] != "REFUND":
            cur.execute(
                "UPDATE station_metrics SET "
                "total_cold_swept_nahs = MAX(0, total_cold_swept_nahs - ?), "
                "total_cold_swept_sats = MAX(0, total_cold_swept_sats - ?), "
                "lifetime_vault_miner_fees_sats = MAX(0, lifetime_vault_miner_fees_sats - ?) "
                "WHERE id = 1",
                (int(live["swept_nah"]), int(live["swept_sats"]), int(live["fee_sats"])),
            )
        if live["tx_kind"] == "BEACON_ANNOUNCE":
            cur.execute("UPDATE station_metrics SET announced_beacon_url = '' WHERE id = 1")

        unspent_low = {str(op).lower() for op in (unspent_ops_set or ())}
        try:
            pm = json.loads(live["parent_meta_json"] or "{}")
        except ValueError:
            pm = {}

        if isinstance(pm, dict) and unspent_low:
            nah_cands = list(pm.get("nah_inputs") or ())
            if isinstance(pm.get("lump"), dict):
                nah_cands.append(pm["lump"])
            unspent_nah = [
                nm for nm in nah_cands
                if isinstance(nm, dict) and str(nm.get("outpoint") or "").lower() in unspent_low
            ]
            unspent_sats = [
                sm for sm in (pm.get("sats") or ())
                if isinstance(sm, dict) and str(sm.get("outpoint") or "").lower() in unspent_low
            ]
            self.restore_unspent_vault_coins_db(
                cur, ts, nah_metas=unspent_nah, sat_metas=unspent_sats
            )
        return True

    @staticmethod
    def record_refund_broadcast_db(
        cur, vtx_id, parent_op, ref_txid, raw_ref_hex, fee_sats, accepted,
        now_ts, funding_address="",
    ):
        ts = int(now_ts)
        vid = str(vtx_id).strip().lower()
        tx_l = str(ref_txid).strip().lower()
        ex = cur.execute("SELECT parent_meta_json FROM vault_txs WHERE vtx_id = ?", (vid,)).fetchone()
        next_meta = append_refund_candidate_json(
            (ex[0] if ex is not None else ""), tx_l, int(fee_sats),
            funding_address=funding_address,
        )
        raw_store = "" if not accepted and ex is not None else str(raw_ref_hex or "")
        if ex is None:
            cur.execute(
                "INSERT INTO vault_txs (vtx_id, tx_kind, txid, raw_tx_hex, parent_outpoint, "
                "parent_meta_json, swept_nah, swept_sats, fee_sats, status, created_at, updated_at) "
                "VALUES (?, 'REFUND', ?, ?, ?, ?, 0, 0, ?, 'MEMPOOL', ?, ?)",
                (vid, tx_l, raw_store, str(parent_op).lower(), next_meta, int(fee_sats), ts, ts),
            )
        else:
            cur.execute(
                "UPDATE vault_txs SET txid = ?, raw_tx_hex = ?, parent_meta_json = ?, "
                "fee_sats = ?, status = 'MEMPOOL', updated_at = ? WHERE vtx_id = ?",
                (tx_l, raw_store, next_meta, int(fee_sats), ts, vid),
            )

    # === 6. WALLET ACTIVITY, ACCOUNT VIEWS & 1-FOR-1 BACKING BREAKDOWN ===
    def query_por_account_breakdown(self, cur, addr):
        clean = normalize_p2tr_address(addr, "Wallet address")
        p_nah, out_esc, ch_in = self._query_por_liability_components_ro(cur, clean)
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
                f"SELECT * FROM htlc_routes WHERE sender_address = ? AND {_POR_OUTBOUND_POCKET_HTLC_WHERE} "
                f"ORDER BY created_at DESC LIMIT 50",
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
        lock_sec = _cfg_val(cfg, "prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS)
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
    "ABANDONED_BLACKLIST_PRUNE_SECONDS", "BLACKLIST_CHECK_BATCH_LIMIT",
    "BLACKLIST_RECHECK_INTERVAL_SECONDS", "CANCEL_DUAL_OPEN_COOLDOWN_SECONDS",
    "CANCEL_WITHDRAW_COOLDOWN_SECONDS", "EVICTION_PENALTY_SECONDS",
    "MICRO_RECEIPT_RETENTION_SECONDS", "NOT_CONFIRMING_S_DEPOSIT_SQL",
    "NOT_CONFIRMING_V_DEPOSIT_SQL", "PRESIGNED_TTL_SECONDS",
    "REORG_WATCH_WINDOW_SECONDS", "SINGLE_OPEN_MISSING_TTL_SECONDS",
    "StationPocketsMixin", "TERMINAL_RETENTION_SECONDS",
]


if __name__ == "__main__":
    print(f"nah_back_pockets.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
