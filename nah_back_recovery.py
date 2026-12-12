#!/usr/bin/env python3
"""
nah_back_recovery.py (v8.0 — Crash/Snapshot Recovery, Rollbacks & L1 Pruning)
Recovery, rollback, and lifecycle maintenance mixin (StationRecoveryMixin,
inheriting StationPocketsMixin) plus pure unknown-Vault-spend inspector
(inspect_unknown_vault_spend_tx): handles 32-hop edict-order idempotent
post-snapshot Vault spend classification (preserving carrier-accreted,
shared-open, and 1P1C priority fee-bump satoshis and nah change without external
inflation), one-shot backup-restore safety holds (+1,024 Pocket counter jumps,
STALE_BACKUP_HOLD account freezes, offline-safe lock-receipt route handling,
and 24-hour Cold-sweep holds), race-safe single-open and shared-open rollbacks,
early-closed shared-open fee finalization, cap-exempt evicted withdrawal and
treasury reversions, reorg coin demotions and reorged unclaimed-inflow cleanup,
multi-batch Day-1 bootstrap-aware L1 Vault reconciliation, 2-hour post-reorg
raw-hex stripping, and 30-day SQLite pruning.
Requires Files 1, 2, and 5 (nah_back_keys, nah_back_rules, nah_back_pockets).
"""

import json

from nah_back_keys import (
    BEACON_ADDRESS, BEACON_SPK, DEFAULT_COLD_ADDRESS, DEFAULT_L1_EXIT_FEE_SATS,
    DEFAULT_SEND_FEE_PPM, EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS,
    P2A_SPK, REORG_DEMOTED_MEMPOOL_DEPTH, SNAPSHOT_NONCE_JUMP,
    SNAPSHOT_RESTORE_HOLD_SECONDS, STATION_VERSION,
    TERMINAL_CHANNEL_STATUSES_SQL, allocate_runestone_nah_outputs,
    encode_bech32m_p2tr, is_hex64, lift_x, parse_raw_segwit_tx, sha256,
)
from nah_back_rules import (
    append_refund_candidate_json, compute_pocket_grandfather_after_debit,
    parse_change_candidates_json, route_has_lock_ack,
)
from nah_back_pockets import (
    DUAL_OPEN_LOCK_SECONDS, EVICTION_PENALTY_SECONDS,
    MICRO_RECEIPT_RETENTION_SECONDS, PRESIGNED_TTL_SECONDS,
    StationPocketsMixin,
)

# ==============================================================================
# IMMUTABLE & TIMING CONSTANTS
# ==============================================================================
CANCEL_DUAL_OPEN_COOLDOWN_SECONDS = 30
SINGLE_OPEN_MISSING_TTL_SECONDS = 1_800
REORG_WATCH_WINDOW_SECONDS = 7_200
BLACKLIST_RECHECK_INTERVAL_SECONDS = 3_600
BLACKLIST_CHECK_BATCH_LIMIT = 64
ABANDONED_BLACKLIST_PRUNE_SECONDS = 7 * 86_400
TERMINAL_RETENTION_SECONDS = 30 * 86_400


# === 1. UNKNOWN POST-SNAPSHOT & PEER-CHURN VAULT SPEND INSPECTOR ===
def inspect_unknown_vault_spend_tx(
    raw_tx_hex, input_vault_nah, input_vault_sats, vault_pubkey32,
    all_inputs_vault=True, forbidden_addrs=(), all_inputs_trusted=False,
    next_mempool_depth=1, external_input_nah=0, all_inputs_nah_known=False,
):
    """Classifies Vault nah/sat change, confirmed-backed bond sats & external payouts in exact ord edict order."""
    parsed = parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=True)
    outs = parsed["outputs"]
    vault_spk = b"\x51\x20" + bytes(vault_pubkey32)
    vault_addr = encode_bech32m_p2tr(vault_pubkey32)

    blocked = {BEACON_ADDRESS, vault_addr}
    for fa in (forbidden_addrs or ()):
        if isinstance(fa, str) and fa.strip():
            blocked.add(fa.strip().lower())

    in_nah = max(0, int(input_vault_nah))
    in_sats = max(0, int(input_vault_sats))
    ext_in_nah = 0 if all_inputs_vault else max(0, int(external_input_nah))
    tot_known_nah = in_nah + ext_in_nah
    exact_nah = bool(all_inputs_vault or all_inputs_nah_known)

    rs_known = allocate_runestone_nah_outputs(outs, input_nah=tot_known_nah)
    if exact_nah:
        rs_open = None
        multi_open = False
        tainted_vouts = set(rs_known["non_nah_vouts"])
    else:
        rs_open = allocate_runestone_nah_outputs(outs, input_nah=None)
        multi_open = len(rs_open["open_vouts"]) > 1
        tainted_vouts = (
            set(rs_known["non_nah_vouts"])
            | set(rs_open["non_nah_vouts"])
            | set(rs_open["open_vouts"])
            | {vo for vo, a in rs_open["alloc"].items() if int(a) > 0}
        )

    rem_vault_nah_cap = in_nah
    credited_vault_nah_total = 0
    vault_nah_outs, vault_sat_outs, all_vault_outs, raw_ext_cands = [], [], [], []
    tot_out_sats = 0
    raw_vault_return_sats = 0

    for idx, (sats_v, spk_b) in enumerate(outs):
        sats_i = int(sats_v)
        tot_out_sats += sats_i
        spk_bytes = bytes(spk_b)
        if spk_bytes.startswith(b"\x6a") or spk_bytes in (P2A_SPK, BEACON_SPK):
            continue

        if rs_known["status"] != "CENOTAPH" and idx not in rs_known["non_nah_vouts"]:
            raw_amt = (
                0 if (not exact_nah and multi_open and idx in rs_open["open_vouts"])
                else int(rs_known["alloc"].get(idx, 0))
            )
        else:
            raw_amt = 0

        if spk_bytes == vault_spk:
            if sats_i >= INTERNAL_CARRIER_SATS:
                raw_vault_return_sats += sats_i
                all_vault_outs.append({"vout": idx, "sats_value": sats_i})
            credited_nah = raw_amt if all_inputs_vault else min(rem_vault_nah_cap, raw_amt)
            if credited_nah > 0 and sats_i >= INTERNAL_CARRIER_SATS and idx not in rs_known["non_nah_vouts"]:
                if not all_inputs_vault:
                    rem_vault_nah_cap = max(0, rem_vault_nah_cap - credited_nah)
                amt_v = min(in_nah, credited_nah)
                credited_vault_nah_total += amt_v
                vault_nah_outs.append({
                    "vout": idx,
                    "nah_amount": amt_v,
                    "sats_value": sats_i,
                })
            elif raw_amt == 0 and idx not in tainted_vouts and sats_i >= INTERNAL_CARRIER_SATS:
                vault_sat_outs.append({"vout": idx, "sats_value": sats_i})
            continue

        if (
            raw_amt > 0
            and len(spk_bytes) == 34
            and spk_bytes[:2] == b"\x51\x20"
            and lift_x(spk_bytes[2:]) is not None
        ):
            addr_s = encode_bech32m_p2tr(spk_bytes[2:])
            if addr_s not in blocked and sats_i >= EXTERNAL_CARRIER_SATS:
                raw_ext_cands.append((idx, addr_s, raw_amt, sats_i))

    rem_vault_outflow = max(0, in_nah - credited_vault_nah_total)
    ext_payouts = []
    for idx, addr_s, raw_amt, sats_i in raw_ext_cands:
        if rem_vault_outflow <= 0:
            break
        ext_amt = min(rem_vault_outflow, raw_amt)
        rem_vault_outflow -= ext_amt
        if ext_amt > 0:
            ext_payouts.append({
                "vout": idx,
                "address": addr_s,
                "nah_amount": ext_amt,
                "sats_value": sats_i,
            })

    backed_return_sats = (
        raw_vault_return_sats if all_inputs_vault else min(in_sats, raw_vault_return_sats)
    )
    fee_sats = max(0, in_sats - tot_out_sats) if all_inputs_vault else 0

    return {
        "txid": parsed["txid"],
        "raw_hex": raw_tx_hex,
        "vsize": int(parsed["vsize"]),
        "inputs": parsed["inputs"],
        "spent_outpoints": [f"{in_tx}:{int(in_vo)}" for in_tx, in_vo, _ in parsed["inputs"]],
        "vault_nah_outputs": vault_nah_outs,
        "vault_sat_outputs": vault_sat_outs,
        "all_vault_spk_outputs": all_vault_outs,
        "vault_backed_return_sats": backed_return_sats,
        "external_nah_payouts": ext_payouts,
        "all_inputs_trusted": bool(all_inputs_trusted and all_inputs_vault),
        "next_mempool_depth": max(1, int(next_mempool_depth)),
        "fee_sats": fee_sats,
    }


# === 2. CRASH/SNAPSHOT RECOVERY, ROLLBACK & PRUNING MIXIN ===
class StationRecoveryMixin(StationPocketsMixin):
    """Snapshot recovery guards, account/withdrawal rollbacks, reorgs & 30-day pruning."""

    @staticmethod
    def is_restore_hold_active(cur, now_ts):
        row = cur.execute("SELECT restore_hold_until FROM station_metrics WHERE id = 1").fetchone()
        return bool(row is not None and int(row[0]) > int(now_ts))

    def freeze_channel_stale_backup_db(self, cur, cid, now_ts, cfg=None):
        ts = int(now_ts)
        self.release_unpulled_channel_routes(cur, cid, ts, cfg=cfg)
        cur.execute(
            f"UPDATE channels SET status = 'STALE_BACKUP_HOLD', closing_holder = 'STALE_HOLD', "
            f"updated_at = ? WHERE channel_id = ? AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} "
            f"AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL')",
            (ts, str(cid)),
        )
        return cur.rowcount == 1

    @classmethod
    def apply_snapshot_recovery_guards_db(cls, cur, now_ts, cfg=None):
        """Arms +1,024 Pocket counter jumps, STALE_BACKUP_HOLD freezes & 24h Cold-sweep holds."""
        ts = int(now_ts)
        inst = cls if isinstance(cls, StationRecoveryMixin) else cls()

        cur.execute(
            "UPDATE pockets SET next_nonce = next_nonce + ?, updated_at = ?",
            (SNAPSHOT_NONCE_JUMP, ts),
        )

        # Release un-acked incoming channel routes and detach POCKET-sourced acked routes before freezing channels.
        # Keep acked CHANNEL-sourced routes attached until startup Vault sync verifies live free Vault nah.
        unpulled_cids = [
            r[0] for r in cur.execute(
                "SELECT DISTINCT recipient_channel_id FROM htlc_routes "
                "WHERE recipient_channel_id != '' AND route_status = 'UPSTREAM_LOCKED' "
                "AND preimage_hex = ''"
            ).fetchall()
        ]
        for ucid in unpulled_cids:
            inst.release_unpulled_channel_routes(
                cur, ucid, ts, cfg=cfg, allow_channel_source_detach=False
            )

        cur.execute(
            f"UPDATE channels SET status = 'STALE_BACKUP_HOLD', closing_holder = 'STALE_HOLD', "
            f"updated_at = ? WHERE status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} "
            f"AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL')",
            (ts,),
        )
        frozen_cnt = max(0, int(cur.rowcount))

        # Abort unbroadcast PRESIGNED / PRESIGNED_DUAL drafts and unlock their Vault packets
        for dr in cur.execute(
            "SELECT channel_id, open_draft_json FROM channels WHERE status IN ('PRESIGNED', 'PRESIGNED_DUAL')"
        ).fetchall():
            if dr["open_draft_json"]:
                try:
                    d_obj = json.loads(dr["open_draft_json"])
                    inst.unlock_vault_outpoints_db(cur, d_obj.get("vault_outpoints") or ())
                except ValueError:
                    pass
            cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (dr["channel_id"],))
        cur.execute("DELETE FROM channels WHERE status IN ('PRESIGNED', 'PRESIGNED_DUAL')")

        # Abort unbroadcast PREPARED withdrawals
        for pw in cur.execute(
            "SELECT withdrawal_id, vault_outpoints_json, vault_sat_outpoints_json "
            "FROM pending_withdrawals WHERE status = 'PREPARED'"
        ).fetchall():
            inst.unlock_vault_outpoints_db(
                cur,
                json.loads(pw["vault_outpoints_json"] or "[]"),
                json.loads(pw["vault_sat_outpoints_json"] or "[]"),
            )
            cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (pw["withdrawal_id"],))
        cur.execute("DELETE FROM pending_withdrawals WHERE status = 'PREPARED'")

        # Tag unconfirmed snapshot Vault coins for liveness verification on next Vault sync
        cur.execute(
            "UPDATE vault_utxos SET origin_id = CASE "
            "WHEN origin_id LIKE 'snap_%' THEN origin_id "
            "WHEN origin_id = '' THEN 'snap_utxo' "
            "ELSE 'snap_' || origin_id END "
            "WHERE confirmed_l1 = 0 AND mempool_depth < ?",
            (REORG_DEMOTED_MEMPOOL_DEPTH,),
        )
        cur.execute(
            "UPDATE sat_utxos SET origin_id = CASE "
            "WHEN origin_id LIKE 'snap_%' THEN origin_id "
            "WHEN origin_id = '' THEN 'snap_sat' "
            "ELSE 'snap_' || origin_id END "
            "WHERE confirmed_l1 = 0 AND origin_id NOT LIKE 'reorg_%'"
        )

        hold_until = ts + SNAPSHOT_RESTORE_HOLD_SECONDS
        cur.execute(
            "UPDATE station_metrics SET restore_hold_until = MAX(restore_hold_until, ?) WHERE id = 1",
            (hold_until,),
        )
        return {
            "nonce_jump": SNAPSHOT_NONCE_JUMP,
            "frozen_channels": frozen_cnt,
            "restore_hold_until": hold_until,
        }

    def _clamp_debit_pocket_post_snapshot_db(self, cur, addr, target_debit_nah, cfg, now_ts):
        p_row = cur.execute("SELECT * FROM pockets WHERE address = ?", (addr,)).fetchone()
        if p_row is None or int(p_row["nah_balance"]) <= 0:
            return 0
        cur_bal = int(p_row["nah_balance"])
        deb = min(cur_bal, max(0, int(target_debit_nah)))
        if deb <= 0:
            return 0
        new_bal = cur_bal - deb
        st_ppm = int(getattr(cfg, "send_fee_ppm", DEFAULT_SEND_FEE_PPM)) if cfg is not None else DEFAULT_SEND_FEE_PPM
        st_ex = int(getattr(cfg, "l1_exit_fee_sats", DEFAULT_L1_EXIT_FEE_SATS)) if cfg is not None else DEFAULT_L1_EXIT_FEE_SATS
        new_ppm, new_ex, new_gf = compute_pocket_grandfather_after_debit(
            new_bal, p_row["locked_send_fee_ppm"], p_row["locked_exit_fee_sats"],
            p_row["grandfathered_nah"], deb, st_ppm, st_ex,
        )
        cur.execute(
            "UPDATE pockets SET nah_balance = ?, locked_send_fee_ppm = ?, "
            "locked_exit_fee_sats = ?, grandfathered_nah = ?, updated_at = ? WHERE address = ?",
            (new_bal, new_ppm, new_ex, new_gf, int(now_ts), addr),
        )
        return deb

    def reconcile_post_snapshot_prepared_withdrawal_db(
        self, cur, w_row, station_priv32, now_ts, cfg=None, confirmed_l1=False
    ):
        wid = w_row["withdrawal_id"]
        live = cur.execute("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)).fetchone()
        if live is None or live["status"] != "PREPARED":
            return False

        ts = int(now_ts)
        u_addr = live["user_address"]
        w_tx = str(live["txid"]).lower()
        tot_deb = int(live["amount_nah"]) + int(live["operator_fee_nah"])
        self._clamp_debit_pocket_post_snapshot_db(cur, u_addr, tot_deb, cfg, ts)

        conf_i = 1 if confirmed_l1 else 0
        is_spons = bool(int(live["is_sponsored"]))
        sr = json.loads(live["vault_sat_recycle_json"]) if live["vault_sat_recycle_json"] else None
        self.spend_and_recycle_vault_coins_db(
            cur, w_tx, ts,
            vault_ops=json.loads(live["vault_outpoints_json"] or "[]"),
            sat_ops=json.loads(live["vault_sat_outpoints_json"] or "[]"),
            user_ops=json.loads(live["user_sat_outpoints_json"] or "[]"),
            nah_changes=json.loads(live["vault_nah_changes_json"] or "[]"),
            sat_recycle=sr,
            next_depth=max(1, int(live["vault_next_depth"])),
            trusted_internal=(1 if is_spons else 0),
            confirmed_l1=conf_i,
            origin_id=wid,
        )
        cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))

        next_st = "CONFIRMED_L1" if conf_i else "COMPLETED"
        cur.execute(
            "UPDATE pending_withdrawals SET status = ? WHERE withdrawal_id = ? AND status = 'PREPARED'",
            (next_st, wid),
        )
        if is_spons:
            spons_drain = EXTERNAL_CARRIER_SATS + max(0, int(live["fee_sats"]))
            cur.execute(
                "UPDATE station_metrics SET "
                "lifetime_vault_miner_fees_sats = lifetime_vault_miner_fees_sats + ? "
                "WHERE id = 1",
                (spons_drain,),
            )
        rail = "SPONSORED_WITHDRAW" if is_spons else "POCKET_WITHDRAW"
        st_sats = 0 if is_spons else int(live["station_fee_sats"])
        self.record_signed_transfer(
            cur, wid, u_addr, u_addr, int(live["amount_nah"]),
            int(live["operator_fee_nah"]), rail, station_priv32, ts,
            station_fee_sats=st_sats,
        )
        return True

    def reconcile_post_snapshot_presigned_channel_db(self, cur, ch_row, now_ts):
        cid = ch_row["channel_id"]
        live = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        if live is None or live["status"] not in ("PRESIGNED", "PRESIGNED_DUAL"):
            return False

        ts = int(now_ts)
        f_tx = str(live["funding_txid"]).lower()
        draft = json.loads(live["open_draft_json"] or "{}") if live["open_draft_json"] else {}

        if live["status"] == "PRESIGNED_DUAL":
            u_ops = [
                um["outpoint"] for um in (draft.get("user_inputs_meta") or ())
                if isinstance(um, dict) and um.get("outpoint")
            ]
            self.spend_and_recycle_vault_coins_db(
                cur, f_tx, ts,
                vault_ops=(draft.get("vault_outpoints") or ()),
                user_ops=u_ops,
                nah_changes=draft.get("vault_nah_change_output"),
                sat_recycle=draft.get("vault_sat_recycle_output"),
                next_depth=max(1, int(draft.get("vault_next_depth", 1))),
                trusted_internal=0,
                confirmed_l1=0,
                origin_id=cid,
            )
            slim_draft = json.dumps({
                "user_inputs_meta": draft.get("user_inputs_meta", []),
                "vault_inputs_meta": draft.get("vault_inputs_meta", []),
                "station_fee_sats": int(draft.get("station_fee_sats", 0)),
            }, separators=(",", ":"))
        else:
            slim_draft = ""

        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))
        missing_st_tx = not bool(str(live["latest_station_tx_hex"] or "").strip())
        use_hold = bool(getattr(self, "boot_snapshot_detected", False) or missing_st_tx)
        next_st = "STALE_BACKUP_HOLD" if use_hold else "CONFIRMING_L1"
        next_h = "STALE_HOLD" if use_hold else ""
        cur.execute(
            "UPDATE channels SET status = ?, closing_holder = ?, open_draft_json = ?, updated_at = ? "
            "WHERE channel_id = ? AND status IN ('PRESIGNED', 'PRESIGNED_DUAL')",
            (next_st, next_h, slim_draft, ts, cid),
        )
        return cur.rowcount == 1

    def reconcile_post_snapshot_vault_spend_tx_db(
        self, cur, spend_info, keep_vouts, confirmed_l1, station_priv32, now_ts, cfg=None
    ):
        ts = int(now_ts)
        sp_tx = str(spend_info["txid"]).lower()
        spent_ops = [
            str(op).strip().lower()
            for op in (spend_info.get("spent_outpoints") or ())
            if str(op).strip()
        ]
        if not spent_ops:
            return False

        # Idempotency guard: skip if every spent Vault input was already consumed
        any_live_parent = any(
            cur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
            or cur.execute("SELECT 1 FROM sat_utxos WHERE outpoint = ? LIMIT 1", (op,)).fetchone()
            for op in spent_ops
        )
        if not any_live_parent:
            return False

        keep_set = {int(v) for v in (keep_vouts or ())}
        conf_i = 1 if confirmed_l1 else 0
        orig_tag = "" if conf_i else f"snap_{sp_tx[:16]}"

        kept_nah = [
            o for o in (spend_info.get("vault_nah_outputs") or ())
            if int(o["vout"]) in keep_set
        ]
        self.spend_and_recycle_vault_coins_db(
            cur, sp_tx, ts,
            vault_ops=spent_ops, sat_ops=spent_ops,
            nah_changes=kept_nah,
            next_depth=int(spend_info.get("next_mempool_depth", 1)),
            trusted_internal=(1 if (conf_i or spend_info.get("all_inputs_trusted")) else 0),
            confirmed_l1=conf_i,
            origin_id=orig_tag,
        )
        for s_out in (spend_info.get("vault_sat_outputs") or ()):
            if int(s_out["vout"]) in keep_set:
                self.upsert_vault_sat_utxo_db(
                    cur, sp_tx, s_out["vout"], s_out["sats_value"],
                    confirmed_l1=conf_i, origin_id=orig_tag, now_ts=ts, skip_if_spent=True,
                )

        fee_s = max(0, int(spend_info.get("fee_sats", 0)))
        if fee_s > 0:
            cur.execute(
                "UPDATE station_metrics SET "
                "lifetime_vault_miner_fees_sats = lifetime_vault_miner_fees_sats + ? "
                "WHERE id = 1",
                (fee_s,),
            )

        cold_addr = str(getattr(cfg, "cold_address", DEFAULT_COLD_ADDRESS) or "").strip().lower()
        for ext in (spend_info.get("external_nah_payouts") or ()):
            r_addr = ext["address"]
            if r_addr == cold_addr:
                continue
            tid = sha256(f"snap_exit|{sp_tx}:{int(ext['vout'])}".encode("ascii")).hex()[:32]
            if cur.execute("SELECT 1 FROM transfers WHERE transfer_id = ? LIMIT 1", (tid,)).fetchone():
                continue
            debited = self._clamp_debit_pocket_post_snapshot_db(cur, r_addr, int(ext["nah_amount"]), cfg, ts)
            if debited > 0:
                self.record_signed_transfer(
                    cur, tid, r_addr, r_addr, debited, 0, "POCKET_WITHDRAW", station_priv32, ts
                )
        return True

    # === 3. LOCK SWEEPS, OPEN/CLOSE ROLLBACKS, REORGS & VAULT TX REVERSIONS ===
    def abort_presigned_dual_open_db(
        self, cur, cid, ch_row, draft, pause_until, now_ts,
        apply_eviction_cooldown=False, cfg=None,
    ):
        ts = int(now_ts)
        pause = max(ts, int(pause_until))
        u_addr = ch_row["user_address"]
        v_ops = (draft or {}).get("vault_outpoints") or ()
        self.unlock_vault_outpoints_db(cur, v_ops)

        cur.execute(
            "UPDATE user_outpoint_locks SET channel_id = '', locked_until = MAX(locked_until, ?) "
            "WHERE channel_id = ?",
            (pause, str(cid)),
        )
        self.ensure_pocket(cur, u_addr, ts, cfg=cfg)
        if apply_eviction_cooldown:
            cur.execute(
                "UPDATE pockets SET cooldown_until = MAX(cooldown_until, ?), "
                "withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), updated_at = ? "
                "WHERE address = ?",
                (pause, pause, ts, u_addr),
            )
        else:
            cur.execute(
                "UPDATE pockets SET withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), updated_at = ? "
                "WHERE address = ?",
                (pause, ts, u_addr),
            )
        cur.execute("DELETE FROM channels WHERE channel_id = ? AND status = 'PRESIGNED_DUAL'", (str(cid),))

    def sweep_expired_locks(self, cur, now_ts, dual_lock_sec=DUAL_OPEN_LOCK_SECONDS, cfg=None):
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
            cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (r["channel_id"],))
            cur.execute("DELETE FROM channels WHERE channel_id = ? AND status = 'PRESIGNED'", (r["channel_id"],))

        for pw in cur.execute(
            "SELECT withdrawal_id, vault_outpoints_json, vault_sat_outpoints_json "
            "FROM pending_withdrawals WHERE status = 'PREPARED' AND expires_at <= ?",
            (ts,),
        ).fetchall():
            self.unlock_vault_outpoints_db(
                cur,
                json.loads(pw["vault_outpoints_json"] or "[]"),
                json.loads(pw["vault_sat_outpoints_json"] or "[]"),
            )
            cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (pw["withdrawal_id"],))
            cur.execute(
                "DELETE FROM pending_withdrawals WHERE withdrawal_id = ? AND status = 'PREPARED'",
                (pw["withdrawal_id"],),
            )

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

    def sweep_expired_locks_committed(self, now_ts, dual_lock_sec=DUAL_OPEN_LOCK_SECONDS, cfg=None):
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
        cur.execute(
            "UPDATE vault_utxos SET confirmed_l1 = 1, mempool_depth = 0, trusted_internal = 1, origin_id = '' "
            "WHERE (origin_id = ? OR txid = ?) AND mempool_depth < ?",
            (cid, f_tx, REORG_DEMOTED_MEMPOOL_DEPTH),
        )
        cur.execute(
            "UPDATE sat_utxos SET confirmed_l1 = 1, origin_id = '' "
            "WHERE (origin_id = ? OR txid = ?) AND origin_id NOT LIKE 'reorg_%'",
            (cid, f_tx),
        )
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
        """Rolls back a failed CONFIRMING_L1 open without overwriting active/closed accounts or blacklisting single-funded coins."""
        cid = ch_row["channel_id"]
        live = cur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        if live is None or live["status"] not in ("PRESIGNED", "PRESIGNED_DUAL", "CONFIRMING_L1"):
            return False

        f_tx = str(ch_row["funding_txid"]).lower()
        f_vo = int(ch_row["funding_vout"])
        ts = int(now_ts)

        self.release_unpulled_channel_routes(cur, cid, ts, cfg=cfg, include_downstream_locked=True)
        cur.execute("DELETE FROM vault_utxos WHERE confirmed_l1 = 0 AND (origin_id = ? OR txid = ?)", (cid, f_tx))
        cur.execute("DELETE FROM sat_utxos WHERE confirmed_l1 = 0 AND (origin_id = ? OR txid = ?)", (cid, f_tx))
        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))

        for vm in (unspent_vault_meta or ()):
            op_v = str(vm["outpoint"]).lower()
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op_v,))
            self.upsert_vault_nah_utxo_db(
                cur, vm["txid"], int(vm["vout"]), int(vm["nah_amount"]), int(vm["sats_value"]),
                mempool_depth=int(vm.get("mempool_depth", 0)),
                trusted_internal=int(vm.get("trusted_internal", 1)),
                confirmed_l1=int(vm.get("confirmed_l1", 1)),
                origin_id=str(vm.get("origin_id", "")),
                now_ts=ts, reset_lock=True,
            )

        if int(ch_row["inbound_grant_nah"]) > 0:
            cur.execute(
                "INSERT OR IGNORE INTO blacklisted_outpoints (outpoint, reason, created_at) "
                "VALUES (?, 'INVALID_FUNDING', ?)",
                (f"{f_tx}:{f_vo}", ts),
            )
            if user_rbf_evicted:
                u_addr = ch_row["user_address"]
                self.ensure_pocket(cur, u_addr, ts, cfg=cfg)
                pause = ts + EVICTION_PENALTY_SECONDS
                cur.execute(
                    "UPDATE pockets SET cooldown_until = MAX(cooldown_until, ?), "
                    "withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), updated_at = ? "
                    "WHERE address = ?",
                    (pause, pause, ts, u_addr),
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

        lock_sec = (
            int(getattr(cfg, "prep_lock_seconds", DUAL_OPEN_LOCK_SECONDS))
            if cfg is not None else DUAL_OPEN_LOCK_SECONDS
        )

        for rt in rows:
            ph = rt["payment_hash_hex"]
            cur_st = rt["route_status"]
            has_ack = route_has_lock_ack(rt)

            if has_ack:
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

    @staticmethod
    def purge_unconfirmed_origin_sats(cur, origin_id):
        cur.execute("DELETE FROM sat_utxos WHERE confirmed_l1 = 0 AND origin_id = ?", (str(origin_id),))

    def reclaim_unspent_closing_sats_db(self, cur, ch_row, unspent_ops, now_ts):
        cid = ch_row["channel_id"]
        ts = int(now_ts)
        self.purge_unconfirmed_origin_sats(cur, cid)
        self.purge_unconfirmed_origin_sats(cur, f"1p1c_{cid}")
        for s_tx, s_vo, s_val in (unspent_ops or ()):
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (f"{s_tx}:{int(s_vo)}",))
            self.upsert_vault_sat_utxo_db(
                cur, s_tx, int(s_vo), int(s_val),
                confirmed_l1=1, now_ts=ts, reset_lock=True,
            )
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
            cur.execute("DELETE FROM vault_utxos WHERE confirmed_l1 = 0 AND origin_id = ?", (tag,))
            self.purge_unconfirmed_origin_sats(cur, tag)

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
        txids = set()
        for col in ("closing_txid", "station_delayed_swept_txid", "htlc_swept_txid"):
            if is_hex64(ch_row[col]):
                txids.add(str(ch_row[col]).lower())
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
        if orig:
            if (
                cur.execute("SELECT 1 FROM vault_txs WHERE vtx_id = ? AND status = 'REVERTED' LIMIT 1", (orig,)).fetchone()
                or cur.execute("SELECT 1 FROM pending_withdrawals WHERE withdrawal_id = ? AND status IN ('EVICTED_REVERTED', 'FAILED') LIMIT 1", (orig,)).fetchone()
                or cur.execute("SELECT 1 FROM channels WHERE channel_id = ? AND status = 'INVALID_FUNDING' LIMIT 1", (orig,)).fetchone()
            ):
                return True
        if is_hex64(tx_l):
            if (
                cur.execute("SELECT 1 FROM vault_txs WHERE txid = ? AND status = 'REVERTED' LIMIT 1", (tx_l,)).fetchone()
                or cur.execute("SELECT 1 FROM pending_withdrawals WHERE txid = ? AND status IN ('EVICTED_REVERTED', 'FAILED') LIMIT 1", (tx_l,)).fetchone()
                or cur.execute("SELECT 1 FROM channels WHERE funding_txid = ? AND status = 'INVALID_FUNDING' LIMIT 1", (tx_l,)).fetchone()
            ):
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

        cur.execute("DELETE FROM vault_utxos WHERE confirmed_l1 = 0 AND (origin_id = ? OR txid = ?)", (wid, w_tx))
        cur.execute("DELETE FROM sat_utxos WHERE confirmed_l1 = 0 AND (origin_id = ? OR txid = ?)", (wid, w_tx))

        for vm in (unspent_vault_meta or ()):
            op_v = str(vm["outpoint"]).lower()
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op_v,))
            self.upsert_vault_nah_utxo_db(
                cur, vm["txid"], int(vm["vout"]), int(vm["nah_amount"]), int(vm["sats_value"]),
                mempool_depth=int(vm.get("mempool_depth", 0)),
                trusted_internal=int(vm.get("trusted_internal", 1)),
                confirmed_l1=int(vm.get("confirmed_l1", 1)),
                origin_id=str(vm.get("origin_id", "")),
                now_ts=ts, reset_lock=True,
            )
        for sm in (unspent_vault_sat_meta or ()):
            op_s = str(sm["outpoint"]).lower()
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op_s,))
            self.upsert_vault_sat_utxo_db(
                cur, sm["txid"], int(sm["vout"]), int(sm["sats_value"]),
                confirmed_l1=int(sm.get("confirmed_l1", 1)),
                origin_id=str(sm.get("origin_id", "")),
                now_ts=ts, reset_lock=True,
            )
        for uop in (unspent_user_sat_ops or ()):
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (str(uop).lower(),))

        tot_ref = int(live["amount_nah"]) + int(live["operator_fee_nah"])
        if tot_ref > 0:
            self.credit_pocket_balance_db(
                cur, u_addr, tot_ref, cfg, ts,
                enforce_floor=False, allow_over_cap=True, restore_grandfathered=True,
                restored_gf_nah=int(live["gf_nah_locked"]),
                restored_ppm=int(live["gf_send_ppm"]),
                restored_exit_sats=int(live["gf_exit_sats"]),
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
            pause = ts + EVICTION_PENALTY_SECONDS
            cur.execute(
                "UPDATE pockets SET cooldown_until = MAX(cooldown_until, ?), "
                "withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), updated_at = ? "
                "WHERE address = ?",
                (pause, pause, ts, u_addr),
            )
        return True

    def commit_vault_tx_db(
        self, cur, vtx_id, tx_kind, plan, meta_json, now_ts,
        dual_lock_sec=DUAL_OPEN_LOCK_SECONDS, announced_url="",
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
        if isinstance(plan.get("nah_change_output"), dict):
            nah_outs.append(plan["nah_change_output"])
        if isinstance(plan.get("merged_nah_packet"), dict):
            nah_outs.append(plan["merged_nah_packet"])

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

        cur.execute("DELETE FROM vault_utxos WHERE confirmed_l1 = 0 AND (origin_id = ? OR txid = ?)", (vid, v_tx))
        cur.execute("DELETE FROM sat_utxos WHERE confirmed_l1 = 0 AND (origin_id = ? OR txid = ?)", (vid, v_tx))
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

        if isinstance(pm, dict):
            nah_cands = list(pm.get("nah_inputs") or ())
            if isinstance(pm.get("lump"), dict):
                nah_cands.append(pm["lump"])
            for nm in nah_cands:
                op_n = str(nm.get("outpoint") or "").lower()
                if op_n in unspent_low:
                    cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op_n,))
                    self.upsert_vault_nah_utxo_db(
                        cur, nm["txid"], int(nm["vout"]), int(nm["nah_amount"]), int(nm["sats_value"]),
                        mempool_depth=int(nm.get("mempool_depth", 0)),
                        trusted_internal=int(nm.get("trusted_internal", 1)),
                        confirmed_l1=int(nm.get("confirmed_l1", 1)),
                        origin_id=str(nm.get("origin_id", "")),
                        now_ts=ts, reset_lock=True,
                    )
            for sm in (pm.get("sats") or ()):
                op_s = str(sm.get("outpoint") or "").lower()
                if op_s in unspent_low:
                    cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op_s,))
                    self.upsert_vault_sat_utxo_db(
                        cur, sm["txid"], int(sm["vout"]), int(sm["sats_value"]),
                        confirmed_l1=int(sm.get("confirmed_l1", 1)),
                        origin_id=str(sm.get("origin_id", "")),
                        now_ts=ts, reset_lock=True,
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

    # === 4. L1 VAULT RECONCILIATION, 2-HOUR HEX STRIPPING & 30-DAY PRUNING ===
    def prune_and_reconcile_l1(
        self, now_ts, confirmed_nah, confirmed_sats,
        spent_nah_ops=(), spent_sat_ops=(), revived_vault_ops=(),
        confirmed_spent_blacklists=(), checked_unspent_blacklists=(),
        missing_abandoned_blacklists=(), evicted_snap_ops=(),
        spent_snap_ops=(), operator_funding_ops=(), hold_exempt_ops=(),
        stale_unclaimed_inflow_ops=(),
        transfers_ring_limit=100_000, dual_lock_sec=DUAL_OPEN_LOCK_SECONDS,
        micro_tx_threshold_nah=10_000, cfg=None,
    ):
        with self.write_tx() as cur:
            ts = int(now_ts)
            self.sweep_expired_locks(cur, ts, dual_lock_sec=dual_lock_sec, cfg=cfg)

            for rop in (revived_vault_ops or ()):
                cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (str(rop).lower(),))

            for sop in (*spent_nah_ops, *spent_sat_ops, *spent_snap_ops):
                op_l = str(sop).lower()
                cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))
                cur.execute("DELETE FROM vault_utxos WHERE outpoint = ?", (op_l,))
                cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op_l,))

            for eop in (evicted_snap_ops or ()):
                op_l = str(eop).lower()
                cur.execute("DELETE FROM vault_utxos WHERE outpoint = ? AND confirmed_l1 = 0", (op_l,))
                cur.execute("DELETE FROM sat_utxos WHERE outpoint = ? AND confirmed_l1 = 0", (op_l,))

            # Remove reorged/evicted unclaimed inflows that have NOT rolled over in spent_outpoints
            for si_op in (stale_unclaimed_inflow_ops or ()):
                op_l = str(si_op).lower()
                cur.execute(
                    "DELETE FROM external_vault_inflows WHERE outpoint = ? AND claimed_deposit_id = '' "
                    "AND NOT EXISTS (SELECT 1 FROM spent_outpoints s WHERE s.outpoint = external_vault_inflows.outpoint)",
                    (op_l,),
                )
                cur.execute("DELETE FROM vault_utxos WHERE outpoint = ? AND confirmed_l1 = 1", (op_l,))

            # Multi-batch Day-1 bootstrap remains hold-exempt until the first user account/deposit/transfer exists
            is_initial_bootstrap = not self.has_prior_user_activity_ro(cur)
            op_fund_set = {str(x).strip().lower() for x in (operator_funding_ops or ()) if str(x).strip()}
            exempt_set = {str(x).strip().lower() for x in (hold_exempt_ops or ()) if str(x).strip()}

            if confirmed_nah is not None:
                for op, tx_low, vo_i, n_amt, s_val in confirmed_nah:
                    op_l = str(op).lower()
                    tx_l = str(tx_low).lower()
                    is_op_fund = (op_l in op_fund_set) or (tx_l in op_fund_set)
                    is_exempt = bool(is_initial_bootstrap or (op_l in exempt_set) or (tx_l in exempt_set))
                    self.record_external_vault_inflow_if_unattributed_db(
                        cur, tx_low, vo_i, n_amt, s_val, ts,
                        is_operator_funding=is_op_fund,
                        hold_exempt=is_exempt,
                        cfg=cfg,
                    )
                    self.upsert_vault_nah_utxo_db(
                        cur, tx_low, vo_i, n_amt, s_val,
                        confirmed_l1=1, now_ts=ts, skip_if_spent=True,
                    )

            if confirmed_sats is not None:
                for op, tx_low, vo_i, s_val in confirmed_sats:
                    _ = op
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

            # Strip raw commitment/close hex blobs once the 2-hour post-close reorg watch window passes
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
            cur.execute("DELETE FROM spent_outpoints WHERE spent_at < ?", (cutoff_30d,))
            # Retain CREDITED l1_deposits permanently (raw_tx_hex already stripped) to block spent-coin replays
            cur.execute("DELETE FROM l1_deposits WHERE status = 'FAILED' AND updated_at < ?", (cutoff_30d,))
            cur.execute(
                "DELETE FROM external_vault_inflows WHERE discovered_at < ? "
                "AND (claimed_deposit_id != '' OR NOT EXISTS ("
                "SELECT 1 FROM vault_utxos v WHERE v.outpoint = external_vault_inflows.outpoint))",
                (cutoff_30d,),
            )
            cur.execute(
                "DELETE FROM pending_withdrawals "
                "WHERE status IN ('CONFIRMED_L1', 'EVICTED_REVERTED', 'FAILED') AND created_at < ?",
                (cutoff_30d,),
            )
            cur.execute(
                "DELETE FROM vault_txs WHERE status IN ('CONFIRMED_L1', 'REVERTED') AND updated_at < ?",
                (cutoff_30d,),
            )
            cur.execute(
                f"UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
                f"WHERE source_type = 'CHANNEL' AND preimage_hex = '' "
                f"AND route_status = 'DOWNSTREAM_TIMED_OUT' "
                f"AND NOT EXISTS (SELECT 1 FROM channels c WHERE c.channel_id = htlc_routes.upstream_channel_id "
                f"AND c.status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL})",
                (ts,),
            )
            cur.execute(
                "DELETE FROM htlc_routes WHERE route_status IN ('SETTLED', 'CANCELLED') AND updated_at < ?",
                (cutoff_30d,),
            )
            cur.execute(
                "DELETE FROM peer_stations WHERE is_sticky = 0 AND last_seen_at < ? AND verified_at < ?",
                (cutoff_30d, cutoff_30d),
            )

            old_cids = [
                r[0] for r in cur.execute(
                    f"SELECT channel_id FROM channels WHERE status IN {TERMINAL_CHANNEL_STATUSES_SQL} "
                    f"AND closed_at > 0 AND closed_at < ?",
                    (cutoff_30d,),
                ).fetchall()
            ]
            for ocid in old_cids:
                cur.execute("DELETE FROM revocations WHERE channel_id = ?", (ocid,))
                cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (ocid,))
                cur.execute("DELETE FROM channels WHERE channel_id = ?", (ocid,))

            # Prune micro-transfer receipts after 7 days and enforce max_transfers_ring_buffer
            micro_cut = ts - MICRO_RECEIPT_RETENTION_SECONDS
            cur.execute(
                "DELETE FROM transfers WHERE amount_nah < ? AND station_fee_sats = 0 AND created_at < ?",
                (max(1, int(micro_tx_threshold_nah)), micro_cut),
            )
            max_seq_row = cur.execute("SELECT MAX(seq) FROM transfers").fetchone()
            if max_seq_row is not None and max_seq_row[0] is not None:
                min_keep_seq = int(max_seq_row[0]) - max(1_000, int(transfers_ring_limit))
                if min_keep_seq > 0:
                    cur.execute("DELETE FROM transfers WHERE seq <= ?", (min_keep_seq,))

            # Prune empty idle zero-nonce Pockets older than 30 days
            cur.execute(
                "DELETE FROM pockets WHERE nah_balance = 0 AND next_nonce <= 1 AND updated_at < ? "
                "AND cooldown_until <= ? AND withdraw_cooldown_until <= ? "
                "AND NOT EXISTS (SELECT 1 FROM channels c WHERE c.user_address = pockets.address) "
                "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.depositor_address = pockets.address AND d.status = 'CONFIRMING_L1') "
                "AND NOT EXISTS (SELECT 1 FROM pending_withdrawals w WHERE w.user_address = pockets.address AND w.status IN ('PREPARED', 'BROADCASTING', 'COMPLETED')) "
                "AND NOT EXISTS (SELECT 1 FROM htlc_routes h WHERE (h.sender_address = pockets.address OR h.recipient_address = pockets.address) AND h.route_status NOT IN ('SETTLED', 'CANCELLED'))",
                (cutoff_30d, ts, ts),
            )


__all__ = [
    "ABANDONED_BLACKLIST_PRUNE_SECONDS", "BLACKLIST_CHECK_BATCH_LIMIT",
    "BLACKLIST_RECHECK_INTERVAL_SECONDS", "CANCEL_DUAL_OPEN_COOLDOWN_SECONDS",
    "DUAL_OPEN_LOCK_SECONDS", "EVICTION_PENALTY_SECONDS",
    "PRESIGNED_TTL_SECONDS", "REORG_WATCH_WINDOW_SECONDS",
    "SINGLE_OPEN_MISSING_TTL_SECONDS", "StationRecoveryMixin",
    "TERMINAL_RETENTION_SECONDS", "inspect_unknown_vault_spend_tx",
]


if __name__ == "__main__":
    print(f"nah_back_recovery.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
