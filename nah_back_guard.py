#!/usr/bin/env python3
"""
nah_back_guard.py (v8.0 — 24/7 Timechain Safety Guard, 1P1C & Breach Recovery)
Autonomous Bitcoin timechain watcher and recovery engine (StationSafetyGuard)
for the nah Micro-Bank Station: monitors 2-of-2 account funding outputs across
mempool, confirmations, and pruned-node-safe 2-hour post-close reorg windows
with per-channel fault isolation; intercepts 0-confirmation cancelled-state
breaches with BIP-431 v3 keypath confiscation sweeps and post-confirmation
breaches/CSV/HTLC claims with TRUC-safe v2 sweeps; attaches cap-bounded v3 1P1C
priority fee-bump children immediately on urgent HTLC deadlines while letting
non-urgent closes confirm for free during a 1-hour grace window; unlocks
emergency and TRUC-eligible mempool reserves for urgent deadline sweeps;
tracks all RBF mutual-close candidates and exact service-fee harvests; tracks
3-block finality on pruned anonymous counterparty spends; reconciles evicted
boost coins when counterparty claims win; extracts on-chain unlock codes; and
recycles verified unspent nah and BTC fee coins back into the Vault.
Requires Files 1..4 and 6 (keys, rules, signing, vault, recovery).
"""

import collections
import json
import math
import time

from nah_back_keys import (
    BIP125_MIN_RBF_DELTA, CSV_EXIT_BLOCKS,
    HTLC_STATION_BROADCAST_LEAD_BLOCKS, HTLC_URGENT_BOOST_LEAD_BLOCKS,
    INTERNAL_CARRIER_SATS, MIN_L1_CONFIRMATIONS,
    QUORUM_MAX_TIP_DELTA_BLOCKS, RUNE_BLOCK, STATION_VERSION,
    TERMINAL_CHANNEL_STATUSES, TERMINAL_CHANNEL_STATUSES_SQL,
    TRUC_TX_VERSION, VAULT_EMERGENCY_SATS, confirmed_depth,
    extract_preimage_from_htlc_spend_tx, is_hex64, parse_raw_segwit_tx, sha256,
)
from nah_back_rules import (
    append_change_candidate_json, effective_channel_close_fee_sats,
    is_inbound_grant_reclaim_eligible, parse_change_candidates_json,
    parse_packed_sat_ops, route_has_lock_ack,
)
from nah_back_signing import (
    compute_1p1c_bidding_cap, extract_recycled_outputs_from_raw_tx,
    plan_optimal_1p1c_child,
)
from nah_back_vault import (
    CSV_SWEEP_SINGLE_VBYTES, HTLC_SWEEP_SINGLE_VBYTES,
    build_breach_penalty_sweep_tx, build_delayed_csv_sweep_tx,
    build_htlc_sweep_tx, compute_proportional_boost_cap,
    estimate_guard_sweep_fee, should_allow_guard_boost,
)
from nah_back_recovery import REORG_WATCH_WINDOW_SECONDS

# ==============================================================================
# IMMUTABLE & TIMING CONSTANTS
# ==============================================================================
GUARD_RETRY_INTERVAL_SECONDS = 20
NON_URGENT_1P1C_GRACE_SECONDS = 3_600
BREACH_SINGLE_EST_VBYTES = 162
_PRUNED_ANON_SPEND_CACHE_MAX = 4_096

_NON_TERMINAL_GUARD_SQL = (
    f"status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} AND status != 'STALE_BACKUP_HOLD'"
)


def _merge_packed_sat_ops(existing_str, new_items):
    merged = list(parse_packed_sat_ops(existing_str))
    seen = {f"{t}:{v}" for t, v, _ in merged}
    extra_src = (
        parse_packed_sat_ops(new_items)
        if isinstance(new_items, str)
        else [
            p for tok in (new_items or ())
            for p in parse_packed_sat_ops(tok if isinstance(tok, str) else f"{tok[0]}:{tok[1]}:{tok[2]}")
        ]
    )
    for tx_l, vo_i, sats_i in extra_src:
        key = f"{tx_l}:{vo_i}"
        if key not in seen:
            seen.add(key)
            merged.append((tx_l, vo_i, sats_i))
    return ",".join(f"{t}:{v}:{s}" for t, v, s in merged)


class StationSafetyGuard:
    """24/7 autonomous Bitcoin timechain watcher protecting 2-of-2 accounts, routes & Vault coins."""

    def __init__(self, bank):
        self.bank = bank
        self.cfg = bank.cfg
        self.db = bank.db
        self.node = bank.node
        self._pruned_anon_spend_tip = collections.OrderedDict()

    # === 1. LIVENESS, PRUNED-SAFE DEPTH & REORG VERIFIERS ===
    def _confirmed_depth_safe(self, txid, block_height, tip_height):
        bh = int(block_height or 0)
        if bh >= RUNE_BLOCK:
            return confirmed_depth(bh, tip_height)
        if is_hex64(txid) and hasattr(self.node, "get_tx_confirmations_pruned_safe"):
            confs = int(self.node.get_tx_confirmations_pruned_safe(txid))
            if confs > 0:
                return min(confs, max(0, int(tip_height) - RUNE_BLOCK + 1))
        return 0

    def _clear_anon_spend_tip(self, parent_txid, vout):
        if self._pruned_anon_spend_tip:
            op_key = f"{str(parent_txid or '').strip().lower()}:{int(vout)}"
            self._pruned_anon_spend_tip.pop(op_key, None)

    def _confirmed_outpoint_depth(self, parent_txid, vout, spender_txid, spender_bh, dual_tip):
        """Resolves confirmation depth, tracking 3-block finality on Path 2 pruned anonymous spends."""
        depth = self._confirmed_depth_safe(spender_txid, spender_bh, dual_tip)
        op_key = f"{str(parent_txid or '').strip().lower()}:{int(vout)}"
        if depth > 0:
            self._pruned_anon_spend_tip.pop(op_key, None)
            return depth
        if not bool(getattr(self.node, "is_pruned_rpc_only", False)) or int(dual_tip) < RUNE_BLOCK:
            return 0
        first_tip = self._pruned_anon_spend_tip.get(op_key)
        if first_tip is None or int(dual_tip) < int(first_tip):
            self._pruned_anon_spend_tip[op_key] = int(dual_tip)
            self._pruned_anon_spend_tip.move_to_end(op_key)
            while len(self._pruned_anon_spend_tip) > _PRUNED_ANON_SPEND_CACHE_MAX:
                self._pruned_anon_spend_tip.popitem(last=False)
            return 1
        self._pruned_anon_spend_tip.move_to_end(op_key)
        return int(dual_tip) - int(first_tip) + 1

    def is_unconfirmed_vault_input_reverted(self, meta_dict):
        if not isinstance(meta_dict, dict):
            return False
        orig_id = str(meta_dict.get("origin_id") or "").strip()
        if int(meta_dict.get("confirmed_l1", 1)) == 1 and not orig_id.startswith("reorg_"):
            return False
        tx_low = str(meta_dict.get("txid") or "").strip().lower()
        vo_i = int(meta_dict.get("vout", -1))
        if not is_hex64(tx_low) or vo_i < 0:
            return True

        with self.db.read_cursor() as rcur:
            if self.db.is_origin_reverted_ro(rcur, orig_id, tx_low):
                return True
        try:
            sp_st, _, _ = self.node.check_outspend(tx_low, vo_i)
        except Exception:
            return False
        if sp_st == "TX_MISSING":
            if self.node.fetch_raw_tx_safe(tx_low):
                return False
            if hasattr(self.node, "get_tx_confirmations_pruned_safe") and self.node.get_tx_confirmations_pruned_safe(tx_low) > 0:
                return False
            return not bool(getattr(self.node, "is_pruned_rpc_only", False))
        return False

    def is_tx_missing_on_l1(self, txid, vout, parent_inputs=()):
        """Verifies a tx is genuinely absent on Bitcoin without lagging-mirror or pruned-RPC false positives."""
        tx_low = str(txid or "").strip().lower()
        vo_i = int(vout)
        if not is_hex64(tx_low) or vo_i < 0:
            return True
        try:
            sp_st, _, _ = self.node.check_outspend(tx_low, vo_i)
        except Exception:
            return False
        if sp_st != "TX_MISSING":
            return False
        if self.node.fetch_raw_tx_safe(tx_low):
            return False
        if hasattr(self.node, "get_tx_confirmations_pruned_safe") and self.node.get_tx_confirmations_pruned_safe(tx_low) > 0:
            return False

        specs = []
        for item in (parent_inputs or ()):
            if isinstance(item, (list, tuple)) and len(item) >= 2 and is_hex64(item[0]):
                specs.append((str(item[0]).lower(), int(item[1])))
            elif isinstance(item, dict) and is_hex64(item.get("txid")):
                specs.append((str(item["txid"]).lower(), int(item["vout"])))

        if not specs:
            return not bool(getattr(self.node, "is_pruned_rpc_only", False))

        try:
            p_map = self.node.check_outspends_batch(specs, candidate_txids=(tx_low,))
        except Exception:
            return False
        pruned_only = bool(getattr(self.node, "is_pruned_rpc_only", False))
        saw_reverted_parent = False
        for tl, vi in specs:
            pst, ptx, _ = p_map.get(f"{tl}:{vi}", ("UNKNOWN", "", 0))
            if pst == "UNKNOWN":
                return False
            if pst == "TX_MISSING":
                if not pruned_only:
                    return False
                continue
            if pst in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and ptx in ("", tx_low):
                return False
            saw_reverted_parent = True
        return saw_reverted_parent if pruned_only else True

    def _is_terminal_channel_reorged(self, ch_row, sp_st, sp_tx, sp_bh, dual_tip):
        """Detects true post-close blockchain reorgs without false demotions on pruned nodes or timeouts."""
        if sp_st in ("UNSPENT", "SPENT_MEMPOOL"):
            return True
        close_tx = sp_tx if is_hex64(sp_tx) else (
            str(ch_row["closing_txid"]).lower() if is_hex64(ch_row["closing_txid"]) else ""
        )
        if sp_st == "SPENT_CONFIRMED":
            if int(sp_bh or 0) >= RUNE_BLOCK:
                return confirmed_depth(sp_bh, dual_tip) < MIN_L1_CONFIRMATIONS
            if close_tx and hasattr(self.node, "get_tx_confirmations_pruned_safe"):
                confs = int(self.node.get_tx_confirmations_pruned_safe(close_tx))
                if confs >= MIN_L1_CONFIRMATIONS:
                    return False
                if 0 < confs < MIN_L1_CONFIRMATIONS:
                    return True
            return False

        if sp_st == "TX_MISSING":
            if close_tx and hasattr(self.node, "get_tx_confirmations_pruned_safe"):
                confs = int(self.node.get_tx_confirmations_pruned_safe(close_tx))
                if confs >= MIN_L1_CONFIRMATIONS:
                    return False
                if 0 < confs < MIN_L1_CONFIRMATIONS:
                    return True
            parent_ins = ()
            if ch_row["open_draft_json"]:
                try:
                    d = json.loads(ch_row["open_draft_json"])
                    parent_ins = (d.get("vault_inputs_meta") or []) + (d.get("user_inputs_meta") or [])
                except ValueError:
                    parent_ins = ()
            return self.is_tx_missing_on_l1(
                ch_row["funding_txid"], int(ch_row["funding_vout"]), parent_inputs=parent_ins
            )
        return False

    # === 2. CLAIM-OWNED STAKE, BOOST COIN SELECTION & RECYCLED OUTPUTS ===
    def _vault_spk(self):
        return b"\x51\x20" + bytes(self.bank.vault_pubkey32)

    def _compute_commitment_stake_and_urgency(self, rcur, ch_row, btc_tip):
        """Computes actual Station nah stake & deadline urgency strictly from claim ownership."""
        st_nah = max(0, int(ch_row["station_nah"]))
        h_amt = max(0, int(ch_row["htlc_amount_nah"]))
        if h_amt <= 0:
            return st_nah, False, None

        h_dir = ch_row["htlc_direction"]
        h_cltv = int(ch_row["htlc_cltv_expiry"])
        ph_hex = str(ch_row["htlc_hash_hex"] or "").strip().lower()
        rt = rcur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone() if ph_hex else None
        has_pre = bool(rt is not None and rt["preimage_hex"] != "")

        if h_dir == "USER_TO_STATION":
            if has_pre:
                urgent = bool(btc_tip >= RUNE_BLOCK and (btc_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= h_cltv)
                return (st_nah + h_amt), urgent, rt
            return st_nah, False, rt

        # STATION_TO_USER: Station only owns the refund claim while no unlock code has been revealed
        if not has_pre:
            up_cltv = int(rt["upstream_cltv"]) if rt is not None else 0
            waiting_route = bool(rt is not None and rt["route_status"] in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED"))
            urgent = bool(
                waiting_route and btc_tip >= RUNE_BLOCK and (
                    btc_tip >= (h_cltv + HTLC_STATION_BROADCAST_LEAD_BLOCKS)
                    or (up_cltv > 0 and (btc_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= up_cltv)
                )
            )
            return (st_nah + h_amt), urgent, rt
        return st_nah, False, rt

    def _should_proactively_force_close(self, rcur, ch_row, btc_tip, now_ts):
        """Checks whether an ACTIVE channel requires urgent HTLC close or economical idle reclaim."""
        if ch_row["status"] != "ACTIVE" or not ch_row["latest_station_tx_hex"]:
            return False

        h_amt = int(ch_row["htlc_amount_nah"])
        if h_amt > 0:
            h_dir = ch_row["htlc_direction"]
            h_cltv = int(ch_row["htlc_cltv_expiry"])
            ph_hex = str(ch_row["htlc_hash_hex"] or "").strip().lower()
            rt = rcur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone() if ph_hex else None
            has_pre = bool(rt is not None and rt["preimage_hex"] != "")
            if h_dir == "USER_TO_STATION" and has_pre:
                if btc_tip >= RUNE_BLOCK and (btc_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= h_cltv:
                    return True
            elif h_dir == "STATION_TO_USER" and not has_pre:
                up_cltv = int(rt["upstream_cltv"]) if rt is not None else 0
                waiting_route = bool(
                    rt is not None
                    and rt["route_status"] in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED")
                )
                economical = (int(ch_row["station_nah"]) + h_amt) >= int(self.cfg.min_economical_sweep_nahs)
                if btc_tip >= RUNE_BLOCK and (waiting_route or economical):
                    if btc_tip >= (h_cltv + HTLC_STATION_BROADCAST_LEAD_BLOCKS):
                        return True
                    if waiting_route and up_cltv > 0 and (btc_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= up_cltv:
                        return True
            return False

        if int(ch_row["inbound_grant_nah"]) <= 0 or self.db.is_restore_hold_active(rcur, now_ts):
            return False
        if self.db.inbound_reserved_nah(rcur, ch_row["channel_id"]) > 0:
            return False
        return is_inbound_grant_reclaim_eligible(
            ch_row, now_ts,
            depleted_bps=self.cfg.depleted_channel_reclaim_bps,
            depleted_idle_sec=self.cfg.depleted_channel_idle_seconds,
            zero_vol_idle_sec=self.cfg.zero_volume_grant_idle_seconds,
            inbound_idle_sec=self.cfg.inbound_idle_reclaim_seconds,
            grant_vol_bps=self.cfg.grant_volume_reclaim_bps,
            min_reclaim_nahs=self.cfg.min_economical_sweep_nahs,
        )

    def _pick_sweep_boost_coin_ro(
        self, rcur, existing_packed_str, min_needed_sats, now_ts,
        allow_emergency_reserve=False, is_breach=False,
        allow_unconfirmed_boost=True,
    ):
        """Reuses an active boost coin for RBF or picks a BIP-431-compatible Vault BTC fee coin (unlocking emergency reserves on urgent sweeps)."""
        eff_emergency = bool(allow_emergency_reserve or is_breach)
        need = max(INTERNAL_CARRIER_SATS, int(min_needed_sats))
        for s_tx, s_vo, s_val in reversed(parse_packed_sat_ops(existing_packed_str)):
            if s_val >= need:
                if not allow_unconfirmed_boost:
                    confs_ex = (
                        int(self.node.get_tx_confirmations_pruned_safe(s_tx))
                        if hasattr(self.node, "get_tx_confirmations_pruned_safe") else 0
                    )
                    if confs_ex < 1 and rcur.execute(
                        "SELECT 1 FROM vault_txs WHERE txid = ? AND status = 'MEMPOOL' LIMIT 1",
                        (s_tx,),
                    ).fetchone() is not None:
                        continue
                try:
                    st, _, _ = self.node.check_outspend(s_tx, s_vo)
                except Exception:
                    st = "UNKNOWN"
                if st in ("UNSPENT", "SPENT_MEMPOOL"):
                    return (s_tx, s_vo, s_val), False

        free_sats = self.db.query_unlocked_confirmed_sats_ro(rcur, now_ts, exclude_nonterminal_channels=True)
        usable_tot = sum(int(s["sats_value"]) for s in free_sats)
        prot_sats = (
            self.cfg.protected_vault_sat_floor()
            if hasattr(self.cfg, "protected_vault_sat_floor") else VAULT_EMERGENCY_SATS
        )
        if eff_emergency or (usable_tot - need) >= prot_sats:
            for s in free_sats:
                s_val = int(s["sats_value"])
                if s_val >= need:
                    return (str(s["txid"]).lower(), int(s["vout"]), s_val), True

        # Fallback to trusted internal 1-to-2-conf / v2 mempool change outputs when all 3-conf sat_utxos are busy
        if eff_emergency and hasattr(self.db, "query_unlocked_trusted_mempool_sats_ro"):
            mem_sats = self.db.query_unlocked_trusted_mempool_sats_ro(
                rcur, now_ts, exclude_nonterminal_channels=True
            )
            scored_mem = []
            for s in mem_sats:
                s_val = int(s["sats_value"])
                if s_val < need:
                    continue
                s_tx = str(s["txid"]).lower()
                confs_m = (
                    int(self.node.get_tx_confirmations_pruned_safe(s_tx))
                    if hasattr(self.node, "get_tx_confirmations_pruned_safe") else 0
                )
                if not allow_unconfirmed_boost and confs_m < 1:
                    # BIP-431: 0-conf v3 breach sweep cannot attach a second 0-conf mempool parent
                    continue
                if confs_m < 1:
                    orig_s = str(s.get("origin_id") or "")
                    if orig_s.startswith(("1p1c_", "pen_")):
                        # BIP-431: v2 post-confirmation sweep cannot spend an unconfirmed 0-conf v3 TRUC output
                        raw_m = self.node.fetch_raw_tx_safe(s_tx)
                        is_truc_m = True
                        if raw_m:
                            try:
                                is_truc_m = (
                                    int(parse_raw_segwit_tx(raw_m, consensus_permissive=True)["version"])
                                    == TRUC_TX_VERSION
                                )
                            except ValueError:
                                is_truc_m = True
                        if is_truc_m:
                            continue
                scored_mem.append((0 if confs_m >= 1 else 1, s_val, s_tx, int(s["vout"])))
            scored_mem.sort()
            for _, s_val, s_tx, s_vo in scored_mem:
                try:
                    st_m, _, _ = self.node.check_outspend(s_tx, s_vo)
                except Exception:
                    st_m = "UNKNOWN"
                if st_m == "UNSPENT":
                    return (s_tx, s_vo, s_val), True

        return None, False

    def _select_guard_sweep_boost_ro(
        self, rate, est_vbytes, base_sats, stake_nah, min_fee_sats,
        existing_packed_str, now_ts, *, is_breach=False, urgent=False,
        allow_unconfirmed_boost=True,
    ):
        """Plans fee-boost eligibility, proportional cap & TRUC-safe boost coin selection across breach, CSV & HTLC sweeps."""
        relay_fl = self.cfg.relay_feerate_floor()
        req_fee, needs_boost = estimate_guard_sweep_fee(
            rate, est_vbytes, base_sats, internal_dest=True,
            min_total_fee_sats=min_fee_sats, min_relay_feerate=relay_fl,
        )
        if not needs_boost:
            return True, None, False, None

        eff_urgent = bool(is_breach or urgent)
        if not should_allow_guard_boost(
            stake_nah, base_sats, req_fee,
            min_economical_nahs=self.cfg.min_economical_sweep_nahs,
            max_urgent_boost_sats=self.cfg.max_urgent_subfloor_boost_sats,
            is_breach=is_breach, urgent_preimage=urgent, internal_dest=True,
        ):
            return False, None, False, None

        max_boost = compute_proportional_boost_cap(
            stake_nah, self.cfg.min_economical_sweep_nahs,
            self.cfg.max_urgent_subfloor_boost_sats, urgent=eff_urgent,
        )
        need_extra = max(
            INTERNAL_CARRIER_SATS,
            req_fee - max(0, int(base_sats) - INTERNAL_CARRIER_SATS) + INTERNAL_CARRIER_SATS,
        )
        with self.db.read_cursor() as rcur:
            extra_coin, is_new_coin = self._pick_sweep_boost_coin_ro(
                rcur, existing_packed_str, need_extra, now_ts,
                allow_emergency_reserve=eff_urgent,
                allow_unconfirmed_boost=bool(allow_unconfirmed_boost),
            )
        if extra_coin is None:
            return False, None, False, None
        return True, extra_coin, is_new_coin, max_boost

    def _record_guard_sweep_broadcast_db(
        self, cid, origin_tag, plan, extra_coin, is_new_coin, existing_packed_str,
        *, rev_state_num=None, breach_spend_txid="", fallback_changes_json="",
        channel_sweep_cols=None,
    ):
        """Atomically tombstones boost coins, registers unconfirmed recycled outputs & updates sweep tracking columns."""
        merged_ex = _merge_packed_sat_ops(
            existing_packed_str,
            ([plan["spent_extra_sat_op"]] if plan["spent_extra_sat_op"] else ()),
        )
        cand_ent = {
            "txid": plan["txid"],
            "vault_nah_out": plan["nah_output"],
            "vault_sat_out": plan["sat_change_output"],
        }
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            live_ch = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            if live_ch is None or live_ch["status"] in TERMINAL_CHANNEL_STATUSES:
                return False

            if rev_state_num is not None:
                self.db.release_unpulled_channel_routes(cur, cid, now_w, cfg=self.cfg)

            if is_new_coin and extra_coin is not None:
                op_e = f"{extra_coin[0]}:{extra_coin[1]}"
                cur.execute(
                    "INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)",
                    (op_e, now_w),
                )
                cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op_e,))

            self.db.register_recycled_close_outputs_db(
                cur, origin_tag, plan["txid"], plan["nah_output"],
                plan["sat_change_output"], confirmed_l1=0, now_ts=now_w,
            )

            if rev_state_num is not None:
                live_rev = cur.execute(
                    "SELECT penalty_changes_json FROM revocations WHERE channel_id = ? AND state_num = ?",
                    (cid, int(rev_state_num)),
                ).fetchone()
                base_cands = (
                    live_rev["penalty_changes_json"]
                    if live_rev is not None else fallback_changes_json
                )
                next_cands = append_change_candidate_json(base_cands, cand_ent)
                cur.execute(
                    "UPDATE revocations SET swept_penalty_txid = ?, last_fee_sats = ?, "
                    "extra_sat_outpoint = ?, penalty_changes_json = ? "
                    "WHERE channel_id = ? AND state_num = ?",
                    (plan["txid"], int(plan["fee_sats"]), merged_ex, next_cands, cid, int(rev_state_num)),
                )
                cur.execute(
                    f"UPDATE channels SET status = 'BREACH_SWEEPING', closing_holder = 'BREACH', "
                    f"closing_txid = ?, last_settle_attempt_at = ?, "
                    f"breach_detected_at = CASE WHEN breach_detected_at = 0 THEN ? ELSE breach_detected_at END, "
                    f"updated_at = ? WHERE channel_id = ? AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL}",
                    (breach_spend_txid, now_w, now_w, now_w, cid),
                )
            elif channel_sweep_cols is not None:
                swept_col, fee_col, extra_col, changes_col = channel_sweep_cols
                next_cands = append_change_candidate_json(live_ch[changes_col], cand_ent)
                cur.execute(
                    f"UPDATE channels SET {swept_col} = ?, {fee_col} = ?, "
                    f"{extra_col} = ?, {changes_col} = ?, last_settle_attempt_at = ?, "
                    f"updated_at = ? WHERE channel_id = ? AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL}",
                    (plan["txid"], int(plan["fee_sats"]), merged_ex, next_cands, now_w, now_w, cid),
                )
        return True

    def _resolve_recorded_coop_close_fee_sats(
        self, ch_row, spend_txid="", raw_nah_out=None, raw_sat_out=None
    ):
        """Returns the exact agreed mutual-close service fee without miscounting piggybacked Vault sats."""
        win_tx = str(spend_txid or "").strip().lower()
        if not is_hex64(win_tx) and is_hex64(ch_row["closing_txid"]):
            win_tx = str(ch_row["closing_txid"]).strip().lower()

        matched_cand = None
        if win_tx:
            for cand in parse_change_candidates_json(ch_row["closing_sat_change_json"]):
                if cand["txid"] == win_tx:
                    matched_cand = cand
                    break

        if matched_cand is not None and matched_cand.get("station_fee_sats") is not None:
            rec_fee = max(0, int(matched_cand["station_fee_sats"]))
            return rec_fee if rec_fee >= INTERNAL_CARRIER_SATS else 0

        agreed_fee = effective_channel_close_fee_sats(ch_row, self.cfg)
        if raw_nah_out is None and raw_sat_out is None:
            if matched_cand is not None:
                raw_nah_out = matched_cand.get("vault_nah_out")
                raw_sat_out = matched_cand.get("vault_sat_out")
            else:
                return agreed_fee if agreed_fee >= INTERNAL_CARRIER_SATS else 0

        peeled_sats = (
            int(raw_sat_out["sats_value"])
            if (isinstance(raw_sat_out, dict) and int(raw_sat_out.get("sats_value", 0)) >= INTERNAL_CARRIER_SATS)
            else 0
        )
        piggy_sats = (
            max(0, int(raw_nah_out.get("sats_value", 0)) - INTERNAL_CARRIER_SATS)
            if isinstance(raw_nah_out, dict)
            else 0
        )
        obs_fee = min(agreed_fee, peeled_sats + piggy_sats)
        return obs_fee if obs_fee >= INTERNAL_CARRIER_SATS else 0

    def _reconcile_extra_sat_ops_db(self, cur, packed_ops_str, winning_txid, now_ts):
        ops = parse_packed_sat_ops(packed_ops_str)
        if not ops:
            return
        win_low = str(winning_txid or "").strip().lower()
        specs = [(t, v) for t, v, _ in ops]
        try:
            sp_map = self.node.check_outspends_batch(specs, candidate_txids=([win_low] if is_hex64(win_low) else ()))
        except Exception:
            return
        for s_tx, s_vo, s_val in ops:
            op_k = f"{s_tx}:{s_vo}"
            st_i, stx_i, _ = sp_map.get(op_k, ("UNKNOWN", "", 0))
            if st_i == "UNSPENT" and stx_i != win_low:
                cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (op_k,))
                self.db.upsert_vault_sat_utxo_db(
                    cur, s_tx, s_vo, s_val, confirmed_l1=1, now_ts=int(now_ts), reset_lock=True
                )

    def _filter_live_unspent_recycled(self, txid, v_nah_out, v_sat_out):
        """Returns recycled outputs verified strictly as UNSPENT (raising ValueError on transient UNKNOWN)."""
        tx_low = str(txid or "").strip().lower()
        specs = []
        if isinstance(v_nah_out, dict):
            specs.append((tx_low, int(v_nah_out["vout"])))
        if isinstance(v_sat_out, dict):
            specs.append((tx_low, int(v_sat_out["vout"])))
        if not specs:
            return None, None

        sp_map = self.node.check_outspends_batch(specs)
        out_n = v_nah_out
        if isinstance(out_n, dict):
            st_n, _, _ = sp_map.get(f"{tx_low}:{int(out_n['vout'])}", ("UNKNOWN", "", 0))
            if st_n == "UNKNOWN":
                raise ValueError("Bitcoin spend check unavailable")
            if st_n != "UNSPENT":
                out_n = None
        out_s = v_sat_out
        if isinstance(out_s, dict):
            st_s, _, _ = sp_map.get(f"{tx_low}:{int(out_s['vout'])}", ("UNKNOWN", "", 0))
            if st_s == "UNKNOWN":
                raise ValueError("Bitcoin spend check unavailable")
            if st_s != "UNSPENT":
                out_s = None
        return out_n, out_s

    def _extract_raw_recycled_outputs(
        self, candidates_json, winning_txid, fallback_max_nah,
        exact_input_nah=True, fallback_raw_hex="",
    ):
        win_low = str(winning_txid or "").strip().lower()
        for cand in parse_change_candidates_json(candidates_json):
            if cand["txid"] == win_low:
                return cand.get("vault_nah_out"), cand.get("vault_sat_out")
        raw_h = str(fallback_raw_hex or "").strip() or self.node.fetch_raw_tx_safe(win_low)
        if raw_h:
            return extract_recycled_outputs_from_raw_tx(
                raw_h, self._vault_spk(), fallback_max_nah, exact_input_nah=exact_input_nah
            )
        return None, None

    def _resolve_recycled_sweep_outputs(
        self, candidates_json, winning_txid, fallback_max_nah,
        exact_input_nah=True, fallback_raw_hex="",
    ):
        win_low = str(winning_txid or "").strip().lower()
        raw_n, raw_s = self._extract_raw_recycled_outputs(
            candidates_json, win_low, fallback_max_nah,
            exact_input_nah=exact_input_nah, fallback_raw_hex=fallback_raw_hex,
        )
        return self._filter_live_unspent_recycled(win_low, raw_n, raw_s)

    # === 3. 1P1C COMMITMENT FEE-BOOSTS, BREACHES, CSV & HTLC SWEEPS ===
    def _broadcast_force_close_or_1p1c(self, ch_row, btc_tip, fastest_rate, half_hr_rate, now_ts, emitted):
        """Broadcasts Tx_Station (attaching a 0-second v3 1P1C child ONLY when an HTLC deadline is urgent)."""
        cid = ch_row["channel_id"]
        st_txid = str(ch_row["latest_station_txid"]).lower()
        st_hex = str(ch_row["latest_station_tx_hex"] or "").strip()
        if not st_hex or ch_row["status"] == "STALE_BACKUP_HOLD":
            return

        with self.bank.broadcast_guard(ch_row["funding_txid"]):
            b_st, _ = self.node.broadcast_tx_hex(st_hex)
            if b_st == "ACCEPTED":
                emitted.append(st_txid)
            with self.db.write_tx() as cur:
                now_w = int(time.time())
                live_w = cur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if live_w is None or live_w["status"] in TERMINAL_CHANNEL_STATUSES or live_w["status"] == "STALE_BACKUP_HOLD":
                    return
                self.db.release_unpulled_channel_routes(cur, cid, now_w, cfg=self.cfg)
                cur.execute(
                    f"UPDATE channels SET status = CASE WHEN status = 'CLOSING_STATION_1P1C' THEN status ELSE 'CLOSING' END, "
                    f"closing_holder = 'STATION', closing_txid = ?, "
                    f"closing_started_at = CASE WHEN closing_started_at = 0 THEN ? ELSE closing_started_at END, "
                    f"last_settle_attempt_at = ?, updated_at = ? "
                    f"WHERE channel_id = ? AND {_NON_TERMINAL_GUARD_SQL}",
                    (st_txid, now_w, now_w, now_w, cid),
                )

            with self.db.read_cursor() as rcur:
                live = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                urgent_now = (
                    self._compute_commitment_stake_and_urgency(rcur, live, btc_tip)[1]
                    if live is not None else False
                )
            if live is not None and urgent_now:
                self._maybe_cpfp_mempool_commitment(
                    dict(live), st_txid, True, btc_tip, fastest_rate,
                    half_hr_rate, now_ts, emitted, force_try=True,
                )

    def _maybe_cpfp_mempool_commitment(
        self, ch_row, spend_txid, is_station_tx, btc_tip, fastest_rate,
        half_hr_rate, now_ts, emitted, force_try=False,
    ):
        """Attaches or RBF-bumps a v3 1P1C child immediately on urgent HTLCs, or after 1h on economical closes."""
        cid = ch_row["channel_id"]
        if ch_row["status"] in TERMINAL_CHANNEL_STATUSES or ch_row["status"] == "STALE_BACKUP_HOLD":
            return
        if not force_try and (now_ts - int(ch_row["last_settle_attempt_at"])) < GUARD_RETRY_INTERVAL_SECONDS:
            return

        pair = self.bank.rebuild_channel_pair(ch_row)
        tx_parent = pair["tx_station"] if is_station_tx else pair["tx_user"]
        p2a_vo = int(tx_parent["p2a_vout"])

        our_cands = [c["txid"] for c in parse_change_candidates_json(ch_row["closing_sat_change_json"])]
        cur_child_txid = ""
        if ch_row["closing_child_hex"]:
            try:
                cur_child_txid = parse_raw_segwit_tx(ch_row["closing_child_hex"])["txid"]
            except ValueError:
                cur_child_txid = ""
        if cur_child_txid and cur_child_txid not in our_cands:
            our_cands.append(cur_child_txid)

        try:
            p2a_st, p2a_sp_tx, _ = self.node.check_outspend(spend_txid, p2a_vo, candidate_txids=our_cands)
        except Exception:
            return
        if p2a_st == "SPENT_CONFIRMED":
            return

        our_in_mempool = bool(p2a_st == "SPENT_MEMPOOL" and p2a_sp_tx in our_cands and p2a_sp_tx != "")
        foreign_p2a = bool(p2a_st == "SPENT_MEMPOOL" and not our_in_mempool)

        with self.db.read_cursor() as rcur:
            stake_nah, urgent, _ = self._compute_commitment_stake_and_urgency(rcur, ch_row, btc_tip)
            if stake_nah <= 0 and not urgent:
                return
            # Let non-urgent commitments confirm for free on their 330-sat base fee (or user P2A) for 1 hour
            if not urgent:
                if stake_nah < int(self.cfg.min_economical_sweep_nahs):
                    return
                started_at = int(ch_row["closing_started_at"]) or now_ts
                if (now_ts - started_at) < NON_URGENT_1P1C_GRACE_SECONDS:
                    return
            free_sats = self.db.query_unlocked_confirmed_sats_ro(rcur, now_ts, exclude_nonterminal_channels=True)

        target_rate = fastest_rate if urgent else half_hr_rate
        parent_rate = 330.0 / max(1, int(tx_parent["vsize"]))
        if not our_in_mempool and not foreign_p2a and target_rate <= (parent_rate + 0.25):
            return

        prev_fee = int(ch_row["closing_last_fee_sats"]) if (our_in_mempool or foreign_p2a) else 0
        is_rbf = bool(our_in_mempool and prev_fee > 0)
        min_child_fee = 0
        if foreign_p2a and is_hex64(p2a_sp_tx):
            raw_for = self.node.fetch_raw_tx_safe(p2a_sp_tx)
            if raw_for:
                try:
                    p_for = parse_raw_segwit_tx(raw_for, consensus_permissive=True)
                    min_child_fee = int(math.ceil(p_for["vsize"] * target_rate)) + BIP125_MIN_RBF_DELTA
                except ValueError:
                    pass

        max_bid = compute_1p1c_bidding_cap(
            tx_parent["vsize"], stake_nah, target_rate,
            min_economical_nahs=self.cfg.min_economical_sweep_nahs,
            max_urgent_boost_sats=self.cfg.max_urgent_subfloor_boost_sats,
            urgent=urgent, foreign_p2a_in_mempool=foreign_p2a,
            has_rbf=bool(is_rbf or foreign_p2a),
        )
        active_ops = parse_packed_sat_ops(ch_row["closing_sat_outpoint"])
        child_plan, new_locks = plan_optimal_1p1c_child(
            tx_parent, self.bank.vault_priv32, target_rate, max_bid,
            min_child_fee, prev_fee, active_ops, free_sats, is_rbf,
            foreign_p2a_in_mempool=foreign_p2a,
            min_relay_feerate=self.cfg.relay_feerate_floor(),
        )
        if child_plan is None:
            return

        parent_hex = ch_row["latest_station_tx_hex"] if is_station_tx else ch_row["latest_user_tx_hex"]
        raw_child = child_plan["raw_child_tx_hex"]
        c_txid = child_plan["child_txid"]
        p2a_tag = f"1p1c_{cid}"

        with self.bank.broadcast_guard(spend_txid):
            if parent_hex:
                b_st, _ = self.node.broadcast_package_hex(parent_hex, raw_child)
                if b_st == "UNKNOWN":
                    b_st, _ = self.node.broadcast_tx_hex(raw_child)
            else:
                b_st, _ = self.node.broadcast_tx_hex(raw_child)
            if b_st == "REJECTED":
                return
            if b_st == "ACCEPTED":
                emitted.append(c_txid)

            merged_ops = _merge_packed_sat_ops(ch_row["closing_sat_outpoint"], child_plan["spent_sat_outpoints"])
            cand_ent = {
                "txid": c_txid,
                "vault_sat_out": {
                    "vout": int(child_plan["change_vout"]),
                    "sats_value": int(child_plan["change_sats"]),
                },
            }
            next_status = "CLOSING_STATION_1P1C" if is_station_tx else "CLOSING_MEMPOOL"
            holder = "STATION" if is_station_tx else "USER"

            with self.db.write_tx() as cur:
                now_w = int(time.time())
                live = cur.execute(
                    "SELECT status, closing_sat_change_json FROM channels WHERE channel_id = ?", (cid,)
                ).fetchone()
                if live is None or live["status"] in TERMINAL_CHANNEL_STATUSES or live["status"] == "STALE_BACKUP_HOLD":
                    return
                for lop in new_locks:
                    cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (lop, now_w))
                    cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (lop,))
                self.db.purge_unconfirmed_origin_sats(cur, p2a_tag)
                self.db.upsert_vault_sat_utxo_db(
                    cur, c_txid, child_plan["change_vout"], child_plan["change_sats"],
                    confirmed_l1=0, origin_id=p2a_tag, now_ts=now_w, skip_if_spent=True,
                )
                next_cands = append_change_candidate_json(live["closing_sat_change_json"], cand_ent)
                cur.execute(
                    f"UPDATE channels SET status = ?, closing_holder = ?, closing_txid = ?, "
                    f"closing_child_hex = ?, closing_sat_outpoint = ?, closing_sat_change_json = ?, "
                    f"closing_sat_reconciled = 0, closing_last_fee_sats = ?, last_settle_attempt_at = ?, "
                    f"closing_started_at = CASE WHEN closing_started_at = 0 THEN ? ELSE closing_started_at END, "
                    f"updated_at = ? WHERE channel_id = ? AND {_NON_TERMINAL_GUARD_SQL}",
                    (
                        next_status, holder, spend_txid, raw_child, merged_ops,
                        next_cands, int(child_plan["fee_sats"]), now_w, now_w, now_w, cid,
                    ),
                )

    def _resolve_breach_onchain_spend(
        self, ch_row, rev_row, spend_txid, spend_confirmed, spend_bh,
        dual_tip, fastest_rate, now_ts, emitted,
    ):
        """Sweeps 0-conf (v3) or confirmed (v2) cancelled-state outputs, releases downstream routes & recycles recovered nah."""
        cid = ch_row["channel_id"]
        st_num = int(rev_row["state_num"])
        rev_sec = bytes.fromhex(rev_row["rev_secret_hex"])
        rev_outs = json.loads(rev_row["revoked_outputs_json"] or "[]")
        relay_fl = self.cfg.relay_feerate_floor()

        our_pen_cands = [c["txid"] for c in parse_change_candidates_json(rev_row["penalty_changes_json"])]
        if is_hex64(rev_row["swept_penalty_txid"]) and rev_row["swept_penalty_txid"] not in our_pen_cands:
            our_pen_cands.append(str(rev_row["swept_penalty_txid"]).lower())

        sweepable = [o for o in rev_outs if o.get("kind") in ("DELAYED", "HTLC")]
        direct_outs = [o for o in rev_outs if o.get("kind") == "DIRECT_STATION" and int(o.get("nah_amount", 0)) > 0]

        specs = [(spend_txid, int(o["vout"])) for o in (*sweepable, *direct_outs)]
        try:
            sp_map = self.node.check_outspends_batch(specs, candidate_txids=our_pen_cands)
        except Exception:
            return

        unspent_targets = []
        our_mempool_targets = []
        all_targets_final = True
        confirmed_pen_spenders = {}

        for tgt in sweepable:
            vo_i = int(tgt["vout"])
            op_k = f"{spend_txid}:{vo_i}"
            tst, ttx, tbh = sp_map.get(op_k, ("UNKNOWN", "", 0))
            if tst != "SPENT_CONFIRMED":
                self._clear_anon_spend_tip(spend_txid, vo_i)
            if tst == "UNSPENT":
                unspent_targets.append(tgt)
                all_targets_final = False
            elif tst == "SPENT_MEMPOOL":
                all_targets_final = False
                if ttx in our_pen_cands:
                    our_mempool_targets.append(tgt)
            elif tst == "SPENT_CONFIRMED":
                if self._confirmed_outpoint_depth(spend_txid, vo_i, ttx, tbh, dual_tip) < MIN_L1_CONFIRMATIONS:
                    all_targets_final = False
                elif is_hex64(ttx):
                    confirmed_pen_spenders.setdefault(ttx, []).append(tgt)
            else:
                all_targets_final = False

        for dout in direct_outs:
            dst, _, _ = sp_map.get(f"{spend_txid}:{int(dout['vout'])}", ("UNKNOWN", "", 0))
            if dst == "UNKNOWN":
                all_targets_final = False

        targets_to_sweep = unspent_targets if unspent_targets else our_mempool_targets
        is_rbf = bool(not unspent_targets and our_mempool_targets and int(rev_row["last_fee_sats"]) > 0)
        can_retry = bool(
            unspent_targets and (
                not rev_row["swept_penalty_txid"]
                or (now_ts - int(ch_row["last_settle_attempt_at"])) >= GUARD_RETRY_INTERVAL_SECONDS
            )
        )
        if targets_to_sweep and (can_retry or (is_rbf and (now_ts - int(ch_row["last_settle_attempt_at"])) >= GUARD_RETRY_INTERVAL_SECONDS)):
            base_sats = sum(int(t["sats"]) for t in targets_to_sweep)
            stake_nah = sum(int(t.get("nah_amount", 0)) for t in targets_to_sweep)
            est_vb = BREACH_SINGLE_EST_VBYTES + max(0, len(targets_to_sweep) - 1) * 58
            min_fee = (int(rev_row["last_fee_sats"]) + BIP125_MIN_RBF_DELTA) if is_rbf else 0
            can_proceed, extra_coin, is_new_coin, max_boost = self._select_guard_sweep_boost_ro(
                fastest_rate, est_vb, base_sats, stake_nah, min_fee,
                rev_row["extra_sat_outpoint"], now_ts,
                is_breach=True, urgent=True,
                allow_unconfirmed_boost=bool(spend_confirmed),
            )

            if can_proceed:
                try:
                    plan = build_breach_penalty_sweep_tx(
                        spend_txid, targets_to_sweep, self.bank.channel_priv32,
                        rev_sec, self.bank.vault_pubkey32, fastest_rate,
                        min_total_fee_sats=min_fee, extra_sat_utxo=extra_coin,
                        extra_sat_priv32=(self.bank.vault_priv32 if extra_coin else None),
                        internal_dest=True, max_boost_sats=max_boost,
                        min_relay_feerate=relay_fl,
                        parent_confirmed=bool(spend_confirmed),
                    )
                except ValueError:
                    plan = None

                if plan is not None:
                    b_st, _ = self.node.broadcast_tx_hex(plan["raw_hex"])
                    if b_st == "ACCEPTED":
                        emitted.append(plan["txid"])
                    if b_st in ("ACCEPTED", "UNKNOWN"):
                        self._record_guard_sweep_broadcast_db(
                            cid, f"pen_{cid}_{st_num}", plan, extra_coin, is_new_coin,
                            rev_row["extra_sat_outpoint"],
                            rev_state_num=st_num,
                            breach_spend_txid=spend_txid,
                            fallback_changes_json=rev_row["penalty_changes_json"],
                        )

        rev_confs = (
            self._confirmed_outpoint_depth(
                ch_row["funding_txid"], int(ch_row["funding_vout"]), spend_txid, spend_bh, dual_tip
            )
            if spend_confirmed else 0
        )
        if rev_confs < MIN_L1_CONFIRMATIONS:
            if ch_row["status"] not in ("BREACH_SWEEPING", *TERMINAL_CHANNEL_STATUSES):
                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    self.db.release_unpulled_channel_routes(cur, cid, now_w, cfg=self.cfg)
                    cur.execute(
                        f"UPDATE channels SET status = 'BREACH_SWEEPING', closing_holder = 'BREACH', "
                        f"closing_txid = ?, breach_detected_at = CASE WHEN breach_detected_at = 0 THEN ? ELSE breach_detected_at END, "
                        f"updated_at = ? WHERE channel_id = ? AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL}",
                        (spend_txid, now_w, now_w, cid),
                    )
            return

        if not all_targets_final:
            return

        resolved_penalties = []
        with self.db.read_cursor() as rcur:
            live_rev = rcur.execute(
                "SELECT * FROM revocations WHERE channel_id = ? AND state_num = ?", (cid, st_num)
            ).fetchone()
        eff_cands_json = live_rev["penalty_changes_json"] if live_rev is not None else rev_row["penalty_changes_json"]
        eff_extra_ops = live_rev["extra_sat_outpoint"] if live_rev is not None else rev_row["extra_sat_outpoint"]
        known_extra_keys = {f"{t}:{v}" for t, v, _ in parse_packed_sat_ops(eff_extra_ops)}

        for p_txid, spent_tgts in confirmed_pen_spenders.items():
            cap_nah = sum(int(t.get("nah_amount", 0)) for t in spent_tgts)
            raw_pen = ""
            exact_in = True
            if not any(c["txid"] == p_txid for c in parse_change_candidates_json(eff_cands_json)):
                raw_pen = self.node.fetch_raw_tx_safe(p_txid)
                if not raw_pen:
                    if not getattr(self.node, "is_pruned_rpc_only", False):
                        return
                    continue
                try:
                    ptx = parse_raw_segwit_tx(raw_pen, consensus_permissive=True)
                    spent_vo_set = {int(t["vout"]) for t in spent_tgts}
                    exact_in = all(
                        (it == spend_txid and int(iv) in spent_vo_set) or (f"{it}:{int(iv)}" in known_extra_keys)
                        for it, iv, _ in ptx["inputs"]
                    )
                except ValueError:
                    continue
            try:
                v_nah_out, v_sat_out = self._resolve_recycled_sweep_outputs(
                    eff_cands_json, p_txid, cap_nah,
                    exact_input_nah=exact_in, fallback_raw_hex=raw_pen,
                )
            except ValueError:
                return
            if p_txid in our_pen_cands or v_nah_out is not None or v_sat_out is not None:
                resolved_penalties.append((p_txid, v_nah_out, v_sat_out))

        pen_tag = f"pen_{cid}_{st_num}"
        p2a_tag = f"1p1c_{cid}"
        win_pen_tx = resolved_penalties[0][0] if resolved_penalties else ""
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            if ch_row["status"] == "CONFIRMING_L1" or ch_row["open_draft_json"]:
                self.db.finalize_confirmed_dual_open_db(cur, ch_row, self.bank.channel_priv32, now_w)
            self.db.release_unpulled_channel_routes(
                cur, cid, now_w, cfg=self.cfg, include_downstream_locked=True
            )
            if int(ch_row["closing_sat_reconciled"]) == 0 and ch_row["closing_sat_outpoint"]:
                self.db.purge_unconfirmed_origin_sats(cur, p2a_tag)
                self._reconcile_extra_sat_ops_db(cur, ch_row["closing_sat_outpoint"], "", now_w)
            if eff_extra_ops:
                self._reconcile_extra_sat_ops_db(cur, eff_extra_ops, win_pen_tx, now_w)

            for dout in direct_outs:
                d_vo = int(dout["vout"])
                dst, _, _ = sp_map.get(f"{spend_txid}:{d_vo}", ("UNKNOWN", "", 0))
                if dst == "UNSPENT":
                    self.db.upsert_vault_nah_utxo_db(
                        cur, spend_txid, d_vo, int(dout["nah_amount"]),
                        int(dout.get("sats", INTERNAL_CARRIER_SATS)),
                        confirmed_l1=1, now_ts=now_w, skip_if_spent=True,
                    )

            cur.execute("DELETE FROM vault_utxos WHERE confirmed_l1 = 0 AND origin_id = ?", (pen_tag,))
            self.db.purge_unconfirmed_origin_sats(cur, pen_tag)
            for idx_p, (p_txid, v_nah_out, v_sat_out) in enumerate(resolved_penalties):
                self.db.register_recycled_close_outputs_db(
                    cur, pen_tag, p_txid, v_nah_out, v_sat_out,
                    confirmed_l1=1, now_ts=now_w, purge_siblings=(idx_p == 0),
                )

            cur.execute(
                "UPDATE channels SET status = 'BREACH_CONFIRMED', closing_holder = 'BREACH', "
                "closing_txid = ?, closing_sat_reconciled = 1, closed_at = ?, updated_at = ? "
                "WHERE channel_id = ? AND status != 'INVALID_FUNDING'",
                (spend_txid, now_w, now_w, cid),
            )

    def _maybe_sweep_station_delayed_csv(
        self, ch_row, spend_txid, dm, d_st, d_tx, half_hr_rate, now_ts, emitted
    ):
        """Sweeps Tx_Station's 1,008-block delayed output at economical half_hr_rate (v2 tx)."""
        cid = ch_row["channel_id"]
        our_d_cands = [c["txid"] for c in parse_change_candidates_json(ch_row["station_delayed_changes_json"])]
        if is_hex64(ch_row["station_delayed_swept_txid"]) and ch_row["station_delayed_swept_txid"] not in our_d_cands:
            our_d_cands.append(str(ch_row["station_delayed_swept_txid"]).lower())

        is_rbf = bool(d_st == "SPENT_MEMPOOL" and d_tx in our_d_cands and int(ch_row["station_delayed_last_fee"]) > 0)
        if d_st == "SPENT_MEMPOOL" and not is_rbf:
            return
        if (ch_row["station_delayed_swept_txid"] or is_rbf) and (now_ts - int(ch_row["last_settle_attempt_at"])) < GUARD_RETRY_INTERVAL_SECONDS:
            return

        relay_fl = self.cfg.relay_feerate_floor()
        min_fee = (int(ch_row["station_delayed_last_fee"]) + BIP125_MIN_RBF_DELTA) if is_rbf else 0
        out_sats = int(dm["sats"])
        stake_nah = int(dm["nah_amount"])
        can_proceed, extra_coin, is_new_coin, max_boost = self._select_guard_sweep_boost_ro(
            half_hr_rate, CSV_SWEEP_SINGLE_VBYTES, out_sats, stake_nah, min_fee,
            ch_row["station_delayed_extra_sat_op"], now_ts,
            is_breach=False, urgent=False, allow_unconfirmed_boost=True,
        )
        if not can_proceed:
            return

        try:
            plan = build_delayed_csv_sweep_tx(
                spend_txid, dm["vout"], out_sats, stake_nah, dm["spk"],
                dm["leaf_script"], dm["ctrl_block"], self.bank.channel_priv32,
                self.bank.vault_pubkey32, half_hr_rate, csv_blocks=CSV_EXIT_BLOCKS,
                min_total_fee_sats=min_fee, extra_sat_utxo=extra_coin,
                extra_sat_priv32=(self.bank.vault_priv32 if extra_coin else None),
                internal_dest=True, max_boost_sats=max_boost, min_relay_feerate=relay_fl,
            )
        except ValueError:
            return

        b_st, _ = self.node.broadcast_tx_hex(plan["raw_hex"])
        if b_st == "ACCEPTED":
            emitted.append(plan["txid"])
        if b_st in ("ACCEPTED", "UNKNOWN"):
            self._record_guard_sweep_broadcast_db(
                cid, f"csv_{cid}", plan, extra_coin, is_new_coin,
                ch_row["station_delayed_extra_sat_op"],
                channel_sweep_cols=(
                    "station_delayed_swept_txid",
                    "station_delayed_last_fee",
                    "station_delayed_extra_sat_op",
                    "station_delayed_changes_json",
                ),
            )

    def _maybe_sweep_commitment_htlc(
        self, ch_row, spend_txid, hm, rt_row, h_st, h_tx,
        btc_tip, fastest_rate, half_hr_rate, now_ts, emitted,
    ):
        """Sweeps confirmed commitment HTLC claims (fastest_rate) or timeouts (half_hr_rate + urgent boost) as v2 txs."""
        cid = ch_row["channel_id"]
        h_dir = hm["direction"]
        has_pre = bool(rt_row is not None and rt_row["preimage_hex"] != "")

        if h_dir == "USER_TO_STATION":
            if not has_pre:
                return
            sweep_mode = "SUCCESS"
            pre_b = bytes.fromhex(rt_row["preimage_hex"])
            rate = fastest_rate
            urgent = True
        else:
            if has_pre or btc_tip < RUNE_BLOCK or btc_tip < int(hm["cltv_expiry"]):
                return
            sweep_mode = "TIMEOUT"
            pre_b = b""
            rate = half_hr_rate
            urgent = bool(rt_row is not None and rt_row["route_status"] in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED"))

        our_h_cands = [c["txid"] for c in parse_change_candidates_json(ch_row["htlc_changes_json"])]
        if is_hex64(ch_row["htlc_swept_txid"]) and ch_row["htlc_swept_txid"] not in our_h_cands:
            our_h_cands.append(str(ch_row["htlc_swept_txid"]).lower())

        is_rbf = bool(h_st == "SPENT_MEMPOOL" and h_tx in our_h_cands and int(ch_row["htlc_last_fee_sats"]) > 0)
        if h_st == "SPENT_MEMPOOL" and not is_rbf:
            return
        if (ch_row["htlc_swept_txid"] or is_rbf) and (now_ts - int(ch_row["last_settle_attempt_at"])) < GUARD_RETRY_INTERVAL_SECONDS:
            return

        relay_fl = self.cfg.relay_feerate_floor()
        min_fee = (int(ch_row["htlc_last_fee_sats"]) + BIP125_MIN_RBF_DELTA) if is_rbf else 0
        out_sats = int(hm["sats"])
        stake_nah = int(hm["nah_amount"])
        can_proceed, extra_coin, is_new_coin, max_boost = self._select_guard_sweep_boost_ro(
            rate, HTLC_SWEEP_SINGLE_VBYTES, out_sats, stake_nah, min_fee,
            ch_row["htlc_extra_sat_op"], now_ts,
            is_breach=False, urgent=urgent, allow_unconfirmed_boost=True,
        )
        if not can_proceed:
            return

        try:
            plan = build_htlc_sweep_tx(
                spend_txid, hm, sweep_mode, self.bank.channel_priv32,
                self.bank.vault_pubkey32, rate, preimage32=pre_b,
                min_total_fee_sats=min_fee, extra_sat_utxo=extra_coin,
                extra_sat_priv32=(self.bank.vault_priv32 if extra_coin else None),
                internal_dest=True, max_boost_sats=max_boost, min_relay_feerate=relay_fl,
            )
        except ValueError:
            return

        b_st, _ = self.node.broadcast_tx_hex(plan["raw_hex"])
        if b_st == "ACCEPTED":
            emitted.append(plan["txid"])
        if b_st in ("ACCEPTED", "UNKNOWN"):
            self._record_guard_sweep_broadcast_db(
                cid, f"htlc_{cid}", plan, extra_coin, is_new_coin,
                ch_row["htlc_extra_sat_op"],
                channel_sweep_cols=(
                    "htlc_swept_txid",
                    "htlc_last_fee_sats",
                    "htlc_extra_sat_op",
                    "htlc_changes_json",
                ),
            )

    def _reconcile_confirmed_1p1c_boost_coins(self, ch_row, spend_txid, p2a_vout, dual_tip):
        """Promotes confirmed 1P1C change or reclaims unused 1P1C boost coins once parent confirms."""
        if int(ch_row["closing_sat_reconciled"]) == 1 or not ch_row["closing_sat_outpoint"]:
            return
        cid = ch_row["channel_id"]
        p2a_tag = f"1p1c_{cid}"
        our_cands = parse_change_candidates_json(ch_row["closing_sat_change_json"])
        cand_txids = [c["txid"] for c in our_cands]
        if p2a_vout >= 0 and is_hex64(spend_txid):
            try:
                pst, ptx, pbh = self.node.check_outspend(spend_txid, p2a_vout, candidate_txids=cand_txids)
            except Exception:
                return
            if pst != "SPENT_CONFIRMED":
                self._clear_anon_spend_tip(spend_txid, p2a_vout)
            if pst == "SPENT_MEMPOOL":
                return
            if pst == "SPENT_CONFIRMED":
                if self._confirmed_outpoint_depth(spend_txid, p2a_vout, ptx, pbh, dual_tip) < MIN_L1_CONFIRMATIONS:
                    return
                if ptx in cand_txids:
                    try:
                        _, v_sat_out = self._resolve_recycled_sweep_outputs(
                            ch_row["closing_sat_change_json"], ptx, 0, exact_input_nah=False
                        )
                    except ValueError:
                        return
                    with self.db.write_tx() as cur:
                        now_w = int(time.time())
                        self._reconcile_extra_sat_ops_db(cur, ch_row["closing_sat_outpoint"], ptx, now_w)
                        self.db.register_recycled_close_outputs_db(
                            cur, p2a_tag, ptx, None, v_sat_out, confirmed_l1=1, now_ts=now_w
                        )
                        cur.execute(
                            "UPDATE channels SET closing_sat_reconciled = 1, closing_sat_outpoint = '', updated_at = ? WHERE channel_id = ?",
                            (now_w, cid),
                        )
                    return

        ops = parse_packed_sat_ops(ch_row["closing_sat_outpoint"])
        try:
            sp_map = self.node.check_outspends_batch([(t, v) for t, v, _ in ops])
        except Exception:
            return
        unspent_ops = [
            (t, v, s) for t, v, s in ops
            if sp_map.get(f"{t}:{v}", ("UNKNOWN", "", 0))[0] == "UNSPENT"
        ]
        if any(sp_map.get(f"{t}:{v}", ("UNKNOWN", "", 0))[0] in ("UNKNOWN", "SPENT_MEMPOOL") for t, v, _ in ops):
            return
        with self.db.write_tx() as cur:
            self.db.purge_unconfirmed_origin_sats(cur, p2a_tag)
            self.db.reclaim_unspent_closing_sats_db(cur, ch_row, unspent_ops, int(time.time()))

    def _resolve_channel_onchain_spend(
        self, ch_row, spend_txid, spend_confirmed, spend_bh,
        btc_tip, dual_tip, fastest_rate, half_hr_rate, now_ts, emitted,
    ):
        """Handles confirmed & mempool spends of a channel's 2-of-2 funding coin."""
        cid = ch_row["channel_id"]
        with self.db.read_cursor() as rcur:
            rev_row = rcur.execute(
                "SELECT * FROM revocations WHERE channel_id = ? AND revoked_user_txid = ?",
                (cid, spend_txid),
            ).fetchone()

        if rev_row is not None:
            self._resolve_breach_onchain_spend(
                ch_row, dict(rev_row), spend_txid, spend_confirmed, spend_bh,
                dual_tip, fastest_rate, now_ts, emitted,
            )
            return

        is_st_tx = (spend_txid == str(ch_row["latest_station_txid"]).lower())
        is_u_tx = (spend_txid == str(ch_row["latest_user_txid"]).lower())

        # Mutual close (or unknown post-backup close/commitment)
        if not is_st_tx and not is_u_tx:
            if not spend_confirmed:
                if ch_row["status"] not in ("STALE_BACKUP_HOLD", *TERMINAL_CHANNEL_STATUSES) and (
                    ch_row["status"] != "CLOSING_MEMPOOL"
                    or str(ch_row["closing_txid"] or "").lower() != spend_txid
                ):
                    with self.db.write_tx() as cur:
                        now_w = int(time.time())
                        self.db.release_unpulled_channel_routes(cur, cid, now_w, cfg=self.cfg)
                        cur.execute(
                            f"UPDATE channels SET status = 'CLOSING_MEMPOOL', "
                            f"closing_holder = 'COOP', closing_txid = ?, updated_at = ? "
                            f"WHERE channel_id = ? AND {_NON_TERMINAL_GUARD_SQL}",
                            (spend_txid, now_w, cid),
                        )
                return

            if self._confirmed_outpoint_depth(
                ch_row["funding_txid"], int(ch_row["funding_vout"]), spend_txid, spend_bh, dual_tip
            ) < MIN_L1_CONFIRMATIONS:
                return

            known_cand = any(
                c["txid"] == spend_txid
                for c in parse_change_candidates_json(ch_row["closing_sat_change_json"])
            )
            raw_sp = (
                ch_row["closing_tx_hex"]
                if (ch_row["closing_tx_hex"] and str(ch_row["closing_txid"]).lower() == spend_txid)
                else self.node.fetch_raw_tx_safe(spend_txid, block_height=spend_bh)
            )
            if not known_cand and not raw_sp and not getattr(self.node, "is_pruned_rpc_only", False):
                return

            is_truc_commit = False
            if raw_sp:
                try:
                    is_truc_commit = (int(parse_raw_segwit_tx(raw_sp, consensus_permissive=True)["version"]) == TRUC_TX_VERSION)
                except ValueError:
                    is_truc_commit = False

            raw_nah_out, raw_sat_out = self._extract_raw_recycled_outputs(
                ch_row["closing_sat_change_json"], spend_txid,
                int(ch_row["total_nah"]), exact_input_nah=True, fallback_raw_hex=raw_sp,
            )
            try:
                v_nah_out, v_sat_out = self._filter_live_unspent_recycled(spend_txid, raw_nah_out, raw_sat_out)
            except ValueError:
                return
            self._reconcile_confirmed_1p1c_boost_coins(ch_row, spend_txid, -1, dual_tip)

            is_verified_coop = bool(known_cand or (bool(raw_sp) and not is_truc_commit))
            term_status = "CLOSED" if is_verified_coop else "FORCE_CLOSED"
            term_holder = "COOP" if is_verified_coop else "USER"
            emit_coop_receipt = bool(
                term_status == "CLOSED"
                and (known_cand or ch_row["status"] != "STALE_BACKUP_HOLD")
            )

            with self.db.write_tx() as cur:
                now_w = int(time.time())
                if ch_row["status"] == "CONFIRMING_L1" or ch_row["open_draft_json"]:
                    self.db.finalize_confirmed_dual_open_db(cur, ch_row, self.bank.channel_priv32, now_w)
                self.db.release_unpulled_channel_routes(
                    cur, cid, now_w, cfg=self.cfg, include_downstream_locked=False
                )
                self.db.register_recycled_close_outputs_db(
                    cur, cid, spend_txid, v_nah_out, v_sat_out, confirmed_l1=1, now_ts=now_w
                )
                if emit_coop_receipt:
                    st_fee_sats = self._resolve_recorded_coop_close_fee_sats(
                        ch_row, spend_txid=spend_txid,
                        raw_nah_out=raw_nah_out, raw_sat_out=raw_sat_out,
                    )
                    close_tid = sha256(f"coop_close|{cid}".encode("ascii")).hex()[:32]
                    self.bank._emit_signed_transfer(
                        cur, ch_row["user_address"], ch_row["user_address"],
                        int(ch_row["user_nah"]), 0, "COOP_CLOSE", now_w,
                        station_fee_sats=st_fee_sats, transfer_id=close_tid,
                    )
                cur.execute(
                    "UPDATE channels SET status = ?, closing_holder = ?, closing_txid = ?, "
                    "closed_at = ?, updated_at = ? WHERE channel_id = ? AND status != 'INVALID_FUNDING'",
                    (term_status, term_holder, spend_txid, now_w, now_w, cid),
                )
            return

        # Known Tx_Station or Tx_User commitment spend
        if not spend_confirmed:
            holder = "STATION" if is_st_tx else "USER"
            if ch_row["status"] != "STALE_BACKUP_HOLD" and (
                ch_row["status"] in ("ACTIVE", "CONFIRMING_L1")
                or str(ch_row["closing_txid"] or "").lower() != spend_txid
                or ch_row["closing_holder"] != holder
            ):
                next_mp_st = (
                    "CLOSING_STATION_1P1C"
                    if (is_st_tx and ch_row["status"] == "CLOSING_STATION_1P1C")
                    else "CLOSING_MEMPOOL"
                )
                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    self.db.release_unpulled_channel_routes(cur, cid, now_w, cfg=self.cfg)
                    cur.execute(
                        f"UPDATE channels SET status = ?, closing_holder = ?, "
                        f"closing_txid = ?, closing_started_at = CASE WHEN closing_started_at = 0 THEN ? ELSE closing_started_at END, "
                        f"updated_at = ? WHERE channel_id = ? AND {_NON_TERMINAL_GUARD_SQL}",
                        (next_mp_st, holder, spend_txid, now_w, now_w, cid),
                    )
                with self.db.read_cursor() as rcur:
                    live_ch = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                    if live_ch is None:
                        return
                    ch_row = dict(live_ch)
            self._maybe_cpfp_mempool_commitment(
                ch_row, spend_txid, is_st_tx, btc_tip, fastest_rate, half_hr_rate, now_ts, emitted
            )
            return

        # Confirmed commitment spend
        pair = self.bank.rebuild_channel_pair(ch_row)
        tx_meta = pair["tx_station"] if is_st_tx else pair["tx_user"]
        confs_dual = self._confirmed_outpoint_depth(
            ch_row["funding_txid"], int(ch_row["funding_vout"]), spend_txid, spend_bh, dual_tip
        )
        confs_btc = max(confs_dual, self._confirmed_depth_safe(spend_txid, spend_bh, btc_tip))

        if confs_dual >= MIN_L1_CONFIRMATIONS:
            if ch_row["status"] == "CONFIRMING_L1" or ch_row["open_draft_json"]:
                with self.db.write_tx() as cur:
                    self.db.finalize_confirmed_dual_open_db(
                        cur, ch_row, self.bank.channel_priv32, int(time.time())
                    )
                ch_row["open_draft_json"] = ""
            self._reconcile_confirmed_1p1c_boost_coins(
                ch_row, spend_txid, int(tx_meta["p2a_vout"]), dual_tip
            )

        # 1. Direct Station output on Tx_User
        if not is_st_tx and int(ch_row["station_nah"]) > 0 and int(tx_meta["station_vout"]) >= 1 and confs_dual >= MIN_L1_CONFIRMATIONS:
            st_vo = int(tx_meta["station_vout"])
            try:
                dst, _, _ = self.node.check_outspend(spend_txid, st_vo)
            except Exception:
                return
            if dst == "UNKNOWN":
                return
            if dst == "UNSPENT":
                with self.db.write_tx() as cur:
                    self.db.upsert_vault_nah_utxo_db(
                        cur, spend_txid, st_vo, int(ch_row["station_nah"]),
                        INTERNAL_CARRIER_SATS, confirmed_l1=1, now_ts=int(time.time()), skip_if_spent=True,
                    )

        # 2. Delayed CSV output on Tx_Station
        delayed_done = True
        if is_st_tx and int(ch_row["station_nah"]) > 0 and tx_meta["delayed_meta"] is not None:
            delayed_done = False
            dm = tx_meta["delayed_meta"]
            our_d_txids = {c["txid"] for c in parse_change_candidates_json(ch_row["station_delayed_changes_json"])}
            if is_hex64(ch_row["station_delayed_swept_txid"]):
                our_d_txids.add(str(ch_row["station_delayed_swept_txid"]).lower())
            try:
                d_st, d_tx, d_bh = self.node.check_outspend(spend_txid, dm["vout"], candidate_txids=tuple(our_d_txids))
            except Exception:
                d_st, d_tx, d_bh = "UNKNOWN", "", 0

            if d_st != "SPENT_CONFIRMED":
                self._clear_anon_spend_tip(spend_txid, dm["vout"])

            if (
                d_st == "SPENT_CONFIRMED"
                and self._confirmed_outpoint_depth(spend_txid, dm["vout"], d_tx, d_bh, dual_tip) >= MIN_L1_CONFIRMATIONS
            ):
                raw_d = ""
                if is_hex64(d_tx) and d_tx not in our_d_txids:
                    raw_d = self.node.fetch_raw_tx_safe(d_tx, block_height=d_bh)
                if not is_hex64(d_tx) or d_tx in our_d_txids or raw_d or getattr(self.node, "is_pruned_rpc_only", False):
                    try:
                        v_nah_out, v_sat_out = (
                            self._resolve_recycled_sweep_outputs(
                                ch_row["station_delayed_changes_json"], d_tx,
                                int(dm["nah_amount"]), exact_input_nah=True, fallback_raw_hex=raw_d,
                            )
                            if is_hex64(d_tx) else (None, None)
                        )
                    except ValueError:
                        return
                    d_tag = f"csv_{cid}"
                    with self.db.write_tx() as cur:
                        now_w = int(time.time())
                        self._reconcile_extra_sat_ops_db(cur, ch_row["station_delayed_extra_sat_op"], d_tx, now_w)
                        if is_hex64(d_tx):
                            self.db.register_recycled_close_outputs_db(
                                cur, d_tag, d_tx, v_nah_out, v_sat_out, confirmed_l1=1, now_ts=now_w
                            )
                        else:
                            cur.execute("DELETE FROM vault_utxos WHERE confirmed_l1 = 0 AND origin_id = ?", (d_tag,))
                            self.db.purge_unconfirmed_origin_sats(cur, d_tag)
                    delayed_done = True
            elif d_st in ("UNSPENT", "SPENT_MEMPOOL") and confs_btc >= CSV_EXIT_BLOCKS:
                self._maybe_sweep_station_delayed_csv(
                    ch_row, spend_txid, dm, d_st, d_tx, half_hr_rate, now_ts, emitted
                )

        # 3. Commitment locked-payment (HTLC) output
        htlc_done = True
        if tx_meta["htlc_meta"] is not None:
            htlc_done = False
            hm = tx_meta["htlc_meta"]
            ph_hex = hm["payment_hash32"].hex()
            our_h_txids = {c["txid"] for c in parse_change_candidates_json(ch_row["htlc_changes_json"])}
            if is_hex64(ch_row["htlc_swept_txid"]):
                our_h_txids.add(str(ch_row["htlc_swept_txid"]).lower())
            had_our_htlc_sweep = bool(
                our_h_txids or str(ch_row["htlc_extra_sat_op"] or "").strip()
            )

            with self.db.read_cursor() as rcur:
                rt_row = rcur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
            try:
                h_st, h_tx, h_bh = self.node.check_outspend(spend_txid, hm["vout"], candidate_txids=tuple(our_h_txids))
            except Exception:
                h_st, h_tx, h_bh = "UNKNOWN", "", 0

            if h_st != "SPENT_CONFIRMED":
                self._clear_anon_spend_tip(spend_txid, hm["vout"])

            extracted_pre = None
            raw_htx = ""
            if h_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and is_hex64(h_tx) and h_tx not in our_h_txids:
                raw_htx = self.node.fetch_raw_tx_safe(h_tx, block_height=(h_bh if h_st == "SPENT_CONFIRMED" else 0))
                if raw_htx:
                    extracted_pre = extract_preimage_from_htlc_spend_tx(
                        raw_htx, spend_txid, hm["vout"], hm["payment_hash32"]
                    )
                    if extracted_pre is not None and hm["direction"] == "STATION_TO_USER":
                        try:
                            with self.db.write_tx() as cur:
                                self.bank.mark_route_settled_db(
                                    cur, ph_hex, extracted_pre.hex(), int(time.time()), from_onchain=True
                                )
                        except ValueError:
                            pass

            if (
                h_st == "SPENT_CONFIRMED"
                and self._confirmed_outpoint_depth(spend_txid, hm["vout"], h_tx, h_bh, dual_tip) >= MIN_L1_CONFIRMATIONS
            ):
                if is_hex64(h_tx) and h_tx not in our_h_txids and not raw_htx and not getattr(self.node, "is_pruned_rpc_only", False):
                    htlc_done = False
                else:
                    v_nah_out, v_sat_out = (None, None)
                    if is_hex64(h_tx) and extracted_pre is None:
                        try:
                            v_nah_out, v_sat_out = self._resolve_recycled_sweep_outputs(
                                ch_row["htlc_changes_json"], h_tx,
                                int(hm["nah_amount"]), exact_input_nah=True, fallback_raw_hex=raw_htx,
                            )
                        except ValueError:
                            return
                    h_tag = f"htlc_{cid}"
                    with self.db.write_tx() as cur:
                        now_w = int(time.time())
                        self._reconcile_extra_sat_ops_db(cur, ch_row["htlc_extra_sat_op"], h_tx, now_w)
                        cur.execute("DELETE FROM vault_utxos WHERE confirmed_l1 = 0 AND origin_id = ?", (h_tag,))
                        self.db.purge_unconfirmed_origin_sats(cur, h_tag)
                        if is_hex64(h_tx) and (h_tx in our_h_txids or v_nah_out is not None or v_sat_out is not None):
                            self.db.register_recycled_close_outputs_db(
                                cur, h_tag, h_tx, v_nah_out, v_sat_out, confirmed_l1=1, now_ts=now_w
                            )
                        if hm["direction"] == "STATION_TO_USER" and extracted_pre is None and (
                            (is_hex64(h_tx) and h_tx in our_h_txids) or v_nah_out is not None or v_sat_out is not None
                        ):
                            cur.execute(
                                "UPDATE htlc_routes SET route_status = 'DOWNSTREAM_TIMED_OUT', updated_at = ? "
                                "WHERE payment_hash_hex = ? AND preimage_hex = '' AND route_status != 'CANCELLED'",
                                (now_w, ph_hex),
                            )
                            rt_after = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
                            if rt_after is not None and rt_after["source_type"] == "POCKET":
                                if not route_has_lock_ack(rt_after) or (btc_tip >= RUNE_BLOCK and btc_tip >= int(rt_after["upstream_cltv"])):
                                    self.bank.refund_pocket_route_db(cur, rt_after, now_w)
                        elif hm["direction"] == "USER_TO_STATION" and extracted_pre is None and h_tx not in our_h_txids:
                            cur.execute(
                                "UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
                                "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                                (now_w, ph_hex),
                            )
                    htlc_done = True
            elif h_st in ("UNSPENT", "SPENT_MEMPOOL"):
                has_pre = bool(
                    extracted_pre is not None
                    or (rt_row is not None and rt_row["preimage_hex"] != "")
                )
                if hm["direction"] == "USER_TO_STATION" and not has_pre:
                    if confs_dual >= MIN_L1_CONFIRMATIONS and not had_our_htlc_sweep:
                        with self.db.write_tx() as cur:
                            now_w = int(time.time())
                            active_down = self.db.has_active_downstream_channel_htlc_ro(cur, ph_hex)
                            if not active_down:
                                cur.execute(
                                    "UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
                                    "WHERE payment_hash_hex = ? AND preimage_hex = '' "
                                    "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')",
                                    (now_w, ph_hex),
                                )
                            rt_live = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
                            if rt_live is None or rt_live["route_status"] == "CANCELLED":
                                htlc_done = True
                            elif rt_live["recipient_channel_id"] == "":
                                eff_down = int(rt_live["downstream_cltv"]) if int(rt_live["downstream_cltv"]) > 0 else int(hm["cltv_expiry"])
                                if btc_tip >= eff_down:
                                    cur.execute(
                                        "UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
                                        "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                                        (now_w, ph_hex),
                                    )
                                    htlc_done = True
                elif hm["direction"] == "STATION_TO_USER" and has_pre and confs_dual >= MIN_L1_CONFIRMATIONS:
                    if not had_our_htlc_sweep:
                        htlc_done = True
                elif confs_btc >= 1:
                    self._maybe_sweep_commitment_htlc(
                        ch_row, spend_txid, hm, rt_row, h_st, h_tx,
                        btc_tip, fastest_rate, half_hr_rate, now_ts, emitted,
                    )

        # 4. Finalize terminal FORCE_CLOSED once 3+ confs & all Station claims are resolved
        holder = "STATION" if is_st_tx else "USER"
        if confs_dual >= MIN_L1_CONFIRMATIONS and delayed_done and htlc_done:
            with self.db.write_tx() as cur:
                now_w = int(time.time())
                if ch_row["status"] == "CONFIRMING_L1" or ch_row["open_draft_json"]:
                    self.db.finalize_confirmed_dual_open_db(cur, ch_row, self.bank.channel_priv32, now_w)
                self.db.release_unpulled_channel_routes(
                    cur, cid, now_w, cfg=self.cfg, include_downstream_locked=False
                )
                cur.execute(
                    "UPDATE channels SET status = 'FORCE_CLOSED', closing_holder = ?, "
                    "closing_txid = ?, closed_at = ?, updated_at = ? "
                    "WHERE channel_id = ? AND status != 'INVALID_FUNDING'",
                    (holder, spend_txid, now_w, now_w, cid),
                )
        elif ch_row["status"] != "STALE_BACKUP_HOLD" and (
            ch_row["status"] in ("ACTIVE", "CONFIRMING_L1", "CLOSING_MEMPOOL")
            or str(ch_row["closing_txid"] or "").lower() != spend_txid
            or ch_row["closing_holder"] != holder
        ):
            with self.db.write_tx() as cur:
                now_w = int(time.time())
                self.db.release_unpulled_channel_routes(cur, cid, now_w, cfg=self.cfg)
                cur.execute(
                    f"UPDATE channels SET status = 'CLOSING', closing_holder = ?, "
                    f"closing_txid = ?, updated_at = ? "
                    f"WHERE channel_id = ? AND {_NON_TERMINAL_GUARD_SQL}",
                    (holder, spend_txid, now_w, cid),
                )

    # === 4. MAIN 24/7 SAFETY GUARD PASS ===
    def _guard_single_channel(
        self, ch, cand_txids, btc_tip, dual_tip,
        fastest_rate, half_hr_rate, now_ts, emitted,
    ):
        cid = ch["channel_id"]
        f_tx = str(ch["funding_txid"]).lower()
        f_vo = int(ch["funding_vout"])
        st = ch["status"]

        sp_st, sp_tx, sp_bh = self.node.check_outspend(
            f_tx, f_vo, candidate_txids=cand_txids
        )

        if sp_st != "SPENT_CONFIRMED":
            self._clear_anon_spend_tip(f_tx, f_vo)

        if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and not is_hex64(sp_tx):
            target_op = f"{f_tx}:{f_vo}"
            for cand_tx in cand_txids:
                raw_c = self.node.fetch_raw_tx_safe(cand_tx)
                if raw_c:
                    try:
                        ptx = parse_raw_segwit_tx(raw_c, consensus_permissive=True)
                        if any(f"{it}:{int(iv)}" == target_op for it, iv, _ in ptx["inputs"]):
                            sp_tx = cand_tx
                            break
                    except ValueError:
                        pass

        # 1. Pruned-safe reorg watch on recently closed terminal channels
        if st in TERMINAL_CHANNEL_STATUSES:
            if not self._is_terminal_channel_reorged(ch, sp_st, sp_tx, sp_bh, dual_tip):
                return
            self._clear_anon_spend_tip(f_tx, f_vo)
            with self.db.write_tx() as cur:
                now_w = int(time.time())
                self.db.demote_reorged_channel_sats_db(cur, ch)
                re_holder = "COOP" if (ch["closing_holder"] == "COOP" and ch["closing_tx_hex"]) else ch["closing_holder"]
                cur.execute(
                    "UPDATE channels SET status = 'CLOSING', closing_holder = ?, "
                    "closed_at = 0, updated_at = ? WHERE channel_id = ? AND status != 'INVALID_FUNDING'",
                    (re_holder, now_w, cid),
                )
            if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and is_hex64(sp_tx):
                with self.db.read_cursor() as rcur:
                    ch_re = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if ch_re is not None:
                    self._resolve_channel_onchain_spend(
                        dict(ch_re), sp_tx, (sp_st == "SPENT_CONFIRMED"),
                        sp_bh, btc_tip, dual_tip, fastest_rate, half_hr_rate, now_ts, emitted,
                    )
            return

        # 2. Unspent funding output: check re-broadcasts or proactive force-close triggers
        if sp_st == "UNSPENT":
            if st in ("CLOSING", "CLOSING_MEMPOOL", "CLOSING_STATION_1P1C", "BREACH_SWEEPING"):
                last_try = max(int(ch["updated_at"]), int(ch["last_settle_attempt_at"]))
                if (now_ts - last_try) < GUARD_RETRY_INTERVAL_SECONDS:
                    return
                # Reorged or evicted mutual close -> re-broadcast mutual close (NEVER force-close)
                if ch["closing_holder"] == "COOP" and ch["closing_tx_hex"]:
                    with self.bank.broadcast_guard(f_tx):
                        b_st, _ = self.node.broadcast_tx_hex(ch["closing_tx_hex"])
                        if b_st == "ACCEPTED" and is_hex64(ch["closing_txid"]):
                            emitted.append(str(ch["closing_txid"]).lower())
                        with self.db.write_tx() as cur:
                            cur.execute(
                                f"UPDATE channels SET status = 'CLOSING', closing_holder = 'COOP', "
                                f"updated_at = ? WHERE channel_id = ? AND {_NON_TERMINAL_GUARD_SQL}",
                                (int(time.time()), cid),
                            )
                elif st != "STALE_BACKUP_HOLD" and ch["latest_station_tx_hex"]:
                    self._broadcast_force_close_or_1p1c(
                        ch, btc_tip, fastest_rate, half_hr_rate, now_ts, emitted
                    )
            elif st == "ACTIVE":
                with self.db.read_cursor() as rcur:
                    should_fc = self._should_proactively_force_close(rcur, ch, btc_tip, now_ts)
                if should_fc:
                    self._broadcast_force_close_or_1p1c(
                        ch, btc_tip, fastest_rate, half_hr_rate, now_ts, emitted
                    )
            return

        # 3. Funding output spent in mempool or confirmed on Bitcoin
        if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
            self.bank._invalidate_funding_unspent_cache(f_tx, f_vo)
            if is_hex64(sp_tx):
                self._resolve_channel_onchain_spend(
                    ch, sp_tx, (sp_st == "SPENT_CONFIRMED"), sp_bh,
                    btc_tip, dual_tip, fastest_rate, half_hr_rate, now_ts, emitted,
                )
            elif (
                sp_st == "SPENT_CONFIRMED"
                and bool(getattr(self.node, "is_pruned_rpc_only", False))
                and self._confirmed_outpoint_depth(f_tx, f_vo, sp_tx, sp_bh, dual_tip) >= MIN_L1_CONFIRMATIONS
            ):
                self._reconcile_confirmed_1p1c_boost_coins(ch, "", -1, dual_tip)
                is_coop_close = (ch["closing_holder"] == "COOP")
                anon_holder = (
                    ch["closing_holder"]
                    if ch["closing_holder"] in ("COOP", "STATION", "USER") else "USER"
                )
                term_status = "CLOSED" if is_coop_close else "FORCE_CLOSED"
                known_close_tx = (
                    str(ch["closing_txid"]).lower()
                    if (is_coop_close and is_hex64(ch["closing_txid"])) else ""
                )
                v_nah_out, v_sat_out = (None, None)
                if known_close_tx:
                    raw_n, raw_s = self._extract_raw_recycled_outputs(
                        ch["closing_sat_change_json"], known_close_tx,
                        int(ch["total_nah"]), exact_input_nah=True,
                        fallback_raw_hex=ch["closing_tx_hex"],
                    )
                    try:
                        v_nah_out, v_sat_out = self._filter_live_unspent_recycled(
                            known_close_tx, raw_n, raw_s
                        )
                    except ValueError:
                        v_nah_out, v_sat_out = (None, None)
                emit_coop_receipt = bool(is_coop_close and ch["status"] != "STALE_BACKUP_HOLD")

                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    if ch["status"] == "CONFIRMING_L1" or ch["open_draft_json"]:
                        self.db.finalize_confirmed_dual_open_db(cur, ch, self.bank.channel_priv32, now_w)
                    self.db.release_unpulled_channel_routes(
                        cur, cid, now_w, cfg=self.cfg, include_downstream_locked=False
                    )
                    if known_close_tx and (v_nah_out is not None or v_sat_out is not None):
                        self.db.register_recycled_close_outputs_db(
                            cur, cid, known_close_tx, v_nah_out, v_sat_out,
                            confirmed_l1=1, now_ts=now_w,
                        )
                    if emit_coop_receipt:
                        st_fee_sats = self._resolve_recorded_coop_close_fee_sats(
                            ch, spend_txid=known_close_tx
                        )
                        close_tid = sha256(f"coop_close|{cid}".encode("ascii")).hex()[:32]
                        self.bank._emit_signed_transfer(
                            cur, ch["user_address"], ch["user_address"],
                            int(ch["user_nah"]), 0, "COOP_CLOSE", now_w,
                            station_fee_sats=st_fee_sats, transfer_id=close_tid,
                        )
                    cur.execute(
                        "UPDATE channels SET status = ?, closing_holder = ?, "
                        "closed_at = ?, updated_at = ? WHERE channel_id = ? AND status != 'INVALID_FUNDING'",
                        (term_status, anon_holder, now_w, now_w, cid),
                    )
            elif st in ("ACTIVE", "CONFIRMING_L1"):
                next_unknown_st = "CLOSING" if sp_st == "SPENT_CONFIRMED" else "CLOSING_MEMPOOL"
                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    self.db.release_unpulled_channel_routes(cur, cid, now_w, cfg=self.cfg)
                    cur.execute(
                        f"UPDATE channels SET status = ?, "
                        f"closing_started_at = CASE WHEN closing_started_at = 0 THEN ? ELSE closing_started_at END, "
                        f"updated_at = ? WHERE channel_id = ? AND {_NON_TERMINAL_GUARD_SQL}",
                        (next_unknown_st, now_w, now_w, cid),
                    )

    def run_safety_guard_pass(self):
        """Scans all live & recently closed 2-of-2 accounts with per-channel fault isolation, returning emitted recovery txids."""
        emitted = []
        nah_tip, btc_tip = self.node.live_tips()
        if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            return emitted

        dual_tip = min(nah_tip, btc_tip)
        fastest_rate, half_hr_rate, _ = self.node.feerates()
        now_ts = int(time.time())
        reorg_cut = now_ts - REORG_WATCH_WINDOW_SECONDS

        with self.db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM channels WHERE status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL', 'INVALID_FUNDING') "
                    "AND (status NOT IN ('CLOSED', 'FORCE_CLOSED', 'BREACH_CONFIRMED') OR closed_at >= ?)",
                    (reorg_cut,),
                ).fetchall()
            ]
            cand_map = {}
            for ch in rows:
                cid = ch["channel_id"]
                cands = [
                    t for t in (ch["closing_txid"], ch["latest_user_txid"], ch["latest_station_txid"])
                    if is_hex64(t)
                ]
                for close_c in parse_change_candidates_json(ch["closing_sat_change_json"]):
                    if is_hex64(close_c.get("txid")):
                        cands.append(close_c["txid"])
                for rev_r in rcur.execute(
                    "SELECT revoked_user_txid FROM revocations WHERE channel_id = ?", (cid,)
                ).fetchall():
                    if is_hex64(rev_r[0]):
                        cands.append(rev_r[0])
                cand_map[cid] = tuple(dict.fromkeys(cands))

        for ch in rows:
            try:
                self._guard_single_channel(
                    ch, cand_map.get(ch["channel_id"], ()),
                    btc_tip, dual_tip, fastest_rate, half_hr_rate, now_ts, emitted,
                )
            except Exception:
                continue

        self.bank.mark_safety_guard_healthy()
        return emitted


__all__ = [
    "BREACH_SINGLE_EST_VBYTES", "GUARD_RETRY_INTERVAL_SECONDS",
    "NON_URGENT_1P1C_GRACE_SECONDS", "StationSafetyGuard",
]


if __name__ == "__main__":
    print(f"nah_back_guard.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
