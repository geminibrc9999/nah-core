#!/usr/bin/env python3
"""
nah_back_worker.py (v8.0 — Safety Guard, Treasury Worker & L1 Evacuation Engine)
Background timechain safety guard (StationGuard), hands-off treasury worker
(StationWorker), and timechain evacuation coordinator:
  1. Continuous timechain monitoring for revoked 2-of-2 commitment broadcasts,
     0-wait v3 / TRUC-safe v2 breach confiscation sweeps, BIP-68 CSV delayed-
     output sweeps, locked-payment Tapscript claim/refund sweeps, and
     parent-pay 1P1C child fee-bumping.
  2. Hands-off treasury cycles: confirming Pocket deposit crediting, open/
     withdrawal/treasury/1P1C L1 confirmations, reorg/eviction rollbacks,
     self-funding packet splits, fee-coin fanouts, >=50% yield consolidations,
     non-cannibalizing Cold sweeps, L1 beacons, peer gossip, and 30-day pruning.
  3. Safe cold-wallet evacuation planning and manual trigger helpers.
Requires Files 1..8 (keys, rules, vault, pockets, storage, sync, accounts, network).
"""

import json
import secrets
import threading
import time

from nah_back_keys import (
    BEACON_MIN_INTERVAL_SEC, CARRIER_PEEL_STEADY_SATS, CSV_EXIT_BLOCKS,
    DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    DEFAULT_POCKET_EXIT_FEE_SATS, DEFAULT_SAFETY_GUARD_INTERVAL_SEC,
    DEFAULT_WORKER_INTERVAL_SEC, EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS,
    MAX_CIRCULATING_NAHS, MAX_SAFE_FEE_SATS, MIN_CLOSE_FEE_SATS,
    MIN_L1_CONFIRMATIONS, MIN_RELAY_FEERATE_SAT_VB, MIN_WITHDRAW_FEE_SATS,
    RUNE_BLOCK, STATION_VERSION, TRUC_TX_VERSION,
    build_delayed_taproot, build_htlc_taproot, compute_tx_vsize,
    confirmed_depth, decode_p2tr_address, derive_station_rev_pair,
    p2tr_spk, parse_raw_segwit_tx, parse_strict_hex, serialize_tx, sha256,
    xonly_pubkey_from_priv,
)
from nah_back_rules import (
    BIP125_MIN_RBF_DELTA, append_change_candidate_json,
    clamp_carrier_fee_sats, clamp_feerate, compute_htlc_cancel_settlement,
    compute_refund_vtx_id, effective_channel_close_fee_sats,
    evaluate_outbound_htlc_cancel_readiness, extract_utxo_txid_vout,
    is_acked_bridge_timeout_route, parse_change_candidates_json,
    parse_packed_sat_ops, parse_refund_candidates_json, resolve_utxo_confs,
    sanitize_log_str, unpack_treasury_meta_json,
)
from nah_back_vault import (
    BEACON_EST_VBYTES, CSV_SWEEP_SINGLE_VBYTES, HTLC_SWEEP_SINGLE_VBYTES,
    build_breach_penalty_sweep_tx, build_delayed_csv_sweep_tx,
    build_htlc_sweep_tx, build_l1_beacon_announce_tx,
    estimate_guard_sweep_fee, extract_recycled_outputs_from_raw_tx,
    pack_treasury_meta_json, plan_evacuation_sweep_batch,
    select_beacon_sat_coin, select_cold_sweep_plan,
    select_consolidation_plan, select_sat_fanout_plan,
    select_vault_split_plan, should_allow_guard_boost,
)
from nah_back_pockets import (
    CONFIRMED_VAULT_V_SQL, EVICTION_PENALTY_SECONDS,
    REORG_WATCH_WINDOW_SECONDS, SINGLE_OPEN_MISSING_TTL_SECONDS,
    is_3conf_spend, sql_int_ro,
)
from nah_back_accounts import (
    compute_1p1c_bidding_cap, plan_optimal_1p1c_child,
    rebuild_channel_commitments,
)
from nah_back_network import (
    clear_peer_gossip_state, init_peer_gossip_state,
    peer_gossip_interval_sec,
)

# ==============================================================================
# IMMUTABLE GUARD, WORKER & EVACUATION CONSTANTS
# ==============================================================================
DEFAULT_GUARD_POLL_SECONDS = float(DEFAULT_SAFETY_GUARD_INTERVAL_SEC)
DEFAULT_WORKER_POLL_SECONDS = float(DEFAULT_WORKER_INTERVAL_SEC)
MAX_HEALTH_STALE_SECONDS = 300.0
MIN_SETTLE_RETRY_INTERVAL_SECONDS = 30
MAX_ABANDON_MISSING_TX_SECONDS = 3_600
MAX_ABANDON_MISSING_WITHDRAW_SECONDS = 14_400
_BEACON_ANNOUNCE_COOLDOWN_SEC = max(3_600, int(BEACON_MIN_INTERVAL_SEC))


def _is_tx_3conf(st_dict, eff_tip):
    if not (isinstance(st_dict, dict) and st_dict.get("seen") and st_dict.get("confirmed")):
        return False
    _, confs = resolve_utxo_confs(st_dict, eff_tip)
    return confs >= MIN_L1_CONFIRMATIONS


def _has_any_active_route_ro(cur, ch_row):
    cid = ch_row["channel_id"]
    if cur.execute(
        "SELECT 1 FROM htlc_routes WHERE (upstream_channel_id = ? OR recipient_channel_id = ?) "
        "AND preimage_hex = '' AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED') LIMIT 1",
        (cid, cid),
    ).fetchone():
        return True
    h_hash = str(ch_row["htlc_hash_hex"] or "").strip().lower()
    if int(ch_row["htlc_amount_nah"]) > 0 and h_hash:
        rt = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (h_hash,)).fetchone()
        if rt is not None and not rt["preimage_hex"] and rt["route_status"] not in ("SETTLED", "CANCELLED"):
            return True
    return False


def _prev_change_peak_fee(prev_fee_sats, change_json_str):
    vals = [int(prev_fee_sats or 0)] + [
        int(c.get("fee_sats") or 0) for c in parse_change_candidates_json(change_json_str)
    ]
    return max(vals) if vals else 0


def _parsed_tx_spends_op(parsed_tx, tx_low, vo_i):
    return parsed_tx is not None and any(
        it == tx_low and int(iv) == int(vo_i) for it, iv, _ in (parsed_tx.get("inputs") or ())
    )


def _parsed_tx_pays_spk(parsed_tx, spk_bytes):
    target = bytes(spk_bytes)
    return parsed_tx is not None and any(
        bytes(spk) == target for _, spk in (parsed_tx.get("outputs") or ())
    )


def _unpack_sweep_extra_sat(extra_op_str):
    parsed_s = parse_packed_sat_ops(extra_op_str)
    if not parsed_s:
        return None, None
    s_tx, s_vo, s_val = parsed_s[0]
    return (s_tx, s_vo, s_val), f"{s_tx}:{s_vo}:{s_val}"


def _extract_htlc_preimage_from_tx(raw_tx_hex, expected_hash_hex):
    parsed = parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=True)
    want_h = str(expected_hash_hex or "").strip().lower()
    for wit in parsed["witnesses"]:
        for item in wit:
            if len(item) == 32 and sha256(item).hex() == want_h:
                return item
    return None


def _make_channel_sweep_persister(db, cid, tx_col, fee_col, extra_col, changes_col):
    def _save(txid, fee_sats, extra_op, next_cands, ts):
        with db.write_tx() as cur:
            cur.execute(
                f"UPDATE channels SET {tx_col} = ?, {fee_col} = ?, {extra_col} = ?, "
                f"{changes_col} = ?, updated_at = ? WHERE channel_id = ?",
                (txid, int(fee_sats), extra_op, next_cands, ts, cid),
            )
    return _save


# === 1. SHARED DAEMON LIFECYCLE BASE, SAFETY GUARD & TREASURY WORKER ===
class _DaemonServiceBase:
    """Shared background thread management, error capture & health heartbeat for daemon services."""

    def __init__(self, thread_name, interval_sec, step_fn):
        self._thread_name = str(thread_name)
        self._interval = max(1.0, float(interval_sec))
        self._step_fn = step_fn
        self._stop_evt = threading.Event()
        self._thread = None
        self._closed = False
        self._state_lock = threading.Lock()
        self._last_ok_mono = time.monotonic()
        self._last_error = ""

    def _record_error(self, err_val):
        with self._state_lock:
            self._last_error = sanitize_log_str(err_val, 160)

    def _mark_healthy_tick(self):
        with self._state_lock:
            self._last_ok_mono = time.monotonic()
            self._last_error = ""

    def is_healthy(self):
        with self._state_lock:
            if self._closed:
                return False
            age = time.monotonic() - self._last_ok_mono
            return bool(age <= MAX_HEALTH_STALE_SECONDS and not self._last_error)

    def start(self):
        if self._closed:
            return
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_evt.clear()
            t = threading.Thread(target=self._run_loop, name=self._thread_name, daemon=True)
            self._thread = t
        t.start()

    def stop(self, timeout=5.0):
        self._stop_evt.set()
        with self._state_lock:
            t = self._thread
            self._thread = None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=max(0.5, float(timeout)))

    def close(self):
        self._closed = True
        self.stop(timeout=5.0)

    def _run_loop(self):
        while not self._stop_evt.is_set():
            try:
                self._step_fn(self._stop_evt)
                self._mark_healthy_tick()
            except Exception as exc:
                self._record_error(exc)
            if self._stop_evt.wait(self._interval):
                break


class StationGuard(_DaemonServiceBase):
    """Timechain safety guard monitoring 2-of-2 commitments, breaches, CSVs & HTLCs."""

    def __init__(self, station_bank, poll_interval_sec=DEFAULT_GUARD_POLL_SECONDS):
        super().__init__("nah-safety-guard", poll_interval_sec, self._loop_tick)
        self.station = station_bank
        self.db = station_bank.db
        self.node = station_bank.node

    def _loop_tick(self, _stop_evt):
        self.run_guard_cycle()

    def _free_guard_sats_ro(self, cur, now_ts):
        busy = self.db.collect_busy_vault_outpoints(cur, include_channel_boosts=False)
        conf_s = self.db.query_unlocked_confirmed_sats_ro(
            cur, now_ts, exclude_nonterminal_channels=False
        )
        mem_s = self.db.query_unlocked_trusted_mempool_sats_ro(
            cur, now_ts, exclude_nonterminal_channels=False
        )
        by_op = {s["outpoint"]: s for s in (*conf_s, *mem_s) if s["outpoint"] not in busy}
        return sorted(by_op.values(), key=lambda s: int(s["sats_value"]))

    @staticmethod
    def _pick_guard_boost_coin(free_sats, req_fee_sats, base_sats, max_boost_sats, internal_dest=True):
        cap = max(0, int(max_boost_sats))
        if cap < MIN_CLOSE_FEE_SATS:
            return None
        carrier_fl = INTERNAL_CARRIER_SATS if internal_dest else EXTERNAL_CARRIER_SATS
        shortfall = max(0, int(req_fee_sats) - max(0, int(base_sats) - carrier_fl))
        need = min(cap, max(MIN_CLOSE_FEE_SATS, shortfall))
        for s in (free_sats or ()):
            if int(s["sats_value"]) >= need:
                return (s["txid"], int(s["vout"]), int(s["sats_value"]))
        return None

    def _execute_managed_recovery_sweep(
        self, ch_row, cid, stake_nah, base_sats, est_vbytes,
        rate, cfg, now_ts, prev_fee_sats, extra_op_str,
        change_json_str, build_fn, *,
        is_breach=False, urgent_preimage=False, internal_dest=True,
        save_fn=None, extra_fee_debit=0,
    ):
        if int(stake_nah) <= 0:
            return None
        min_f = estimate_guard_sweep_fee(
            rate, est_vbytes,
            min_total_fee_sats=_prev_change_peak_fee(prev_fee_sats, change_json_str) + BIP125_MIN_RBF_DELTA,
            min_relay_feerate=cfg.relay_feerate_floor(),
        )
        boost_cap = 0
        if should_allow_guard_boost(
            stake_nah, base_sats, min_f,
            min_economical_nahs=cfg.min_economical_sweep_nahs,
            max_urgent_boost_sats=cfg.max_urgent_subfloor_boost_sats,
            is_breach=is_breach, urgent_preimage=urgent_preimage,
            internal_dest=internal_dest,
        ):
            boost_cap = min(
                int(cfg.max_urgent_subfloor_boost_sats),
                max(0, int(stake_nah) // 50),
            )

        with self.db.read_cursor() as rcur:
            free_s = self._free_guard_sats_ro(rcur, now_ts)

        cur_s_tuple, cur_s_str = _unpack_sweep_extra_sat(extra_op_str)
        picked_s = cur_s_tuple
        if boost_cap >= MIN_CLOSE_FEE_SATS:
            cand = self._pick_guard_boost_coin(
                free_s, min_f, base_sats, boost_cap, internal_dest=internal_dest
            )
            if cand is not None:
                picked_s = cand

        plan = build_fn(
            min_f, picked_s,
            (self.station._vault_priv32 if picked_s is not None else None),
            internal_dest, (boost_cap if picked_s is not None else None),
        )
        b_res = self.node.broadcast_raw_tx(plan["raw_hex"])
        if not b_res["accepted"]:
            return None

        sw_txid, paid_fee = plan["txid"], int(plan["fee_sats"])
        spent_s_op = str(plan.get("spent_extra_sat_op") or "")
        next_cands = append_change_candidate_json(
            change_json_str,
            {
                "txid": sw_txid,
                "fee_sats": paid_fee,
                "nah_out": plan.get("nah_output"),
                "sat_chg_out": plan.get("sat_change_output"),
            },
        )
        next_extra_str = spent_s_op if spent_s_op else (cur_s_str or "")

        if save_fn is not None:
            save_fn(sw_txid, paid_fee, next_extra_str, next_cands, now_ts)

        v_nah_o = plan.get("nah_output")
        v_sat_o = plan.get("sat_change_output")
        with self.db.write_tx() as cur:
            if spent_s_op:
                self.db.tombstone_outpoints_db(cur, now_ts, sat_ops=(spent_s_op.rsplit(":", 1)[0],))
            if internal_dest and (v_nah_o or v_sat_o):
                self.db.register_recycled_close_outputs_db(
                    cur, f"sw_{cid}", sw_txid, v_nah_o, v_sat_o,
                    confirmed_l1=0, now_ts=now_ts, purge_siblings=False,
                )
            if extra_fee_debit > 0:
                self.db.adjust_vault_miner_fees_sats_db(cur, int(extra_fee_debit))

        return plan

    def _complete_channel_close_3conf_db(self, cur, ch_row, now_ts, cfg, *, breach_event=False):
        cid, ts = ch_row["channel_id"], int(now_ts)
        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))
        self.db.release_unpulled_channel_routes(
            cur, cid, ts, cfg=cfg, include_downstream_locked=True
        )
        if breach_event:
            cur.execute(
                "UPDATE channels SET status = 'BREACH_CONFIRMED', "
                "breach_detected_at = CASE WHEN breach_detected_at = 0 THEN ? ELSE breach_detected_at END, "
                "closed_at = CASE WHEN closed_at = 0 THEN ? ELSE closed_at END, updated_at = ? "
                "WHERE channel_id = ?",
                (ts, ts, ts, cid),
            )
            self.db.apply_pocket_cooldown_db(
                cur, ch_row["user_address"], ts + EVICTION_PENALTY_SECONDS,
                ts, full_cooldown=True, cfg=cfg,
            )
        else:
            cur.execute(
                "UPDATE channels SET status = 'CLOSED', "
                "closed_at = CASE WHEN closed_at = 0 THEN ? ELSE closed_at END, updated_at = ? "
                "WHERE channel_id = ?",
                (ts, ts, cid),
            )

    def _maybe_1p1c_bump_commitment(self, ch_row, tx_side_dict, fee_rate, cfg, now_ts, urgent=False):
        cid, p_txid = ch_row["channel_id"], tx_side_dict["txid"]
        with self.db.read_cursor() as rcur:
            p_st = self.node.get_tx_status(p_txid)
            if p_st is None or p_st.get("confirmed"):
                return
            stake_nah = max(int(ch_row["user_nah"]), int(ch_row["station_nah"]), int(ch_row["htlc_amount_nah"]))
            bid_cap = compute_1p1c_bidding_cap(
                tx_side_dict["vsize"], stake_nah, fee_rate,
                min_economical_nahs=cfg.min_economical_sweep_nahs,
                max_urgent_boost_sats=cfg.max_urgent_subfloor_boost_sats,
                urgent=urgent, has_rbf=bool(ch_row["closing_child_hex"]),
            )
            if bid_cap < MIN_CLOSE_FEE_SATS:
                return
            free_s = self._free_guard_sats_ro(rcur, now_ts)

        child_plan, _ = plan_optimal_1p1c_child(
            tx_side_dict, self.station._vault_priv32, fee_rate,
            bid_cap, MIN_CLOSE_FEE_SATS, 0, (), free_s,
            is_rbf=bool(ch_row["closing_child_hex"]),
            min_relay_feerate=cfg.relay_feerate_floor(),
        )
        if child_plan is None:
            return
        raw_p_hex = (
            ch_row["latest_user_tx_hex"]
            if tx_side_dict["txid"] == ch_row["latest_user_txid"]
            else ch_row["latest_station_tx_hex"]
        )
        if raw_p_hex:
            pkg = self.node.broadcast_1p1c_package(raw_p_hex, child_plan["raw_child_tx_hex"])
            if not (pkg and pkg["accepted"]):
                self.node.broadcast_raw_tx(child_plan["raw_child_tx_hex"])
        else:
            self.node.broadcast_raw_tx(child_plan["raw_child_tx_hex"])

        with self.db.write_tx() as cur:
            s_ops = [x.rsplit(":", 1)[0] for x in (child_plan.get("spent_sat_outpoints") or ())]
            self.db.tombstone_outpoints_db(cur, now_ts, sat_ops=s_ops)
            self.db.upsert_vault_sat_utxo_db(
                cur, child_plan["child_txid"], child_plan["change_vout"],
                child_plan["change_sats"], confirmed_l1=0, origin_id=f"1p1c_{cid}",
                now_ts=now_ts, skip_if_spent=True,
            )
            cur.execute(
                "UPDATE channels SET closing_child_hex = ?, updated_at = ? WHERE channel_id = ?",
                (child_plan["raw_child_tx_hex"], now_ts, cid),
            )

    def _handle_revoked_breach(self, ch_row, rev_row, is_parent_confirmed, fee_rate, cfg, now_ts):
        cid = ch_row["channel_id"]
        targets = json.loads(rev_row["revoked_outputs_json"])
        if not targets:
            with self.db.write_tx() as cur:
                self._complete_channel_close_3conf_db(cur, ch_row, now_ts, cfg, breach_event=True)
            return

        base_sats = sum(int(t["sats"]) for t in targets)
        stake_nah = sum(int(t.get("nah_amount", 0)) for t in targets) or max(1, int(ch_row["station_nah"]))
        est_vb = 68 + len(targets) * 62 + 2 * 43
        rev_sec32 = bytes.fromhex(rev_row["rev_secret_hex"])
        tx_ver = 2 if is_parent_confirmed else TRUC_TX_VERSION

        try:
            self._execute_managed_recovery_sweep(
                ch_row, cid, stake_nah, base_sats, est_vb,
                fee_rate, cfg, now_ts,
                rev_row["last_fee_sats"], rev_row["extra_sat_outpoint"],
                rev_row["penalty_changes_json"],
                lambda min_f, s_utxo, s_priv, int_d, b_cap: build_breach_penalty_sweep_tx(
                    rev_row["revoked_user_txid"], targets, self.station._channel_priv32,
                    rev_sec32, self.station.vault_pubkey32, fee_rate,
                    min_total_fee_sats=min_f, extra_sat_utxo=s_utxo,
                    extra_sat_priv32=s_priv, internal_dest=int_d,
                    max_boost_sats=b_cap, min_relay_feerate=cfg.relay_feerate_floor(),
                    parent_confirmed=is_parent_confirmed,
                ),
                is_breach=True, internal_dest=True,
                save_fn=_make_channel_sweep_persister(
                    self.db, cid, "swept_penalty_txid", "last_fee_sats",
                    "extra_sat_outpoint", "penalty_changes_json",
                ),
            )
        finally:
            from nah_back_keys import zero_wipe_bytes
            zero_wipe_bytes(rev_sec32)

        with self.db.write_tx() as cur:
            cur.execute(
                "UPDATE channels SET status = 'BREACH_CONFIRMED', "
                "breach_detected_at = CASE WHEN breach_detected_at = 0 THEN ? ELSE breach_detected_at END, "
                "updated_at = ? WHERE channel_id = ?",
                (now_ts, now_ts, cid),
            )

        with self.db.read_cursor() as rcur:
            pen_txid = str(
                rcur.execute(
                    "SELECT swept_penalty_txid FROM revocations WHERE channel_id = ? AND state_num = ?",
                    (cid, int(rev_row["state_num"])),
                ).fetchone()[0] or ""
            ).lower()
        if pen_txid and not is_parent_confirmed and tx_ver == TRUC_TX_VERSION:
            st_p = self.node.get_tx_status(rev_row["revoked_user_txid"])
            if st_p is not None and not st_p.get("confirmed"):
                with self.db.read_cursor() as rcur:
                    free_s = self._free_guard_sats_ro(rcur, now_ts)
                pair = rebuild_channel_commitments(
                    ch_row, self.station.channel_pubkey32,
                    self.station.vault_pubkey32, self.station._rev_seed32,
                )
                c_plan, _ = plan_optimal_1p1c_child(
                    pair["tx_user"], self.station._vault_priv32, fee_rate,
                    int(cfg.max_urgent_subfloor_boost_sats), MIN_CLOSE_FEE_SATS,
                    0, (), free_s, is_rbf=False,
                    min_relay_feerate=cfg.relay_feerate_floor(),
                )
                if c_plan is not None:
                    self.node.broadcast_1p1c_package(ch_row["latest_user_tx_hex"], c_plan["raw_child_tx_hex"])

    def _sweep_station_delayed_output(self, ch_row, pair, fee_rate, cfg, now_ts, eff_tip):
        cid = ch_row["channel_id"]
        st_nah = int(ch_row["station_nah"])
        if st_nah <= 0 or ch_row["station_delayed_swept_txid"]:
            return
        parent_txid = ch_row["latest_station_txid"]
        if not parent_txid:
            return
        st_p = self.node.get_tx_status(parent_txid)
        if not (st_p and st_p.get("confirmed")):
            return
        p_confs = confirmed_depth(st_p["block_height"], eff_tip)
        if p_confs < CSV_EXIT_BLOCKS:
            return

        dm = pair["tx_station"]["delayed_meta"]
        if dm is None:
            return
        _, st_rev_sec = derive_station_rev_pair(
            self.station._rev_seed32, cid, int(ch_row["state_num"])
        )
        try:
            self._execute_managed_recovery_sweep(
                ch_row, cid, st_nah, dm["sats"], CSV_SWEEP_SINGLE_VBYTES,
                fee_rate, cfg, now_ts,
                ch_row["station_delayed_last_fee"],
                ch_row["station_delayed_extra_sat_op"],
                ch_row["station_delayed_changes_json"],
                lambda min_f, s_utxo, s_priv, int_d, b_cap: build_delayed_csv_sweep_tx(
                    parent_txid, dm["vout"], dm["sats"], dm["nah_amount"],
                    dm["spk"], dm["leaf_script"], dm["ctrl_block"],
                    st_rev_sec, self.station.vault_pubkey32, fee_rate,
                    csv_blocks=CSV_EXIT_BLOCKS, min_total_fee_sats=min_f,
                    extra_sat_utxo=s_utxo, extra_sat_priv32=s_priv,
                    internal_dest=int_d, max_boost_sats=b_cap,
                    min_relay_feerate=cfg.relay_feerate_floor(),
                ),
                internal_dest=True,
                save_fn=_make_channel_sweep_persister(
                    self.db, cid, "station_delayed_swept_txid",
                    "station_delayed_last_fee", "station_delayed_extra_sat_op",
                    "station_delayed_changes_json",
                ),
            )
        finally:
            from nah_back_keys import zero_wipe_bytes
            zero_wipe_bytes(st_rev_sec)

    def _sweep_channel_htlc_output(self, ch_row, tx_side, fee_rate, cfg, now_ts, eff_tip):
        hm = tx_side.get("htlc_meta")
        if hm is None or ch_row["htlc_swept_txid"]:
            return
        cid, parent_txid = ch_row["channel_id"], tx_side["txid"]
        h_dir, h_amt = hm["direction"], int(hm["nah_amount"])
        ph_hex, h_cltv = hm["payment_hash32"].hex(), int(hm["cltv_expiry"])

        pre_bytes = None
        with self.db.read_cursor() as rcur:
            rt = self.db.get_htlc_route_ro(rcur, ph_hex)
        if rt is not None and rt["preimage_hex"]:
            pre_bytes = bytes.fromhex(rt["preimage_hex"])

        if pre_bytes is None and h_dir == "USER_TO_STATION":
            p_raw = self.node.get_raw_tx_hex(parent_txid)
            if p_raw:
                pre_bytes = _extract_htlc_preimage_from_tx(p_raw, ph_hex)

        if pre_bytes is not None:
            mode = "SUCCESS"
        elif h_dir == "STATION_TO_USER" and eff_tip >= h_cltv:
            mode = "TIMEOUT"
        elif h_dir == "USER_TO_STATION" and eff_tip >= h_cltv:
            mode = "TIMEOUT"
        else:
            return

        if mode == "SUCCESS":
            signer_priv = self.station._channel_priv32
            dest_pk = self.station.vault_pubkey32
        else:
            if h_dir == "STATION_TO_USER":
                signer_priv = self.station._channel_priv32
                dest_pk = self.station.vault_pubkey32
            else:
                _, signer_priv = derive_station_rev_pair(
                    self.station._rev_seed32, cid, int(ch_row["state_num"])
                )
                dest_pk = self.station.vault_pubkey32

        try:
            plan = self._execute_managed_recovery_sweep(
                ch_row, cid, h_amt, hm["sats"], HTLC_SWEEP_SINGLE_VBYTES,
                fee_rate, cfg, now_ts,
                ch_row["htlc_last_fee_sats"], ch_row["htlc_extra_sat_op"],
                ch_row["htlc_changes_json"],
                lambda min_f, s_utxo, s_priv, int_d, b_cap: build_htlc_sweep_tx(
                    parent_txid, hm, mode, signer_priv, dest_pk, fee_rate,
                    preimage32=(pre_bytes or b""), min_total_fee_sats=min_f,
                    extra_sat_utxo=s_utxo, extra_sat_priv32=s_priv,
                    internal_dest=int_d, max_boost_sats=b_cap,
                    min_relay_feerate=cfg.relay_feerate_floor(),
                ),
                urgent_preimage=(mode == "SUCCESS"),
                internal_dest=True,
                save_fn=_make_channel_sweep_persister(
                    self.db, cid, "htlc_swept_txid", "htlc_last_fee_sats",
                    "htlc_extra_sat_op", "htlc_changes_json",
                ),
            )
        finally:
            if mode == "TIMEOUT" and h_dir == "USER_TO_STATION":
                from nah_back_keys import zero_wipe_bytes
                zero_wipe_bytes(signer_priv)

        if plan is not None and mode == "SUCCESS" and pre_bytes is not None:
            with self.db.write_tx() as cur:
                self.db.mark_route_settled_db(
                    cur, ph_hex, pre_bytes.hex(), now_ts,
                    self.station._channel_priv32, cfg=cfg,
                    btc_tip=eff_tip, from_onchain=True,
                )

    def _handle_valid_user_force_close(self, ch_row, f_st, fee_rate, cfg, now_ts, eff_tip):
        cid = ch_row["channel_id"]
        pair = rebuild_channel_commitments(
            ch_row, self.station.channel_pubkey32,
            self.station.vault_pubkey32, self.station._rev_seed32,
        )
        with self.db.write_tx() as cur:
            cur.execute(
                "UPDATE channels SET closing_holder = 'USER', closing_txid = ?, "
                "closing_tx_hex = ?, closing_started_at = CASE WHEN closing_started_at = 0 THEN ? ELSE closing_started_at END, "
                "status = 'FORCE_CLOSING_USER', updated_at = ? WHERE channel_id = ?",
                (ch_row["latest_user_txid"], ch_row["latest_user_tx_hex"], now_ts, now_ts, cid),
            )
            self.db.release_unpulled_channel_routes(cur, cid, now_ts, cfg=cfg, include_downstream_locked=False)

        if not _is_tx_3conf(f_st, eff_tip):
            self._maybe_1p1c_bump_commitment(ch_row, pair["tx_user"], fee_rate, cfg, now_ts, urgent=False)

        self._sweep_channel_htlc_output(ch_row, pair["tx_user"], fee_rate, cfg, now_ts, eff_tip)

        if _is_tx_3conf(f_st, eff_tip):
            with self.db.read_cursor() as rcur:
                has_rt = _has_any_active_route_ro(rcur, ch_row)
            if not has_rt:
                with self.db.write_tx() as cur:
                    self._complete_channel_close_3conf_db(cur, ch_row, now_ts, cfg, breach_event=False)

    def _handle_valid_station_force_close(self, ch_row, s_st, fee_rate, cfg, now_ts, eff_tip):
        cid = ch_row["channel_id"]
        pair = rebuild_channel_commitments(
            ch_row, self.station.channel_pubkey32,
            self.station.vault_pubkey32, self.station._rev_seed32,
        )
        with self.db.write_tx() as cur:
            cur.execute(
                "UPDATE channels SET closing_holder = 'STATION', closing_txid = ?, "
                "closing_tx_hex = ?, closing_started_at = CASE WHEN closing_started_at = 0 THEN ? ELSE closing_started_at END, "
                "status = 'FORCE_CLOSING_STATION', updated_at = ? WHERE channel_id = ?",
                (ch_row["latest_station_txid"], ch_row["latest_station_tx_hex"], now_ts, now_ts, cid),
            )
            self.db.release_unpulled_channel_routes(cur, cid, now_ts, cfg=cfg, include_downstream_locked=False)

        if not _is_tx_3conf(s_st, eff_tip):
            self._maybe_1p1c_bump_commitment(ch_row, pair["tx_station"], fee_rate, cfg, now_ts, urgent=True)

        self._sweep_station_delayed_output(ch_row, pair, fee_rate, cfg, now_ts, eff_tip)
        self._sweep_channel_htlc_output(ch_row, pair["tx_station"], fee_rate, cfg, now_ts, eff_tip)

        if _is_tx_3conf(s_st, eff_tip):
            with self.db.read_cursor() as rcur:
                has_rt = _has_any_active_route_ro(rcur, ch_row)
            delayed_done = bool(int(ch_row["station_nah"]) == 0 or ch_row["station_delayed_swept_txid"])
            if not has_rt and delayed_done:
                with self.db.write_tx() as cur:
                    self._complete_channel_close_3conf_db(cur, ch_row, now_ts, cfg, breach_event=False)

    def _monitor_closing_channel(self, ch_row, fee_rate, cfg, now_ts, eff_tip):
        cid, st = ch_row["channel_id"], ch_row["status"]
        pair = rebuild_channel_commitments(
            ch_row, self.station.channel_pubkey32,
            self.station.vault_pubkey32, self.station._rev_seed32,
        )
        if st == "FORCE_CLOSING_USER":
            f_st = self.node.get_tx_status(ch_row["latest_user_txid"])
            if f_st is not None and f_st.get("seen"):
                if not _is_tx_3conf(f_st, eff_tip):
                    self._maybe_1p1c_bump_commitment(ch_row, pair["tx_user"], fee_rate, cfg, now_ts, urgent=False)
                self._sweep_channel_htlc_output(ch_row, pair["tx_user"], fee_rate, cfg, now_ts, eff_tip)
                if _is_tx_3conf(f_st, eff_tip):
                    with self.db.read_cursor() as rcur:
                        has_rt = _has_any_active_route_ro(rcur, ch_row)
                    if not has_rt:
                        with self.db.write_tx() as cur:
                            self._complete_channel_close_3conf_db(cur, ch_row, now_ts, cfg, breach_event=False)
        elif st == "FORCE_CLOSING_STATION":
            s_st = self.node.get_tx_status(ch_row["latest_station_txid"])
            if s_st is not None and s_st.get("seen"):
                if not _is_tx_3conf(s_st, eff_tip):
                    self._maybe_1p1c_bump_commitment(ch_row, pair["tx_station"], fee_rate, cfg, now_ts, urgent=True)
                self._sweep_station_delayed_output(ch_row, pair, fee_rate, cfg, now_ts, eff_tip)
                self._sweep_channel_htlc_output(ch_row, pair["tx_station"], fee_rate, cfg, now_ts, eff_tip)
                if _is_tx_3conf(s_st, eff_tip):
                    with self.db.read_cursor() as rcur:
                        has_rt = _has_any_active_route_ro(rcur, ch_row)
                    delayed_done = bool(int(ch_row["station_nah"]) == 0 or ch_row["station_delayed_swept_txid"])
                    if not has_rt and delayed_done:
                        with self.db.write_tx() as cur:
                            self._complete_channel_close_3conf_db(cur, ch_row, now_ts, cfg, breach_event=False)
        elif st in ("COOP_CLOSING", "BREACH_CONFIRMED"):
            c_txid = ch_row["closing_txid"]
            if c_txid:
                c_st = self.node.get_tx_status(c_txid)
                if _is_tx_3conf(c_st, eff_tip):
                    with self.db.write_tx() as cur:
                        self._complete_channel_close_3conf_db(
                            cur, ch_row, now_ts, cfg, breach_event=(st == "BREACH_CONFIRMED")
                        )

    def _is_channel_htlc_urgent(self, ch_row, eff_tip, cfg):
        if int(ch_row["htlc_amount_nah"]) <= 0:
            return False
        h_cltv = int(ch_row["htlc_cltv_expiry"] or 0)
        if h_cltv > 0 and eff_tip >= (h_cltv - 20):
            return True
        h_hash = str(ch_row["htlc_hash_hex"] or "").strip().lower()
        if h_hash:
            with self.db.read_cursor() as rcur:
                rt = self.db.get_htlc_route_ro(rcur, h_hash)
            if rt is not None and rt["preimage_hex"]:
                return True
        return False

    def _should_force_close_active_channel(self, ch_row, eff_tip, now_ts, cfg):
        if int(ch_row["htlc_amount_nah"]) <= 0:
            return False
        h_hash = str(ch_row["htlc_hash_hex"] or "").strip().lower()
        h_cltv = int(ch_row["htlc_cltv_expiry"] or 0)
        with self.db.read_cursor() as rcur:
            rt = self.db.get_htlc_route_ro(rcur, h_hash) if h_hash else None
        if rt is not None and rt["preimage_hex"] and h_cltv > 0 and eff_tip >= (h_cltv - 30):
            return True
        if rt is not None and ch_row["htlc_direction"] == "USER_TO_STATION":
            ready, _, eff_mode = evaluate_outbound_htlc_cancel_readiness(
                rt, eff_tip, now_ts, upstream_cltv_override=h_cltv,
            )
            if ready and eff_mode == "TIMEOUT":
                return True
        return False

    def run_guard_cycle(self, now_ts=None):
        """Monitors funding outputs, detects breaches/force-closes, and executes recovery sweeps."""
        cfg = self.station.cfg
        eff_tip = self.node.get_consensus_tip()
        if eff_tip < RUNE_BLOCK:
            return
        ts = int(time.time()) if now_ts is None else int(now_ts)
        fees = self.node.get_fee_estimates()
        fee_rate = clamp_feerate(fees["half_hour_sat_vb"], cfg.relay_feerate_floor())

        with self.db.read_cursor() as rcur:
            ch_rows = rcur.execute(
                "SELECT * FROM channels WHERE status IN "
                "('ACTIVE', 'CONFIRMING_L1', 'COOP_CLOSING', 'FORCE_CLOSING_USER', 'FORCE_CLOSING_STATION', 'BREACH_CONFIRMED')"
            ).fetchall()

        for ch_row in ch_rows:
            ch_d = dict(ch_row)
            cid, st = ch_d["channel_id"], ch_d["status"]

            if st in ("COOP_CLOSING", "FORCE_CLOSING_USER", "FORCE_CLOSING_STATION", "BREACH_CONFIRMED"):
                self._monitor_closing_channel(ch_d, fee_rate, cfg, ts, eff_tip)
                continue

            sp = self.node.get_outpoint_spend(ch_d["funding_txid"], int(ch_d["funding_vout"]))
            if not (isinstance(sp, dict) and sp.get("spent") and sp.get("spending_txid")):
                if st == "ACTIVE" and self._should_force_close_active_channel(ch_d, eff_tip, ts, cfg):
                    pair = rebuild_channel_commitments(
                        ch_d, self.station.channel_pubkey32,
                        self.station.vault_pubkey32, self.station._rev_seed32,
                    )
                    self.node.broadcast_raw_tx(pair["tx_station"]["unsigned_hex"])
                continue

            sp_txid = str(sp["spending_txid"]).lower()
            sp_conf = bool(sp.get("confirmed"))
            with self.db.read_cursor() as rcur:
                rev_row = rcur.execute(
                    "SELECT * FROM revocations WHERE channel_id = ? AND revoked_user_txid = ?",
                    (cid, sp_txid),
                ).fetchone()

            if rev_row is not None:
                self._handle_revoked_breach(ch_d, dict(rev_row), sp_conf, fee_rate, cfg, ts)
                continue

            if sp_txid == str(ch_d["latest_user_txid"]).lower():
                self._handle_valid_user_force_close(ch_d, sp, fee_rate, cfg, ts, eff_tip)
            elif sp_txid == str(ch_d["latest_station_txid"]).lower():
                self._handle_valid_station_force_close(ch_d, sp, fee_rate, cfg, ts, eff_tip)


class StationWorker(_DaemonServiceBase):
    """Hands-off background worker handling confirmations, rollbacks, treasury & peer gossip."""

    def __init__(self, station_bank, poll_interval_sec=DEFAULT_WORKER_POLL_SECONDS):
        super().__init__("nah-treasury-worker", poll_interval_sec, self._loop_tick)
        self.station = station_bank
        self.db = station_bank.db
        self.node = station_bank.node
        init_peer_gossip_state(self)
        self._last_beacon_attempt_ts = 0
        self._last_gossip_attempt_mono = 0.0

    def close(self):
        clear_peer_gossip_state(self)
        super().close()

    def _loop_tick(self, stop_evt):
        self.run_cycle(stop_evt=stop_evt)

    def _probe_inflight_l1_tx(self, txid, raw_hex, eff_tip, *, rebroadcast=False, height_hint=0):
        tx_l = str(txid or "").strip().lower()
        if not tx_l:
            return "MISSING"
        st = self.node.get_tx_status(tx_l, height_hint=height_hint)
        if st is None:
            return "UNAVAILABLE"
        if st.get("seen"):
            if _is_tx_3conf(st, eff_tip):
                return "CONFIRMED_3CONF"
            if rebroadcast and raw_hex:
                b_res = self.node.broadcast_raw_tx(raw_hex)
                if b_res.get("conflict"):
                    return "CONFLICT"
            return "IN_FLIGHT"
        if raw_hex:
            b_res = self.node.broadcast_raw_tx(raw_hex)
            if b_res.get("accepted"):
                return "IN_FLIGHT"
            if b_res.get("conflict"):
                return "CONFLICT"
            if b_res.get("transient"):
                return "UNAVAILABLE"
        return "MISSING"

    def _heal_pending_deposits(self, now_ts, eff_tip, cfg):
        with self.db.read_cursor() as rcur:
            rows = rcur.execute("SELECT * FROM l1_deposits WHERE status = 'CONFIRMING_L1'").fetchall()

        for r in rows:
            dep = dict(r)
            dep_id = dep["deposit_id"]
            f_spk = p2tr_spk(self.station.vault_pubkey32)
            insp = self.node.inspect_funding_outpoint(
                dep["txid"], int(dep["vout"]), f_spk,
                int(dep["sats_value"]), int(dep["amount_nah"]),
            )
            state = insp["state"]
            if state == "CONFIRMED_MATCH":
                with self.db.write_tx() as cur:
                    live = self.db._get_l1_deposit_ro(cur, dep_id)
                    if live is not None and live["status"] == "CONFIRMING_L1":
                        self.db.credit_confirmed_l1_deposit_db(
                            cur, live, self.station._channel_priv32, now_ts,
                            dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg,
                            coin_unspent_on_l1=True,
                        )
            elif state in ("SPENT", "MISSING", "CONFIRMED_MISMATCH"):
                if state == "MISSING" and (now_ts - int(dep["created_at"])) < SINGLE_OPEN_MISSING_TTL_SECONDS:
                    if dep["raw_tx_hex"]:
                        self.node.broadcast_raw_tx(dep["raw_tx_hex"])
                    continue
                with self.db.write_tx() as cur:
                    self.db.fail_l1_deposit_db(cur, dep_id, now_ts, delete_row=False)

    def _rollback_failed_channel_open(self, ch_row, user_rbf_evicted, now_ts, cfg):
        cid = ch_row["channel_id"]
        is_dual = int(ch_row["inbound_grant_nah"]) > 0
        unspent_v_meta = []
        if is_dual:
            with self.db.read_cursor() as rcur:
                vtx = self.db.get_vault_tx_ro(rcur, cid)
            if vtx is not None and vtx["parent_meta_json"]:
                nah_cands, _ = unpack_treasury_meta_json(vtx["parent_meta_json"])
                for nm in nah_cands:
                    tl, vi = extract_utxo_txid_vout(nm.get("outpoint"))
                    if tl and vi >= 0:
                        live = self.node.get_live_outpoint(tl, vi, include_mempool=True)
                        if isinstance(live, dict) and live.get("unspent"):
                            unspent_v_meta.append({**nm, "sats_value": int(live["sats_value"])})

        with self.db.write_tx() as cur:
            if is_dual:
                self.db.rollback_dual_open_db(
                    cur, ch_row, user_rbf_evicted, now_ts,
                    unspent_vault_meta=unspent_v_meta, cfg=cfg,
                )
            else:
                self.db.rollback_single_open_db(cur, cid, now_ts, cfg=cfg)

    def _heal_confirming_channels(self, now_ts, eff_tip, cfg):
        with self.db.read_cursor() as rcur:
            rows = rcur.execute("SELECT * FROM channels WHERE status = 'CONFIRMING_L1'").fetchall()

        for r in rows:
            ch = dict(r)
            cid = ch["channel_id"]
            is_dual = int(ch["inbound_grant_nah"]) > 0
            _, f_spk, _ = decode_p2tr_address(ch["funding_address"]), p2tr_spk(
                decode_p2tr_address(ch["funding_address"])
            ), ch["funding_address"]
            insp = self.node.inspect_funding_outpoint(
                ch["funding_txid"], int(ch["funding_vout"]), f_spk,
                int(ch["funding_sats"]), int(ch["total_nah"]),
            )
            state = insp["state"]
            if state == "CONFIRMED_MATCH":
                with self.db.write_tx() as cur:
                    live = self.db.get_channel_ro(cur, cid)
                    if live is not None and live["status"] == "CONFIRMING_L1":
                        self.db.finalize_confirmed_channel_open_db(
                            cur, live, self.station._channel_priv32, now_ts, activate_channel=True
                        )
            elif state in ("SPENT", "MISSING", "CONFIRMED_MISMATCH"):
                if state == "MISSING" and (now_ts - int(ch["created_at"])) < SINGLE_OPEN_MISSING_TTL_SECONDS:
                    if ch["pending_funding_hex"]:
                        self.node.broadcast_raw_tx(ch["pending_funding_hex"])
                    continue
                self._rollback_failed_channel_open(ch, (state == "SPENT"), now_ts, cfg)

    def _heal_pending_withdrawals(self, now_ts, eff_tip, cfg):
        with self.db.read_cursor() as rcur:
            rows = rcur.execute(
                "SELECT * FROM pending_withdrawals WHERE status IN ('BROADCASTING', 'COMPLETED')"
            ).fetchall()

        for r in rows:
            w = dict(r)
            wid, w_txid = w["withdrawal_id"], str(w["txid"] or "").lower()
            probe = self._probe_inflight_l1_tx(
                w_txid, w["raw_tx_hex"], eff_tip, rebroadcast=True
            )
            if probe == "CONFIRMED_3CONF":
                with self.db.write_tx() as cur:
                    self.db.finalize_confirmed_withdrawal_db(cur, wid, w_txid)
            elif probe == "CONFLICT" or (
                probe == "MISSING" and (now_ts - int(w["created_at"])) >= MAX_ABANDON_MISSING_WITHDRAW_SECONDS
            ):
                unspent_v, unspent_vs = [], []
                for nm in json.loads(w["vault_inputs_meta_json"] or "[]"):
                    tl, vi = extract_utxo_txid_vout(nm.get("outpoint"))
                    if tl and vi >= 0:
                        live = self.node.get_live_outpoint(tl, vi, include_mempool=True)
                        if isinstance(live, dict) and live.get("unspent"):
                            unspent_v.append({**nm, "sats_value": int(live["sats_value"])})
                for sm in json.loads(w["vault_sat_inputs_meta_json"] or "[]"):
                    tl, vi = extract_utxo_txid_vout(sm.get("outpoint"))
                    if tl and vi >= 0:
                        live = self.node.get_live_outpoint(tl, vi, include_mempool=True)
                        if isinstance(live, dict) and live.get("unspent"):
                            unspent_vs.append({**sm, "sats_value": int(live["sats_value"])})
                with self.db.write_tx() as cur:
                    self.db.revert_evicted_withdrawal_db(
                        cur, w, unspent_v, (probe == "CONFLICT"), now_ts,
                        unspent_vault_sat_meta=unspent_vs, cfg=cfg,
                    )

    def _heal_mempool_vault_txs(self, now_ts, eff_tip):
        with self.db.read_cursor() as rcur:
            rows = rcur.execute("SELECT * FROM vault_txs WHERE status = 'MEMPOOL'").fetchall()

        for r in rows:
            vtx = dict(r)
            vid, kind, v_txid = vtx["vtx_id"], vtx["tx_kind"], str(vtx["txid"] or "").lower()
            probe = self._probe_inflight_l1_tx(
                v_txid, vtx["raw_tx_hex"], eff_tip, rebroadcast=True
            )
            if probe == "CONFIRMED_3CONF":
                with self.db.write_tx() as cur:
                    self.db.finalize_vault_tx_status_db(
                        cur, vid, "CONFIRMED_L1", now_ts, txid=v_txid, promote_origin=True
                    )
            elif probe == "CONFLICT" or (
                probe == "MISSING" and (now_ts - int(vtx["updated_at"] or vtx["created_at"])) >= MAX_ABANDON_MISSING_TX_SECONDS
            ):
                nah_cands, sat_cands = unpack_treasury_meta_json(vtx["parent_meta_json"])
                unspent_ops = set()
                for cand in (*nah_cands, *sat_cands):
                    tl, vi = extract_utxo_txid_vout(cand.get("outpoint"))
                    if tl and vi >= 0:
                        live = self.node.get_live_outpoint(tl, vi, include_mempool=True)
                        if isinstance(live, dict) and live.get("unspent"):
                            unspent_ops.add(f"{tl}:{vi}")
                with self.db.write_tx() as cur:
                    self.db.revert_vault_tx_db(cur, vtx, now_ts, unspent_ops_set=unspent_ops)

    def _heal_reorged_channels(self, now_ts, eff_tip):
        cutoff = now_ts - REORG_WATCH_WINDOW_SECONDS
        with self.db.read_cursor() as rcur:
            rows = rcur.execute(
                "SELECT * FROM channels WHERE status IN ('CLOSED', 'FORCE_CLOSING_USER', 'FORCE_CLOSING_STATION', 'BREACH_CONFIRMED') "
                "AND closed_at >= ? AND closing_sat_reconciled = 0",
                (cutoff,),
            ).fetchall()

        for r in rows:
            ch = dict(r)
            c_txid = str(ch["closing_txid"] or "").lower()
            if not c_txid:
                continue
            st = self.node.get_tx_status(c_txid)
            if st is not None and not st.get("seen"):
                with self.db.write_tx() as cur:
                    self.db.demote_reorged_channel_sats_db(cur, ch)
                    cur.execute(
                        "UPDATE channels SET closing_sat_reconciled = 1, updated_at = ? WHERE channel_id = ?",
                        (now_ts, ch["channel_id"]),
                    )

    def _heal_htlc_timeouts(self, now_ts, eff_tip, cfg):
        with self.db.read_cursor() as rcur:
            rows = rcur.execute(
                "SELECT * FROM htlc_routes WHERE preimage_hex = '' "
                "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')"
            ).fetchall()

        for r in rows:
            rt = dict(r)
            ph_hex = rt["payment_hash_hex"]
            up_cltv = int(rt["upstream_cltv"])
            down_cltv = int(rt["downstream_cltv"] or 0)
            expired = (eff_tip >= up_cltv) or (down_cltv > 0 and eff_tip >= down_cltv)
            if expired:
                with self.db.write_tx() as cur:
                    self.db.timeout_downstream_htlc_route_db(
                        cur, ph_hex, eff_tip, now_ts, cfg=cfg
                    )

    def _maybe_announce_l1_beacon(self, now_ts, fee_rate, cfg):
        pub_u = str(cfg.public_url or "").strip()
        if not pub_u or not cfg.auto_announce_beacon:
            return
        if (now_ts - int(self._last_beacon_attempt_ts)) < _BEACON_ANNOUNCE_COOLDOWN_SEC:
            return
        with self.db.read_cursor() as rcur:
            already = (self.db.get_announced_beacon_url_ro(rcur) == pub_u)
            if already:
                return
        ok_pub, _ = self.station.verify_self_public_info_reachable()
        if not ok_pub:
            return

        self._last_beacon_attempt_ts = now_ts
        with self.db.read_cursor() as rcur:
            free_sats = self.db.query_unlocked_confirmed_sats_ro(rcur, now_ts)
            bond_s = self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=False)
        try:
            coin, min_chg = select_beacon_sat_coin(
                free_sats,
                protected_sat_floor=cfg.protected_vault_sat_floor(),
                total_vault_bond_sats=bond_s,
                min_peer_bond_sats=cfg.min_peer_bond_sats,
                feerate_sat_vb=fee_rate,
            )
            plan = build_l1_beacon_announce_tx(
                pub_u, coin, fee_rate, self.station._vault_priv32,
                min_vault_sat_change=min_chg,
                allow_loopback_http=cfg.allow_loopback_peers,
                min_relay_feerate=cfg.relay_feerate_floor(),
            )
        except ValueError:
            return

        b_res = self.node.broadcast_raw_tx(plan["raw_hex"])
        if b_res["accepted"]:
            vid = sha256(f"beacon|{plan['txid']}|{now_ts}".encode("ascii")).hex()[:32]
            meta_j = pack_treasury_meta_json(sat_inputs=(coin,))
            with self.db.write_tx() as cur:
                self.db.commit_vault_tx_db(
                    cur, vid, "BEACON_ANNOUNCE", plan, meta_j, now_ts,
                    dual_lock_sec=cfg.prep_lock_seconds, announced_url=pub_u,
                )

    def _run_treasury_maintenance_pass(self, now_ts, eff_tip, fee_rate, cfg, stop_evt):
        if stop_evt is not None and stop_evt.is_set():
            return
        has_pub = bool(str(cfg.public_url or "").strip())

        with self.db.read_cursor() as rcur:
            conf_v, conf_s, tot_l, pend_h = self.db.query_confirmed_sweepable_utxos(
                rcur, now_ts, dual_lock_sec=cfg.prep_lock_seconds
            )
            bond_s = self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=False) if has_pub else None

        plan_fn = None
        if cfg.auto_split_vault_packets:
            sp_plan, sp_meta = select_vault_split_plan(
                conf_v, conf_s, cfg, fee_rate, self.station._vault_priv32,
                total_vault_bond_sats=bond_s,
            )
            if sp_plan is not None:
                plan_fn = ("VAULT_SPLIT", sp_plan, sp_meta)

        if plan_fn is None and cfg.auto_fanout_sat_utxos:
            fo_plan, fo_meta = select_sat_fanout_plan(
                conf_s, cfg, fee_rate, self.station._vault_priv32,
                total_vault_bond_sats=bond_s,
            )
            if fo_plan is not None:
                plan_fn = ("SAT_FANOUT", fo_plan, fo_meta)

        if plan_fn is None and cfg.auto_consolidate_utxos:
            co_plan, co_meta = select_consolidation_plan(
                conf_v, conf_s, cfg, fee_rate, self.station._vault_priv32,
                total_vault_bond_sats=bond_s,
            )
            if co_plan is not None:
                plan_fn = ("CONSOLIDATE", co_plan, co_meta)

        if plan_fn is None and cfg.auto_cold_sweep and cfg.cold_wallet_url:
            cold_pk = decode_p2tr_address(cfg.cold_wallet_url)
            cs_plan, cs_meta = select_cold_sweep_plan(
                conf_v, conf_s, tot_l, pend_h, cfg, fee_rate,
                self.station._vault_priv32, cold_pk,
                total_vault_bond_sats=bond_s,
            )
            if cs_plan is not None:
                plan_fn = ("COLD_SWEEP", cs_plan, cs_meta)

        if plan_fn is not None:
            kind, t_plan, t_meta = plan_fn
            b_res = self.node.broadcast_raw_tx(t_plan["raw_hex"])
            if b_res["accepted"]:
                vid = secrets.token_hex(16)
                with self.db.write_tx() as cur:
                    self.db.commit_vault_tx_db(
                        cur, vid, kind, t_plan, t_meta, now_ts,
                        dual_lock_sec=cfg.prep_lock_seconds,
                    )

        self._maybe_announce_l1_beacon(now_ts, fee_rate, cfg)

    def _run_l1_reconcile_and_prune(self, now_ts, eff_tip, cfg):
        with self.db.read_cursor() as rcur:
            known_v = [dict(r) for r in rcur.execute("SELECT * FROM vault_utxos").fetchall()]
            known_s = [dict(r) for r in rcur.execute("SELECT * FROM sat_utxos").fetchall()]
            bl_rows = [dict(r) for r in rcur.execute("SELECT * FROM blacklisted_outpoints").fetchall()]
            inflight_ops = self.db.collect_busy_vault_outpoints(rcur, include_channel_boosts=True)

        scan = self.node.scan_vault_l1_state(
            self.station.vault_address,
            known_vault_rows=known_v,
            known_sat_rows=known_s,
            blacklist_rows=bl_rows,
            inflight_spent_ops=inflight_ops,
            now_ts=now_ts,
        )
        if scan is None:
            return
        self.db.prune_and_reconcile_l1(
            now_ts,
            scan["confirmed_nah"],
            scan["confirmed_sats"],
            spent_nah_ops=scan["spent_nah_ops"],
            spent_sat_ops=scan["spent_sat_ops"],
            revived_vault_ops=scan["revived_vault_ops"],
            confirmed_spent_blacklists=scan["confirmed_spent_blacklists"],
            checked_unspent_blacklists=scan["checked_unspent_blacklists"],
            missing_abandoned_blacklists=scan["missing_abandoned_blacklists"],
            transfers_ring_limit=cfg.transfers_ring_limit,
            dual_lock_sec=cfg.prep_lock_seconds,
            micro_tx_threshold_nah=cfg.micro_tx_threshold_nah,
            cfg=cfg,
        )

    def run_cycle(self, now_ts=None, stop_evt=None):
        """Runs one full background synchronization, confirmation, treasury & peer-gossip pass."""
        cfg = self.station.cfg
        ts = int(time.time()) if now_ts is None else int(now_ts)
        self.db.sweep_expired_locks_committed(ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)

        eff_tip = self.node.get_consensus_tip()
        if eff_tip >= RUNE_BLOCK:
            fees = self.node.get_fee_estimates()
            fee_rate = clamp_feerate(fees["half_hour_sat_vb"], cfg.relay_feerate_floor())

            self._heal_pending_deposits(ts, eff_tip, cfg)
            self._heal_confirming_channels(ts, eff_tip, cfg)
            self._heal_pending_withdrawals(ts, eff_tip, cfg)
            self._heal_mempool_vault_txs(ts, eff_tip)
            self._heal_reorged_channels(ts, eff_tip)
            self._heal_htlc_timeouts(ts, eff_tip, cfg)
            self._run_treasury_maintenance_pass(ts, eff_tip, fee_rate, cfg, stop_evt)
            self._run_l1_reconcile_and_prune(ts, eff_tip, cfg)

        g_int = peer_gossip_interval_sec(cfg)
        now_m = time.monotonic()
        if (now_m - float(self._last_gossip_attempt_mono)) >= g_int:
            self._last_gossip_attempt_mono = now_m
            self.station.execute_peer_gossip_pass(self, now_ts=ts, stop_evt=stop_evt)

    def run_treasury_cycle(self, now_ts=None, stop_evt=None):
        """Executes only the treasury & L1 reconciliation/pruning pass (used by tests & triggers)."""
        cfg = self.station.cfg
        ts = int(time.time()) if now_ts is None else int(now_ts)
        self.db.sweep_expired_locks_committed(ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)
        eff_tip = self.node.get_consensus_tip()
        if eff_tip < RUNE_BLOCK:
            return
        fees = self.node.get_fee_estimates()
        fee_rate = clamp_feerate(fees["half_hour_sat_vb"], cfg.relay_feerate_floor())
        self._run_treasury_maintenance_pass(ts, eff_tip, fee_rate, cfg, stop_evt)
        self._run_l1_reconcile_and_prune(ts, eff_tip, cfg)


# === 2. SAFE COLD-WALLET EVACUATION & OPERATOR TRIGGER HELPERS ===
def run_safe_evacuation(
    station_bank, cold_address, feerate_sat_vb=None,
    keep_sats=None, dry_run=False, broadcast=True,
):
    """Safely sweeps surplus Vault nah & BTC sats to cold_address while preserving Pocket backing."""
    cfg = station_bank.cfg
    db, node = station_bank.db, station_bank.node
    cold_pk32 = decode_p2tr_address(cold_address)
    now_ts = int(time.time())

    if feerate_sat_vb is not None:
        rate = clamp_feerate(feerate_sat_vb, cfg.relay_feerate_floor())
    else:
        fees = node.get_fee_estimates()
        rate = clamp_feerate(fees["half_hour_sat_vb"], cfg.relay_feerate_floor())

    eff_keep = int(keep_sats) if keep_sats is not None else cfg.protected_vault_sat_floor()

    with db.read_cursor() as rcur:
        conf_v, conf_s, tot_l, pend_h = db.query_confirmed_sweepable_utxos(
            rcur, now_ts, dual_lock_sec=cfg.prep_lock_seconds
        )
    prot_nah = max(0, int(tot_l)) + max(0, int(pend_h))

    plan, meta_j = plan_evacuation_sweep_batch(
        conf_v, conf_s, prot_nah, eff_keep, rate,
        station_bank._vault_priv32, cold_pk32,
        min_relay_feerate=cfg.relay_feerate_floor(),
    )
    if plan is None:
        return {"planned": False, "broadcast_accepted": False, "reason": "no_surplus_to_evacuate"}

    accepted = False
    if not dry_run and broadcast:
        b_res = node.broadcast_raw_tx(plan["raw_hex"])
        accepted = bool(b_res["accepted"])
        if accepted:
            vid = secrets.token_hex(16)
            with db.write_tx() as cur:
                db.commit_vault_tx_db(
                    cur, vid, "COLD_EVACUATION", plan, meta_j, now_ts,
                    dual_lock_sec=cfg.prep_lock_seconds,
                )

    return {
        "planned": True,
        "dry_run": bool(dry_run),
        "broadcast_accepted": accepted,
        "txid": plan["txid"],
        "swept_nah": int(plan["swept_nah"]),
        "swept_sats": int(plan["swept_sats"]) + int(plan["cold_nah_carrier_sats"]),
        "fee_sats": int(plan["fee_sats"]),
    }


__all__ = [
    "DEFAULT_GUARD_POLL_SECONDS", "DEFAULT_WORKER_POLL_SECONDS",
    "MAX_ABANDON_MISSING_TX_SECONDS", "MAX_ABANDON_MISSING_WITHDRAW_SECONDS",
    "MAX_HEALTH_STALE_SECONDS", "MIN_SETTLE_RETRY_INTERVAL_SECONDS",
    "StationGuard", "StationWorker", "run_safe_evacuation",
]


if __name__ == "__main__":
    print(f"nah_back_worker.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
