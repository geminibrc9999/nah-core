#!/usr/bin/env python3
"""
nah_back_worker.py (v8.0 — 24/7 L1 Safety Guard, Healer, Treasury & Hot-Reload)
Autonomous background daemons (StationGuard and StationWorker) for the nah
Micro-Bank Station:
  1. StationGuard (10s cadence): 0-wait v3/v2 keypath breach confiscation,
     proactive HTLC deadline & idle inbound-grant force-closes, cap-bounded
     BIP-431 v3 1P1C priority fee-bumping, 1,008-block CSV & HTLC sweeps, 0-conf
     user preimage extraction, and 2-hour post-close L1 reorg protection.
  2. StationWorker (20s treasury / 120s gossip cadence): zero-restart
     nah_station.env hot-reloading, 3-conf deposit/open/withdrawal/treasury
     confirmation & eviction healing, L1 Vault reconciliation & 30-day pruning,
     HTTPS-self-verified L1 NAH1 auto-beacon, packet splits, fee-coin fanouts,
     yield-gated consolidations, Cold profit sweeps, Cold evacuations, and
     starvation-proof peer mesh gossip.
Requires Files 1..4, 7, and 8 (keys, rules, vault, pockets, accounts, network).
"""

import json
import math
import os
import secrets
import sys
import threading
import time

from nah_back_keys import (
    BIP125_MIN_RBF_DELTA, CSV_EXIT_BLOCKS, DEFAULT_COLD_ADDRESS,
    HTLC_STATION_BROADCAST_LEAD_BLOCKS, HTLC_URGENT_BOOST_LEAD_BLOCKS,
    INTERNAL_CARRIER_SATS, MIN_CLOSE_FEE_SATS, MIN_L1_CONFIRMATIONS,
    RUNE_BLOCK, STATION_VERSION, TERMINAL_CHANNEL_STATUSES_SQL,
    assert_not_symlink, decode_p2tr_address, derive_2of2_funding_output,
    extract_preimage_from_htlc_spend_tx, is_hex64, p2tr_spk,
    parse_raw_segwit_tx, xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    append_change_candidate_json, clamp_carrier_fee_sats, clamp_feerate,
    extract_utxo_txid_vout, is_inbound_grant_reclaim_eligible,
    is_pocket_htlc_refund_ready, parse_change_candidates_json,
    parse_packed_sat_ops, parse_refund_candidates_json, resolve_utxo_confs,
    sanitize_log_str, unpack_treasury_meta_json,
    unpulled_route_hold_remaining_sec,
)
from nah_back_vault import (
    CSV_SWEEP_SINGLE_VBYTES, HTLC_SWEEP_SINGLE_VBYTES, P2TR_INPUT_EST_VBYTES,
    build_breach_penalty_sweep_tx, build_delayed_csv_sweep_tx,
    build_htlc_sweep_tx, build_l1_beacon_announce_tx,
    compute_proportional_boost_cap, estimate_guard_sweep_fee,
    extract_recycled_outputs_from_raw_tx, pack_treasury_meta_json,
    plan_evacuation_sweep_batch, select_beacon_sat_coin,
    select_cold_sweep_plan, select_consolidation_plan, select_sat_fanout_plan,
    select_vault_split_plan, should_allow_guard_boost,
)
from nah_back_pockets import (
    REORG_WATCH_WINDOW_SECONDS, SINGLE_OPEN_MISSING_TTL_SECONDS,
)
from nah_back_accounts import (
    compute_1p1c_bidding_cap, plan_optimal_1p1c_child,
    rebuild_channel_commitments,
)
from nah_back_network import (
    MAX_GOSSIP_PROBES_PER_CYCLE, clear_peer_gossip_state,
    init_peer_gossip_state, is_3conf_spend, peer_gossip_interval_sec,
)

# ==============================================================================
# IMMUTABLE GUARD & WORKER CADENCE / HEALTH CONSTANTS
# ==============================================================================
DEFAULT_GUARD_INTERVAL_SEC = 10.0
GUARD_HEALTH_MAX_AGE_SEC = 90.0
REBROADCAST_INTERVAL_SEC = 45

DEFAULT_TREASURY_INTERVAL_SEC = 20.0
WORKER_HEALTH_MAX_AGE_SEC = 180.0
VAULT_RECONCILE_INTERVAL_SEC = 60.0
HOURLY_MAINTENANCE_INTERVAL_SEC = 3_600.0
BEACON_VERIFY_RETRY_SEC = 60.0
WITHDRAW_MISSING_REVERT_GRACE_SEC = 60


def _join_daemon_thread(th, timeout):
    if th is not None and th.is_alive() and th is not threading.current_thread():
        th.join(timeout=max(0.5, float(timeout)))


def _run_daemon_loop(stop_evt, cycle_fn, wait_sec_fn, on_error, initial_delay_sec=0.0):
    if initial_delay_sec > 0.0 and stop_evt.wait(initial_delay_sec):
        return
    while not stop_evt.is_set():
        try:
            cycle_fn()
        except Exception as exc:
            on_error(sanitize_log_str(exc, 140))
        stop_evt.wait(wait_sec_fn())


def _parse_child_txid(raw_child_hex):
    if not raw_child_hex:
        return ""
    try:
        return parse_raw_segwit_tx(raw_child_hex, consensus_permissive=True)["txid"]
    except ValueError:
        return ""


def _tx_confs(obj, eff_tip, default_confirmed_confs=0):
    if not isinstance(obj, dict) or not obj.get("confirmed"):
        return 0
    return resolve_utxo_confs(
        obj, eff_tip, default_confirmed_confs=default_confirmed_confs
    )[1]


def _change_cand_map(raw_json):
    return {c["txid"]: c for c in parse_change_candidates_json(raw_json)}


def _sat_row_tuple(row):
    return (str(row["txid"]).lower(), int(row["vout"]), int(row["sats_value"]))


# ==============================================================================
# PART 1: STATION GUARD (24/7 L1 BREACH, 1P1C, SWEEP & REORG WATCHER)
# ==============================================================================
class StationGuard:
    """24/7 autonomous L1 watcher for 2-of-2 breach confiscation, sweeps & reorgs."""

    def __init__(
        self, db, node, cfg, channel_priv32, vault_priv32, rev_seed32,
        poll_interval_sec=DEFAULT_GUARD_INTERVAL_SEC,
    ):
        self.db = db
        self.node = node
        self._cfg_lock = threading.RLock()
        self.cfg = cfg

        self._channel_priv32 = bytearray(channel_priv32)
        self._vault_priv32 = bytearray(vault_priv32)
        self._rev_seed32 = bytearray(rev_seed32)
        self.channel_pubkey32 = xonly_pubkey_from_priv(self._channel_priv32)
        self.vault_pubkey32 = xonly_pubkey_from_priv(self._vault_priv32)
        self.vault_spk = p2tr_spk(self.vault_pubkey32)

        self.poll_interval_sec = max(1.0, float(poll_interval_sec))
        self._stop_evt = threading.Event()
        self._run_lock = threading.Lock()
        self._thread = None
        self._closed = False

        self._last_ok_mono = time.monotonic()
        self._last_ok_ts = int(time.time())
        self._last_error = ""
        self._cycles_run = 0

    def _record_error(self, err_msg):
        self._last_error = err_msg

    def update_config(self, new_cfg):
        with self._cfg_lock:
            self.cfg = new_cfg

    def _get_cfg(self):
        with self._cfg_lock:
            return self.cfg

    def start(self):
        if self._closed:
            raise RuntimeError("StationGuard is already closed")
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_evt.clear()
        self._last_ok_mono = time.monotonic()
        self._thread = threading.Thread(
            target=self._loop, name="nah-station-guard", daemon=True
        )
        self._thread.start()

    def stop(self, timeout=8.0):
        self._stop_evt.set()
        _join_daemon_thread(self._thread, timeout)
        self._thread = None

    def close(self):
        self.stop()
        with self._run_lock:
            self._closed = True
            zero_wipe_bytes(self._channel_priv32)
            zero_wipe_bytes(self._vault_priv32)
            zero_wipe_bytes(self._rev_seed32)

    def is_healthy(self):
        if self._closed:
            return False
        th = self._thread
        if th is not None:
            return th.is_alive() and (time.monotonic() - self._last_ok_mono) <= GUARD_HEALTH_MAX_AGE_SEC
        return self._last_error == ""

    def health_snapshot(self):
        return {
            "safety_guard_healthy": self.is_healthy(),
            "last_ok_unix_time": int(self._last_ok_ts),
            "cycles_run": int(self._cycles_run),
            "last_error": str(self._last_error),
        }

    def _loop(self):
        _run_daemon_loop(
            self._stop_evt, self.run_cycle,
            lambda: self.poll_interval_sec, self._record_error,
        )

    def _rebuild_commitments(self, ch):
        return rebuild_channel_commitments(
            ch, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
        )

    def _get_htlc_route_ro(self, payment_hash_hex):
        with self.db.read_cursor() as rcur:
            return self.db.get_htlc_route_ro(rcur, payment_hash_hex)

    @staticmethod
    def _mark_channel_closed_db(cur, cid, holder, sp_txid, status, now_ts):
        ts = int(now_ts)
        cur.execute(
            "UPDATE channels SET closing_holder = ?, closing_txid = ?, "
            "status = ?, closed_at = ?, updated_at = ? WHERE channel_id = ?",
            (str(holder), str(sp_txid).lower(), str(status), ts, ts, str(cid)),
        )

    def _resolve_recycled_outputs(self, cand, txid, height_hint, max_nah_cap):
        if cand is not None:
            return cand.get("vault_nah_out"), cand.get("vault_sat_out")
        raw_h = self.node.get_raw_tx_hex(txid, height_hint=height_hint)
        if not raw_h:
            return None, None
        return extract_recycled_outputs_from_raw_tx(
            raw_h, self.vault_spk, int(max_nah_cap), exact_input_nah=True
        )

    def _resolve_spend_conf_state(self, sp, txid, eff_tip):
        sp_conf = bool(sp.get("confirmed"))
        sp_bh = int(sp.get("block_height") or 0)
        if (not sp_conf or sp_bh <= 0) and is_hex64(txid):
            st_tx = self.node.get_tx_status(txid)
            if isinstance(st_tx, dict) and st_tx.get("confirmed"):
                sp_conf = True
                sp_bh = int(st_tx.get("block_height") or sp_bh)
        sp_confs = _tx_confs(
            {"confirmed": sp_conf, "block_height": sp_bh},
            eff_tip, default_confirmed_confs=MIN_L1_CONFIRMATIONS,
        )
        return sp_conf, sp_bh, sp_confs

    def _upsert_direct_station_output_db(
        self, cur, sp_txid, vout, nah_amount, sats_value, is_3conf, origin_tag, now_ts
    ):
        if int(nah_amount) > 0 and int(vout) >= 0:
            self.db.upsert_vault_nah_utxo_db(
                cur, sp_txid, int(vout), int(nah_amount), int(sats_value),
                confirmed_l1=(1 if is_3conf else 0),
                origin_id=("" if is_3conf else origin_tag),
                now_ts=now_ts, skip_if_spent=True,
            )

    def _enter_force_closing_state(
        self, ch, holder, sp_txid, now_ts, cfg, *,
        reclaim_1p1c=False, mark_breach=False, direct_out=None,
    ):
        if (
            ch["closing_holder"] == holder
            and str(ch["closing_txid"]).lower() == sp_txid
            and ch["status"] == "FORCE_CLOSING"
        ):
            return
        cid = ch["channel_id"]
        unspent_1p1c = (
            self._collect_unspent_packed_sats(ch["closing_sat_outpoint"])
            if reclaim_1p1c else ()
        )
        if mark_breach:
            b_ts = int(ch["breach_detected_at"]) if int(ch["breach_detected_at"]) > 0 else now_ts
            breach_sql, breach_arg = ", breach_detected_at = ?", (b_ts,)
        else:
            breach_sql, breach_arg = "", ()

        with self.db.write_tx() as cur:
            if unspent_1p1c:
                self.db.reclaim_unspent_closing_sats_db(cur, ch, unspent_1p1c, now_ts)
            self.db.release_unpulled_channel_routes(
                cur, cid, now_ts, cfg=cfg, include_downstream_locked=True
            )
            if direct_out is not None:
                self._upsert_direct_station_output_db(cur, sp_txid, *direct_out, now_ts)
            cur.execute(
                f"UPDATE channels SET closing_holder = ?, closing_txid = ?{breach_sql}, "
                f"status = 'FORCE_CLOSING', updated_at = ? WHERE channel_id = ?",
                (holder, sp_txid, *breach_arg, now_ts, cid),
            )

    # --- 1. Main Guard Cycle & Proactive Active-Channel Triggers ---
    def run_cycle(self, now_ts=None):
        """Runs one full non-blocking L1 watch pass across active & recently closed 2-of-2 accounts."""
        if self._closed or not self._run_lock.acquire(blocking=False):
            return {"skipped": True}
        try:
            st_sync = self.node.get_sync_state()
            if not st_sync["synced"] or int(st_sync["effective_tip"]) < RUNE_BLOCK:
                self._last_ok_mono = time.monotonic()
                return {"skipped": True, "reason": "syncing"}

            eff_tip = int(st_sync["effective_tip"])
            ts = int(time.time()) if now_ts is None else int(now_ts)
            cfg = self._get_cfg()
            fees = self.node.get_fee_estimates()

            self._watch_recent_closed_channels_for_reorg(eff_tip, ts)

            with self.db.read_cursor() as rcur:
                rows = [
                    dict(r) for r in rcur.execute(
                        f"SELECT * FROM channels WHERE status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} "
                        f"AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL', 'CONFIRMING_L1') "
                        f"ORDER BY updated_at ASC"
                    ).fetchall()
                ]

            actions = 0
            for ch in rows:
                if self._stop_evt.is_set():
                    break
                if self._inspect_open_channel(ch, eff_tip, ts, cfg, fees):
                    actions += 1

            self._cycles_run += 1
            self._last_ok_mono = time.monotonic()
            self._last_ok_ts = ts
            self._last_error = ""
            return {"skipped": False, "inspected": len(rows), "actions": actions}
        except Exception as exc:
            self._last_error = sanitize_log_str(exc, 140)
            raise
        finally:
            self._run_lock.release()

    def _inspect_open_channel(self, ch, eff_tip, now_ts, cfg, fees):
        cid = ch["channel_id"]
        sp = self.node.get_outpoint_spend(str(ch["funding_txid"]).lower(), int(ch["funding_vout"]))
        if sp is None:
            return False

        if not sp.get("spent"):
            if ch["status"] == "ACTIVE":
                if self._should_force_close_active_channel(ch, eff_tip, now_ts, cfg, fees):
                    return self._initiate_station_force_close(ch, eff_tip, now_ts, cfg, fees)
                return False
            if ch["status"] == "COOP_CLOSING" and ch["closing_tx_hex"]:
                if (now_ts - int(ch["last_settle_attempt_at"])) >= REBROADCAST_INTERVAL_SEC:
                    self.node.broadcast_raw_tx(ch["closing_tx_hex"])
                    self._touch_settle_attempt(cid, now_ts)
                    return True
                return False
            if ch["status"] == "FORCE_CLOSING" and ch["closing_holder"] == "STATION" and ch["latest_station_tx_hex"]:
                return self._drive_unconfirmed_station_close(ch, eff_tip, now_ts, cfg, fees)
            return False

        sp_txid = self._resolve_funding_spender_txid(ch, sp)
        if not is_hex64(sp_txid):
            return False

        sp_conf, sp_bh, sp_confs = self._resolve_spend_conf_state(sp, sp_txid, eff_tip)

        if int(ch["inbound_grant_nah"]) > 0 and ch["open_draft_json"]:
            with self.db.write_tx() as cur:
                self.db.finalize_confirmed_channel_open_db(
                    cur, ch, self._channel_priv32, now_ts, activate_channel=False
                )

        with self.db.read_cursor() as rcur:
            rev = rcur.execute(
                "SELECT * FROM revocations WHERE channel_id = ? AND revoked_user_txid = ? LIMIT 1",
                (cid, sp_txid),
            ).fetchone()

        if rev is not None:
            return self._handle_revoked_breach(
                ch, dict(rev), sp_txid, sp_conf, sp_confs, now_ts, cfg, fees, eff_tip=eff_tip
            )

        coop_cands = _change_cand_map(ch["closing_sat_change_json"])
        if (ch["closing_holder"] == "COOP" and sp_txid == str(ch["closing_txid"]).lower()) or (sp_txid in coop_cands):
            return self._handle_coop_close_spend(ch, sp_txid, sp_bh, sp_confs, now_ts, cfg)

        if sp_txid == str(ch["latest_user_txid"]).lower():
            return self._handle_valid_user_force_close(
                ch, sp_txid, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees
            )
        if sp_txid == str(ch["latest_station_txid"]).lower():
            return self._handle_valid_station_force_close(
                ch, sp_txid, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees
            )
        return self._handle_coop_close_spend(ch, sp_txid, sp_bh, sp_confs, now_ts, cfg)

    def _resolve_funding_spender_txid(self, ch, sp):
        direct = str(sp.get("spending_txid") or "").strip().lower()
        if is_hex64(direct):
            return direct

        probes = []
        for col in ("closing_txid", "latest_user_txid", "latest_station_txid"):
            tx_c = str(ch.get(col) or "").strip().lower()
            if is_hex64(tx_c) and tx_c not in probes:
                probes.append(tx_c)
        for tx_c in _change_cand_map(ch["closing_sat_change_json"]):
            if tx_c not in probes:
                probes.append(tx_c)
        with self.db.read_cursor() as rcur:
            for r in rcur.execute(
                "SELECT revoked_user_txid FROM revocations WHERE channel_id = ? ORDER BY state_num DESC",
                (ch["channel_id"],),
            ).fetchall():
                tx_r = str(r[0] or "").strip().lower()
                if is_hex64(tx_r) and tx_r not in probes:
                    probes.append(tx_r)

        for cand in probes:
            st = self.node.get_tx_status(cand)
            if isinstance(st, dict) and st.get("seen"):
                return cand
        return ""

    def _should_force_close_active_channel(self, ch, eff_tip, now_ts, cfg, fees):
        if not ch["latest_station_tx_hex"]:
            return False

        if int(ch["htlc_amount_nah"]) > 0:
            h_dir = ch["htlc_direction"]
            h_cltv = int(ch["htlc_cltv_expiry"])
            rt = self._get_htlc_route_ro(ch["htlc_hash_hex"])
            if rt is None:
                return False
            if h_dir == "USER_TO_STATION":
                return bool(rt["preimage_hex"] != "" and (eff_tip + HTLC_STATION_BROADCAST_LEAD_BLOCKS) >= h_cltv)
            if h_dir == "STATION_TO_USER" and rt["preimage_hex"] == "" and eff_tip >= h_cltv:
                if rt["source_type"] == "CHANNEL" and (eff_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= int(rt["upstream_cltv"]):
                    return True
                return bool(eff_tip >= (h_cltv + HTLC_STATION_BROADCAST_LEAD_BLOCKS))
            return False

        if float(fees["economy_sat_vb"]) > float(cfg.auto_split_max_feerate):
            return False
        return is_inbound_grant_reclaim_eligible(
            ch, now_ts,
            cfg.depleted_channel_reclaim_bps,
            cfg.depleted_channel_idle_seconds,
            cfg.zero_volume_grant_idle_seconds,
            cfg.inbound_idle_reclaim_seconds,
            cfg.grant_volume_reclaim_bps,
            min_reclaim_nahs=cfg.min_economical_sweep_nahs,
        )

    def _initiate_station_force_close(self, ch, eff_tip, now_ts, cfg, fees):
        cid = ch["channel_id"]
        st_txid = str(ch["latest_station_txid"]).lower()
        st_hex = ch["latest_station_tx_hex"]
        if not is_hex64(st_txid) or not st_hex:
            return False

        with self.db.write_tx() as cur:
            live = self.db.get_channel_ro(cur, cid)
            if live is None or live["status"] != "ACTIVE":
                return False
            self.db.release_unpulled_channel_routes(
                cur, cid, now_ts, cfg=cfg, include_downstream_locked=False
            )
            cur.execute(
                "UPDATE channels SET closing_holder = 'STATION', closing_txid = ?, "
                "closing_tx_hex = ?, closing_started_at = ?, last_settle_attempt_at = 0, "
                "status = 'FORCE_CLOSING', updated_at = ? WHERE channel_id = ? AND status = 'ACTIVE'",
                (st_txid, st_hex, now_ts, now_ts, cid),
            )
            updated = dict(self.db.get_channel_ro(cur, cid))

        return self._drive_unconfirmed_station_close(updated, eff_tip, now_ts, cfg, fees, force_now=True)

    # --- 2. 1P1C Priority Fee-Bumping & Cooperative Close Finalization ---
    def _plan_1p1c_boost_for_commitment(
        self, tx_parent, stake_nah, rate, now_ts, cfg, *,
        urgent, foreign_p2a=False, has_rbf=False, prev_child_fee=0, active_ops=(),
    ):
        max_bid = compute_1p1c_bidding_cap(
            tx_parent["vsize"], stake_nah, rate,
            min_economical_nahs=cfg.min_economical_sweep_nahs,
            max_urgent_boost_sats=cfg.max_urgent_subfloor_boost_sats,
            urgent=urgent, foreign_p2a_in_mempool=foreign_p2a, has_rbf=has_rbf,
        )
        if max_bid < MIN_CLOSE_FEE_SATS or (has_rbf and max_bid < (prev_child_fee + BIP125_MIN_RBF_DELTA)):
            return None
        with self.db.read_cursor() as rcur:
            free_sats = self._filter_reserve_safe_sats_ro(
                rcur, now_ts, cfg, urgent=urgent, stake_nah=stake_nah
            )
        child_plan, _ = plan_optimal_1p1c_child(
            tx_parent, self._vault_priv32, rate, max_bid, MIN_CLOSE_FEE_SATS,
            prev_child_fee, active_ops, free_sats, is_rbf=has_rbf,
            min_relay_feerate=cfg.relay_feerate_floor(),
        )
        return child_plan

    def _persist_1p1c_child_plan_db(
        self, cid, child_plan, now_ts, *, active_ops=(), touch_settle=False
    ):
        packed_ops = ",".join(child_plan["spent_sat_outpoints"])
        parsed_curr = parse_packed_sat_ops(packed_ops)
        used_sat_ops = [f"{t}:{v}" for t, v, _ in parsed_curr]
        dropped_tuples = list({(t, v, s) for t, v, s in active_ops} - set(parsed_curr))
        sat_chg = {
            "vout": int(child_plan["change_vout"]),
            "sats_value": int(child_plan["change_sats"]),
        }
        settle_sql = ", last_settle_attempt_at = ?" if touch_settle else ""
        settle_arg = (now_ts,) if touch_settle else ()
        with self.db.write_tx() as cur:
            if dropped_tuples:
                self.db.restore_unspent_vault_coins_db(cur, now_ts, sat_tuples=dropped_tuples)
            self.db.tombstone_outpoints_db(cur, now_ts, sat_ops=used_sat_ops)
            self.db.register_recycled_close_outputs_db(
                cur, f"1p1c_{cid}", child_plan["child_txid"],
                None, sat_chg, confirmed_l1=0, now_ts=now_ts, purge_siblings=True,
            )
            cur.execute(
                f"UPDATE channels SET closing_child_hex = ?, closing_sat_outpoint = ?, "
                f"closing_last_fee_sats = ?, closing_sat_reconciled = 0{settle_sql}, "
                f"updated_at = ? WHERE channel_id = ?",
                (
                    child_plan["raw_child_tx_hex"], packed_ops,
                    int(child_plan["fee_sats"]), *settle_arg, now_ts, cid,
                ),
            )

    def _drive_unconfirmed_station_close(self, ch, eff_tip, now_ts, cfg, fees, force_now=False):
        cid = ch["channel_id"]
        if not force_now and (now_ts - int(ch["last_settle_attempt_at"])) < REBROADCAST_INTERVAL_SEC:
            return False

        tx_st = self._rebuild_commitments(ch)["tx_station"]
        urgent = self._is_channel_htlc_urgent(ch, eff_tip)
        stake_nah = int(ch["station_nah"]) + (int(ch["htlc_amount_nah"]) if urgent else 0)
        rate = float(fees["fastest_sat_vb"] if urgent else fees["half_hour_sat_vb"])

        p2a_sp = self.node.get_outpoint_spend(tx_st["txid"], tx_st["p2a_vout"])
        active_ops = parse_packed_sat_ops(ch["closing_sat_outpoint"])
        prev_child_fee = int(ch["closing_last_fee_sats"])
        has_rbf = bool(ch["closing_child_hex"] and prev_child_fee > 0)

        own_child_txid = _parse_child_txid(ch["closing_child_hex"])
        foreign_p2a = bool(
            isinstance(p2a_sp, dict)
            and p2a_sp.get("spent")
            and p2a_sp.get("spending_txid")
            and p2a_sp.get("spending_txid") != own_child_txid
        )

        child_plan = self._plan_1p1c_boost_for_commitment(
            tx_st, stake_nah, rate, now_ts, cfg,
            urgent=urgent, foreign_p2a=foreign_p2a, has_rbf=has_rbf,
            prev_child_fee=prev_child_fee, active_ops=active_ops,
        )
        if child_plan is not None:
            self._persist_1p1c_child_plan_db(
                cid, child_plan, now_ts, active_ops=active_ops, touch_settle=True
            )
            pkg = self.node.broadcast_1p1c_package(ch["latest_station_tx_hex"], child_plan["raw_child_tx_hex"])
            if not pkg["accepted"] and not has_rbf:
                self.node.broadcast_raw_tx(ch["latest_station_tx_hex"])
            return True

        if ch["closing_child_hex"]:
            self.node.broadcast_1p1c_package(ch["latest_station_tx_hex"], ch["closing_child_hex"])
        else:
            self.node.broadcast_raw_tx(ch["latest_station_tx_hex"])
        self._touch_settle_attempt(cid, now_ts)
        return True

    def _reconcile_confirmed_1p1c_sats(self, ch, parent_txid, p2a_vout, eff_tip, now_ts):
        if int(ch["closing_sat_reconciled"]) == 1:
            return
        cid = ch["channel_id"]
        active_ops = parse_packed_sat_ops(ch["closing_sat_outpoint"])
        if not active_ops and not ch["closing_child_hex"]:
            with self.db.write_tx() as cur:
                cur.execute("UPDATE channels SET closing_sat_reconciled = 1 WHERE channel_id = ?", (cid,))
            return

        own_child_txid = _parse_child_txid(ch["closing_child_hex"])
        p2a_sp = self.node.get_outpoint_spend(parent_txid, p2a_vout)
        if p2a_sp is None:
            return

        if p2a_sp.get("spent") and own_child_txid and p2a_sp.get("spending_txid") == own_child_txid:
            if _tx_confs(p2a_sp, eff_tip) >= MIN_L1_CONFIRMATIONS:
                with self.db.write_tx() as cur:
                    self.db.promote_origin_vault_coins_db(cur, f"1p1c_{cid}", own_child_txid)
                    cur.execute(
                        "UPDATE channels SET closing_sat_reconciled = 1, closing_sat_outpoint = '', "
                        "updated_at = ? WHERE channel_id = ?",
                        (now_ts, cid),
                    )
            return

        if not p2a_sp.get("spent") or p2a_sp.get("confirmed"):
            unspent_tuples = self._collect_unspent_packed_sats(ch["closing_sat_outpoint"])
            if len(unspent_tuples) == len(active_ops) or p2a_sp.get("confirmed"):
                with self.db.write_tx() as cur:
                    self.db.reclaim_unspent_closing_sats_db(cur, ch, unspent_tuples, now_ts)

    def _handle_coop_close_spend(self, ch, sp_txid, sp_bh, sp_confs, now_ts, cfg):
        if sp_confs < MIN_L1_CONFIRMATIONS and ch["status"] == "COOP_CLOSING" and str(ch["closing_txid"]).lower() == sp_txid:
            return False

        cid = ch["channel_id"]
        cand = _change_cand_map(ch["closing_sat_change_json"]).get(sp_txid)
        v_nah_out, v_sat_out = self._resolve_recycled_outputs(
            cand, sp_txid, sp_bh, int(ch["total_nah"])
        )
        st_fee_sats = (
            max(0, int(cand.get("station_fee_sats", 0)))
            if cand is not None
            else (int(v_sat_out["sats_value"]) if isinstance(v_sat_out, dict) else 0)
        )
        unspent_1p1c = self._collect_unspent_packed_sats(ch["closing_sat_outpoint"])
        is_final = (sp_confs >= MIN_L1_CONFIRMATIONS)

        with self.db.write_tx() as cur:
            if unspent_1p1c:
                self.db.reclaim_unspent_closing_sats_db(cur, ch, unspent_1p1c, now_ts)
            self.db.release_unpulled_channel_routes(
                cur, cid, now_ts, cfg=cfg, include_downstream_locked=is_final
            )
            self.db.register_recycled_close_outputs_db(
                cur, cid, sp_txid, v_nah_out, v_sat_out,
                confirmed_l1=(1 if is_final else 0), now_ts=now_ts, purge_siblings=True,
            )
            if not is_final:
                cur.execute(
                    "UPDATE channels SET closing_holder = 'COOP', closing_txid = ?, "
                    "status = 'COOP_CLOSING', updated_at = ? WHERE channel_id = ?",
                    (sp_txid, now_ts, cid),
                )
                return True

            eff_st_fee = clamp_carrier_fee_sats(st_fee_sats)
            if eff_st_fee > 0 or int(ch["user_nah"]) > 0:
                self.db.record_signed_transfer(
                    cur, sp_txid[:32], ch["user_address"], ch["user_address"],
                    int(ch["user_nah"]), 0, "COOP_CLOSE", self._channel_priv32,
                    now_ts, station_fee_sats=eff_st_fee,
                )
            self._mark_channel_closed_db(cur, cid, "COOP", sp_txid, "CLOSED", now_ts)
        return True

    # --- 3. 0-Wait Breach Confiscation & Unilateral Force-Close Sweeps ---
    def _handle_revoked_breach(self, ch, rev, sp_txid, sp_conf, sp_confs, now_ts, cfg, fees, eff_tip=0):
        cid = ch["channel_id"]
        rev_state = int(rev["state_num"])
        rev_sec32 = bytes.fromhex(rev["rev_secret_hex"])
        rev_items = json.loads(rev["revoked_outputs_json"] or "[]")

        targets = [it for it in rev_items if it.get("kind") in ("DELAYED", "HTLC")]
        direct_st = next((it for it in rev_items if it.get("kind") == "DIRECT_STATION"), None)
        direct_out = (
            (
                direct_st["vout"], direct_st.get("nah_amount", 0), direct_st["sats"],
                (sp_confs >= MIN_L1_CONFIRMATIONS), f"bdir_{cid}",
            )
            if direct_st is not None else None
        )
        self._enter_force_closing_state(
            ch, "BREACH", sp_txid, now_ts, cfg,
            reclaim_1p1c=True, mark_breach=True, direct_out=direct_out,
        )

        if targets:
            stake_nah = sum(int(t.get("nah_amount", 0)) for t in targets)
            base_sats = sum(int(t.get("sats", 0)) for t in targets)
            est_vb = 58 * len(targets) + 90
            tip_here = int(eff_tip) if int(eff_tip) >= RUNE_BLOCK else (self.node.get_consensus_tip() or RUNE_BLOCK)

            def _build_pen(rate, **sweep_kw):
                return build_breach_penalty_sweep_tx(
                    sp_txid, targets, self._channel_priv32, rev_sec32,
                    self.vault_pubkey32, rate, parent_confirmed=bool(sp_conf),
                    **sweep_kw,
                )

            def _save_pen(cur, sweep, next_cands):
                cur.execute(
                    "UPDATE revocations SET swept_penalty_txid = ?, last_fee_sats = ?, "
                    "extra_sat_outpoint = ?, penalty_changes_json = ? "
                    "WHERE channel_id = ? AND state_num = ?",
                    (
                        sweep["txid"], int(sweep["fee_sats"]),
                        sweep["spent_extra_sat_op"], next_cands, cid, rev_state,
                    ),
                )

            st_pen = self._execute_managed_recovery_sweep(
                parent_txid=sp_txid,
                watch_vout=int(targets[0]["vout"]),
                origin_tag=f"pen_{cid}_{rev_state}",
                swept_txid=rev["swept_penalty_txid"],
                last_fee_sats=int(rev["last_fee_sats"]),
                extra_sat_op_raw=rev["extra_sat_outpoint"],
                changes_json_raw=rev["penalty_changes_json"],
                stake_nah=stake_nah,
                base_sats=base_sats,
                est_vbytes=est_vb,
                feerate_sat_vb=float(fees["fastest_sat_vb"]),
                is_breach=True,
                urgent_preimage=False,
                allow_unconfirmed_boost=bool(sp_conf),
                eff_tip=tip_here,
                now_ts=now_ts,
                cfg=cfg,
                builder_fn=_build_pen,
                persist_fn=_save_pen,
            )
            penalty_done = (st_pen == "CONFIRMED")
        else:
            penalty_done = True

        if sp_confs >= MIN_L1_CONFIRMATIONS and penalty_done:
            with self.db.write_tx() as cur:
                if direct_st is not None:
                    self._upsert_direct_station_output_db(
                        cur, sp_txid, direct_st["vout"],
                        direct_st.get("nah_amount", 0), direct_st["sats"],
                        True, "", now_ts,
                    )
                if int(ch["htlc_amount_nah"]) > 0 and ch["htlc_hash_hex"]:
                    ph_h = str(ch["htlc_hash_hex"]).lower()
                    if ch["htlc_direction"] == "STATION_TO_USER":
                        self.db.timeout_downstream_htlc_route_db(cur, ph_h, RUNE_BLOCK, now_ts, cfg=cfg)
                    else:
                        self.db.cancel_unclaimed_htlc_route_db(cur, ph_h, now_ts)
                self._mark_channel_closed_db(cur, cid, "BREACH", sp_txid, "BREACH_CONFIRMED", now_ts)
            return True
        return st_pen == "BROADCAST" if targets else False

    def _handle_valid_user_force_close(self, ch, sp_txid, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees):
        cid = ch["channel_id"]
        tx_u = self._rebuild_commitments(ch)["tx_user"]
        st_nah, st_vo = int(ch["station_nah"]), int(tx_u["station_vout"])

        self._enter_force_closing_state(
            ch, "USER", sp_txid, now_ts, cfg,
            reclaim_1p1c=True,
            direct_out=(
                st_vo, st_nah, INTERNAL_CARRIER_SATS,
                (sp_confs >= MIN_L1_CONFIRMATIONS), f"udir_{cid}",
            ),
        )

        if not sp_conf and self._is_channel_htlc_urgent(ch, eff_tip):
            self._boost_foreign_user_commitment_p2a(ch, tx_u, now_ts, cfg, fees)

        htlc_done = (
            self._resolve_onchain_commitment_htlc(
                ch, sp_txid, tx_u["htlc_meta"], sp_conf, eff_tip, now_ts, cfg, fees
            )
            if tx_u["htlc_meta"] is not None else True
        )

        if sp_confs >= MIN_L1_CONFIRMATIONS and htlc_done:
            with self.db.write_tx() as cur:
                self._upsert_direct_station_output_db(
                    cur, sp_txid, st_vo, st_nah, INTERNAL_CARRIER_SATS, True, "", now_ts
                )
                self._mark_channel_closed_db(cur, cid, "USER", sp_txid, "FORCE_CLOSED", now_ts)
            return True
        return False

    def _handle_valid_station_force_close(self, ch, sp_txid, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees):
        cid = ch["channel_id"]
        tx_st = self._rebuild_commitments(ch)["tx_station"]

        self._enter_force_closing_state(ch, "STATION", sp_txid, now_ts, cfg)

        if not sp_conf:
            return self._drive_unconfirmed_station_close(ch, eff_tip, now_ts, cfg, fees)

        self._reconcile_confirmed_1p1c_sats(ch, sp_txid, tx_st["p2a_vout"], eff_tip, now_ts)

        csv_done = True
        dm = tx_st["delayed_meta"]
        if dm is not None and int(dm["nah_amount"]) > 0:
            if sp_confs < CSV_EXIT_BLOCKS:
                csv_done = False
            else:
                def _build_csv(rate, **sweep_kw):
                    return build_delayed_csv_sweep_tx(
                        sp_txid, dm["vout"], dm["sats"], dm["nah_amount"],
                        dm["spk"], dm["leaf_script"], dm["ctrl_block"],
                        self._channel_priv32, self.vault_pubkey32, rate,
                        csv_blocks=CSV_EXIT_BLOCKS, tx_version=2, **sweep_kw,
                    )

                def _save_csv(cur, sweep, next_cands):
                    cur.execute(
                        "UPDATE channels SET station_delayed_swept_txid = ?, "
                        "station_delayed_last_fee = ?, station_delayed_extra_sat_op = ?, "
                        "station_delayed_changes_json = ?, updated_at = ? WHERE channel_id = ?",
                        (
                            sweep["txid"], int(sweep["fee_sats"]),
                            sweep["spent_extra_sat_op"], next_cands, now_ts, cid,
                        ),
                    )

                st_csv = self._execute_managed_recovery_sweep(
                    parent_txid=sp_txid,
                    watch_vout=int(dm["vout"]),
                    origin_tag=f"csv_{cid}",
                    swept_txid=ch["station_delayed_swept_txid"],
                    last_fee_sats=int(ch["station_delayed_last_fee"]),
                    extra_sat_op_raw=ch["station_delayed_extra_sat_op"],
                    changes_json_raw=ch["station_delayed_changes_json"],
                    stake_nah=int(dm["nah_amount"]),
                    base_sats=int(dm["sats"]),
                    est_vbytes=CSV_SWEEP_SINGLE_VBYTES,
                    feerate_sat_vb=float(fees["half_hour_sat_vb"]),
                    is_breach=False,
                    urgent_preimage=False,
                    allow_unconfirmed_boost=True,
                    eff_tip=eff_tip,
                    now_ts=now_ts,
                    cfg=cfg,
                    builder_fn=_build_csv,
                    persist_fn=_save_csv,
                )
                csv_done = (st_csv == "CONFIRMED")

        htlc_done = (
            self._resolve_onchain_commitment_htlc(
                ch, sp_txid, tx_st["htlc_meta"], sp_conf, eff_tip, now_ts, cfg, fees
            )
            if tx_st["htlc_meta"] is not None else True
        )

        if sp_confs >= MIN_L1_CONFIRMATIONS and csv_done and htlc_done:
            with self.db.write_tx() as cur:
                self._mark_channel_closed_db(cur, cid, "STATION", sp_txid, "FORCE_CLOSED", now_ts)
            return True
        return False

    def _resolve_onchain_commitment_htlc(self, ch, parent_txid, hm, parent_confirmed, eff_tip, now_ts, cfg, fees):
        """Extracts 0-conf user preimages or sweeps HTLC SUCCESS/TIMEOUT outputs once <1> OP_CSV unlocks."""
        cid = ch["channel_id"]
        h_vo, h_dir, h_cltv = int(hm["vout"]), hm["direction"], int(hm["cltv_expiry"])
        ph32 = bytes(hm["payment_hash32"])
        ph_hex = ph32.hex()

        h_sp = self.node.get_outpoint_spend(parent_txid, h_vo)
        if h_sp is None:
            return False

        rt = self._get_htlc_route_ro(ph_hex)
        pre_hex = str(rt["preimage_hex"] or "").strip().lower() if rt is not None else ""

        if h_sp.get("spent"):
            sp_tx = str(h_sp.get("spending_txid") or "").strip().lower()
            own_cands = set(_change_cand_map(ch["htlc_changes_json"]))
            if ch["htlc_swept_txid"]:
                own_cands.add(str(ch["htlc_swept_txid"]).lower())

            if sp_tx and sp_tx not in own_cands:
                if h_dir == "STATION_TO_USER" and not pre_hex:
                    raw_h = self.node.get_raw_tx_hex(
                        sp_tx, height_hint=int(h_sp.get("block_height") or 0)
                    )
                    if raw_h:
                        ext_pre = extract_preimage_from_htlc_spend_tx(raw_h, parent_txid, h_vo, ph32)
                        if ext_pre is not None:
                            with self.db.write_tx() as cur:
                                self.db.mark_route_settled_db(
                                    cur, ph_hex, ext_pre.hex(), now_ts,
                                    self._channel_priv32, cfg=cfg, btc_tip=eff_tip,
                                    from_onchain=True,
                                )

                unused_h_sats = self._collect_unspent_packed_sats(ch["htlc_extra_sat_op"])
                if unused_h_sats or ch["htlc_extra_sat_op"]:
                    with self.db.write_tx() as cur:
                        self.db.purge_unconfirmed_origin_coins_db(cur, f"htlc_{cid}")
                        if unused_h_sats:
                            self.db.restore_unspent_vault_coins_db(cur, now_ts, sat_tuples=unused_h_sats)
                        cur.execute("UPDATE channels SET htlc_extra_sat_op = '' WHERE channel_id = ?", (cid,))

                if _tx_confs(h_sp, eff_tip) >= MIN_L1_CONFIRMATIONS:
                    if h_dir == "USER_TO_STATION" and not pre_hex:
                        with self.db.write_tx() as cur:
                            self.db.cancel_unclaimed_htlc_route_db(cur, ph_hex, now_ts)
                    return True
                return False

        if not parent_confirmed:
            return False

        if h_dir == "USER_TO_STATION":
            if not pre_hex:
                return False
            sweep_mode = "SUCCESS"
            urgent_pre = (eff_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= h_cltv
        else:
            if eff_tip < h_cltv:
                return False
            sweep_mode = "TIMEOUT"
            urgent_pre = bool(
                rt is not None
                and rt["source_type"] == "CHANNEL"
                and (eff_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= int(rt["upstream_cltv"])
            )

        pre_bytes = bytes.fromhex(pre_hex) if (sweep_mode == "SUCCESS" and pre_hex) else b""
        rate = float(fees["fastest_sat_vb"] if urgent_pre else fees["half_hour_sat_vb"])

        def _build_htlc(eff_r, **sweep_kw):
            return build_htlc_sweep_tx(
                parent_txid, hm, sweep_mode, self._channel_priv32,
                self.vault_pubkey32, eff_r, preimage32=pre_bytes,
                tx_version=2, **sweep_kw,
            )

        def _save_htlc(cur, sweep, next_cands):
            cur.execute(
                "UPDATE channels SET htlc_swept_txid = ?, htlc_last_fee_sats = ?, "
                "htlc_extra_sat_op = ?, htlc_changes_json = ?, updated_at = ? WHERE channel_id = ?",
                (
                    sweep["txid"], int(sweep["fee_sats"]),
                    sweep["spent_extra_sat_op"], next_cands, now_ts, cid,
                ),
            )

        st_htlc = self._execute_managed_recovery_sweep(
            parent_txid=parent_txid,
            watch_vout=h_vo,
            origin_tag=f"htlc_{cid}",
            swept_txid=ch["htlc_swept_txid"],
            last_fee_sats=int(ch["htlc_last_fee_sats"]),
            extra_sat_op_raw=ch["htlc_extra_sat_op"],
            changes_json_raw=ch["htlc_changes_json"],
            stake_nah=int(hm["nah_amount"]),
            base_sats=int(hm["sats"]),
            est_vbytes=HTLC_SWEEP_SINGLE_VBYTES,
            feerate_sat_vb=rate,
            is_breach=False,
            urgent_preimage=urgent_pre,
            allow_unconfirmed_boost=True,
            eff_tip=eff_tip,
            now_ts=now_ts,
            cfg=cfg,
            builder_fn=_build_htlc,
            persist_fn=_save_htlc,
        )
        if st_htlc == "CONFIRMED":
            if sweep_mode == "TIMEOUT":
                with self.db.write_tx() as cur:
                    self.db.timeout_downstream_htlc_route_db(cur, ph_hex, eff_tip, now_ts, cfg=cfg)
            return True
        return False

    # --- 4. Shared Sweep/RBF Executor & 2-Hour Post-Close Reorg Watch ---
    def _execute_managed_recovery_sweep(
        self, *, parent_txid, watch_vout, origin_tag, swept_txid, last_fee_sats,
        extra_sat_op_raw, changes_json_raw, stake_nah, base_sats, est_vbytes,
        feerate_sat_vb, is_breach, urgent_preimage, allow_unconfirmed_boost,
        eff_tip, now_ts, cfg, builder_fn, persist_fn,
    ):
        own_cands = _change_cand_map(changes_json_raw)
        cur_swept = str(swept_txid or "").strip().lower()
        relay_fl = cfg.relay_feerate_floor()

        sp = self.node.get_outpoint_spend(parent_txid, watch_vout)
        if sp is None:
            return "UNAVAILABLE"

        if sp.get("spent"):
            win_tx = str(sp.get("spending_txid") or cur_swept).strip().lower()
            if win_tx in own_cands or (is_hex64(win_tx) and win_tx == cur_swept):
                _, sp_bh, confs = self._resolve_spend_conf_state(sp, win_tx, eff_tip)
                if confs >= MIN_L1_CONFIRMATIONS:
                    v_nah, v_sat = self._resolve_recycled_outputs(
                        own_cands.get(win_tx), win_tx, sp_bh, stake_nah
                    )
                    with self.db.write_tx() as cur:
                        self.db.register_recycled_close_outputs_db(
                            cur, origin_tag, win_tx, v_nah, v_sat,
                            confirmed_l1=1, now_ts=now_ts, purge_siblings=True,
                        )
                    return "CONFIRMED"

                req_check = estimate_guard_sweep_fee(
                    feerate_sat_vb, est_vbytes, min_relay_feerate=relay_fl
                )
                if sp.get("confirmed") or req_check < (int(last_fee_sats) + BIP125_MIN_RBF_DELTA):
                    return "CONFIRMING"

        is_rbf = bool(is_hex64(cur_swept) and int(last_fee_sats) > 0)
        min_fee = (int(last_fee_sats) + BIP125_MIN_RBF_DELTA) if is_rbf else 0
        existing_ops = parse_packed_sat_ops(extra_sat_op_raw)

        def _call_builder(extra_u=None, max_b=None):
            return builder_fn(
                feerate_sat_vb,
                min_total_fee_sats=min_fee,
                extra_sat_utxo=extra_u,
                extra_sat_priv32=(self._vault_priv32 if extra_u is not None else None),
                internal_dest=True,
                max_boost_sats=max_b,
                min_relay_feerate=relay_fl,
            )

        sweep, extra_utxo, newly_locked_op = None, None, ""
        if not existing_ops:
            try:
                sweep = _call_builder()
            except ValueError:
                sweep = None

        if sweep is None:
            req_fee = estimate_guard_sweep_fee(
                feerate_sat_vb, est_vbytes,
                min_total_fee_sats=min_fee, min_relay_feerate=relay_fl,
            )
            urgent_here = bool(is_breach or urgent_preimage)
            if existing_ops:
                extra_utxo = existing_ops[0]
            else:
                eff_r = clamp_feerate(feerate_sat_vb, relay_fl)
                extra_in_fee = int(math.ceil(P2TR_INPUT_EST_VBYTES * eff_r))
                if not should_allow_guard_boost(
                    stake_nah, base_sats, req_fee,
                    min_economical_nahs=cfg.min_economical_sweep_nahs,
                    max_urgent_boost_sats=cfg.max_urgent_subfloor_boost_sats,
                    is_breach=is_breach, urgent_preimage=urgent_preimage,
                    internal_dest=True, extra_input_fee_sats=extra_in_fee,
                ):
                    return "DEFERRED_UNECONOMICAL"
                extra_utxo = self._pick_boost_sat_coin(
                    now_ts, cfg, req_fee + extra_in_fee,
                    urgent=urgent_here,
                    stake_nah=stake_nah,
                    allow_unconfirmed=allow_unconfirmed_boost,
                )
                if extra_utxo is None:
                    return "DEFERRED_LOW_SATS"
                newly_locked_op = f"{extra_utxo[0]}:{extra_utxo[1]}"

            max_boost = compute_proportional_boost_cap(
                stake_nah,
                min_economical_nahs=cfg.min_economical_sweep_nahs,
                max_urgent_boost_sats=cfg.max_urgent_subfloor_boost_sats,
                urgent=urgent_here,
            )
            try:
                sweep = _call_builder(extra_utxo, max_boost)
            except ValueError:
                return "DEFERRED_LOW_SATS"

        next_cands = append_change_candidate_json(
            changes_json_raw,
            {
                "txid": sweep["txid"],
                "vault_nah_out": sweep["nah_output"],
                "vault_sat_out": sweep["sat_change_output"],
            },
        )
        with self.db.write_tx() as cur:
            if newly_locked_op:
                self.db.tombstone_outpoints_db(cur, now_ts, sat_ops=[newly_locked_op])
            self.db.register_recycled_close_outputs_db(
                cur, origin_tag, sweep["txid"],
                sweep["nah_output"], sweep["sat_change_output"],
                confirmed_l1=0, now_ts=now_ts, purge_siblings=True,
            )
            persist_fn(cur, sweep, next_cands)

        b_res = self.node.broadcast_raw_tx(sweep["raw_hex"])
        if not b_res["accepted"] and not b_res["transient"] and not is_rbf and newly_locked_op:
            with self.db.write_tx() as cur:
                self.db.purge_unconfirmed_origin_coins_db(cur, origin_tag, sweep["txid"])
                self.db.restore_unspent_vault_coins_db(cur, now_ts, sat_tuples=[extra_utxo])
            return "REJECTED"
        return "BROADCAST"

    def _boost_foreign_user_commitment_p2a(self, ch, tx_u, now_ts, cfg, fees):
        p2a_sp = self.node.get_outpoint_spend(tx_u["txid"], tx_u["p2a_vout"])
        if not isinstance(p2a_sp, dict) or p2a_sp.get("spent"):
            return
        stake_nah = int(ch["station_nah"]) + int(ch["htlc_amount_nah"])
        child_plan = self._plan_1p1c_boost_for_commitment(
            tx_u, stake_nah, float(fees["fastest_sat_vb"]), now_ts, cfg, urgent=True
        )
        if child_plan is None:
            return
        self._persist_1p1c_child_plan_db(ch["channel_id"], child_plan, now_ts)
        self.node.broadcast_raw_tx(child_plan["raw_child_tx_hex"])

    def _watch_recent_closed_channels_for_reorg(self, eff_tip, now_ts):
        cutoff = int(now_ts) - REORG_WATCH_WINDOW_SECONDS
        with self.db.read_cursor() as rcur:
            recent = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM channels WHERE status IN ('CLOSED', 'FORCE_CLOSED', 'BREACH_CONFIRMED') "
                    "AND closed_at >= ? AND closing_txid != ''",
                    (cutoff,),
                ).fetchall()
            ]

        for ch in recent:
            st = self.node.get_tx_status(str(ch["closing_txid"]).lower())
            if st is None:
                continue
            if _tx_confs(st, eff_tip, default_confirmed_confs=MIN_L1_CONFIRMATIONS) >= MIN_L1_CONFIRMATIONS:
                continue

            reopen_st = "COOP_CLOSING" if (ch["closing_holder"] == "COOP" and ch["closing_tx_hex"]) else "FORCE_CLOSING"
            with self.db.write_tx() as cur:
                live = self.db.get_channel_ro(cur, ch["channel_id"])
                if live is None or live["status"] not in ("CLOSED", "FORCE_CLOSED", "BREACH_CONFIRMED"):
                    continue
                self.db.demote_reorged_channel_sats_db(cur, live)
                cur.execute(
                    "UPDATE channels SET status = ?, closed_at = 0, updated_at = ? WHERE channel_id = ?",
                    (reopen_st, int(now_ts), ch["channel_id"]),
                )

    def _is_channel_htlc_urgent(self, ch, eff_tip):
        if int(ch["htlc_amount_nah"]) <= 0:
            return False
        h_cltv = int(ch["htlc_cltv_expiry"])
        if ch["htlc_direction"] == "USER_TO_STATION":
            rt = self._get_htlc_route_ro(ch["htlc_hash_hex"])
            return bool(rt is not None and rt["preimage_hex"] != "" and (eff_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= h_cltv)
        return bool(eff_tip >= h_cltv)

    def _filter_reserve_safe_sats_ro(self, rcur, now_ts, cfg, *, urgent, stake_nah):
        conf_sats = self.db.query_unlocked_confirmed_sats_ro(rcur, now_ts, exclude_nonterminal_channels=True)
        if urgent or int(stake_nah) >= int(cfg.min_economical_sweep_nahs):
            return conf_sats
        if sum(int(s["sats_value"]) for s in conf_sats) <= cfg.protected_vault_sat_floor():
            return []
        return conf_sats

    def _pick_boost_sat_coin(self, now_ts, cfg, req_fee_sats, *, urgent, stake_nah, allow_unconfirmed):
        need = max(INTERNAL_CARRIER_SATS, int(req_fee_sats) + INTERNAL_CARRIER_SATS)
        with self.db.read_cursor() as rcur:
            pool = self._filter_reserve_safe_sats_ro(
                rcur, now_ts, cfg, urgent=urgent, stake_nah=stake_nah
            )
            if not pool and urgent and allow_unconfirmed:
                pool = self.db.query_unlocked_trusted_mempool_sats_ro(
                    rcur, now_ts, exclude_nonterminal_channels=True
                )
        for s in sorted(pool, key=lambda x: int(x["sats_value"])):
            if int(s["sats_value"]) >= need:
                return _sat_row_tuple(s)
        return _sat_row_tuple(max(pool, key=lambda x: int(x["sats_value"]))) if pool else None

    def _collect_unspent_packed_sats(self, raw_packed):
        out = []
        for s_tx, s_vo, s_val in parse_packed_sat_ops(raw_packed):
            live = self.node.get_live_outpoint(s_tx, s_vo, include_mempool=True)
            if isinstance(live, dict) and live.get("unspent"):
                out.append((s_tx, s_vo, int(live["sats_value"] or s_val)))
        return out

    def _touch_settle_attempt(self, cid, now_ts):
        with self.db.write_tx() as cur:
            cur.execute(
                "UPDATE channels SET last_settle_attempt_at = ? WHERE channel_id = ?",
                (int(now_ts), str(cid)),
            )


# ==============================================================================
# PART 2: STATION WORKER (HEALER, HANDS-OFF TREASURY, GOSSIP & HOT-RELOAD)
# ==============================================================================
class StationWorker:
    """24/7 autonomous treasury healer, peer gossiper, auto-beacon & .env hot-reloader."""

    def __init__(
        self, bank, treasury_interval_sec=DEFAULT_TREASURY_INTERVAL_SEC,
        env_path="", config_loader=None, quiet=False,
    ):
        self.bank = bank
        self.treasury_interval_sec = max(2.0, float(treasury_interval_sec))
        self._config_loader = config_loader
        self._quiet = bool(quiet)

        init_env = str(env_path or getattr(bank.cfg, "env_path", "") or "").strip()
        self._env_path = os.path.abspath(os.path.expanduser(init_env)) if init_env else ""
        self._last_env_sig = self._stat_env_sig(self._env_path)
        self._last_reload_ts = 0
        self._last_reload_error = ""
        self._reload_count = 0

        self._stop_evt = threading.Event()
        self._treasury_lock = threading.Lock()
        self._gossip_lock = threading.Lock()
        self._treasury_thread = None
        self._gossip_thread = None
        self._closed = False

        now_m = time.monotonic()
        self._last_treasury_ok_mono = now_m
        self._last_treasury_ok_ts = int(time.time())
        self._last_reconcile_mono = 0.0
        self._last_hourly_mono = now_m
        self._last_beacon_probe_mono = 0.0
        self._last_gossip_ok_ts = 0
        self._last_error = ""
        self._treasury_cycles = 0
        self._gossip_cycles = 0

        init_peer_gossip_state(self)

    @staticmethod
    def _stat_env_sig(path, raise_on_error=False):
        if not path or not os.path.exists(path):
            return None
        try:
            assert_not_symlink(path)
            st = os.stat(path)
            return (int(st.st_mtime_ns), int(st.st_size))
        except (OSError, ValueError):
            if raise_on_error:
                raise
            return None

    @staticmethod
    def _has_inflight_treasury_tx_ro(cur):
        return cur.execute(
            "SELECT 1 FROM vault_txs WHERE status = 'MEMPOOL' AND tx_kind != 'REFUND' LIMIT 1"
        ).fetchone() is not None

    def _record_error(self, err_msg):
        self._last_error = err_msg

    def _log_note(self, msg):
        if not self._quiet:
            sys.stderr.write(f"[nah-worker] {sanitize_log_str(msg, 200)}\n")
            sys.stderr.flush()

    def _fetch_rows_ro(self, sql, params=()):
        with self.bank.db.read_cursor() as rcur:
            return [dict(r) for r in rcur.execute(sql, params).fetchall()]

    def start(self):
        if self._closed:
            raise RuntimeError("StationWorker is already closed")
        self._stop_evt.clear()
        self._last_treasury_ok_mono = time.monotonic()

        for attr, target_fn, th_name in (
            ("_treasury_thread", self._treasury_loop, "nah-station-treasury"),
            ("_gossip_thread", self._gossip_loop, "nah-station-gossip"),
        ):
            th = getattr(self, attr, None)
            if th is None or not th.is_alive():
                new_th = threading.Thread(target=target_fn, name=th_name, daemon=True)
                setattr(self, attr, new_th)
                new_th.start()

    def stop(self, timeout=8.0):
        self._stop_evt.set()
        wait_each = max(0.5, float(timeout) / 2.0)
        for attr in ("_treasury_thread", "_gossip_thread"):
            _join_daemon_thread(getattr(self, attr, None), wait_each)
            setattr(self, attr, None)

    def close(self):
        self.stop()
        with self._treasury_lock:
            self._closed = True
        with self._gossip_lock:
            clear_peer_gossip_state(self)

    def is_healthy(self):
        if self._closed:
            return False
        t_th, g_th = self._treasury_thread, self._gossip_thread
        if t_th is not None:
            if not t_th.is_alive() or (time.monotonic() - self._last_treasury_ok_mono) > WORKER_HEALTH_MAX_AGE_SEC:
                return False
        if g_th is not None and not g_th.is_alive():
            return False
        return True

    def health_snapshot(self):
        return {
            "workers_healthy": self.is_healthy(),
            "treasury_cycles": int(self._treasury_cycles),
            "gossip_cycles": int(self._gossip_cycles),
            "last_treasury_ok_unix_time": int(self._last_treasury_ok_ts),
            "last_gossip_ok_unix_time": int(self._last_gossip_ok_ts),
            "hot_reload_count": int(self._reload_count),
            "last_reload_unix_time": int(self._last_reload_ts),
            "last_reload_error": str(self._last_reload_error),
            "last_error": str(self._last_error),
        }

    def _treasury_loop(self):
        _run_daemon_loop(
            self._stop_evt, self.run_treasury_cycle,
            lambda: self.treasury_interval_sec, self._record_error,
        )

    def _gossip_loop(self):
        _run_daemon_loop(
            self._stop_evt, self.run_gossip_cycle,
            lambda: peer_gossip_interval_sec(self.bank.cfg),
            self._record_error, initial_delay_sec=3.0,
        )

    # --- 1. Zero-Restart nah_station.env Hot-Reload ---
    def check_hot_reload(self, force=False):
        """Checks nah_station.env for edits and atomically applies updated appreciation/fee constants."""
        cur_cfg = self.bank.cfg
        path = self._env_path or str(getattr(cur_cfg, "env_path", "") or "").strip()
        if path:
            path = os.path.abspath(os.path.expanduser(path))
            self._env_path = path

        try:
            sig = self._stat_env_sig(path, raise_on_error=True)
        except (OSError, ValueError) as exc:
            self._last_reload_error = sanitize_log_str(exc, 140)
            return {"reloaded": False, "changed_keys": [], "error": self._last_reload_error}
        if sig is None or (not force and self._last_env_sig is not None and sig == self._last_env_sig):
            return {"reloaded": False, "changed_keys": []}

        self._last_env_sig = sig
        try:
            if self._config_loader is not None:
                res = self._config_loader(path, cur_cfg)
                new_cfg, changed_keys = (
                    (res[0], list(res[1] or ()))
                    if (isinstance(res, tuple) and len(res) == 2)
                    else (res, [])
                )
            elif hasattr(cur_cfg, "reload_from_env_file"):
                new_cfg, changed_keys = cur_cfg.reload_from_env_file(path)
            else:
                return {"reloaded": False, "changed_keys": []}

            if new_cfg is None:
                return {"reloaded": False, "changed_keys": []}

            if changed_keys or force:
                self.bank.update_config(new_cfg)
                self._reload_count += 1
                self._last_reload_ts = int(time.time())
                if changed_keys:
                    self._log_note(
                        f"Hot-reloaded {os.path.basename(path)} ({', '.join(changed_keys[:10])})"
                    )
            self._last_reload_error = ""
            return {"reloaded": bool(changed_keys or force), "changed_keys": list(changed_keys)}
        except (ValueError, OSError) as exc:
            self._last_reload_error = sanitize_log_str(exc, 140)
            self._log_note(
                f"nah_station.env reload skipped (keeping previous valid config): {self._last_reload_error}"
            )
            return {"reloaded": False, "changed_keys": [], "error": self._last_reload_error}

    # --- 2. Main Treasury, Healer & Reconciliation Cycle ---
    def run_treasury_cycle(self, now_ts=None):
        if self._closed or not self._treasury_lock.acquire(blocking=False):
            return {"skipped": True}
        try:
            reload_res = self.check_hot_reload(force=False)
            ts = int(time.time()) if now_ts is None else int(now_ts)
            cfg = self.bank.cfg

            self.bank._session_pool.sweep_expired()
            self.bank.db.sweep_expired_locks_committed(
                ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg
            )

            now_m = time.monotonic()
            if (now_m - self._last_hourly_mono) >= HOURLY_MAINTENANCE_INTERVAL_SEC:
                self.bank.db.run_hourly_maintenance()
                self._last_hourly_mono = now_m

            st_sync = self.bank.node.get_sync_state()
            if not st_sync["synced"] or int(st_sync["effective_tip"]) < RUNE_BLOCK:
                self._last_treasury_ok_mono = time.monotonic()
                self._last_treasury_ok_ts = ts
                return {
                    "skipped": True,
                    "reason": "syncing",
                    "hot_reloaded": reload_res["reloaded"],
                }

            eff_tip = int(st_sync["effective_tip"])
            healed = self._run_confirmation_healers(eff_tip, ts, cfg)

            reconciled = False
            if (
                self._last_reconcile_mono == 0.0
                or (time.monotonic() - self._last_reconcile_mono) >= VAULT_RECONCILE_INTERVAL_SEC
            ):
                reconciled = self.sync_vault_and_prune(now_ts=ts)
                if reconciled:
                    self._last_reconcile_mono = time.monotonic()

            upkeep_action = self._run_treasury_upkeep(ts, cfg)

            self._treasury_cycles += 1
            self._last_treasury_ok_mono = time.monotonic()
            self._last_treasury_ok_ts = ts
            self._last_error = ""
            return {
                "skipped": False,
                "hot_reloaded": reload_res["reloaded"],
                "healed": healed,
                "reconciled": reconciled,
                "upkeep_action": upkeep_action,
            }
        except Exception as exc:
            self._last_error = sanitize_log_str(exc, 140)
            raise
        finally:
            self._treasury_lock.release()

    def _run_confirmation_healers(self, eff_tip, now_ts, cfg):
        return (
            self._heal_confirming_deposits(eff_tip, now_ts, cfg)
            + self._heal_confirming_channels(now_ts, cfg)
            + self._heal_pending_withdrawals(eff_tip, now_ts, cfg)
            + self._heal_mempool_vault_txs(eff_tip, now_ts)
            + self._heal_expired_htlc_routes(eff_tip, now_ts, cfg)
        )

    def _should_abandon_missing_tx(self, raw_tx_hex, created_at, now_ts):
        age_expired = (int(now_ts) - int(created_at)) >= SINGLE_OPEN_MISSING_TTL_SECONDS
        if not raw_tx_hex:
            return age_expired, False
        b_res = self.bank.node.broadcast_raw_tx(raw_tx_hex)
        if b_res["accepted"] or b_res["transient"]:
            return False, False
        conflict = bool(b_res["conflict"])
        return bool(conflict or age_expired), conflict

    def _inspect_evicted_inputs(self, items, *, target_txid="", keep_raw_items=False):
        node = self.bank.node
        want_tx = str(target_txid or "").strip().lower()
        unspent, spent_elsewhere = [], False
        for it in (items or ()):
            tl, vi = extract_utxo_txid_vout(it)
            if not tl or vi < 0:
                continue
            live = node.get_live_outpoint(tl, vi, include_mempool=True)
            if live is None:
                return None, False
            if live.get("unspent"):
                unspent.append(it if keep_raw_items else f"{tl}:{vi}")
            else:
                if want_tx:
                    sp = node.get_outpoint_spend(tl, vi)
                    if sp is None or str(sp.get("spending_txid") or "").lower() == want_tx:
                        return None, False
                spent_elsewhere = True
        return unspent, spent_elsewhere

    def verify_spent_deposit_confirmed(
        self, txid, vout, expected_nah, eff_tip, expected_sats=INTERNAL_CARRIER_SATS
    ):
        """Audits a spent L1 Vault deposit output for 3-conf finality and exact nah amount."""
        tx_l = str(txid).strip().lower()
        tx_st = self.bank.node.get_tx_status(tx_l)
        if tx_st is None:
            return "UNAVAILABLE"
        bh, confs = resolve_utxo_confs(tx_st, eff_tip)
        if confs < MIN_L1_CONFIRMATIONS:
            return "UNCONFIRMED"
        n_amt, n_known, _ = self.bank.node.resolve_confirmed_outpoint_nah(
            tx_l, int(vout), block_height=bh
        )
        if not n_known:
            return "UNKNOWN_NAH"
        if int(n_amt) == int(expected_nah) and int(expected_sats) >= INTERNAL_CARRIER_SATS:
            return "VERIFIED"
        return "MISMATCH"

    def inspect_and_revert_withdrawal(
        self, w_or_wid, *, b_conflict=False, now_ts=None,
        cfg=None, check_target_txid=True,
    ):
        """Audits evicted/rejected withdrawal inputs on L1 and atomically reverts Pocket & Vault state."""
        db = self.bank.db
        if isinstance(w_or_wid, str):
            with db.read_cursor() as rcur:
                w_row = db.get_pending_withdrawal_ro(rcur, w_or_wid)
            if w_row is None:
                return False
        else:
            w_row = w_or_wid

        eff_cfg = self.bank.cfg if cfg is None else cfg
        ts = int(time.time()) if now_ts is None else int(now_ts)
        tgt_tx = str(w_row["txid"]).lower() if check_target_txid else ""

        inspected = []
        for col, keep_raw in (
            ("vault_inputs_meta_json", True),
            ("vault_sat_inputs_meta_json", True),
            ("user_sat_outpoints_json", False),
        ):
            unspent, spent_else = self._inspect_evicted_inputs(
                json.loads(w_row[col] or "[]"),
                target_txid=tgt_tx, keep_raw_items=keep_raw,
            )
            if unspent is None:
                return False
            inspected.append((unspent, spent_else))
        (unspent_vn, _), (unspent_vs, _), (unspent_uo, u_spent) = inspected

        with db.write_tx() as cur:
            return bool(db.revert_evicted_withdrawal_db(
                cur, w_row, unspent_vn, bool(b_conflict or u_spent), ts,
                unspent_vault_sat_meta=unspent_vs, cfg=eff_cfg,
                unspent_user_sat_ops=unspent_uo,
            ))

    def _heal_confirming_deposits(self, eff_tip, now_ts, cfg):
        db, node = self.bank.db, self.bank.node
        vault_spk = p2tr_spk(self.bank.vault_pubkey32)

        def _credit_dep(dep_row, coin_unspent):
            try:
                with db.write_tx() as cur:
                    return 1 if db.credit_confirmed_l1_deposit_db(
                        cur, dep_row, self.bank._channel_priv32, now_ts,
                        dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg,
                        coin_unspent_on_l1=coin_unspent,
                    ) else 0
            except ValueError:
                return 0

        def _fail_dep(dep_id_s):
            with db.write_tx() as cur:
                db.fail_l1_deposit_db(cur, dep_id_s, now_ts)
            return 1

        rows = self._fetch_rows_ro(
            "SELECT * FROM l1_deposits WHERE status = 'CONFIRMING_L1' ORDER BY created_at ASC"
        )
        healed = 0
        for dep in rows:
            dep_id = dep["deposit_id"]
            tx_l, vo_i = str(dep["txid"]).lower(), int(dep["vout"])
            exp_sats, exp_nah = int(dep["sats_value"]), int(dep["amount_nah"])

            insp = node.inspect_funding_outpoint(tx_l, vo_i, vault_spk, exp_sats, exp_nah)
            state = insp["state"]
            if state == "CONFIRMED_MATCH":
                healed += _credit_dep(dep, True)
            elif state == "CONFIRMED_MISMATCH":
                healed += _fail_dep(dep_id)
            elif state == "SPENT":
                sp_ver = self.verify_spent_deposit_confirmed(
                    tx_l, vo_i, exp_nah, eff_tip, expected_sats=exp_sats
                )
                if sp_ver == "VERIFIED":
                    healed += _credit_dep(dep, False)
                elif sp_ver == "MISMATCH":
                    healed += _fail_dep(dep_id)
            elif state == "MISSING":
                abandon, _ = self._should_abandon_missing_tx(
                    dep["raw_tx_hex"], dep["created_at"], now_ts
                )
                if abandon:
                    healed += _fail_dep(dep_id)
        return healed

    def _rollback_failed_channel_open(self, ch, user_rbf_evicted, now_ts, cfg):
        if int(ch["inbound_grant_nah"]) > 0:
            draft = json.loads(ch["open_draft_json"] or "{}") if ch["open_draft_json"] else {}
            unspent_v, _ = self._inspect_evicted_inputs(
                draft.get("vault_inputs_meta") or (), keep_raw_items=True
            )
            if unspent_v is None:
                return False
            with self.bank.db.write_tx() as cur:
                return self.bank.db.rollback_dual_open_db(
                    cur, ch, bool(user_rbf_evicted), now_ts,
                    unspent_vault_meta=unspent_v, cfg=cfg,
                )
        with self.bank.db.write_tx() as cur:
            return self.bank.db.rollback_single_open_db(cur, ch["channel_id"], now_ts, cfg=cfg)

    def _heal_confirming_channels(self, now_ts, cfg):
        db, node = self.bank.db, self.bank.node
        rows = self._fetch_rows_ro(
            "SELECT * FROM channels WHERE status = 'CONFIRMING_L1' ORDER BY created_at ASC"
        )
        healed = 0
        for ch in rows:
            _, funding_spk, _ = derive_2of2_funding_output(
                bytes.fromhex(ch["user_pubkey"]), self.bank.channel_pubkey32
            )
            insp = node.inspect_funding_outpoint(
                ch["funding_txid"], int(ch["funding_vout"]),
                funding_spk, int(ch["funding_sats"]), int(ch["total_nah"]),
            )
            state = insp["state"]
            if state in ("CONFIRMED_MATCH", "SPENT"):
                with db.write_tx() as cur:
                    db.finalize_confirmed_channel_open_db(
                        cur, ch, self.bank._channel_priv32, now_ts, activate_channel=True
                    )
                healed += 1
            elif state == "CONFIRMED_MISMATCH":
                if self._rollback_failed_channel_open(ch, False, now_ts, cfg):
                    healed += 1
            elif state == "MISSING":
                abandon, conflict = self._should_abandon_missing_tx(
                    ch["pending_funding_hex"], ch["created_at"], now_ts
                )
                if abandon and self._rollback_failed_channel_open(ch, conflict, now_ts, cfg):
                    healed += 1
        return healed

    def _heal_pending_withdrawals(self, eff_tip, now_ts, cfg):
        db, node = self.bank.db, self.bank.node

        def _promote_broadcasting(w_row):
            if w_row["status"] != "BROADCASTING":
                return 0
            with db.write_tx() as cur:
                return 1 if db.promote_withdrawal_completed_db(cur, w_row["withdrawal_id"]) else 0

        rows = self._fetch_rows_ro(
            "SELECT * FROM pending_withdrawals "
            "WHERE status IN ('BROADCASTING', 'COMPLETED') ORDER BY created_at ASC"
        )
        healed = 0
        for w in rows:
            wid, w_tx = w["withdrawal_id"], str(w["txid"]).lower()
            st = node.get_tx_status(w_tx)
            if st is None:
                continue

            if st["seen"]:
                if resolve_utxo_confs(st, eff_tip)[1] >= MIN_L1_CONFIRMATIONS:
                    with db.write_tx() as cur:
                        db.finalize_confirmed_withdrawal_db(cur, wid, w_tx)
                    healed += 1
                else:
                    healed += _promote_broadcasting(w)
                continue

            b_conflict = False
            if w["raw_tx_hex"]:
                b_res = node.broadcast_raw_tx(w["raw_tx_hex"])
                if b_res["accepted"]:
                    healed += _promote_broadcasting(w)
                    continue
                if b_res["transient"]:
                    continue
                b_conflict = bool(b_res["conflict"])

            if not b_conflict and (now_ts - int(w["created_at"])) < WITHDRAW_MISSING_REVERT_GRACE_SEC:
                continue
            if self.inspect_and_revert_withdrawal(
                w, b_conflict=b_conflict, now_ts=now_ts, cfg=cfg, check_target_txid=True
            ):
                healed += 1
        return healed

    def _heal_mempool_vault_txs(self, eff_tip, now_ts):
        db, node = self.bank.db, self.bank.node
        rows = self._fetch_rows_ro(
            "SELECT * FROM vault_txs WHERE status = 'MEMPOOL' ORDER BY created_at ASC"
        )
        healed = 0
        for vtx in rows:
            vid, v_tx = vtx["vtx_id"], str(vtx["txid"]).lower()

            if vtx["tx_kind"] == "REFUND":
                p_tx, p_vo = extract_utxo_txid_vout(vtx["parent_outpoint"])
                if p_tx and p_vo >= 0:
                    sp = node.get_outpoint_spend(p_tx, p_vo)
                    if sp is None:
                        continue
                    if is_3conf_spend(sp, eff_tip):
                        cands = {c["txid"] for c in parse_refund_candidates_json(vtx["parent_meta_json"])}
                        cands.add(v_tx)
                        win_tx = str(sp.get("spending_txid") or "").lower()
                        new_st = "CONFIRMED_L1" if (not win_tx or win_tx in cands) else "REVERTED"
                        with db.write_tx() as cur:
                            if db.finalize_vault_tx_status_db(cur, vid, new_st, now_ts):
                                healed += 1
                        continue
                if vtx["raw_tx_hex"]:
                    st_r = node.get_tx_status(v_tx)
                    if isinstance(st_r, dict) and not st_r.get("seen"):
                        b_res = node.broadcast_raw_tx(vtx["raw_tx_hex"])
                        if b_res["conflict"] and (now_ts - int(vtx["updated_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS:
                            with db.write_tx() as cur:
                                if db.revert_vault_tx_db(cur, vtx, now_ts):
                                    healed += 1
                continue

            st = node.get_tx_status(v_tx)
            if st is None:
                continue
            if st["seen"]:
                if resolve_utxo_confs(st, eff_tip)[1] >= MIN_L1_CONFIRMATIONS:
                    with db.write_tx() as cur:
                        if db.finalize_vault_tx_status_db(
                            cur, vid, "CONFIRMED_L1", now_ts, txid=v_tx, promote_origin=True
                        ):
                            healed += 1
                continue

            if vtx["raw_tx_hex"]:
                b_res = node.broadcast_raw_tx(vtx["raw_tx_hex"])
                if b_res["accepted"] or b_res["transient"]:
                    continue

            nah_metas, sat_metas = unpack_treasury_meta_json(vtx["parent_meta_json"])
            unspent_ops, _ = self._inspect_evicted_inputs(
                (*nah_metas, *sat_metas), target_txid=v_tx, keep_raw_items=False
            )
            if unspent_ops is None:
                continue

            with db.write_tx() as cur:
                if db.revert_vault_tx_db(cur, vtx, now_ts, unspent_ops_set=set(unspent_ops)):
                    healed += 1
        return healed

    def _heal_expired_htlc_routes(self, eff_tip, now_ts, cfg):
        db = self.bank.db
        rows = self._fetch_rows_ro(
            "SELECT * FROM htlc_routes WHERE preimage_hex = '' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT') "
            "ORDER BY created_at ASC"
        )
        healed = 0
        for rt in rows:
            ph = rt["payment_hash_hex"]
            if rt["source_type"] == "POCKET":
                if not is_pocket_htlc_refund_ready(rt, eff_tip, now_ts):
                    continue
                with db.write_tx() as cur:
                    if not db.has_active_downstream_channel_htlc_ro(cur, ph) and db.refund_pocket_route_db(
                        cur, rt, now_ts, cfg=cfg
                    ):
                        healed += 1
            elif rt["source_type"] == "CHANNEL" and rt["route_status"] == "UPSTREAM_LOCKED":
                if unpulled_route_hold_remaining_sec(rt, eff_tip, now_ts) > 0:
                    continue
                with db.write_tx() as cur:
                    if db.has_active_downstream_channel_htlc_ro(cur, ph):
                        continue
                    cur.execute(
                        "UPDATE htlc_routes SET route_status = 'DOWNSTREAM_TIMED_OUT', updated_at = ? "
                        "WHERE payment_hash_hex = ? AND route_status = 'UPSTREAM_LOCKED' AND preimage_hex = ''",
                        (now_ts, ph),
                    )
                    if cur.rowcount == 1:
                        healed += 1
        return healed

    # --- 3. Vault L1 Reconciliation, Treasury Upkeep, Evacuations & Gossip ---
    def sync_vault_and_prune(self, now_ts=None):
        """Scans L1 for 3-conf operator top-ups/spends and runs 30-day SQLite retention pruning."""
        ts = int(time.time()) if now_ts is None else int(now_ts)
        cfg, db = self.bank.cfg, self.bank.db

        with db.read_cursor() as rcur:
            v_rows, s_rows, bl_rows = (
                [dict(r) for r in rcur.execute(f"SELECT * FROM {tbl}").fetchall()]
                for tbl in ("vault_utxos", "sat_utxos", "blacklisted_outpoints")
            )
            inflight = db.collect_busy_vault_outpoints(rcur, include_channel_boosts=True)

        scan = self.bank.node.scan_vault_l1_state(
            self.bank.vault_address,
            known_vault_rows=v_rows,
            known_sat_rows=s_rows,
            blacklist_rows=bl_rows,
            inflight_spent_ops=inflight,
            now_ts=ts,
        )
        if scan is None:
            return False

        db.prune_and_reconcile_l1(
            ts,
            scan["confirmed_nah"],
            scan["confirmed_sats"],
            spent_nah_ops=scan["spent_nah_ops"],
            spent_sat_ops=scan["spent_sat_ops"],
            revived_vault_ops=scan["revived_vault_ops"],
            confirmed_spent_blacklists=scan["confirmed_spent_blacklists"],
            checked_unspent_blacklists=scan["checked_unspent_blacklists"],
            missing_abandoned_blacklists=scan["missing_abandoned_blacklists"],
            transfers_ring_limit=cfg.max_transfers_ring_buffer,
            dual_lock_sec=cfg.prep_lock_seconds,
            micro_tx_threshold_nah=cfg.pocket_micro_tx_threshold_nah,
            cfg=cfg,
        )
        return True

    def commit_and_broadcast_treasury_plan(
        self, tx_kind, plan, meta_json, now_ts, cfg, *,
        announced_url="", allow_parallel_mempool=False,
        require_accepted=False, reject_label="Treasury transaction",
    ):
        """Atomically commits a Vault treasury/evacuation tx, broadcasts it, and reverts on rejection."""
        db = self.bank.db
        vid = secrets.token_hex(16)
        spent_ops = [str(op).lower() for op in (plan.get("spent_outpoints") or ())]
        with db.write_tx() as cur:
            if not allow_parallel_mempool and self._has_inflight_treasury_tx_ro(cur):
                return ""
            busy = db.collect_busy_vault_outpoints(cur, include_channel_boosts=True)
            if any(op in busy for op in spent_ops):
                if require_accepted:
                    raise ValueError(f"{reject_label} inputs are currently busy")
                return ""
            db.commit_vault_tx_db(
                cur, vid, tx_kind, plan, meta_json, now_ts,
                dual_lock_sec=cfg.prep_lock_seconds, announced_url=announced_url,
            )

        b_res = self.bank.node.broadcast_raw_tx(plan["raw_hex"])
        failed = (
            (not b_res["accepted"])
            if require_accepted
            else (not b_res["accepted"] and not b_res["transient"])
        )
        if failed:
            with db.write_tx() as cur:
                v_row = db.get_vault_tx_ro(cur, vid)
                if v_row is not None:
                    db.revert_vault_tx_db(cur, v_row, int(time.time()), unspent_ops_set=set(spent_ops))
            if require_accepted:
                raise ValueError(f"{reject_label} rejected by Bitcoin network: {b_res['error']}")
            return ""
        return tx_kind

    def evacuate_surplus_to_cold(self, cold_pk32, keep_sats, *, max_batches=32, out_stream=None):
        """Broadcasts up to max_batches Cold evacuation sweeps while preserving user Pocket liabilities."""
        cfg = self.bank.cfg
        rate = float(self.bank.node.get_fee_estimates()["half_hour_sat_vb"])
        relay_fl = cfg.relay_feerate_floor()
        batches, tot_nah, tot_sats = 0, 0, 0

        for _ in range(max(1, int(max_batches))):
            now_ts = int(time.time())
            with self.bank.db.read_cursor() as rcur:
                conf_v, conf_s, live_liab, _ = self.bank.db.query_confirmed_sweepable_utxos(
                    rcur, now_ts, dual_lock_sec=cfg.prep_lock_seconds
                )
            plan, meta_j = plan_evacuation_sweep_batch(
                conf_v, conf_s, live_liab, keep_sats, rate,
                self.bank._vault_priv32, cold_pk32, min_relay_feerate=relay_fl,
            )
            if plan is None:
                break
            self.commit_and_broadcast_treasury_plan(
                "EVACUATION_SWEEP", plan, meta_j, now_ts, cfg,
                allow_parallel_mempool=True,
                require_accepted=True,
                reject_label="Evacuation batch",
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
        pub_u = str(cfg.public_url or "").strip()
        if not pub_u or not conf_sats:
            return ""

        db = self.bank.db
        with db.read_cursor() as rcur:
            if db.get_announced_beacon_url_ro(rcur) == pub_u:
                return ""
            if db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds) < tot_liab:
                return ""

        tot_conf_nah = sum(int(v["nah_amount"]) for v in conf_vault)
        if (
            tot_conf_nah < max(int(cfg.min_peer_bond_nahs), int(tot_liab))
            or int(bond_sats or 0) < int(cfg.min_peer_bond_sats)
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
                conf_sats,
                protected_sat_floor=cfg.protected_vault_sat_floor(),
                total_vault_bond_sats=bond_sats,
                min_peer_bond_sats=cfg.min_peer_bond_sats,
                feerate_sat_vb=econ_rate,
            )
            plan = build_l1_beacon_announce_tx(
                pub_u, sat_coin, econ_rate, self.bank._vault_priv32,
                min_vault_sat_change=min_chg,
                allow_loopback_http=cfg.allow_loopback_peers,
                min_relay_feerate=cfg.relay_feerate_floor(),
            )
        except ValueError:
            return ""

        return self.commit_and_broadcast_treasury_plan(
            "BEACON_ANNOUNCE", plan, pack_treasury_meta_json(sat_inputs=(sat_coin,)),
            now_ts, cfg, announced_url=pub_u,
        )

    def _run_treasury_upkeep(self, now_ts, cfg):
        db = self.bank.db
        with db.read_cursor() as rcur:
            if self._has_inflight_treasury_tx_ro(rcur):
                return ""
            conf_vault, conf_sats, tot_liab, dual_hold = db.query_confirmed_sweepable_utxos(
                rcur, now_ts, dual_lock_sec=cfg.prep_lock_seconds
            )
            bond_sats = (
                db.vault_bond_sats_ro(rcur, include_trusted_mempool=False)
                if cfg.public_url else None
            )

        if not conf_vault and not conf_sats:
            return ""

        econ_rate = float(self.bank.node.get_fee_estimates()["economy_sat_vb"])
        beacon_res = self._try_auto_beacon_announce(
            conf_vault, conf_sats, tot_liab, bond_sats, econ_rate, now_ts, cfg
        )
        if beacon_res:
            return beacon_res

        auto_cap = float(cfg.auto_split_max_feerate)
        boot_cap = float(cfg.bootstrap_split_max_feerate)
        v_priv = self.bank._vault_priv32
        within_split_cap = lambda pool: bool(pool) and econ_rate <= (boot_cap if len(pool) == 1 else auto_cap)

        steps = []
        if within_split_cap(conf_vault):
            steps.append((
                "SPLIT",
                lambda: select_vault_split_plan(
                    conf_vault, conf_sats, cfg, econ_rate, v_priv, total_vault_bond_sats=bond_sats
                ),
            ))
        if within_split_cap(conf_sats):
            steps.append((
                "SAT_FANOUT",
                lambda: select_sat_fanout_plan(
                    conf_sats, cfg, econ_rate, v_priv, total_vault_bond_sats=bond_sats
                ),
            ))
        if econ_rate <= auto_cap:
            steps.append((
                "CONSOLIDATE",
                lambda: select_consolidation_plan(
                    conf_vault, conf_sats, cfg, econ_rate, v_priv, total_vault_bond_sats=bond_sats
                ),
            ))
        cold_addr = str(cfg.cold_address or "").strip().lower()
        if cold_addr and cold_addr != DEFAULT_COLD_ADDRESS and econ_rate <= float(cfg.cold_sweep_max_feerate):
            cold_pk32 = decode_p2tr_address(cold_addr)
            if cold_pk32 is not None:
                steps.append((
                    "COLD_SWEEP",
                    lambda: select_cold_sweep_plan(
                        conf_vault, conf_sats, tot_liab, dual_hold, cfg, econ_rate,
                        v_priv, cold_pk32, total_vault_bond_sats=bond_sats,
                    ),
                ))

        for tx_kind, planner_fn in steps:
            plan, meta_j = planner_fn()
            if plan is not None:
                act = self.commit_and_broadcast_treasury_plan(tx_kind, plan, meta_j, now_ts, cfg)
                if act:
                    return act
        return ""

    def run_gossip_cycle(self, now_ts=None):
        if self._closed or not self._gossip_lock.acquire(blocking=False):
            return {"skipped": True}
        try:
            if not self.bank.node.is_indexer_synced():
                return {"skipped": True, "reason": "syncing"}
            ts = int(time.time()) if now_ts is None else int(now_ts)
            res = self.bank.execute_peer_gossip_pass(
                self, now_ts=ts, stop_evt=self._stop_evt
            )
            self._gossip_cycles += 1
            self._last_gossip_ok_ts = ts
            return res
        finally:
            self._gossip_lock.release()


__all__ = [
    "BEACON_VERIFY_RETRY_SEC", "DEFAULT_GUARD_INTERVAL_SEC",
    "DEFAULT_TREASURY_INTERVAL_SEC", "GUARD_HEALTH_MAX_AGE_SEC",
    "HOURLY_MAINTENANCE_INTERVAL_SEC", "MAX_GOSSIP_PROBES_PER_CYCLE",
    "REBROADCAST_INTERVAL_SEC", "StationGuard", "StationWorker",
    "VAULT_RECONCILE_INTERVAL_SEC", "WITHDRAW_MISSING_REVERT_GRACE_SEC",
    "WORKER_HEALTH_MAX_AGE_SEC",
]


if __name__ == "__main__":
    print(f"nah_back_worker.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
