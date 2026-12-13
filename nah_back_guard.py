#!/usr/bin/env python3
"""
nah_back_guard.py (v8.0 — 24/7 Timechain Breach, Recovery, 1P1C & Reorg Watcher)
Autonomous background Bitcoin safety watcher (StationGuard) for 2-of-2 self-
custody accounts on the nah Micro-Bank Station:
  1. 0-wait keypath breach confiscation: detects revoked user commitments in
     0-conf mempool or confirmed blocks and sweeps both delayed and HTLC outputs
     (BIP-431 v3 on 0-conf TRUC parents; v2 once confirmed).
  2. Proactive deadline & liquidity defense: force-closes unresponsive accounts
     before outbound preimage-claim CLTV deadlines or upstream timeout cliffs,
     and reclaims idle depleted inbound grants during low-fee windows.
  3. Cap-bounded BIP-431 v3 1P1C priority fee-bumping on unconfirmed commitment
     anchors with automatic unused-fee-coin restoration upon confirmation.
  4. Bidirectional unilateral close resolution: registers direct Station nah
     outputs, sweeps 1,008-block CSV delayed outputs, extracts 0-conf HTLC
     preimages from on-chain user claims to settle upstream routes, and sweeps
     expired inbound/outbound HTLC outputs.
  5. 2-hour post-close L1 reorg watch: demotes recycled coins and re-arms guard
     enforcement if a shallow chain reorg unconfirms or replaces a recent close.
Requires Files 1..6 (keys, rules, signing, vault, pockets, storage).
"""

import json
import math
import threading
import time

from nah_back_keys import (
    BIP125_MIN_RBF_DELTA, CSV_EXIT_BLOCKS, HTLC_STATION_BROADCAST_LEAD_BLOCKS,
    HTLC_URGENT_BOOST_LEAD_BLOCKS, INTERNAL_CARRIER_SATS, MAX_FEERATE_SAT_VB,
    MIN_CLOSE_FEE_SATS, MIN_L1_CONFIRMATIONS, MIN_RELAY_FEERATE_SAT_VB,
    RUNE_BLOCK, STATION_VERSION, TERMINAL_CHANNEL_STATUSES_SQL,
    TRUC_TX_VERSION, confirmed_depth, extract_preimage_from_htlc_spend_tx,
    is_hex64, p2tr_spk, parse_raw_segwit_tx, xonly_pubkey_from_priv,
    zero_wipe_bytes,
)
from nah_back_rules import (
    append_change_candidate_json, is_inbound_grant_reclaim_eligible,
    parse_change_candidates_json, parse_packed_sat_ops, sanitize_log_str,
)
from nah_back_signing import (
    P2TR_INPUT_EST_VBYTES, compute_1p1c_bidding_cap,
    extract_recycled_outputs_from_raw_tx, plan_optimal_1p1c_child,
    rebuild_channel_commitments,
)
from nah_back_vault import (
    CSV_SWEEP_SINGLE_VBYTES, HTLC_SWEEP_SINGLE_VBYTES,
    build_breach_penalty_sweep_tx, build_delayed_csv_sweep_tx,
    build_htlc_sweep_tx, compute_proportional_boost_cap,
    estimate_guard_sweep_fee, should_allow_guard_boost,
)
from nah_back_pockets import REORG_WATCH_WINDOW_SECONDS

# ==============================================================================
# IMMUTABLE GUARD CADENCE & HEALTH CONSTANTS
# ==============================================================================
DEFAULT_GUARD_INTERVAL_SEC = 10.0
GUARD_HEALTH_MAX_AGE_SEC = 90.0
REBROADCAST_INTERVAL_SEC = 45


def _match_candidate_entry(raw_changes_json, txid):
    want = str(txid or "").strip().lower()
    for item in parse_change_candidates_json(raw_changes_json):
        if item["txid"] == want:
            return item
    return None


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

        now_m = time.monotonic()
        self._boot_mono = now_m
        self._last_ok_mono = now_m
        self._last_ok_ts = int(time.time())
        self._last_error = ""
        self._cycles_run = 0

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
        th = self._thread
        if th is not None and th.is_alive() and th is not threading.current_thread():
            th.join(timeout=max(0.5, float(timeout)))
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
            if not th.is_alive():
                return False
            return (time.monotonic() - self._last_ok_mono) <= GUARD_HEALTH_MAX_AGE_SEC
        return self._last_error == ""

    def health_snapshot(self):
        return {
            "safety_guard_healthy": self.is_healthy(),
            "last_ok_unix_time": int(self._last_ok_ts),
            "cycles_run": int(self._cycles_run),
            "last_error": str(self._last_error),
        }

    def _loop(self):
        while not self._stop_evt.is_set():
            try:
                self.run_cycle()
            except Exception as exc:
                self._last_error = sanitize_log_str(exc, 140)
            self._stop_evt.wait(self.poll_interval_sec)

    # === 1. MAIN GUARD CYCLE ===
    def run_cycle(self, now_ts=None):
        """Runs one full non-blocking L1 watch pass across active & recently closed 2-of-2 accounts."""
        if self._closed or not self._run_lock.acquire(blocking=False):
            return {"skipped": True}
        try:
            st_sync = self.node.get_sync_state()
            if not st_sync["synced"] or int(st_sync["effective_tip"]) < RUNE_BLOCK:
                # Node catching up is tracked by indexer_synced, not a guard crash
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

    # === 2. PROACTIVE ACTIVE-CHANNEL TRIGGERS & FUNDING SPEND ROUTER ===
    def _inspect_open_channel(self, ch, eff_tip, now_ts, cfg, fees):
        cid = ch["channel_id"]
        f_tx = str(ch["funding_txid"]).lower()
        f_vo = int(ch["funding_vout"])

        sp = self.node.get_outpoint_spend(f_tx, f_vo)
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

        sp_bh = int(sp.get("block_height") or 0)
        sp_conf = bool(sp.get("confirmed"))
        if not sp_conf or sp_bh <= 0:
            st_tx = self.node.get_tx_status(sp_txid)
            if isinstance(st_tx, dict) and st_tx.get("confirmed"):
                sp_conf = True
                sp_bh = int(st_tx.get("block_height") or 0)
        sp_confs = confirmed_depth(sp_bh, eff_tip) if (sp_conf and sp_bh > 0) else (
            MIN_L1_CONFIRMATIONS if (sp_conf and sp_bh == 0) else 0
        )

        # Ensure confirmed dual-open funding draft metadata is promoted once funding is spent
        if int(ch["inbound_grant_nah"]) > 0 and ch["open_draft_json"]:
            with self.db.write_tx() as cur:
                self.db.finalize_confirmed_dual_open_db(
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

        coop_cands = {c["txid"] for c in parse_change_candidates_json(ch["closing_sat_change_json"])}
        if (ch["closing_holder"] == "COOP" and sp_txid == str(ch["closing_txid"]).lower()) or (sp_txid in coop_cands):
            return self._handle_coop_close_spend(ch, sp_txid, sp_bh, sp_confs, now_ts, cfg)

        if sp_txid == str(ch["latest_user_txid"]).lower():
            return self._handle_valid_user_force_close(
                ch, sp_txid, sp_bh, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees
            )

        if sp_txid == str(ch["latest_station_txid"]).lower():
            return self._handle_valid_station_force_close(
                ch, sp_txid, sp_bh, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees
            )

        # Fallback: unlisted co-signed mutual close broadcast directly by user wallet
        return self._handle_coop_close_spend(ch, sp_txid, sp_bh, sp_confs, now_ts, cfg)

    def _resolve_funding_spender_txid(self, ch, sp):
        direct = str(sp.get("spending_txid") or "").strip().lower()
        if is_hex64(direct):
            return direct

        cid = ch["channel_id"]
        probes = []
        for col in ("closing_txid", "latest_user_txid", "latest_station_txid"):
            tx_c = str(ch.get(col) or "").strip().lower()
            if is_hex64(tx_c) and tx_c not in probes:
                probes.append(tx_c)
        for c in parse_change_candidates_json(ch["closing_sat_change_json"]):
            if c["txid"] not in probes:
                probes.append(c["txid"])
        with self.db.read_cursor() as rcur:
            for r in rcur.execute(
                "SELECT revoked_user_txid FROM revocations WHERE channel_id = ? ORDER BY state_num DESC",
                (cid,),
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

        h_amt = int(ch["htlc_amount_nah"])
        if h_amt > 0:
            h_dir = ch["htlc_direction"]
            h_cltv = int(ch["htlc_cltv_expiry"])
            ph_hex = str(ch["htlc_hash_hex"]).lower()
            with self.db.read_cursor() as rcur:
                rt = rcur.execute(
                    "SELECT source_type, upstream_cltv, preimage_hex, route_status "
                    "FROM htlc_routes WHERE payment_hash_hex = ?",
                    (ph_hex,),
                ).fetchone()
            if rt is None:
                return False

            if h_dir == "USER_TO_STATION":
                # Station already paid downstream (preimage known) -> claim on L1 before CLTV expires
                if rt["preimage_hex"] != "" and (eff_tip + HTLC_STATION_BROADCAST_LEAD_BLOCKS) >= h_cltv:
                    return True
            elif h_dir == "STATION_TO_USER":
                # Downstream HTLC expired unclaimed while an upstream timeout cliff is approaching
                if rt["preimage_hex"] == "" and eff_tip >= h_cltv:
                    if rt["source_type"] == "CHANNEL" and (eff_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= int(rt["upstream_cltv"]):
                        return True
                    if eff_tip >= (h_cltv + HTLC_STATION_BROADCAST_LEAD_BLOCKS):
                        return True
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
            live = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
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
            updated = dict(cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone())

        return self._drive_unconfirmed_station_close(updated, eff_tip, now_ts, cfg, fees, force_now=True)

    # === 3. 1P1C PRIORITY FEE-BUMPING & COOPERATIVE CLOSE FINALIZATION ===
    def _drive_unconfirmed_station_close(self, ch, eff_tip, now_ts, cfg, fees, force_now=False):
        cid = ch["channel_id"]
        if not force_now and (now_ts - int(ch["last_settle_attempt_at"])) < REBROADCAST_INTERVAL_SEC:
            return False

        pair = rebuild_channel_commitments(
            ch, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
        )
        tx_st = pair["tx_station"]
        urgent = self._is_channel_htlc_urgent(ch, eff_tip)
        stake_nah = int(ch["station_nah"]) + (int(ch["htlc_amount_nah"]) if urgent else 0)
        rate = float(fees["fastest_sat_vb"] if urgent else fees["half_hour_sat_vb"])

        p2a_sp = self.node.get_outpoint_spend(tx_st["txid"], tx_st["p2a_vout"])
        active_ops = parse_packed_sat_ops(ch["closing_sat_outpoint"])
        prev_child_fee = int(ch["closing_last_fee_sats"])
        has_rbf = bool(ch["closing_child_hex"] and prev_child_fee > 0)

        own_child_txid = ""
        if ch["closing_child_hex"]:
            try:
                own_child_txid = parse_raw_segwit_tx(ch["closing_child_hex"], consensus_permissive=True)["txid"]
            except ValueError:
                own_child_txid = ""
        foreign_p2a = bool(
            isinstance(p2a_sp, dict)
            and p2a_sp.get("spent")
            and p2a_sp.get("spending_txid")
            and p2a_sp.get("spending_txid") != own_child_txid
        )

        max_bid = compute_1p1c_bidding_cap(
            tx_st["vsize"], stake_nah, rate,
            min_economical_nahs=cfg.min_economical_sweep_nahs,
            max_urgent_boost_sats=cfg.max_urgent_subfloor_boost_sats,
            urgent=urgent, foreign_p2a_in_mempool=foreign_p2a, has_rbf=has_rbf,
        )

        child_plan = None
        if max_bid >= MIN_CLOSE_FEE_SATS and (not has_rbf or max_bid >= (prev_child_fee + BIP125_MIN_RBF_DELTA)):
            with self.db.read_cursor() as rcur:
                free_sats = self._filter_reserve_safe_sats_ro(
                    rcur, now_ts, cfg, urgent=urgent, stake_nah=stake_nah
                )
            child_plan, _ = plan_optimal_1p1c_child(
                tx_st, self._vault_priv32, rate, max_bid, MIN_CLOSE_FEE_SATS,
                prev_child_fee, active_ops, free_sats, is_rbf=has_rbf,
                min_relay_feerate=cfg.relay_feerate_floor(),
            )

        if child_plan is not None:
            packed_ops = ",".join(child_plan["spent_sat_outpoints"])
            used_sat_ops = [f"{t}:{v}" for t, v, _ in parse_packed_sat_ops(packed_ops)]
            prev_set = {(t, v, s) for t, v, s in active_ops}
            curr_set = set(parse_packed_sat_ops(packed_ops))
            dropped_tuples = list(prev_set - curr_set)
            sat_chg = {
                "vout": int(child_plan["change_vout"]),
                "sats_value": int(child_plan["change_sats"]),
            }
            with self.db.write_tx() as cur:
                if dropped_tuples:
                    self.db.restore_unspent_vault_coins_db(cur, now_ts, sat_tuples=dropped_tuples)
                self.db.tombstone_outpoints_db(cur, now_ts, sat_ops=used_sat_ops)
                self.db.register_recycled_close_outputs_db(
                    cur, f"1p1c_{cid}", child_plan["child_txid"],
                    None, sat_chg, confirmed_l1=0, now_ts=now_ts, purge_siblings=True,
                )
                cur.execute(
                    "UPDATE channels SET closing_child_hex = ?, closing_sat_outpoint = ?, "
                    "closing_last_fee_sats = ?, closing_sat_reconciled = 0, "
                    "last_settle_attempt_at = ?, updated_at = ? WHERE channel_id = ?",
                    (
                        child_plan["raw_child_tx_hex"], packed_ops,
                        int(child_plan["fee_sats"]), now_ts, now_ts, cid,
                    ),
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

        own_child_txid = ""
        if ch["closing_child_hex"]:
            try:
                own_child_txid = parse_raw_segwit_tx(ch["closing_child_hex"], consensus_permissive=True)["txid"]
            except ValueError:
                own_child_txid = ""

        p2a_sp = self.node.get_outpoint_spend(parent_txid, p2a_vout)
        if p2a_sp is None:
            return

        if p2a_sp.get("spent") and own_child_txid and p2a_sp.get("spending_txid") == own_child_txid:
            c_bh = int(p2a_sp.get("block_height") or 0)
            c_confs = confirmed_depth(c_bh, eff_tip) if (p2a_sp.get("confirmed") and c_bh > 0) else 0
            if c_confs >= MIN_L1_CONFIRMATIONS:
                with self.db.write_tx() as cur:
                    self.db.promote_origin_vault_coins_db(cur, f"1p1c_{cid}", own_child_txid)
                    cur.execute(
                        "UPDATE channels SET closing_sat_reconciled = 1, closing_sat_outpoint = '', "
                        "updated_at = ? WHERE channel_id = ?",
                        (now_ts, cid),
                    )
            return

        # Either P2A anchor is unspent or spent by a third party -> restore any unspent Station fee coins
        if not p2a_sp.get("spent") or p2a_sp.get("confirmed"):
            unspent_tuples = []
            for s_tx, s_vo, s_val in active_ops:
                live = self.node.get_live_outpoint(s_tx, s_vo, include_mempool=True)
                if isinstance(live, dict) and live.get("unspent"):
                    unspent_tuples.append((s_tx, s_vo, int(live["sats_value"] or s_val)))
            if len(unspent_tuples) == len(active_ops) or p2a_sp.get("confirmed"):
                with self.db.write_tx() as cur:
                    self.db.reclaim_unspent_closing_sats_db(cur, ch, unspent_tuples, now_ts)

    def _handle_coop_close_spend(self, ch, sp_txid, sp_bh, sp_confs, now_ts, cfg):
        cid = ch["channel_id"]
        cand = _match_candidate_entry(ch["closing_sat_change_json"], sp_txid)
        if cand is not None:
            v_nah_out = cand.get("vault_nah_out")
            v_sat_out = cand.get("vault_sat_out")
            st_fee_sats = max(0, int(cand.get("station_fee_sats", 0)))
        else:
            raw_h = self.node.get_raw_tx_hex(sp_txid, height_hint=sp_bh)
            if raw_h:
                v_nah_out, v_sat_out = extract_recycled_outputs_from_raw_tx(
                    raw_h, self.vault_spk, int(ch["total_nah"]), exact_input_nah=True
                )
            else:
                v_nah_out, v_sat_out = None, None
            st_fee_sats = int(v_sat_out["sats_value"]) if isinstance(v_sat_out, dict) else 0

        unspent_1p1c = self._collect_unspent_packed_sats(ch["closing_sat_outpoint"])

        if sp_confs < MIN_L1_CONFIRMATIONS:
            if ch["status"] == "COOP_CLOSING" and str(ch["closing_txid"]).lower() == sp_txid:
                return False
            with self.db.write_tx() as cur:
                if unspent_1p1c:
                    self.db.reclaim_unspent_closing_sats_db(cur, ch, unspent_1p1c, now_ts)
                self.db.release_unpulled_channel_routes(cur, cid, now_ts, cfg=cfg, include_downstream_locked=False)
                self.db.register_recycled_close_outputs_db(
                    cur, cid, sp_txid, v_nah_out, v_sat_out,
                    confirmed_l1=0, now_ts=now_ts, purge_siblings=True,
                )
                cur.execute(
                    "UPDATE channels SET closing_holder = 'COOP', closing_txid = ?, "
                    "status = 'COOP_CLOSING', updated_at = ? WHERE channel_id = ?",
                    (sp_txid, now_ts, cid),
                )
            return True

        eff_st_fee = st_fee_sats if st_fee_sats >= INTERNAL_CARRIER_SATS else 0
        with self.db.write_tx() as cur:
            if unspent_1p1c:
                self.db.reclaim_unspent_closing_sats_db(cur, ch, unspent_1p1c, now_ts)
            self.db.release_unpulled_channel_routes(cur, cid, now_ts, cfg=cfg, include_downstream_locked=True)
            self.db.register_recycled_close_outputs_db(
                cur, cid, sp_txid, v_nah_out, v_sat_out,
                confirmed_l1=1, now_ts=now_ts, purge_siblings=True,
            )
            if eff_st_fee > 0 or int(ch["user_nah"]) > 0:
                self.db.record_signed_transfer(
                    cur, sp_txid[:32], ch["user_address"], ch["user_address"],
                    int(ch["user_nah"]), 0, "COOP_CLOSE", self._channel_priv32,
                    now_ts, station_fee_sats=eff_st_fee,
                )
            cur.execute(
                "UPDATE channels SET closing_holder = 'COOP', closing_txid = ?, "
                "status = 'CLOSED', closed_at = ?, updated_at = ? WHERE channel_id = ?",
                (sp_txid, now_ts, now_ts, cid),
            )
        return True

    # === 4. 0-WAIT REVOKED COMMITMENT BREACH CONFISCATION ===
    def _handle_revoked_breach(self, ch, rev, sp_txid, sp_conf, sp_confs, now_ts, cfg, fees, eff_tip=0):
        cid = ch["channel_id"]
        rev_state = int(rev["state_num"])
        rev_sec32 = bytes.fromhex(rev["rev_secret_hex"])
        rev_items = json.loads(rev["revoked_outputs_json"] or "[]")

        targets = [it for it in rev_items if it.get("kind") in ("DELAYED", "HTLC")]
        direct_st = next((it for it in rev_items if it.get("kind") == "DIRECT_STATION"), None)
        unspent_1p1c = self._collect_unspent_packed_sats(ch["closing_sat_outpoint"])

        if ch["closing_holder"] != "BREACH" or str(ch["closing_txid"]).lower() != sp_txid:
            with self.db.write_tx() as cur:
                if unspent_1p1c:
                    self.db.reclaim_unspent_closing_sats_db(cur, ch, unspent_1p1c, now_ts)
                self.db.release_unpulled_channel_routes(cur, cid, now_ts, cfg=cfg, include_downstream_locked=True)
                if direct_st is not None and int(direct_st.get("nah_amount", 0)) > 0:
                    self.db.upsert_vault_nah_utxo_db(
                        cur, sp_txid, int(direct_st["vout"]),
                        int(direct_st["nah_amount"]), int(direct_st["sats"]),
                        confirmed_l1=(1 if sp_confs >= MIN_L1_CONFIRMATIONS else 0),
                        origin_id=("" if sp_confs >= MIN_L1_CONFIRMATIONS else f"bdir_{cid}"),
                        now_ts=now_ts, skip_if_spent=True,
                    )
                b_ts = int(ch["breach_detected_at"]) if int(ch["breach_detected_at"]) > 0 else now_ts
                cur.execute(
                    "UPDATE channels SET closing_holder = 'BREACH', closing_txid = ?, "
                    "breach_detected_at = ?, status = 'FORCE_CLOSING', updated_at = ? WHERE channel_id = ?",
                    (sp_txid, b_ts, now_ts, cid),
                )

        pen_tag = f"pen_{cid}_{rev_state}"
        if targets:
            stake_nah = sum(int(t.get("nah_amount", 0)) for t in targets)
            base_sats = sum(int(t.get("sats", 0)) for t in targets)
            est_vb = 58 * len(targets) + 90
            tip_here = int(eff_tip) if int(eff_tip) >= RUNE_BLOCK else (self.node.get_consensus_tip() or RUNE_BLOCK)

            def _build_pen(rate, min_fee, extra_utxo, max_boost):
                return build_breach_penalty_sweep_tx(
                    sp_txid, targets, self._channel_priv32, rev_sec32, self.vault_pubkey32,
                    rate, min_total_fee_sats=min_fee,
                    extra_sat_utxo=extra_utxo,
                    extra_sat_priv32=(self._vault_priv32 if extra_utxo is not None else None),
                    internal_dest=True, max_boost_sats=max_boost,
                    min_relay_feerate=cfg.relay_feerate_floor(),
                    parent_confirmed=bool(sp_conf),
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
                origin_tag=pen_tag,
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
                if direct_st is not None and int(direct_st.get("nah_amount", 0)) > 0:
                    self.db.upsert_vault_nah_utxo_db(
                        cur, sp_txid, int(direct_st["vout"]),
                        int(direct_st["nah_amount"]), int(direct_st["sats"]),
                        confirmed_l1=1, now_ts=now_ts, skip_if_spent=True,
                    )
                if int(ch["htlc_amount_nah"]) > 0 and ch["htlc_hash_hex"]:
                    ph_h = str(ch["htlc_hash_hex"]).lower()
                    if ch["htlc_direction"] == "STATION_TO_USER":
                        self.db.timeout_downstream_htlc_route_db(cur, ph_h, RUNE_BLOCK, now_ts, cfg=cfg)
                    else:
                        cur.execute(
                            "UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
                            "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                            (now_ts, ph_h),
                        )
                cur.execute(
                    "UPDATE channels SET closing_holder = 'BREACH', closing_txid = ?, "
                    "status = 'BREACH_CONFIRMED', closed_at = ?, updated_at = ? WHERE channel_id = ?",
                    (sp_txid, now_ts, now_ts, cid),
                )
            return True
        return st_pen == "BROADCAST" if targets else False

    # === 5. UNILATERAL FORCE-CLOSE RESOLUTION (CSV DELAYED & HTLC SWEEPS) ===
    def _handle_valid_user_force_close(self, ch, sp_txid, sp_bh, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees):
        cid = ch["channel_id"]
        pair = rebuild_channel_commitments(
            ch, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
        )
        tx_u = pair["tx_user"]
        st_nah = int(ch["station_nah"])
        st_vo = int(tx_u["station_vout"])
        unspent_1p1c = self._collect_unspent_packed_sats(ch["closing_sat_outpoint"])

        if ch["closing_holder"] != "USER" or str(ch["closing_txid"]).lower() != sp_txid or ch["status"] != "FORCE_CLOSING":
            with self.db.write_tx() as cur:
                if unspent_1p1c:
                    self.db.reclaim_unspent_closing_sats_db(cur, ch, unspent_1p1c, now_ts)
                self.db.release_unpulled_channel_routes(cur, cid, now_ts, cfg=cfg, include_downstream_locked=True)
                if st_nah > 0 and st_vo >= 1:
                    self.db.upsert_vault_nah_utxo_db(
                        cur, sp_txid, st_vo, st_nah, INTERNAL_CARRIER_SATS,
                        confirmed_l1=(1 if sp_confs >= MIN_L1_CONFIRMATIONS else 0),
                        origin_id=("" if sp_confs >= MIN_L1_CONFIRMATIONS else f"udir_{cid}"),
                        now_ts=now_ts, skip_if_spent=True,
                    )
                cur.execute(
                    "UPDATE channels SET closing_holder = 'USER', closing_txid = ?, "
                    "status = 'FORCE_CLOSING', updated_at = ? WHERE channel_id = ?",
                    (sp_txid, now_ts, cid),
                )

        # If 0-conf tx_user carries an urgent preimage-ready HTLC, boost tx_user's P2A anchor so <1> OP_CSV unlocks
        if not sp_conf and self._is_channel_htlc_urgent(ch, eff_tip):
            self._boost_foreign_user_commitment_p2a(ch, tx_u, now_ts, cfg, fees)

        htlc_done = True
        if tx_u["htlc_meta"] is not None:
            htlc_done = self._resolve_onchain_commitment_htlc(
                ch, sp_txid, tx_u["htlc_meta"], sp_conf, eff_tip, now_ts, cfg, fees
            )

        if sp_confs >= MIN_L1_CONFIRMATIONS and htlc_done:
            with self.db.write_tx() as cur:
                if st_nah > 0 and st_vo >= 1:
                    self.db.upsert_vault_nah_utxo_db(
                        cur, sp_txid, st_vo, st_nah, INTERNAL_CARRIER_SATS,
                        confirmed_l1=1, now_ts=now_ts, skip_if_spent=True,
                    )
                cur.execute(
                    "UPDATE channels SET closing_holder = 'USER', closing_txid = ?, "
                    "status = 'FORCE_CLOSED', closed_at = ?, updated_at = ? WHERE channel_id = ?",
                    (sp_txid, now_ts, now_ts, cid),
                )
            return True
        return False

    def _handle_valid_station_force_close(self, ch, sp_txid, sp_bh, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees):
        cid = ch["channel_id"]
        pair = rebuild_channel_commitments(
            ch, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
        )
        tx_st = pair["tx_station"]

        if ch["closing_holder"] != "STATION" or str(ch["closing_txid"]).lower() != sp_txid or ch["status"] != "FORCE_CLOSING":
            with self.db.write_tx() as cur:
                self.db.release_unpulled_channel_routes(cur, cid, now_ts, cfg=cfg, include_downstream_locked=True)
                cur.execute(
                    "UPDATE channels SET closing_holder = 'STATION', closing_txid = ?, "
                    "status = 'FORCE_CLOSING', updated_at = ? WHERE channel_id = ?",
                    (sp_txid, now_ts, cid),
                )

        if not sp_conf:
            return self._drive_unconfirmed_station_close(ch, eff_tip, now_ts, cfg, fees)

        self._reconcile_confirmed_1p1c_sats(ch, sp_txid, tx_st["p2a_vout"], eff_tip, now_ts)

        csv_done = True
        dm = tx_st["delayed_meta"]
        if dm is not None and int(dm["nah_amount"]) > 0:
            if sp_confs < CSV_EXIT_BLOCKS:
                csv_done = False
            else:
                def _build_csv(rate, min_fee, extra_utxo, max_boost):
                    return build_delayed_csv_sweep_tx(
                        sp_txid, dm["vout"], dm["sats"], dm["nah_amount"],
                        dm["spk"], dm["leaf_script"], dm["ctrl_block"],
                        self._channel_priv32, self.vault_pubkey32, rate,
                        csv_blocks=CSV_EXIT_BLOCKS,
                        min_total_fee_sats=min_fee,
                        extra_sat_utxo=extra_utxo,
                        extra_sat_priv32=(self._vault_priv32 if extra_utxo is not None else None),
                        internal_dest=True, max_boost_sats=max_boost,
                        min_relay_feerate=cfg.relay_feerate_floor(),
                        tx_version=2,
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

        htlc_done = True
        if tx_st["htlc_meta"] is not None:
            htlc_done = self._resolve_onchain_commitment_htlc(
                ch, sp_txid, tx_st["htlc_meta"], sp_conf, eff_tip, now_ts, cfg, fees
            )

        if sp_confs >= MIN_L1_CONFIRMATIONS and csv_done and htlc_done:
            with self.db.write_tx() as cur:
                cur.execute(
                    "UPDATE channels SET closing_holder = 'STATION', closing_txid = ?, "
                    "status = 'FORCE_CLOSED', closed_at = ?, updated_at = ? WHERE channel_id = ?",
                    (sp_txid, now_ts, now_ts, cid),
                )
            return True
        return False

    def _resolve_onchain_commitment_htlc(self, ch, parent_txid, hm, parent_confirmed, eff_tip, now_ts, cfg, fees):
        """Extracts 0-conf user preimages or sweeps HTLC SUCCESS/TIMEOUT outputs once <1> OP_CSV unlocks."""
        cid = ch["channel_id"]
        h_vo = int(hm["vout"])
        h_dir = hm["direction"]
        ph32 = bytes(hm["payment_hash32"])
        ph_hex = ph32.hex()
        h_cltv = int(hm["cltv_expiry"])

        h_sp = self.node.get_outpoint_spend(parent_txid, h_vo)
        if h_sp is None:
            return False

        with self.db.read_cursor() as rcur:
            rt = rcur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
        pre_hex = str(rt["preimage_hex"] or "").strip().lower() if rt is not None else ""

        # Check if user already spent the HTLC output on-chain (e.g. revealing preimage on STATION_TO_USER)
        if h_sp.get("spent"):
            sp_tx = str(h_sp.get("spending_txid") or "").strip().lower()
            own_cands = {c["txid"] for c in parse_change_candidates_json(ch["htlc_changes_json"])}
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

                # Reclaim any extra fee coin we had attached if user's spend won the race
                unused_h_sats = self._collect_unspent_packed_sats(ch["htlc_extra_sat_op"])
                if unused_h_sats or ch["htlc_extra_sat_op"]:
                    with self.db.write_tx() as cur:
                        self.db.purge_unconfirmed_origin_coins_db(cur, f"htlc_{cid}")
                        if unused_h_sats:
                            self.db.restore_unspent_vault_coins_db(cur, now_ts, sat_tuples=unused_h_sats)
                        cur.execute("UPDATE channels SET htlc_extra_sat_op = '' WHERE channel_id = ?", (cid,))

                sp_bh = int(h_sp.get("block_height") or 0)
                sp_confs = confirmed_depth(sp_bh, eff_tip) if (h_sp.get("confirmed") and sp_bh > 0) else 0
                if sp_confs >= MIN_L1_CONFIRMATIONS:
                    if h_dir == "USER_TO_STATION" and not pre_hex:
                        with self.db.write_tx() as cur:
                            cur.execute(
                                "UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
                                "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                                (now_ts, ph_hex),
                            )
                    return True
                return False

        # <1> OP_CSV on HTLC Tapscript leaves requires parent_txid to have at least 1 confirmation
        if not parent_confirmed:
            return False

        sweep_mode = ""
        urgent_pre = False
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

        def _build_htlc(eff_r, min_fee, extra_utxo, max_boost):
            return build_htlc_sweep_tx(
                parent_txid, hm, sweep_mode, self._channel_priv32, self.vault_pubkey32,
                eff_r, preimage32=pre_bytes,
                min_total_fee_sats=min_fee,
                extra_sat_utxo=extra_utxo,
                extra_sat_priv32=(self._vault_priv32 if extra_utxo is not None else None),
                internal_dest=True, max_boost_sats=max_boost,
                min_relay_feerate=cfg.relay_feerate_floor(),
                tx_version=2,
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

    # === 6. SHARED SWEEP/RBF EXECUTOR & 2-HOUR POST-CLOSE REORG WATCH ===
    def _execute_managed_recovery_sweep(
        self, *, parent_txid, watch_vout, origin_tag, swept_txid, last_fee_sats,
        extra_sat_op_raw, changes_json_raw, stake_nah, base_sats, est_vbytes,
        feerate_sat_vb, is_breach, urgent_preimage, allow_unconfirmed_boost,
        eff_tip, now_ts, cfg, builder_fn, persist_fn,
    ):
        own_cands = {c["txid"]: c for c in parse_change_candidates_json(changes_json_raw)}
        cur_swept = str(swept_txid or "").strip().lower()

        sp = self.node.get_outpoint_spend(parent_txid, watch_vout)
        if sp is None:
            return "UNAVAILABLE"

        if sp.get("spent"):
            win_tx = str(sp.get("spending_txid") or cur_swept).strip().lower()
            if win_tx in own_cands or (is_hex64(win_tx) and win_tx == cur_swept):
                sp_bh = int(sp.get("block_height") or 0)
                if not sp.get("confirmed"):
                    st_w = self.node.get_tx_status(win_tx)
                    if isinstance(st_w, dict) and st_w.get("confirmed"):
                        sp_bh = int(st_w.get("block_height") or 0)
                        confs = confirmed_depth(sp_bh, eff_tip) if sp_bh > 0 else MIN_L1_CONFIRMATIONS
                    else:
                        confs = 0
                else:
                    confs = confirmed_depth(sp_bh, eff_tip) if sp_bh > 0 else MIN_L1_CONFIRMATIONS

                if confs >= MIN_L1_CONFIRMATIONS:
                    cand = own_cands.get(win_tx)
                    if cand is not None:
                        v_nah, v_sat = cand.get("vault_nah_out"), cand.get("vault_sat_out")
                    else:
                        raw_h = self.node.get_raw_tx_hex(win_tx, height_hint=sp_bh)
                        v_nah, v_sat = (
                            extract_recycled_outputs_from_raw_tx(raw_h, self.vault_spk, stake_nah, exact_input_nah=True)
                            if raw_h else (None, None)
                        )
                    with self.db.write_tx() as cur:
                        self.db.register_recycled_close_outputs_db(
                            cur, origin_tag, win_tx, v_nah, v_sat,
                            confirmed_l1=1, now_ts=now_ts, purge_siblings=True,
                        )
                    return "CONFIRMED"

                # Already in 0-conf mempool: only RBF-bump if live feerate demands >= +150 sats
                req_check, _ = estimate_guard_sweep_fee(
                    feerate_sat_vb, est_vbytes, base_sats,
                    internal_dest=True, min_relay_feerate=cfg.relay_feerate_floor(),
                )
                if sp.get("confirmed") or req_check < (int(last_fee_sats) + BIP125_MIN_RBF_DELTA):
                    return "CONFIRMING"

        is_rbf = bool(is_hex64(cur_swept) and int(last_fee_sats) > 0)
        min_fee = (int(last_fee_sats) + BIP125_MIN_RBF_DELTA) if is_rbf else 0
        existing_ops = parse_packed_sat_ops(extra_sat_op_raw)

        sweep = None
        extra_utxo = None
        newly_locked_op = ""

        # Try exact-vsize self-funded sweep first whenever no prior boost coin is attached
        if not existing_ops:
            try:
                sweep = builder_fn(feerate_sat_vb, min_fee, None, None)
            except ValueError:
                sweep = None

        if sweep is None:
            req_fee, _ = estimate_guard_sweep_fee(
                feerate_sat_vb, est_vbytes, base_sats,
                internal_dest=True, min_total_fee_sats=min_fee,
                min_relay_feerate=cfg.relay_feerate_floor(),
            )
            urgent_here = bool(is_breach or urgent_preimage)
            if existing_ops:
                extra_utxo = existing_ops[0]
            else:
                eff_r = min(
                    MAX_FEERATE_SAT_VB,
                    max(MIN_RELAY_FEERATE_SAT_VB, float(cfg.relay_feerate_floor()), float(feerate_sat_vb)),
                )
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
                sweep = builder_fn(feerate_sat_vb, min_fee, extra_utxo, max_boost)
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
        rate = float(fees["fastest_sat_vb"])
        stake_nah = int(ch["station_nah"]) + int(ch["htlc_amount_nah"])
        max_bid = compute_1p1c_bidding_cap(
            tx_u["vsize"], stake_nah, rate,
            min_economical_nahs=cfg.min_economical_sweep_nahs,
            max_urgent_boost_sats=cfg.max_urgent_subfloor_boost_sats,
            urgent=True, foreign_p2a_in_mempool=False, has_rbf=False,
        )
        if max_bid < MIN_CLOSE_FEE_SATS:
            return
        with self.db.read_cursor() as rcur:
            free_sats = self._filter_reserve_safe_sats_ro(
                rcur, now_ts, cfg, urgent=True, stake_nah=stake_nah
            )
        child_plan, _ = plan_optimal_1p1c_child(
            tx_u, self._vault_priv32, rate, max_bid, MIN_CLOSE_FEE_SATS,
            0, [], free_sats, is_rbf=False,
            min_relay_feerate=cfg.relay_feerate_floor(),
        )
        if child_plan is None:
            return
        cid = ch["channel_id"]
        packed_ops = ",".join(child_plan["spent_sat_outpoints"])
        used_ops = [f"{t}:{v}" for t, v, _ in parse_packed_sat_ops(packed_ops)]
        with self.db.write_tx() as cur:
            self.db.tombstone_outpoints_db(cur, now_ts, sat_ops=used_ops)
            self.db.register_recycled_close_outputs_db(
                cur, f"1p1c_{cid}", child_plan["child_txid"],
                None, {"vout": int(child_plan["change_vout"]), "sats_value": int(child_plan["change_sats"])},
                confirmed_l1=0, now_ts=now_ts, purge_siblings=True,
            )
            cur.execute(
                "UPDATE channels SET closing_child_hex = ?, closing_sat_outpoint = ?, "
                "closing_last_fee_sats = ?, closing_sat_reconciled = 0, updated_at = ? WHERE channel_id = ?",
                (child_plan["raw_child_tx_hex"], packed_ops, int(child_plan["fee_sats"]), now_ts, cid),
            )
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
            c_tx = str(ch["closing_txid"]).lower()
            st = self.node.get_tx_status(c_tx)
            if st is None:
                continue
            confs = (
                confirmed_depth(int(st["block_height"]), eff_tip)
                if (st.get("confirmed") and int(st.get("block_height") or 0) > 0)
                else (MIN_L1_CONFIRMATIONS if st.get("confirmed") else 0)
            )
            if confs >= MIN_L1_CONFIRMATIONS:
                continue

            # Closing tx lost 3-confirmation finality -> demote recycled coins & re-arm watcher
            reopen_st = "COOP_CLOSING" if (ch["closing_holder"] == "COOP" and ch["closing_tx_hex"]) else "FORCE_CLOSING"
            with self.db.write_tx() as cur:
                live = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (ch["channel_id"],)).fetchone()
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
            with self.db.read_cursor() as rcur:
                rt = rcur.execute(
                    "SELECT preimage_hex FROM htlc_routes WHERE payment_hash_hex = ?",
                    (str(ch["htlc_hash_hex"]).lower(),),
                ).fetchone()
            return bool(rt is not None and rt["preimage_hex"] != "" and (eff_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= h_cltv)
        return bool(eff_tip >= h_cltv)

    def _filter_reserve_safe_sats_ro(self, rcur, now_ts, cfg, *, urgent, stake_nah):
        conf_sats = self.db.query_unlocked_confirmed_sats_ro(rcur, now_ts, exclude_nonterminal_channels=True)
        if urgent or int(stake_nah) >= int(cfg.min_economical_sweep_nahs):
            return conf_sats
        usable_tot = sum(int(s["sats_value"]) for s in conf_sats)
        if usable_tot <= cfg.protected_vault_sat_floor():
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
                return (str(s["txid"]).lower(), int(s["vout"]), int(s["sats_value"]))
        if pool:
            top = max(pool, key=lambda x: int(x["sats_value"]))
            return (str(top["txid"]).lower(), int(top["vout"]), int(top["sats_value"]))
        return None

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


__all__ = [
    "DEFAULT_GUARD_INTERVAL_SEC", "GUARD_HEALTH_MAX_AGE_SEC",
    "REBROADCAST_INTERVAL_SEC", "StationGuard",
]


if __name__ == "__main__":
    print(f"nah_back_guard.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
