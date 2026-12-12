#!/usr/bin/env python3
"""
nah_back_worker.py (v8.0 — Autonomous Healer, Treasury Upkeep, Beacon & Gossip)
Hands-off background reconciliation and treasury worker coordinator for the nah
Micro-Bank Station: mutex-guarded 32-hop post-restore and post-crash Vault spend
recovery, multi-batch Day-1 bootstrap and Cold-funding inflow detection,
reorg-verified (including rolled-over-inflow-verified) and pruned-node-safe
deposit healing, 3-conf-conflict-gated withdrawal, refund,reorged-parent-safe
Vault maintenance, and 2-of-2 account confirmation healing, expired
locked-payment release and refunding, bond-gated zero-spam Bitcoin directory
beacon announcements, 6-block fanout-first feerate-capped packet splits,
yield-gated consolidations, non-collapsing Cold profit sweeps, multi-batch Cold
evacuations, and 1-pass-delisting anti-Sybil peer gossip.
Requires Files 1, 2, 4, and 6 (keys, rules, vault, recovery).
"""

import collections
import json
import secrets
import threading
import time

from nah_back_keys import (
    BEACON_ADDRESS, BRIDGE_PICKUP_TTL_SECONDS, DEFAULT_COLD_ADDRESS,
    MAX_SNAPSHOT_WALK_HOPS, MIN_L1_CONFIRMATIONS, QUORUM_MAX_TIP_DELTA_BLOCKS,
    REORG_DEMOTED_MEMPOOL_DEPTH, RUNE_BLOCK, STATION_VERSION,
    TERMINAL_CHANNEL_STATUSES, confirmed_depth, decode_p2tr_address, is_hex64,
    parse_raw_segwit_tx,
)
from nah_back_rules import (
    extract_utxo_txid_vout, is_pocket_htlc_refund_ready,
    normalize_peer_station_url, pack_sat_input_meta,
    parse_refund_candidates_json, route_has_lock_ack, safe_nonneg_int,
    sanitize_log_str, sign_peer_announcement, unpulled_route_hold_remaining_sec,
    validate_peer_info_payload,
)
from nah_back_vault import (
    build_l1_beacon_announce_tx, plan_evacuation_sweep_batch,
    select_beacon_sat_coin, select_cold_sweep_plan, select_consolidation_plan,
    select_sat_fanout_plan, select_vault_split_plan,
)
from nah_back_recovery import (
    ABANDONED_BLACKLIST_PRUNE_SECONDS, BLACKLIST_CHECK_BATCH_LIMIT,
    BLACKLIST_RECHECK_INTERVAL_SECONDS, SINGLE_OPEN_MISSING_TTL_SECONDS,
    inspect_unknown_vault_spend_tx,
)

# ==============================================================================
# IMMUTABLE LOOP CADENCE & HEARTBEAT CONSTANTS
# ==============================================================================
GUARD_LOOP_INTERVAL_SEC = 5.0
HEALER_LOOP_INTERVAL_SEC = 8.0
TREASURY_LOOP_INTERVAL_SEC = 20.0
GOSSIP_TICK_SEC = 15.0
VAULT_SYNC_MIN_INTERVAL_SEC = 6.0
SAT_FULL_SCAN_INTERVAL_SEC = 60.0
BEACON_DISCOVERY_INTERVAL_SEC = 1_800.0
PRUNED_SPENT_FINALITY_SEC = 1_800
HOURLY_MAINTENANCE_INTERVAL_SEC = 3_600.0
WORKER_MAX_HEARTBEAT_STALE_SEC = 180.0
MAX_EVACUATION_BATCHES = 16


def _resolve_upkeep_feerate(half_rate, min_rate, max_cap_rate, relay_floor):
    """Selects half-hour feerate when under cap, falling back to minimum relay rate during spikes."""
    fl = max(0.1, float(relay_floor))
    cap = float(max_cap_rate)
    hr = max(fl, float(half_rate))
    mr = max(fl, float(min_rate))
    if hr <= cap:
        return hr
    if mr <= cap:
        return mr
    return None


def _first_spendable_vout(raw_tx_hex, default_vout=1):
    if raw_tx_hex:
        try:
            ptx = parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=True)
            for idx, (_, spk_b) in enumerate(ptx["outputs"]):
                if not bytes(spk_b).startswith(b"\x6a"):
                    return idx
        except ValueError:
            pass
    return int(default_vout)


def verify_rolled_over_inflow_l1(
    node, vault_address, tx_low, vo_i, sats_value, amount_nah,
    discovered_at=0, now_ts=None,
):
    """Re-verifies 3-confirmation L1 finality on an external_vault_inflows coin listed in spent_outpoints."""
    tl = str(tx_low or "").strip().lower()
    vi = int(vo_i)
    s_val = int(sats_value)
    n_val = int(amount_nah)
    eff_now = int(time.time()) if now_ts is None else int(now_ts)
    pruned_only = bool(getattr(node, "is_pruned_rpc_only", False))

    sp_st, sp_tx, sp_bh = node.check_outspend(tl, vi)
    if sp_st == "UNSPENT":
        v_st, v_msg = node.verify_l1_deposit_utxo(
            tl, vi, vault_address, s_val, n_val, allow_spent=False
        )
        return v_st, v_msg, True

    if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
        _, btc_tip = node.live_tips()
        confs = int(node.get_tx_confirmations_pruned_safe(tl))
        if sp_st == "SPENT_CONFIRMED":
            if int(sp_bh or 0) >= RUNE_BLOCK and int(btc_tip or 0) >= RUNE_BLOCK:
                confs = max(confs, confirmed_depth(sp_bh, btc_tip))
            elif is_hex64(sp_tx):
                confs = max(confs, int(node.get_tx_confirmations_pruned_safe(sp_tx)))

        if confs >= MIN_L1_CONFIRMATIONS:
            return ("ACTIVE", "Verified at 3+ confirmations", False)

        v_st, v_msg = node.verify_l1_deposit_utxo(
            tl, vi, vault_address, s_val, n_val, allow_spent=True
        )
        if v_st == "INVALID_FUNDING":
            return ("INVALID_FUNDING", v_msg, False)
        if v_st == "ACTIVE":
            return ("ACTIVE", v_msg, False)

        if (
            sp_st == "SPENT_CONFIRMED"
            and pruned_only
            and int(discovered_at or 0) > 0
            and (eff_now - int(discovered_at)) >= PRUNED_SPENT_FINALITY_SEC
        ):
            return ("ACTIVE", "Verified pruned 3+ confirmation inflow", False)

        return ("CONFIRMING_L1", f"Waiting for {MIN_L1_CONFIRMATIONS} Bitcoin confirmations", False)

    if sp_st == "TX_MISSING":
        if (
            pruned_only
            and int(discovered_at or 0) > 0
            and (eff_now - int(discovered_at)) >= PRUNED_SPENT_FINALITY_SEC
        ):
            return ("ACTIVE", "Verified deep pruned 3+ confirmation inflow", False)
        return ("CONFIRMING_L1", "Transaction not yet visible on Bitcoin", False)

    return ("CONFIRMING_L1", "Bitcoin spend check unavailable", False)


# === 1. AUTONOMOUS BACKGROUND WORKER COORDINATOR ===
class StationWorker:
    """Coordinates Vault sync, confirmation healing, treasury upkeep, beacons & peer gossip."""

    def __init__(self, bank, safety_guard=None):
        self.bank = bank
        self.cfg = bank.cfg
        self.db = bank.db
        self.node = bank.node
        self.safety_guard = (
            safety_guard if safety_guard is not None else getattr(bank, "safety_guard", None)
        )

        self._startup_sync_lock = threading.Lock()
        self._sync_lock = threading.Lock()
        self._healer_lock = threading.Lock()
        self._treasury_lock = threading.Lock()
        self._gossip_lock = threading.Lock()

        self._last_vault_sync_mono = 0.0
        self._last_sat_scan_mono = 0.0
        self._last_hourly_maint_mono = time.monotonic()
        self._last_gossip_mono = 0.0
        self._last_beacon_scan_mono = 0.0
        self._cached_beacon_urls = ()

        self._hb_lock = threading.Lock()
        self._threads_started = False
        self._loop_beats_mono = {
            "guard": 0.0,
            "healer": 0.0,
            "treasury": 0.0,
            "gossip": 0.0,
        }

    def mark_threads_started(self):
        now_m = time.monotonic()
        with self._hb_lock:
            self._threads_started = True
            for k in self._loop_beats_mono:
                self._loop_beats_mono[k] = now_m

    def _beat(self, loop_name):
        with self._hb_lock:
            if loop_name in self._loop_beats_mono:
                self._loop_beats_mono[loop_name] = time.monotonic()

    def _log_upkeep(self, kind, txid, fee_sats, extra=""):
        with self._hb_lock:
            active = self._threads_started
        if not active:
            return
        tail = f" | {sanitize_log_str(extra, 96)}" if extra else ""
        print(
            f"[UPKEEP] {sanitize_log_str(kind, 24)} txid={sanitize_log_str(txid, 64)} "
            f"fee={int(fee_sats)} sats{tail}",
            flush=True,
        )

    def _log_warn(self, scope, msg):
        with self._hb_lock:
            active = self._threads_started
        if not active:
            return
        print(
            f"[WARN] {sanitize_log_str(scope, 24)}: {sanitize_log_str(msg, 180)}",
            flush=True,
        )

    def get_loop_health(self):
        startup_ok = bool(getattr(self.bank, "_startup_vault_synced", True))
        now_m = time.monotonic()
        with self._hb_lock:
            started = bool(self._threads_started)
            ages = {
                k: (round(max(0.0, now_m - v), 1) if v > 0.0 else 0.0)
                for k, v in self._loop_beats_mono.items()
            }
        workers_ok = (
            True
            if not started
            else all(age <= WORKER_MAX_HEARTBEAT_STALE_SEC for age in ages.values())
        )
        return {
            "threads_started": started,
            "workers_healthy": workers_ok,
            "startup_vault_synced": startup_ok,
            "loop_heartbeat_age_sec": ages,
        }

    # === 2. POST-RESTORE / POST-CRASH 32-HOP STARTUP RECONCILIATION & VAULT SYNC ===
    def _collect_known_station_txids_ro(self, rcur):
        return self.db.collect_known_station_txids_ro(rcur)

    def _reconcile_post_snapshot_prepared_items(self, eff_tip, now_ts):
        with self.db.read_cursor() as rcur:
            prep_wds = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM pending_withdrawals WHERE status = 'PREPARED'"
                ).fetchall()
            ]
            presigned_chs = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM channels WHERE status IN ('PRESIGNED', 'PRESIGNED_DUAL')"
                ).fetchall()
            ]

        for w_row in prep_wds:
            w_tx = str(w_row["txid"] or "").strip().lower()
            if not is_hex64(w_tx):
                continue
            confs = self.node.get_tx_confirmations_pruned_safe(w_tx)
            seen_on_l1 = (confs > 0)
            if not seen_on_l1:
                probe_vo = _first_spendable_vout(w_row["raw_tx_hex"], default_vout=1)
                sp_w, _, _ = self.node.check_outspend(w_tx, probe_vo)
                if sp_w in ("UNSPENT", "SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                    seen_on_l1 = True
                elif self.node.fetch_raw_tx_safe(w_tx):
                    seen_on_l1 = True
                else:
                    v_ops = json.loads(w_row["vault_outpoints_json"] or "[]")
                    s_ops = json.loads(w_row["vault_sat_outpoints_json"] or "[]")
                    for op in (*v_ops, *s_ops):
                        tl, vi = extract_utxo_txid_vout(op)
                        if tl and vi >= 0:
                            sp_st, sp_tx, sp_bh = self.node.check_outspend(tl, vi, candidate_txids=(w_tx,))
                            if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and sp_tx == w_tx:
                                seen_on_l1 = True
                                if sp_st == "SPENT_CONFIRMED" and sp_bh >= RUNE_BLOCK:
                                    confs = max(confs, confirmed_depth(sp_bh, eff_tip))
                                break
            if seen_on_l1:
                with self.db.write_tx() as cur:
                    cur_w = cur.execute(
                        "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                        (w_row["withdrawal_id"],),
                    ).fetchone()
                    if cur_w is not None and cur_w["status"] == "PREPARED":
                        self.db.reconcile_post_snapshot_prepared_withdrawal_db(
                            cur, cur_w, self.bank.channel_priv32, now_ts,
                            cfg=self.cfg, confirmed_l1=(confs >= MIN_L1_CONFIRMATIONS),
                        )

        for ch_row in presigned_chs:
            f_tx = str(ch_row["funding_txid"] or "").strip().lower()
            f_vo = int(ch_row["funding_vout"])
            if not is_hex64(f_tx) or f_vo < 0:
                continue
            sp_st, _, _ = self.node.check_outspend(f_tx, f_vo)
            seen_ch = sp_st in ("UNSPENT", "SPENT_MEMPOOL", "SPENT_CONFIRMED")
            if not seen_ch and (
                self.node.get_tx_confirmations_pruned_safe(f_tx) > 0
                or bool(self.node.fetch_raw_tx_safe(f_tx))
            ):
                seen_ch = True
            if seen_ch:
                if hasattr(self.bank, "_invalidate_funding_unspent_cache"):
                    self.bank._invalidate_funding_unspent_cache(f_tx, f_vo)
                with self.db.write_tx() as cur:
                    cur_ch = cur.execute(
                        "SELECT * FROM channels WHERE channel_id = ?",
                        (ch_row["channel_id"],),
                    ).fetchone()
                    if cur_ch is not None and cur_ch["status"] in ("PRESIGNED", "PRESIGNED_DUAL"):
                        self.db.reconcile_post_snapshot_presigned_channel_db(cur, cur_ch, now_ts)

    def sync_vault_startup_spends(self):
        """Walks up to 32 post-restore / post-crash Vault spend hops before unlocking live traffic."""
        with self._startup_sync_lock:
            if getattr(self.bank, "_startup_vault_synced", False):
                return True
            try:
                nah_tip, btc_tip = self.node.live_tips(force=True)
            except Exception:
                return False
            if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
                return False

            eff_tip = min(nah_tip, btc_tip)
            now_ts = int(time.time())
            try:
                self._reconcile_post_snapshot_prepared_items(eff_tip, now_ts)

                walked_txids = set()
                retried_raw_miss = set()
                for hop_idx in range(MAX_SNAPSHOT_WALK_HOPS):
                    with self.db.read_cursor() as rcur:
                        v_rows = [dict(r) for r in rcur.execute("SELECT * FROM vault_utxos").fetchall()]
                        s_rows = [dict(r) for r in rcur.execute("SELECT * FROM sat_utxos").fetchall()]
                        known_txids = self._collect_known_station_txids_ro(rcur) | walked_txids

                    v_map = {r["outpoint"]: r for r in v_rows}
                    s_map = {r["outpoint"]: r for r in s_rows}
                    specs = [
                        (r["txid"], int(r["vout"]))
                        for r in (*v_rows, *s_rows)
                        if is_hex64(r["txid"]) and int(r["vout"]) >= 0
                    ]
                    if not specs:
                        break

                    sp_batch = self.node.check_outspends_batch(specs)
                    unknown_spenders = collections.OrderedDict()
                    for op, (sp_st, sp_tx, sp_bh) in sp_batch.items():
                        if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and is_hex64(sp_tx) and sp_tx not in known_txids:
                            prev = unknown_spenders.get(sp_tx)
                            unknown_spenders[sp_tx] = (
                                sp_st if (prev is None or sp_st == "SPENT_CONFIRMED") else prev[0],
                                max(int(sp_bh), int(prev[1]) if prev else 0),
                            )

                    if not unknown_spenders:
                        break

                    progressed = False
                    saw_retryable_miss = False
                    for sp_tx, (sp_st, sp_bh) in unknown_spenders.items():
                        raw_hex = self.node.fetch_raw_tx_safe(sp_tx, block_height=sp_bh)
                        if not raw_hex and sp_tx not in retried_raw_miss:
                            retried_raw_miss.add(sp_tx)
                            raw_hex = self.node.fetch_raw_tx_safe(sp_tx, block_height=sp_bh)
                        if not raw_hex:
                            saw_retryable_miss = True
                            continue
                        try:
                            ptx = parse_raw_segwit_tx(raw_hex, consensus_permissive=True)
                        except ValueError:
                            walked_txids.add(sp_tx)
                            continue
                        # Only mark sp_tx walked after raw_hex is retrieved and parsed
                        walked_txids.add(sp_tx)

                        in_v_nah, in_v_sats = 0, 0
                        ext_nah = 0
                        all_inputs_vault = True
                        all_inputs_trusted = True
                        all_nah_known = True
                        max_unconf_depth = 0

                        for in_tx, in_vo, _ in ptx["inputs"]:
                            iop = f"{in_tx}:{int(in_vo)}"
                            if iop in v_map:
                                vr = v_map[iop]
                                in_v_nah += int(vr["nah_amount"])
                                in_v_sats += int(vr["sats_value"])
                                if not int(vr["confirmed_l1"]):
                                    max_unconf_depth = max(max_unconf_depth, int(vr["mempool_depth"]))
                                    if not int(vr["trusted_internal"]):
                                        all_inputs_trusted = False
                            elif iop in s_map:
                                sr = s_map[iop]
                                in_v_sats += int(sr["sats_value"])
                            else:
                                all_inputs_vault = False
                                all_inputs_trusted = False
                                q_ext = self.node.query_confirmed_spent_input_nah(in_tx, int(in_vo))
                                if q_ext is None:
                                    all_nah_known = False
                                else:
                                    ext_nah += int(q_ext)

                        if in_v_nah <= 0 and in_v_sats <= 0:
                            continue

                        confs = self.node.get_tx_confirmations_pruned_safe(sp_tx)
                        if sp_st == "SPENT_CONFIRMED" and sp_bh >= RUNE_BLOCK:
                            confs = max(confs, confirmed_depth(sp_bh, eff_tip))
                        is_conf_3 = (confs >= MIN_L1_CONFIRMATIONS)
                        next_depth = 0 if is_conf_3 else (max_unconf_depth + 1)

                        try:
                            spend_info = inspect_unknown_vault_spend_tx(
                                raw_hex,
                                in_v_nah,
                                in_v_sats,
                                self.bank.vault_pubkey32,
                                all_inputs_vault=all_inputs_vault,
                                forbidden_addrs=self.bank._forbidden_user_addrs,
                                all_inputs_trusted=all_inputs_trusted,
                                next_mempool_depth=next_depth,
                                external_input_nah=ext_nah,
                                all_inputs_nah_known=all_nah_known,
                            )
                        except ValueError:
                            continue

                        cand_vouts = sorted({
                            int(o["vout"])
                            for o in (
                                *(spend_info.get("vault_nah_outputs") or ()),
                                *(spend_info.get("vault_sat_outputs") or ()),
                                *(spend_info.get("all_vault_spk_outputs") or ()),
                            )
                            if isinstance(o, dict) and "vout" in o
                        })
                        keep_vouts = set()
                        if cand_vouts:
                            out_sp = self.node.check_outspends_batch([(sp_tx, vo) for vo in cand_vouts])
                            for vo in cand_vouts:
                                ost, child_tx, child_bh = out_sp.get(f"{sp_tx}:{vo}", ("UNSPENT", "", 0))
                                if ost == "UNSPENT":
                                    keep_vouts.add(vo)
                                elif (
                                    ost in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
                                    and is_hex64(child_tx)
                                    and child_tx not in known_txids
                                    and (hop_idx + 1) < MAX_SNAPSHOT_WALK_HOPS
                                    and bool(self.node.fetch_raw_tx_safe(child_tx, block_height=child_bh))
                                ):
                                    keep_vouts.add(vo)

                        with self.db.write_tx() as cur:
                            if self.db.reconcile_post_snapshot_vault_spend_tx_db(
                                cur, spend_info, keep_vouts, is_conf_3,
                                self.bank.channel_priv32, now_ts, cfg=self.cfg,
                            ):
                                progressed = True

                    if not progressed:
                        if saw_retryable_miss and not getattr(self.node, "is_pruned_rpc_only", False):
                            return False
                        break

                if not self.sync_vault_and_prune(force=True):
                    return False
                self.heal_inflight_and_confirmations()
                self.db.mark_startup_reconcile_complete()
                self.bank.set_startup_vault_synced(True)
                return True
            except Exception as exc:
                self._log_warn("STARTUP_SYNC", str(exc))
                return False

    def sync_vault_and_prune(self, force=False):
        """Reconciles 3-conf Vault nah & BTC coins, Cold/bootstrap/reorged inflows, blacklists & 30-day rows."""
        with self._sync_lock:
            now_m = time.monotonic()
            if not force and self._last_vault_sync_mono > 0.0 and (now_m - self._last_vault_sync_mono) < VAULT_SYNC_MIN_INTERVAL_SEC:
                return True
            need_sat_scan = bool(
                force
                or self._last_sat_scan_mono == 0.0
                or (now_m - self._last_sat_scan_mono) >= SAT_FULL_SCAN_INTERVAL_SEC
            )
            now_pre = int(time.time())

            with self.db.read_cursor() as rcur:
                known_vault_rows = [
                    dict(r) for r in rcur.execute(
                        "SELECT outpoint, txid, vout, confirmed_l1, origin_id, mempool_depth FROM vault_utxos"
                    ).fetchall()
                ]
                known_sat_rows = [
                    dict(r) for r in rcur.execute(
                        "SELECT outpoint, txid, vout, confirmed_l1, origin_id FROM sat_utxos"
                    ).fetchall()
                ]
                blacklist_rows = [
                    dict(r) for r in rcur.execute(
                        "SELECT outpoint, created_at, last_checked_at FROM blacklisted_outpoints "
                        "WHERE last_checked_at <= ? ORDER BY last_checked_at ASC LIMIT ?",
                        (now_pre - BLACKLIST_RECHECK_INTERVAL_SECONDS, BLACKLIST_CHECK_BATCH_LIMIT),
                    ).fetchall()
                ]
                unclaimed_inflow_rows = [
                    dict(r) for r in rcur.execute(
                        "SELECT outpoint, txid, vout, nah_amount, sats_value "
                        "FROM external_vault_inflows WHERE claimed_deposit_id = ''"
                    ).fetchall()
                ]
                tombstone_ops = {r[0] for r in rcur.execute("SELECT outpoint FROM spent_outpoints").fetchall()}
                existing_inflows = {r[0] for r in rcur.execute("SELECT outpoint FROM external_vault_inflows").fetchall()}
                deposit_ops = {r[0] for r in rcur.execute("SELECT outpoint FROM l1_deposits").fetchall()}
                known_station_txids = self._collect_known_station_txids_ro(rcur)
                had_prior_activity = self.db.has_prior_user_activity_ro(rcur)

            known_sat_ops = [r["outpoint"] for r in known_sat_rows]
            confirmed_nah, confirmed_sats = self.node.fetch_vault_l1_utxos(
                self.bank.vault_address,
                known_sat_ops=known_sat_ops,
                need_sat_scan=need_sat_scan,
            )
            if confirmed_nah is None or (need_sat_scan and confirmed_sats is None):
                return False

            _, btc_tip = self.node.live_tips()
            conf_nah_ops = {it[0] for it in confirmed_nah}
            conf_sat_ops = {it[0] for it in (confirmed_sats or ())}
            known_vault_ops = {r["outpoint"] for r in known_vault_rows}

            revived_vault_ops = [
                op for op in (conf_nah_ops | conf_sat_ops) if op in tombstone_ops
            ]

            spent_nah_ops, spent_sat_ops = [], []
            evicted_snap_ops, spent_snap_ops = [], []

            for vr in known_vault_rows:
                op = vr["outpoint"]
                if op in conf_nah_ops:
                    continue
                is_snap = str(vr["origin_id"] or "").startswith("snap_")
                try:
                    sp_st, _, _ = self.node.check_outspend(vr["txid"], int(vr["vout"]))
                except ValueError:
                    continue
                if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                    spent_nah_ops.append(op)
                    if is_snap:
                        spent_snap_ops.append(op)
                elif sp_st == "TX_MISSING" and (
                    is_snap
                    or not int(vr["confirmed_l1"])
                    or int(vr["mempool_depth"]) >= REORG_DEMOTED_MEMPOOL_DEPTH
                ):
                    if is_snap:
                        evicted_snap_ops.append(op)
                    elif self.safety_guard is None or self.safety_guard.is_tx_missing_on_l1(vr["txid"], int(vr["vout"])):
                        spent_nah_ops.append(op)

            if confirmed_sats is not None:
                for sr in known_sat_rows:
                    op = sr["outpoint"]
                    if op in conf_sat_ops:
                        continue
                    orig = str(sr["origin_id"] or "")
                    is_snap = orig.startswith("snap_")
                    try:
                        sp_st, _, _ = self.node.check_outspend(sr["txid"], int(sr["vout"]))
                    except ValueError:
                        continue
                    if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                        spent_sat_ops.append(op)
                        if is_snap:
                            spent_snap_ops.append(op)
                    elif sp_st == "TX_MISSING" and (is_snap or not int(sr["confirmed_l1"]) or orig.startswith("reorg_")):
                        if is_snap:
                            evicted_snap_ops.append(op)
                        elif self.safety_guard is None or self.safety_guard.is_tx_missing_on_l1(sr["txid"], int(sr["vout"])):
                            spent_sat_ops.append(op)

            # Detect unclaimed inflows that reorged below 3 confirmations (while preserving confirmed rolled-over inflows)
            spent_nah_set = set(spent_nah_ops)
            stale_unclaimed_inflows = []
            for inf_r in unclaimed_inflow_rows:
                iop = inf_r["outpoint"]
                if iop in conf_nah_ops or iop in tombstone_ops or iop in spent_nah_set:
                    continue
                try:
                    sp_inf, _, _ = self.node.check_outspend(inf_r["txid"], int(inf_r["vout"]))
                except ValueError:
                    continue
                if sp_inf in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                    spent_nah_ops.append(iop)
                    spent_nah_set.add(iop)
                    continue
                v_st, _ = self.node.verify_l1_deposit_utxo(
                    inf_r["txid"], int(inf_r["vout"]), self.bank.vault_address,
                    int(inf_r["sats_value"]), int(inf_r["nah_amount"]),
                    allow_spent=False,
                )
                if v_st != "ACTIVE":
                    stale_unclaimed_inflows.append(iop)

            operator_funding_ops = []
            hold_exempt_ops = []
            cold_addr = str(self.bank.cold_address or "").strip()
            has_cold = bool(cold_addr and cold_addr != DEFAULT_COLD_ADDRESS)
            cold_tx_cache = {}

            for op, tx_l, _, _, _ in confirmed_nah:
                if op in known_vault_ops or op in existing_inflows or op in deposit_ops or tx_l in known_station_txids:
                    continue
                if not had_prior_activity:
                    hold_exempt_ops.append(op)
                if has_cold:
                    if tx_l not in cold_tx_cache:
                        try:
                            cold_tx_cache[tx_l] = bool(self.node.is_tx_funded_by_address(tx_l, cold_addr))
                        except Exception:
                            cold_tx_cache[tx_l] = False
                    if cold_tx_cache[tx_l]:
                        operator_funding_ops.append(op)
                        if op not in hold_exempt_ops:
                            hold_exempt_ops.append(op)

            now_ts = int(time.time())
            confirmed_spent_bl = []
            checked_unspent_bl = []
            missing_abandoned_bl = []
            for br in blacklist_rows:
                b_op = br["outpoint"]
                tl, vi = extract_utxo_txid_vout(b_op)
                if not tl or vi < 0:
                    missing_abandoned_bl.append(b_op)
                    continue
                try:
                    sp_st, _, sp_bh = self.node.check_outspend(tl, vi)
                except ValueError:
                    continue
                if sp_st == "SPENT_CONFIRMED" and (
                    sp_bh == 0 or (btc_tip >= RUNE_BLOCK and confirmed_depth(sp_bh, btc_tip) >= MIN_L1_CONFIRMATIONS)
                ):
                    confirmed_spent_bl.append(b_op)
                elif sp_st == "TX_MISSING" and (now_ts - int(br["created_at"])) >= ABANDONED_BLACKLIST_PRUNE_SECONDS:
                    missing_abandoned_bl.append(b_op)
                else:
                    checked_unspent_bl.append(b_op)

            self.db.prune_and_reconcile_l1(
                now_ts,
                confirmed_nah,
                confirmed_sats if confirmed_sats is not None else [],
                spent_nah_ops=spent_nah_ops,
                spent_sat_ops=spent_sat_ops,
                revived_vault_ops=revived_vault_ops,
                confirmed_spent_blacklists=confirmed_spent_bl,
                checked_unspent_blacklists=checked_unspent_bl,
                missing_abandoned_blacklists=missing_abandoned_bl,
                evicted_snap_ops=evicted_snap_ops,
                spent_snap_ops=spent_snap_ops,
                operator_funding_ops=operator_funding_ops,
                hold_exempt_ops=hold_exempt_ops,
                stale_unclaimed_inflow_ops=stale_unclaimed_inflows,
                transfers_ring_limit=int(self.cfg.max_transfers_ring_buffer),
                dual_lock_sec=int(self.cfg.prep_lock_seconds),
                micro_tx_threshold_nah=int(self.cfg.pocket_micro_tx_threshold_nah),
                cfg=self.cfg,
            )

            end_m = time.monotonic()
            self._last_vault_sync_mono = end_m
            if need_sat_scan and confirmed_sats is not None:
                self._last_sat_scan_mono = end_m
            if (end_m - self._last_hourly_maint_mono) >= HOURLY_MAINTENANCE_INTERVAL_SEC:
                self._last_hourly_maint_mono = end_m
                self.db.run_hourly_maintenance()
            self.bank.session_pool.sweep_expired()
            return True

    # === 3. IN-FLIGHT DEPOSIT, CHANNEL, WITHDRAWAL, VAULT TX & HTLC HEALING ===
    def _heal_confirming_deposits(self, now_ts):
        """Credits 3-conf Pocket deposits while re-verifying L1 depth on both unrolled and rolled-over inflows."""
        with self.db.read_cursor() as rcur:
            deps = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM l1_deposits WHERE status = 'CONFIRMING_L1'"
                ).fetchall()
            ]
            if not deps:
                return
            inflows_by_op = {}
            rolled_over_ops = set()
            for dep in deps:
                dop = dep["outpoint"]
                inf = rcur.execute(
                    "SELECT nah_amount, sats_value, claimed_deposit_id, discovered_at "
                    "FROM external_vault_inflows WHERE outpoint = ?",
                    (dop,),
                ).fetchone()
                if inf is not None:
                    inflows_by_op[dop] = dict(inf)
                if rcur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (dop,)).fetchone():
                    rolled_over_ops.add(dop)

        for dep in deps:
            op = dep["outpoint"]
            tx_l, vo_i = dep["txid"], int(dep["vout"])

            inf = inflows_by_op.get(op)
            if inf is not None:
                is_rolled_over = (op in rolled_over_ops)
                if is_rolled_over:
                    try:
                        v_st_ro, _, coin_unspent = verify_rolled_over_inflow_l1(
                            self.node, self.bank.vault_address,
                            tx_l, vo_i, int(dep["sats_value"]), int(dep["amount_nah"]),
                            discovered_at=int(inf.get("discovered_at", 0)),
                            now_ts=now_ts,
                        )
                    except ValueError:
                        continue
                    if v_st_ro == "CONFIRMING_L1":
                        if dep["raw_tx_hex"]:
                            try:
                                if self.node.check_outspend(tx_l, vo_i)[0] == "TX_MISSING":
                                    if self.node.broadcast_tx_hex(dep["raw_tx_hex"])[0] == "REJECTED":
                                        with self.db.write_tx() as cur:
                                            self.db.fail_l1_deposit_db(cur, dep["deposit_id"], now_ts)
                            except ValueError:
                                pass
                        continue
                    if v_st_ro == "INVALID_FUNDING":
                        with self.db.write_tx() as cur:
                            self.db.fail_l1_deposit_db(cur, dep["deposit_id"], now_ts)
                        continue
                else:
                    try:
                        sp_st, _, _ = self.node.check_outspend(tx_l, vo_i)
                    except ValueError:
                        continue
                    if sp_st == "TX_MISSING":
                        if dep["raw_tx_hex"]:
                            if self.node.broadcast_tx_hex(dep["raw_tx_hex"])[0] == "REJECTED":
                                with self.db.write_tx() as cur:
                                    self.db.fail_l1_deposit_db(cur, dep["deposit_id"], now_ts)
                        continue
                    v_st_live, _ = self.node.verify_l1_deposit_utxo(
                        tx_l, vo_i, self.bank.vault_address,
                        int(dep["sats_value"]), int(dep["amount_nah"]),
                        allow_spent=True,
                    )
                    if v_st_live == "CONFIRMING_L1":
                        continue
                    if v_st_live == "INVALID_FUNDING":
                        with self.db.write_tx() as cur:
                            self.db.fail_l1_deposit_db(cur, dep["deposit_id"], now_ts)
                        continue
                    coin_unspent = sp_st not in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")

                with self.db.write_tx() as cur:
                    cur_dep = cur.execute(
                        "SELECT * FROM l1_deposits WHERE deposit_id = ?",
                        (dep["deposit_id"],),
                    ).fetchone()
                    if cur_dep is None or cur_dep["status"] != "CONFIRMING_L1":
                        continue
                    cur_inf = cur.execute(
                        "SELECT nah_amount, sats_value, claimed_deposit_id "
                        "FROM external_vault_inflows WHERE outpoint = ?",
                        (op,),
                    ).fetchone()
                    if cur_inf is None:
                        continue
                    claimed_by = str(cur_inf["claimed_deposit_id"] or "").strip()
                    if claimed_by and claimed_by != cur_dep["deposit_id"]:
                        self.db.fail_l1_deposit_db(cur, cur_dep["deposit_id"], now_ts)
                    elif (
                        int(cur_inf["nah_amount"]) == int(cur_dep["amount_nah"])
                        and int(cur_inf["sats_value"]) == int(cur_dep["sats_value"])
                    ):
                        self.db.credit_confirmed_l1_deposit_db(
                            cur, cur_dep, self.bank.channel_priv32, now_ts,
                            dual_lock_sec=int(self.cfg.prep_lock_seconds),
                            cfg=self.cfg, coin_unspent_on_l1=coin_unspent,
                        )
                    else:
                        self.db.fail_l1_deposit_db(cur, cur_dep["deposit_id"], now_ts)
                continue

            try:
                sp_st, _, _ = self.node.check_outspend(tx_l, vo_i)
            except ValueError:
                continue

            if sp_st == "TX_MISSING" and dep["raw_tx_hex"]:
                b_st, _ = self.node.broadcast_tx_hex(dep["raw_tx_hex"])
                if b_st == "REJECTED":
                    with self.db.write_tx() as cur:
                        self.db.fail_l1_deposit_db(cur, dep["deposit_id"], now_ts)
                    continue

            coin_unspent = sp_st not in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
            st, _ = self.node.verify_l1_deposit_utxo(
                tx_l, vo_i, self.bank.vault_address,
                int(dep["sats_value"]), int(dep["amount_nah"]),
                allow_spent=True,
            )
            if st == "ACTIVE":
                with self.db.write_tx() as cur:
                    cur_dep = cur.execute(
                        "SELECT * FROM l1_deposits WHERE deposit_id = ?",
                        (dep["deposit_id"],),
                    ).fetchone()
                    if cur_dep is not None and cur_dep["status"] == "CONFIRMING_L1":
                        self.db.credit_confirmed_l1_deposit_db(
                            cur, cur_dep, self.bank.channel_priv32, now_ts,
                            dual_lock_sec=int(self.cfg.prep_lock_seconds),
                            cfg=self.cfg, coin_unspent_on_l1=coin_unspent,
                        )
            elif st == "INVALID_FUNDING" or (
                sp_st == "TX_MISSING" and not dep["raw_tx_hex"] and (now_ts - int(dep["created_at"])) > 86_400
            ):
                with self.db.write_tx() as cur:
                    self.db.fail_l1_deposit_db(cur, dep["deposit_id"], now_ts)

    def _inspect_dual_open_inputs_l1(self, ch_row, f_tx, btc_tip=0):
        """Inspects DUAL_OPEN Vault & user inputs, gating rollbacks strictly on 3+-confirmation conflicts."""
        raw_draft = str(ch_row["open_draft_json"] or "").strip()
        draft = {}
        if raw_draft:
            try:
                parsed_d = json.loads(raw_draft)
                if isinstance(parsed_d, dict):
                    draft = parsed_d
            except ValueError:
                draft = {}

        if not draft and not ch_row["pending_funding_hex"]:
            return {
                "unspent_v": [],
                "can_rollback_conflict": False,
                "confirmed_user_conflict": False,
            }

        v_items = [
            m for m in (draft.get("vault_inputs_meta") or draft.get("vault_inputs") or ())
            if isinstance(m, dict) and is_hex64(m.get("txid"))
        ]
        u_items = [
            m for m in (draft.get("user_inputs_meta") or ())
            if isinstance(m, dict) and is_hex64(m.get("txid"))
        ]
        v_ops_set = {f"{str(m['txid']).lower()}:{int(m['vout'])}" for m in v_items}
        u_specs = [(str(m["txid"]).lower(), int(m["vout"])) for m in u_items]
        if not u_specs and ch_row["pending_funding_hex"]:
            try:
                ptx = parse_raw_segwit_tx(ch_row["pending_funding_hex"], consensus_permissive=True)
                for in_tx, in_vo, _ in ptx["inputs"]:
                    op_k = f"{str(in_tx).lower()}:{int(in_vo)}"
                    if op_k not in v_ops_set:
                        u_specs.append((str(in_tx).lower(), int(in_vo)))
            except ValueError:
                pass

        tip = int(btc_tip or 0)

        def _is_3conf_conflict(ist, isp_tx, isp_bh):
            if ist != "SPENT_CONFIRMED" or not is_hex64(isp_tx) or isp_tx == f_tx:
                return False
            if int(isp_bh or 0) >= RUNE_BLOCK and tip >= RUNE_BLOCK:
                return confirmed_depth(isp_bh, tip) >= MIN_L1_CONFIRMATIONS
            return int(self.node.get_tx_confirmations_pruned_safe(isp_tx)) >= MIN_L1_CONFIRMATIONS

        unspent_v = []
        seen_on_l1 = False
        unaccounted_v = False
        confirmed_v_conflict = False
        confirmed_u_conflict = False
        v_parent_reverted = False

        for m in v_items:
            try:
                sp_st, sp_tx, sp_bh = self.node.check_outspend(
                    m["txid"], int(m["vout"]), candidate_txids=(f_tx,)
                )
            except ValueError:
                return {
                    "unspent_v": unspent_v,
                    "can_rollback_conflict": False,
                    "confirmed_user_conflict": False,
                }
            if sp_st == "UNSPENT":
                unspent_v.append(m)
            elif sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and sp_tx == f_tx:
                seen_on_l1 = True
            elif sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and is_hex64(sp_tx) and sp_tx != f_tx:
                if _is_3conf_conflict(sp_st, sp_tx, sp_bh):
                    confirmed_v_conflict = True
                else:
                    unaccounted_v = True
            elif (
                sp_st == "TX_MISSING"
                and (
                    (not int(m.get("confirmed_l1", 1)) and self.safety_guard is not None and self.safety_guard.is_unconfirmed_vault_input_reverted(m))
                    or (not getattr(self.node, "is_pruned_rpc_only", False) and (self.safety_guard is None or self.safety_guard.is_tx_missing_on_l1(m["txid"], int(m["vout"]))))
                )
            ):
                v_parent_reverted = True
            else:
                unaccounted_v = True

        for utx, uvo in u_specs:
            try:
                ist, isp_tx, isp_bh = self.node.check_outspend(
                    utx, uvo, candidate_txids=(f_tx,)
                )
            except ValueError:
                return {
                    "unspent_v": unspent_v,
                    "can_rollback_conflict": False,
                    "confirmed_user_conflict": False,
                }
            if ist in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and isp_tx == f_tx:
                seen_on_l1 = True
            elif _is_3conf_conflict(ist, isp_tx, isp_bh):
                confirmed_u_conflict = True

        can_rb = bool(
            not seen_on_l1
            and not unaccounted_v
            and (confirmed_u_conflict or confirmed_v_conflict or v_parent_reverted)
        )
        return {
            "unspent_v": unspent_v,
            "can_rollback_conflict": can_rb,
            "confirmed_user_conflict": confirmed_u_conflict,
        }

    def _heal_confirming_channels(self, now_ts):
        with self.db.read_cursor() as rcur:
            chs = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM channels WHERE status = 'CONFIRMING_L1'"
                ).fetchall()
            ]
        if not chs:
            return

        _, btc_tip = self.node.live_tips()

        for ch in chs:
            cid = ch["channel_id"]
            f_tx, f_vo = ch["funding_txid"], int(ch["funding_vout"])
            is_dual = int(ch["inbound_grant_nah"]) > 0
            cands = tuple(
                t for t in (ch["latest_user_txid"], ch["latest_station_txid"], ch["closing_txid"])
                if is_hex64(t)
            )

            try:
                sp_st, _, _ = self.node.check_outspend(f_tx, f_vo, candidate_txids=cands)
            except ValueError:
                continue

            if sp_st == "TX_MISSING" and ch["pending_funding_hex"]:
                b_st, _ = self.node.broadcast_tx_hex(ch["pending_funding_hex"])
                if b_st == "ACCEPTED":
                    continue
                if not is_dual and b_st == "REJECTED":
                    with self.db.write_tx() as cur:
                        self.db.rollback_single_open_db(cur, cid, now_ts, cfg=self.cfg)
                    continue

            if (
                not is_dual
                and sp_st == "TX_MISSING"
                and not ch["pending_funding_hex"]
                and (now_ts - int(ch["created_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS
            ):
                if (
                    self.node.get_tx_confirmations_pruned_safe(f_tx) == 0
                    and not self.node.fetch_raw_tx_safe(f_tx)
                    and all(self.node.get_tx_confirmations_pruned_safe(ct) == 0 for ct in cands)
                ):
                    with self.db.write_tx() as cur:
                        self.db.rollback_single_open_db(cur, cid, now_ts, cfg=self.cfg)
                    continue

            v_st, _ = self.node.verify_funding_utxo(
                f_tx, f_vo, ch["funding_address"],
                int(ch["funding_sats"]), int(ch["total_nah"]),
            )
            if v_st == "ACTIVE":
                if hasattr(self.bank, "_invalidate_funding_unspent_cache"):
                    self.bank._invalidate_funding_unspent_cache(f_tx, f_vo)
                with self.db.write_tx() as cur:
                    cur_ch = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                    if cur_ch is not None and cur_ch["status"] == "CONFIRMING_L1":
                        if is_dual:
                            self.db.finalize_confirmed_dual_open_db(
                                cur, cur_ch, self.bank.channel_priv32, now_ts,
                                activate_channel=True,
                            )
                        else:
                            cur.execute(
                                "UPDATE channels SET status = 'ACTIVE', pending_funding_hex = '', "
                                "open_draft_json = '', updated_at = ? "
                                "WHERE channel_id = ? AND status = 'CONFIRMING_L1'",
                                (now_ts, cid),
                            )
                            cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))
            elif v_st == "INVALID_FUNDING":
                insp_d = self._inspect_dual_open_inputs_l1(ch, f_tx, btc_tip=btc_tip) if is_dual else None
                with self.db.write_tx() as cur:
                    cur_ch = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                    if cur_ch is not None and cur_ch["status"] == "CONFIRMING_L1":
                        if is_dual:
                            self.db.rollback_dual_open_db(
                                cur, cur_ch, False, now_ts,
                                unspent_vault_meta=insp_d["unspent_v"], cfg=self.cfg,
                            )
                        else:
                            self.db.rollback_single_open_db(cur, cid, now_ts, cfg=self.cfg)
            elif is_dual and sp_st == "TX_MISSING":
                # Only rollback a broadcast DUAL_OPEN once a conflicting input spend reaches 3+ confirmations
                insp_d = self._inspect_dual_open_inputs_l1(ch, f_tx, btc_tip=btc_tip)
                if not insp_d["can_rollback_conflict"]:
                    continue
                if (
                    self.node.get_tx_confirmations_pruned_safe(f_tx) > 0
                    or bool(self.node.fetch_raw_tx_safe(f_tx))
                    or self.node.check_outspend(f_tx, f_vo)[0] != "TX_MISSING"
                ):
                    continue
                with self.db.write_tx() as cur:
                    cur_ch = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                    if cur_ch is not None and cur_ch["status"] == "CONFIRMING_L1":
                        self.db.rollback_dual_open_db(
                            cur, cur_ch, insp_d["confirmed_user_conflict"], now_ts,
                            unspent_vault_meta=insp_d["unspent_v"], cfg=self.cfg,
                        )
            elif not is_dual and sp_st == "TX_MISSING" and ch["pending_funding_hex"]:
                try:
                    ptx = parse_raw_segwit_tx(ch["pending_funding_hex"], consensus_permissive=True)
                except ValueError:
                    continue
                conflict_found = False
                for in_tx, in_vo, _ in ptx["inputs"]:
                    try:
                        ist, isp_tx, _ = self.node.check_outspend(in_tx, int(in_vo), candidate_txids=(f_tx,))
                    except ValueError:
                        continue
                    if ist in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and is_hex64(isp_tx) and isp_tx != f_tx:
                        conflict_found = True
                        break
                if conflict_found and self.node.check_outspend(f_tx, f_vo)[0] == "TX_MISSING":
                    with self.db.write_tx() as cur:
                        self.db.rollback_single_open_db(cur, cid, now_ts, cfg=self.cfg)

    @staticmethod
    def _promote_confirmed_withdrawal_db(cur, wid):
        cur.execute(
            "UPDATE pending_withdrawals SET status = 'CONFIRMED_L1', raw_tx_hex = '' "
            "WHERE withdrawal_id = ? AND status IN ('BROADCASTING', 'COMPLETED')",
            (wid,),
        )
        cur.execute(
            "UPDATE vault_utxos SET confirmed_l1 = 1, mempool_depth = 0, "
            "trusted_internal = 1, origin_id = '' "
            "WHERE origin_id = ? AND mempool_depth < ?",
            (wid, REORG_DEMOTED_MEMPOOL_DEPTH),
        )
        cur.execute(
            "UPDATE sat_utxos SET confirmed_l1 = 1, origin_id = '' "
            "WHERE origin_id = ? AND origin_id NOT LIKE 'reorg_%'",
            (wid,),
        )
        cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))

    def _heal_pending_withdrawals(self, now_ts):
        with self.db.read_cursor() as rcur:
            wds = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM pending_withdrawals WHERE status IN ('BROADCASTING', 'COMPLETED')"
                ).fetchall()
            ]
        if not wds:
            return

        _, btc_tip = self.node.live_tips()

        for w in wds:
            wid = w["withdrawal_id"]
            w_tx = str(w["txid"] or "").strip().lower()
            if not is_hex64(w_tx):
                continue

            confs = self.node.get_tx_confirmations_pruned_safe(w_tx)
            if confs >= MIN_L1_CONFIRMATIONS:
                if w["status"] == "BROADCASTING":
                    self.bank.resolve_broadcasting_withdrawal(w, "ACCEPTED", w_tx)
                with self.db.write_tx() as cur:
                    self._promote_confirmed_withdrawal_db(cur, wid)
                continue

            probe_vo = _first_spendable_vout(w["raw_tx_hex"], default_vout=1)
            try:
                sp_st, _, _ = self.node.check_outspend(w_tx, probe_vo)
            except ValueError:
                continue

            if sp_st in ("UNSPENT", "SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                if w["status"] == "BROADCASTING":
                    self.bank.resolve_broadcasting_withdrawal(w, "ACCEPTED", w_tx)
                continue

            if sp_st != "TX_MISSING":
                continue

            if w["raw_tx_hex"]:
                with self.bank.broadcast_guard(f"wd:{wid}"):
                    b_st, b_msg = self.node.broadcast_tx_hex(w["raw_tx_hex"])
                if b_st == "ACCEPTED":
                    if w["status"] == "BROADCASTING":
                        self.bank.resolve_broadcasting_withdrawal(w, "ACCEPTED", b_msg)
                    continue

            insp = self.bank.inspect_withdrawal_inputs_l1(w, btc_tip=btc_tip)
            if insp is None:
                continue

            if insp["seen_on_l1"]:
                if w["status"] == "BROADCASTING":
                    self.bank.resolve_broadcasting_withdrawal(w, "ACCEPTED", w_tx)
                if int(insp["max_seen_confs"]) >= MIN_L1_CONFIRMATIONS:
                    with self.db.write_tx() as cur:
                        self._promote_confirmed_withdrawal_db(cur, wid)
                continue

            if insp["pruned_spent_complete"]:
                if w["status"] == "BROADCASTING":
                    self.bank.resolve_broadcasting_withdrawal(w, "ACCEPTED", w_tx)
                if (now_ts - int(w["created_at"])) >= PRUNED_SPENT_FINALITY_SEC:
                    with self.db.write_tx() as cur:
                        self._promote_confirmed_withdrawal_db(cur, wid)
                continue

            # Never revert on 0-to-2-conf conflicts or unaccounted Vault inputs once raw_tx_hex is signed
            if insp["unaccounted_vault_input"]:
                continue
            confirmed_u_conf = bool(insp.get("confirmed_user_conflict", False))
            confirmed_p_conf = bool(insp.get("confirmed_parent_conflict", False))
            parent_rev = bool(insp.get("parent_reverted", False))
            stale_unsigned_missing = bool(
                not w["raw_tx_hex"]
                and not insp.get("user_conflict", False)
                and not insp.get("parent_conflict", False)
                and (now_ts - int(w["created_at"])) > 3_600
            )
            if not (confirmed_u_conf or confirmed_p_conf or parent_rev or stale_unsigned_missing):
                continue
            if self.node.get_tx_confirmations_pruned_safe(w_tx) > 0:
                continue
            try:
                if self.node.check_outspend(w_tx, probe_vo)[0] != "TX_MISSING":
                    continue
            except ValueError:
                continue

            with self.db.write_tx() as cur:
                cur_w = cur.execute(
                    "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                    (wid,),
                ).fetchone()
                if cur_w is not None and cur_w["status"] in ("BROADCASTING", "COMPLETED"):
                    self.db.revert_evicted_withdrawal_db(
                        cur, cur_w, insp["unspent_v_meta"], confirmed_u_conf, now_ts,
                        unspent_vault_sat_meta=insp["unspent_vs_meta"],
                        cfg=self.cfg, unspent_user_sat_ops=insp["unspent_u_ops"],
                    )

    @staticmethod
    def _promote_confirmed_vault_tx_db(cur, vid, now_ts, winning_txid=""):
        if is_hex64(winning_txid):
            cur.execute(
                "UPDATE vault_txs SET txid = ?, status = 'CONFIRMED_L1', raw_tx_hex = '', updated_at = ? "
                "WHERE vtx_id = ? AND status = 'MEMPOOL'",
                (winning_txid.lower(), int(now_ts), vid),
            )
        else:
            cur.execute(
                "UPDATE vault_txs SET status = 'CONFIRMED_L1', raw_tx_hex = '', updated_at = ? "
                "WHERE vtx_id = ? AND status = 'MEMPOOL'",
                (int(now_ts), vid),
            )
        cur.execute(
            "UPDATE vault_utxos SET confirmed_l1 = 1, mempool_depth = 0, "
            "trusted_internal = 1, origin_id = '' "
            "WHERE origin_id = ? AND mempool_depth < ?",
            (vid, REORG_DEMOTED_MEMPOOL_DEPTH),
        )
        cur.execute(
            "UPDATE sat_utxos SET confirmed_l1 = 1, origin_id = '' "
            "WHERE origin_id = ? AND origin_id NOT LIKE 'reorg_%'",
            (vid,),
        )

    def _heal_refund_vault_tx(self, vtx, btc_tip, pruned_only, now_ts):
        vid = vtx["vtx_id"]
        v_tx = str(vtx["txid"] or "").strip().lower()
        cand_txids = [c["txid"] for c in parse_refund_candidates_json(vtx["parent_meta_json"])]
        if is_hex64(v_tx) and v_tx not in cand_txids:
            cand_txids.append(v_tx)

        for ctx in cand_txids:
            if self.node.get_tx_confirmations_pruned_safe(ctx) >= MIN_L1_CONFIRMATIONS:
                with self.db.write_tx() as cur:
                    self._promote_confirmed_vault_tx_db(cur, vid, now_ts, winning_txid=ctx)
                return

        tl, vi = extract_utxo_txid_vout(vtx["parent_outpoint"])
        if not tl or vi < 0:
            return
        try:
            pst, psp_tx, p_bh = self.node.check_outspend(tl, vi, candidate_txids=tuple(cand_txids))
        except ValueError:
            return

        if pst == "SPENT_CONFIRMED":
            if is_hex64(psp_tx) and psp_tx not in cand_txids:
                with self.db.write_tx() as cur:
                    cur_vtx = cur.execute("SELECT * FROM vault_txs WHERE vtx_id = ?", (vid,)).fetchone()
                    if cur_vtx is not None and cur_vtx["status"] == "MEMPOOL":
                        self.db.revert_vault_tx_db(cur, cur_vtx, now_ts)
                return
            confs = (
                confirmed_depth(p_bh, btc_tip)
                if (p_bh >= RUNE_BLOCK and btc_tip >= RUNE_BLOCK)
                else (self.node.get_tx_confirmations_pruned_safe(psp_tx) if is_hex64(psp_tx) else 0)
            )
            if confs >= MIN_L1_CONFIRMATIONS or (pruned_only and (now_ts - int(vtx["updated_at"])) >= PRUNED_SPENT_FINALITY_SEC):
                win_tx = psp_tx if psp_tx in cand_txids else v_tx
                with self.db.write_tx() as cur:
                    self._promote_confirmed_vault_tx_db(cur, vid, now_ts, winning_txid=win_tx)
            return

        if pst == "SPENT_MEMPOOL":
            if is_hex64(psp_tx) and psp_tx not in cand_txids:
                with self.db.write_tx() as cur:
                    cur_vtx = cur.execute("SELECT * FROM vault_txs WHERE vtx_id = ?", (vid,)).fetchone()
                    if cur_vtx is not None and cur_vtx["status"] == "MEMPOOL":
                        self.db.revert_vault_tx_db(cur, cur_vtx, now_ts)
            return

        if pst == "UNSPENT":
            b_st = "UNKNOWN"
            if vtx["raw_tx_hex"]:
                with self.bank.broadcast_guard(f"vtx:{v_tx}"):
                    b_st, _ = self.node.broadcast_tx_hex(vtx["raw_tx_hex"])
                if b_st == "ACCEPTED":
                    return
            if b_st == "REJECTED" or (not vtx["raw_tx_hex"] and (now_ts - int(vtx["updated_at"])) > 3_600):
                with self.db.write_tx() as cur:
                    cur_vtx = cur.execute("SELECT * FROM vault_txs WHERE vtx_id = ?", (vid,)).fetchone()
                    if cur_vtx is not None and cur_vtx["status"] == "MEMPOOL":
                        self.db.revert_vault_tx_db(cur, cur_vtx, now_ts)
            return

        if pst == "TX_MISSING":
            if pruned_only and (now_ts - int(vtx["updated_at"])) >= PRUNED_SPENT_FINALITY_SEC:
                with self.db.write_tx() as cur:
                    self._promote_confirmed_vault_tx_db(cur, vid, now_ts)
            elif not pruned_only and (now_ts - int(vtx["updated_at"])) > 3_600:
                with self.db.write_tx() as cur:
                    cur_vtx = cur.execute("SELECT * FROM vault_txs WHERE vtx_id = ?", (vid,)).fetchone()
                    if cur_vtx is not None and cur_vtx["status"] == "MEMPOOL":
                        self.db.revert_vault_tx_db(cur, cur_vtx, now_ts)

    def _heal_vault_txs(self, now_ts):
        with self.db.read_cursor() as rcur:
            vtxs = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM vault_txs WHERE status = 'MEMPOOL'"
                ).fetchall()
            ]
        if not vtxs:
            return

        _, btc_tip = self.node.live_tips()
        pruned_only = bool(getattr(self.node, "is_pruned_rpc_only", False))

        for vtx in vtxs:
            if vtx["tx_kind"] == "REFUND":
                self._heal_refund_vault_tx(vtx, btc_tip, pruned_only, now_ts)
                continue

            vid = vtx["vtx_id"]
            v_tx = str(vtx["txid"] or "").strip().lower()
            if not is_hex64(v_tx):
                continue

            confs = self.node.get_tx_confirmations_pruned_safe(v_tx)
            if confs >= MIN_L1_CONFIRMATIONS:
                with self.db.write_tx() as cur:
                    self._promote_confirmed_vault_tx_db(cur, vid, now_ts)
                continue

            probe_vo = _first_spendable_vout(
                vtx["raw_tx_hex"],
                default_vout=(0 if vtx["tx_kind"] == "SAT_FANOUT" else 1),
            )
            try:
                sp_st, _, _ = self.node.check_outspend(v_tx, probe_vo)
            except ValueError:
                continue
            if sp_st != "TX_MISSING":
                continue

            b_st = "UNKNOWN"
            if vtx["raw_tx_hex"]:
                with self.bank.broadcast_guard(f"vtx:{v_tx}"):
                    b_st, _ = self.node.broadcast_tx_hex(vtx["raw_tx_hex"])
                if b_st == "ACCEPTED":
                    continue

            parent_ops = [
                p.strip().lower()
                for p in str(vtx["parent_outpoint"] or "").split(",")
                if ":" in p
            ]
            if vtx["parent_meta_json"]:
                try:
                    meta = json.loads(vtx["parent_meta_json"])
                    if isinstance(meta, dict):
                        if isinstance(meta.get("lump"), dict) and meta["lump"].get("outpoint"):
                            parent_ops.append(str(meta["lump"]["outpoint"]).lower())
                        for k in ("nah_inputs", "sats"):
                            for it in (meta.get(k) or ()):
                                if isinstance(it, dict) and it.get("outpoint"):
                                    parent_ops.append(str(it["outpoint"]).lower())
                except ValueError:
                    pass
            parent_ops = list(dict.fromkeys(parent_ops))

            unspent_ops = set()
            reverted_missing_ops = set()
            seen_on_l1 = False
            max_seen_confs = 0
            parent_conflict = False
            unaccounted_parent = False
            check_failed = False

            for pop in parent_ops:
                tl, vi = extract_utxo_txid_vout(pop)
                if not tl or vi < 0:
                    continue
                try:
                    ist, isp_tx, isp_bh = self.node.check_outspend(tl, vi, candidate_txids=(v_tx,))
                except ValueError:
                    check_failed = True
                    break
                if ist == "UNSPENT":
                    unspent_ops.add(f"{tl}:{vi}")
                elif ist in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and isp_tx == v_tx:
                    seen_on_l1 = True
                    if ist == "SPENT_CONFIRMED" and isp_bh >= RUNE_BLOCK and btc_tip >= RUNE_BLOCK:
                        max_seen_confs = max(max_seen_confs, confirmed_depth(isp_bh, btc_tip))
                elif ist in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and is_hex64(isp_tx) and isp_tx != v_tx:
                    parent_conflict = True
                elif (
                    ist == "TX_MISSING"
                    and not pruned_only
                    and (self.safety_guard is None or self.safety_guard.is_tx_missing_on_l1(tl, vi))
                ):
                    reverted_missing_ops.add(f"{tl}:{vi}")
                else:
                    unaccounted_parent = True
            if check_failed:
                continue

            if seen_on_l1:
                if max_seen_confs >= MIN_L1_CONFIRMATIONS:
                    with self.db.write_tx() as cur:
                        self._promote_confirmed_vault_tx_db(cur, vid, now_ts)
                continue

            if (
                pruned_only
                and parent_ops
                and unaccounted_parent
                and not unspent_ops
                and not parent_conflict
            ):
                if (now_ts - int(vtx["created_at"])) >= PRUNED_SPENT_FINALITY_SEC:
                    with self.db.write_tx() as cur:
                        self._promote_confirmed_vault_tx_db(cur, vid, now_ts)
                continue

            if unaccounted_parent and not parent_conflict:
                continue

            stale_missing = bool(not vtx["raw_tx_hex"] and (now_ts - int(vtx["created_at"])) > 3_600)
            if not (b_st == "REJECTED" or parent_conflict or bool(reverted_missing_ops) or stale_missing):
                continue
            if self.node.get_tx_confirmations_pruned_safe(v_tx) > 0 or bool(self.node.fetch_raw_tx_safe(v_tx)):
                continue

            with self.db.write_tx() as cur:
                cur_vtx = cur.execute("SELECT * FROM vault_txs WHERE vtx_id = ?", (vid,)).fetchone()
                if cur_vtx is not None and cur_vtx["status"] == "MEMPOOL":
                    self.db.revert_vault_tx_db(cur, cur_vtx, now_ts, unspent_ops_set=unspent_ops)
                    for mop in reverted_missing_ops:
                        cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (mop,))
                        cur.execute(
                            "DELETE FROM external_vault_inflows WHERE outpoint = ? AND claimed_deposit_id = ''",
                            (mop,),
                        )

    def _heal_expired_htlc_routes(self, now_ts):
        _, btc_tip = self.node.live_tips()
        with self.db.read_cursor() as rcur:
            routes = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM htlc_routes WHERE preimage_hex = '' "
                    "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')"
                ).fetchall()
            ]
        if not routes:
            return

        for rt in routes:
            ph = rt["payment_hash_hex"]
            src = rt["source_type"]
            st = rt["route_status"]
            rcid = str(rt["recipient_channel_id"] or "").strip()
            has_ack = route_has_lock_ack(rt)
            up_cltv = int(rt["upstream_cltv"])
            eff_down = int(rt["downstream_cltv"]) if int(rt["downstream_cltv"]) > 0 else up_cltv

            if src == "POCKET":
                if not is_pocket_htlc_refund_ready(rt, btc_tip, now_ts):
                    continue

                with self.db.write_tx() as cur:
                    cur_rt = cur.execute(
                        "SELECT * FROM htlc_routes WHERE payment_hash_hex = ?",
                        (ph,),
                    ).fetchone()
                    if (
                        cur_rt is None
                        or not is_pocket_htlc_refund_ready(cur_rt, btc_tip, now_ts)
                        or self.db.has_active_downstream_channel_htlc_ro(cur, ph)
                    ):
                        continue
                    self.db.refund_pocket_route_db(cur, cur_rt, now_ts, cfg=self.cfg)
            else:
                # CHANNEL-sourced route: mark DOWNSTREAM_TIMED_OUT once unpulled TTL or downstream CLTV expires
                if st == "DOWNSTREAM_TIMED_OUT":
                    continue
                timed_out = False
                if st == "UPSTREAM_LOCKED" and not has_ack and (rt["dest_station_url"] or rcid):
                    rem_s = unpulled_route_hold_remaining_sec(rt, btc_tip, now_ts)
                    if rem_s == 0 or (now_ts - int(rt["created_at"])) >= BRIDGE_PICKUP_TTL_SECONDS:
                        timed_out = True
                if not timed_out and btc_tip >= RUNE_BLOCK and btc_tip >= eff_down:
                    if not rcid or st == "UPSTREAM_LOCKED":
                        timed_out = True

                if timed_out:
                    with self.db.write_tx() as cur:
                        cur_rt = cur.execute(
                            "SELECT * FROM htlc_routes WHERE payment_hash_hex = ?",
                            (ph,),
                        ).fetchone()
                        if cur_rt is None or cur_rt["preimage_hex"] != "":
                            continue
                        cur_rcid = str(cur_rt["recipient_channel_id"] or "").strip()
                        if cur_rcid:
                            if cur_rt["route_status"] == "DOWNSTREAM_LOCKED":
                                continue
                            ch_live = cur.execute(
                                "SELECT status, htlc_hash_hex, htlc_amount_nah FROM channels WHERE channel_id = ?",
                                (cur_rcid,),
                            ).fetchone()
                            if (
                                ch_live is not None
                                and ch_live["status"] not in TERMINAL_CHANNEL_STATUSES
                                and ch_live["htlc_hash_hex"] == ph
                                and int(ch_live["htlc_amount_nah"]) > 0
                            ):
                                continue
                            cur.execute(
                                "UPDATE htlc_routes SET route_status = 'DOWNSTREAM_TIMED_OUT', updated_at = ? "
                                "WHERE payment_hash_hex = ? AND preimage_hex = '' "
                                "AND route_status = 'UPSTREAM_LOCKED'",
                                (now_ts, ph),
                            )
                        else:
                            cur.execute(
                                "UPDATE htlc_routes SET route_status = 'DOWNSTREAM_TIMED_OUT', updated_at = ? "
                                "WHERE payment_hash_hex = ? AND preimage_hex = '' "
                                "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')",
                                (now_ts, ph),
                            )

    def heal_inflight_and_confirmations(self):
        if not self._healer_lock.acquire(blocking=False):
            return
        try:
            now_ts = int(time.time())
            self.bank.session_pool.sweep_expired()
            self.db.sweep_expired_locks_committed(
                now_ts, dual_lock_sec=int(self.cfg.prep_lock_seconds), cfg=self.cfg
            )
            if not self.bank.is_indexer_synced():
                return
            self._heal_confirming_deposits(now_ts)
            self._heal_confirming_channels(now_ts)
            self._heal_pending_withdrawals(now_ts)
            self._heal_vault_txs(now_ts)
            self._heal_expired_htlc_routes(now_ts)
        finally:
            self._healer_lock.release()

    # === 4. DIRECTORY BEACON, HANDS-OFF TREASURY UPKEEP & COLD EVACUATION ===
    def _commit_and_broadcast_vault_tx(self, tx_kind, plan, meta_json, announced_url=""):
        vtx_id = secrets.token_hex(16)
        now_ts = int(time.time())
        with self.bank.broadcast_guard(f"vtx:{plan['txid']}"):
            with self.db.write_tx() as cur:
                prev_ann = (
                    self.db.get_announced_beacon_url_ro(cur)
                    if tx_kind == "BEACON_ANNOUNCE" else ""
                )
                self.db.commit_vault_tx_db(
                    cur, vtx_id, tx_kind, plan, meta_json, now_ts,
                    dual_lock_sec=int(self.cfg.prep_lock_seconds),
                    announced_url=announced_url,
                )

            b_st, b_msg = self.node.broadcast_tx_hex(plan["raw_hex"])
            if b_st == "REJECTED":
                unspent_ops = set()
                for op in (plan.get("spent_outpoints") or ()):
                    tl, vi = extract_utxo_txid_vout(op)
                    if tl and vi >= 0:
                        try:
                            if self.node.check_outspend(tl, vi)[0] == "UNSPENT":
                                unspent_ops.add(f"{tl}:{vi}")
                        except ValueError:
                            pass
                with self.db.write_tx() as cur:
                    vtx_row = cur.execute(
                        "SELECT * FROM vault_txs WHERE vtx_id = ?",
                        (vtx_id,),
                    ).fetchone()
                    if vtx_row is not None and vtx_row["status"] == "MEMPOOL":
                        self.db.revert_vault_tx_db(
                            cur, vtx_row, int(time.time()), unspent_ops_set=unspent_ops
                        )
                        if tx_kind == "BEACON_ANNOUNCE" and prev_ann:
                            self.db.set_announced_beacon_url_db(cur, prev_ann)
                self._log_warn(tx_kind, f"broadcast rejected ({b_msg})")
                return False, b_msg

        self._log_upkeep(tx_kind, plan["txid"], plan["fee_sats"], extra=announced_url)
        return True, ""

    def announce_l1_beacon(self, feerate_sat_vb=None):
        """Publishes the Station's HTTPS URL to BEACON_ADDRESS if bonded & not already on Bitcoin."""
        raw_pub = str(self.cfg.public_url or "").strip()
        if not raw_pub:
            raise ValueError(
                "Set STATION_PUBLIC_URL in nah_station.env before publishing a Bitcoin directory announcement"
            )
        allow_loop = bool(self.cfg.allow_loopback_peers)
        norm_u = normalize_peer_station_url(raw_pub, allow_loopback_http=allow_loop)
        self.bank.assert_vault_ready()

        with self.db.read_cursor() as rcur:
            db_ann = self.db.get_announced_beacon_url_ro(rcur)
            prev_vtx = rcur.execute(
                "SELECT txid, fee_sats FROM vault_txs "
                "WHERE tx_kind = 'BEACON_ANNOUNCE' AND status != 'REVERTED' "
                "ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
        if db_ann == norm_u:
            return {
                "public_url": norm_u,
                "l1_beacon_address": BEACON_ADDRESS,
                "already_announced": True,
                "txid": (str(prev_vtx["txid"]) if prev_vtx else ""),
                "raw_tx_hex": "",
                "vsize": 0,
                "fee_sats": (int(prev_vtx["fee_sats"]) if prev_vtx else 0),
            }

        if feerate_sat_vb is not None:
            rate = max(self.cfg.relay_feerate_floor(), float(feerate_sat_vb))
        else:
            _, half_h, _ = self.node.feerates()
            rate = max(self.cfg.relay_feerate_floor(), float(half_h))

        with self._treasury_lock:
            now_ts = int(time.time())
            with self.db.read_cursor() as rcur:
                if self.db.get_announced_beacon_url_ro(rcur) == norm_u:
                    return {
                        "public_url": norm_u,
                        "l1_beacon_address": BEACON_ADDRESS,
                        "already_announced": True,
                        "txid": "",
                        "raw_tx_hex": "",
                        "vsize": 0,
                        "fee_sats": 0,
                    }
                conf_vault, conf_sats, tot_liab, _ = self.db.query_confirmed_sweepable_utxos(
                    rcur, now_ts, dual_lock_sec=int(self.cfg.prep_lock_seconds)
                )
                bond_sats = self.db.confirmed_vault_bond_sats(rcur)

            conf_v_nah = sum(int(v["nah_amount"]) for v in conf_vault)
            req_bond_nah = max(int(self.cfg.min_peer_bond_nahs), int(tot_liab))
            if conf_v_nah < req_bond_nah:
                raise ValueError(
                    f"Vault confirmed nah ({conf_v_nah:,} nah) must be at least "
                    f"{req_bond_nah:,} nah before publishing a directory announcement"
                )

            sat_coin, min_chg = select_beacon_sat_coin(
                conf_sats,
                protected_sat_floor=self.cfg.protected_vault_sat_floor(),
                total_vault_bond_sats=bond_sats,
                min_peer_bond_sats=int(self.cfg.min_peer_bond_sats),
                feerate_sat_vb=rate,
            )

            try:
                existing_urls = self.node.fetch_l1_beacon_station_urls()
            except Exception:
                existing_urls = []
            if norm_u in existing_urls:
                with self.db.write_tx() as cur:
                    self.db.set_announced_beacon_url_db(cur, norm_u)
                return {
                    "public_url": norm_u,
                    "l1_beacon_address": BEACON_ADDRESS,
                    "already_announced": True,
                    "txid": "",
                    "raw_tx_hex": "",
                    "vsize": 0,
                    "fee_sats": 0,
                }

            plan = build_l1_beacon_announce_tx(
                norm_u, sat_coin, rate, self.bank.vault_priv32,
                min_vault_sat_change=min_chg,
                allow_loopback_http=allow_loop,
                min_relay_feerate=self.cfg.relay_feerate_floor(),
            )
            meta_json = json.dumps(
                {"sats": [pack_sat_input_meta(sat_coin)]}, separators=(",", ":")
            )
            ok, err = self._commit_and_broadcast_vault_tx(
                "BEACON_ANNOUNCE", plan, meta_json, announced_url=norm_u
            )
            if not ok:
                raise ValueError(f"Bitcoin network rejected the directory announcement: {err}")

            return {
                "public_url": norm_u,
                "l1_beacon_address": BEACON_ADDRESS,
                "already_announced": False,
                "txid": plan["txid"],
                "raw_tx_hex": plan["raw_hex"],
                "vsize": int(plan["vsize"]),
                "fee_sats": int(plan["fee_sats"]),
            }

    def run_treasury_upkeep_pass(self):
        """Executes at most one upkeep tx (COLD_SWEEP, SAT_FANOUT, BEACON_ANNOUNCE, SPLIT, or CONSOLIDATE), or None."""
        if not getattr(self.bank, "_startup_vault_synced", True) or not self.bank.is_indexer_synced():
            return None
        if not self._treasury_lock.acquire(blocking=False):
            return None
        try:
            now_ts = int(time.time())
            _, half_r, min_r = self.node.feerates()
            relay_fl = self.cfg.relay_feerate_floor()

            with self.db.read_cursor() as rcur:
                m_row = rcur.execute(
                    "SELECT restore_hold_until, announced_beacon_url FROM station_metrics WHERE id = 1"
                ).fetchone()
                hold_active = bool(m_row is not None and int(m_row["restore_hold_until"]) > now_ts)
                db_ann = str(m_row["announced_beacon_url"] or "").strip() if m_row is not None else ""
                conf_vault, conf_sats, tot_liab, pend_holds = self.db.query_confirmed_sweepable_utxos(
                    rcur, now_ts, dual_lock_sec=int(self.cfg.prep_lock_seconds)
                )
                bond_sats = self.db.confirmed_vault_bond_sats(rcur) if self.cfg.public_url else None

            conf_v_nah = sum(int(v["nah_amount"]) for v in conf_vault)

            # 1. Automatic Cold Savings profit sweep (paused during post-restore 24h hold)
            cold_addr = str(self.bank.cold_address or "").strip()
            if not hold_active and cold_addr and cold_addr != DEFAULT_COLD_ADDRESS:
                sweep_rate = _resolve_upkeep_feerate(
                    half_r, min_r, self.cfg.cold_sweep_max_feerate, relay_fl
                )
                if sweep_rate is not None:
                    cold_pk32 = decode_p2tr_address(cold_addr)
                    sw_plan, sw_meta = select_cold_sweep_plan(
                        conf_vault, conf_sats, tot_liab, pend_holds,
                        self.cfg, sweep_rate, self.bank.vault_priv32, cold_pk32,
                        total_vault_bond_sats=bond_sats,
                    )
                    if sw_plan is not None:
                        ok, _ = self._commit_and_broadcast_vault_tx("COLD_SWEEP", sw_plan, sw_meta)
                        if ok:
                            return "COLD_SWEEP"

            # 2. First-boot plain-BTC fee-coin fanout (fans out a single lump first so BEACON + SPLIT run in parallel)
            if len(conf_sats) == 1 and int(self.cfg.target_sat_utxos) > 1:
                boot_fo_rate = _resolve_upkeep_feerate(
                    half_r, min_r, self.cfg.bootstrap_split_max_feerate, relay_fl
                )
                if boot_fo_rate is not None:
                    fo_plan, fo_meta = select_sat_fanout_plan(
                        conf_sats, self.cfg, boot_fo_rate,
                        self.bank.vault_priv32, total_vault_bond_sats=bond_sats,
                    )
                    if fo_plan is not None:
                        ok, _ = self._commit_and_broadcast_vault_tx("SAT_FANOUT", fo_plan, fo_meta)
                        if ok:
                            return "SAT_FANOUT"

            # 3. Opt-in automatic Bitcoin directory beacon announcement (strictly bond- & gas-gated before explorer scan)
            if (
                not hold_active
                and bool(self.cfg.auto_announce_beacon)
                and bool(self.cfg.public_url)
                and db_ann != self.cfg.public_url
                and conf_sats
                and conf_v_nah >= max(int(self.cfg.min_peer_bond_nahs), int(tot_liab))
            ):
                beacon_rate = _resolve_upkeep_feerate(
                    half_r, min_r, self.cfg.bootstrap_split_max_feerate, relay_fl
                )
                if beacon_rate is not None:
                    norm_u = normalize_peer_station_url(
                        self.cfg.public_url,
                        allow_loopback_http=bool(self.cfg.allow_loopback_peers),
                    )
                    try:
                        sat_coin, min_chg = select_beacon_sat_coin(
                            conf_sats,
                            protected_sat_floor=self.cfg.protected_vault_sat_floor(),
                            total_vault_bond_sats=bond_sats,
                            min_peer_bond_sats=(
                                int(self.cfg.min_peer_bond_sats) if bond_sats is not None else 0
                            ),
                            feerate_sat_vb=beacon_rate,
                        )
                    except ValueError:
                        sat_coin, min_chg = None, 0

                    if sat_coin is not None:
                        try:
                            onchain_urls = self.node.fetch_l1_beacon_station_urls()
                        except Exception:
                            onchain_urls = []
                        if norm_u in onchain_urls:
                            with self.db.write_tx() as cur:
                                self.db.set_announced_beacon_url_db(cur, norm_u)
                        else:
                            try:
                                b_plan = build_l1_beacon_announce_tx(
                                    norm_u, sat_coin, beacon_rate, self.bank.vault_priv32,
                                    min_vault_sat_change=min_chg,
                                    allow_loopback_http=bool(self.cfg.allow_loopback_peers),
                                    min_relay_feerate=relay_fl,
                                )
                                b_meta = json.dumps(
                                    {"sats": [pack_sat_input_meta(sat_coin)]}, separators=(",", ":")
                                )
                                ok, _ = self._commit_and_broadcast_vault_tx(
                                    "BEACON_ANNOUNCE", b_plan, b_meta, announced_url=norm_u
                                )
                                if ok:
                                    return "BEACON_ANNOUNCE"
                            except ValueError:
                                pass

            # 4. Parallel Vault nah packet split (uses bootstrap feerate cap when splitting a single lump)
            split_cap = (
                self.cfg.bootstrap_split_max_feerate
                if len(conf_vault) <= 1
                else self.cfg.auto_split_max_feerate
            )
            split_rate = _resolve_upkeep_feerate(half_r, min_r, split_cap, relay_fl)
            if split_rate is not None:
                sp_plan, sp_meta = select_vault_split_plan(
                    conf_vault, conf_sats, self.cfg, split_rate,
                    self.bank.vault_priv32, total_vault_bond_sats=bond_sats,
                )
                if sp_plan is not None:
                    ok, _ = self._commit_and_broadcast_vault_tx("SPLIT", sp_plan, sp_meta)
                    if ok:
                        return "SPLIT"

            # 5. Ongoing plain-BTC fee-coin fanout & yield-gated consolidation
            maint_rate = _resolve_upkeep_feerate(
                half_r, min_r, self.cfg.auto_split_max_feerate, relay_fl
            )
            if maint_rate is not None:
                fo_plan, fo_meta = select_sat_fanout_plan(
                    conf_sats, self.cfg, maint_rate,
                    self.bank.vault_priv32, total_vault_bond_sats=bond_sats,
                )
                if fo_plan is not None:
                    ok, _ = self._commit_and_broadcast_vault_tx("SAT_FANOUT", fo_plan, fo_meta)
                    if ok:
                        return "SAT_FANOUT"

                cs_plan, cs_meta = select_consolidation_plan(
                    conf_vault, conf_sats, self.cfg, maint_rate,
                    self.bank.vault_priv32, total_vault_bond_sats=bond_sats,
                )
                if cs_plan is not None:
                    ok, _ = self._commit_and_broadcast_vault_tx("CONSOLIDATE", cs_plan, cs_meta)
                    if ok:
                        return "CONSOLIDATE"

            return None
        finally:
            self._treasury_lock.release()

    def withdraw_all_to_cold(
        self, feerate_sat_vb=None, keep_emergency_sats=None, ignore_unclaimed_holds=False
    ):
        """Sweeps up to 16 batches of unallocated Vault nah & BTC sats to Cold Wallet while preserving 1-for-1 backing."""
        cold_addr = str(self.bank.cold_address or "").strip()
        if not cold_addr or cold_addr == DEFAULT_COLD_ADDRESS:
            raise ValueError(
                "Set STATION_COLD_ADDRESS in nah_station.env before sweeping funds to your Cold Savings Wallet"
            )
        cold_pk32 = decode_p2tr_address(cold_addr)

        if self._last_vault_sync_mono == 0.0 or (time.monotonic() - self._last_vault_sync_mono) >= VAULT_SYNC_MIN_INTERVAL_SEC:
            self.sync_vault_and_prune(force=True)
            self.heal_inflight_and_confirmations()
        self.bank.assert_vault_ready()

        if feerate_sat_vb is not None:
            rate = max(self.cfg.relay_feerate_floor(), float(feerate_sat_vb))
        else:
            _, half_h, _ = self.node.feerates()
            rate = max(self.cfg.relay_feerate_floor(), float(half_h))

        txids = []
        tot_swept_nah = 0
        tot_swept_sats = 0
        tot_fee_sats = 0

        with self._treasury_lock:
            with self.db.read_cursor() as rcur:
                m_row = rcur.execute("SELECT restore_hold_until FROM station_metrics WHERE id = 1").fetchone()
                if m_row is not None and int(m_row["restore_hold_until"]) > int(time.time()):
                    raise ValueError(
                        "Post-restore 24-hour safety pause is active — wait until the hold expires before sweeping to Cold Storage"
                    )
                stats_pre = self.db.query_dashboard_stats(rcur, int(time.time()), cfg=self.cfg)
                if keep_emergency_sats is None:
                    base_keep_sats = (
                        self.cfg.protected_vault_sat_floor()
                        if (int(stats_pre["active_ch"]) > 0 or int(stats_pre["tot_liab"]) > 0)
                        else 0
                    )
                else:
                    base_keep_sats = max(0, int(keep_emergency_sats))

            for batch_idx in range(MAX_EVACUATION_BATCHES):
                now_ts = int(time.time())
                with self.db.read_cursor() as rcur:
                    conf_vault, conf_sats, tot_liab, pend_holds = self.db.query_confirmed_sweepable_utxos(
                        rcur, now_ts,
                        dual_lock_sec=int(self.cfg.prep_lock_seconds),
                        include_unclaimed_inflow_hold=(not bool(ignore_unclaimed_holds)),
                    )
                    unconf_nah, _ = self.db.query_unconfirmed_vault_totals_ro(rcur)
                    unconf_mem_sats = self.db.trusted_mempool_vault_sats_ro(rcur)

                rem_prot_nah = max(0, (tot_liab + pend_holds) - unconf_nah)
                rem_keep_sats = max(0, base_keep_sats - unconf_mem_sats)
                plan, meta_json = plan_evacuation_sweep_batch(
                    conf_vault, conf_sats, rem_prot_nah, rem_keep_sats,
                    rate, self.bank.vault_priv32, cold_pk32,
                    min_relay_feerate=self.cfg.relay_feerate_floor(),
                )
                if plan is None or (int(plan["swept_nah"]) <= 0 and int(plan["swept_sats"]) <= 0):
                    break

                ok, err = self._commit_and_broadcast_vault_tx("COLD_SWEEP", plan, meta_json)
                if not ok:
                    if batch_idx == 0:
                        raise ValueError(f"Bitcoin network rejected the Cold Wallet sweep: {err}")
                    break

                txids.append(plan["txid"])
                tot_swept_nah += int(plan["swept_nah"])
                tot_swept_sats += (
                    max(0, int(plan["swept_sats"]))
                    + max(0, int(plan.get("cold_nah_carrier_sats", 0)))
                )
                tot_fee_sats += int(plan["fee_sats"])

        now_end = int(time.time())
        with self.db.read_cursor() as rcur:
            tot_liab_end = self.db.total_pocket_liabilities(rcur)
            kept_sats_end = self.db.usable_vault_sats(rcur, now_end) + self.db.trusted_mempool_vault_sats_ro(rcur)
            pend_nah_end, pend_sats_end = self.db.query_unconfirmed_vault_totals_ro(rcur)

        status_str = (
            "SWEPT"
            if txids
            else ("AWAITING_CONFIRMATIONS" if (pend_nah_end > 0 or pend_sats_end > 0) else "NOTHING_TO_SWEEP")
        )
        return {
            "status": status_str,
            "cold_address": cold_addr,
            "batch_count": len(txids),
            "txids": txids,
            "swept_nah": tot_swept_nah,
            "swept_sats": tot_swept_sats,
            "total_fee_sats": tot_fee_sats,
            "protected_por_liabilities_nah": tot_liab_end,
            "kept_sats": kept_sats_end,
            "pending_unconfirmed_nah": pend_nah_end,
            "pending_unconfirmed_sats": pend_sats_end,
        }

    # === 5. ANTI-SYBIL PEER STATION PROBE, JIT VERIFIER & GOSSIP MESH ===
    def _probe_and_store_peer(self, peer_url, now_ts=None, ann_hints=(), signed_ann=None):
        """Probes, verifies & stores a peer Station, delisting insolvent/unbonded peers in 1 pass and returning False on failure."""
        allow_loop = bool(self.cfg.allow_loopback_peers)
        try:
            norm_u = normalize_peer_station_url(peer_url, allow_loopback_http=allow_loop)
        except ValueError:
            return False
        if self.cfg.public_url and norm_u == self.cfg.public_url:
            return False

        eff_ts = int(time.time()) if now_ts is None else int(now_ts)
        v_addr = ""
        obs_bond_nahs = None
        obs_bond_sats = None
        saw_insolvent = False

        try:
            info, lat_ms = self.node.probe_peer_station_info(norm_u)
            if isinstance(info, dict) and info.get("proof_of_reserves_solvent") is False:
                saw_insolvent = True
            v_addr = str(info.get("vault_address") or "").strip().lower() if isinstance(info, dict) else ""
            hints = list(
                dict.fromkeys(
                    list(ann_hints or ())
                    + (list(info.get("bond_utxo_hints") or ()) if isinstance(info, dict) else [])
                )
            )
            bond_pair = self.node.verify_peer_vault_bond(v_addr, bond_utxo_hints=hints) if v_addr else None
            if bond_pair is None:
                raise ValueError("Peer Station Bitcoin Vault bond could not be verified")
            obs_bond_nahs, obs_bond_sats = int(bond_pair[0]), int(bond_pair[1])

            if isinstance(info, dict):
                por_sub = info.get("por_root") if isinstance(info.get("por_root"), dict) else info
                rep_liab = safe_nonneg_int(por_sub.get("por_total_liabilities_nah"))
                if rep_liab is not None and obs_bond_nahs < int(rep_liab):
                    saw_insolvent = True

            verified_rec = validate_peer_info_payload(
                info,
                obs_bond_nahs,
                obs_bond_sats,
                min_bond_nahs=int(self.cfg.min_peer_bond_nahs),
                min_bond_sats=int(self.cfg.min_peer_bond_sats),
                forbidden_addrs=self.bank._forbidden_user_addrs,
                now_ts=eff_ts,
                expected_station_url=norm_u,
                allow_loopback_http=allow_loop,
            )
            if signed_ann is not None and (
                signed_ann.get("vault_address") != verified_rec["vault_address"]
                or signed_ann.get("channel_pubkey_hex") != verified_rec["channel_pubkey_hex"]
            ):
                raise ValueError("Peer Station status keys do not match the signed announcement")

            peer_record = {"station_url": norm_u, **verified_rec}
            if signed_ann is not None and "timestamp" in signed_ann:
                peer_record["timestamp"] = int(signed_ann["timestamp"])

            with self.db.write_tx() as cur:
                ok = self.db.upsert_verified_peer_db(
                    cur, peer_record, obs_bond_nahs, True, lat_ms, eff_ts,
                    confirmed_bond_sats=obs_bond_sats,
                    is_signed_announce=(signed_ann is not None),
                    cfg=self.cfg,
                )
            return bool(ok)
        except Exception:
            with self.db.read_cursor() as rcur:
                ex_peer = rcur.execute(
                    "SELECT vault_address FROM peer_stations WHERE station_url = ?",
                    (norm_u,),
                ).fetchone()
            if ex_peer is not None:
                same_vault = bool(v_addr and v_addr == str(ex_peer["vault_address"]).lower())
                with self.db.write_tx() as cur:
                    self.db.record_peer_probe_failure_db(
                        cur, norm_u, eff_ts,
                        mark_insolvent=saw_insolvent,
                        confirmed_bond_nahs=(obs_bond_nahs if same_vault else None),
                        confirmed_bond_sats=(obs_bond_sats if same_vault else None),
                    )
            return False

    def jit_verify_peer_url(self, peer_url, now_ts=None):
        allow_loop = bool(self.cfg.allow_loopback_peers)
        try:
            norm_u = normalize_peer_station_url(peer_url, allow_loopback_http=allow_loop)
        except ValueError:
            return False
        if self.cfg.public_url and norm_u == self.cfg.public_url:
            return False

        eff_ts = int(time.time()) if now_ts is None else int(now_ts)
        with self.db.read_cursor() as rcur:
            if self.db.get_verified_peer_ro(rcur, norm_u, self.cfg, eff_ts) is not None:
                return True

        with self.node.jit_probe_guard(norm_u) as allowed:
            if not allowed:
                return False
            ok = False
            try:
                ok = self._probe_and_store_peer(norm_u, now_ts=eff_ts)
                return bool(ok)
            finally:
                self.node.mark_jit_probe_result(norm_u, ok)

    def run_peer_discovery_and_gossip(self, force=False):
        if not self._gossip_lock.acquire(blocking=False):
            return {"probed": 0, "verified": 0, "announced": 0}
        try:
            now_m = time.monotonic()
            if (
                not force
                and self._last_gossip_mono > 0.0
                and (now_m - self._last_gossip_mono) < float(self.cfg.peer_gossip_interval_sec)
            ):
                return {"probed": 0, "verified": 0, "announced": 0}
            self._last_gossip_mono = now_m

            now_ts = int(time.time())
            allow_loop = bool(self.cfg.allow_loopback_peers)
            self_url = str(self.cfg.public_url or "").strip()

            with self.db.read_cursor() as rcur:
                refresh_urls = self.db.list_peers_for_refresh_ro(rcur, self.cfg, limit=8)
                crawl_seeds = self.db.list_seed_and_sticky_peer_urls_ro(rcur, self.cfg)[:4]

            candidates = []

            def _add_cand(raw_u):
                if not raw_u:
                    return
                try:
                    nu = normalize_peer_station_url(raw_u, allow_loopback_http=allow_loop)
                except ValueError:
                    return
                if nu != self_url and nu not in candidates:
                    candidates.append(nu)

            for u in refresh_urls:
                _add_cand(u)

            if (
                force
                or self._last_beacon_scan_mono == 0.0
                or (now_m - self._last_beacon_scan_mono) >= BEACON_DISCOVERY_INTERVAL_SEC
            ):
                try:
                    self._cached_beacon_urls = tuple(self.node.fetch_l1_beacon_station_urls())
                    self._last_beacon_scan_mono = now_m
                except Exception:
                    pass
            for bu in self._cached_beacon_urls:
                _add_cand(bu)

            for su in crawl_seeds:
                try:
                    for item in self.node.fetch_peer_directory(su, limit=50, offset=0):
                        if isinstance(item, dict):
                            _add_cand(item.get("station_url"))
                except Exception:
                    continue

            probed, verified, announced = 0, 0, 0
            for cand_u in candidates[:16]:
                probed += 1
                if self._probe_and_store_peer(cand_u, now_ts=now_ts):
                    verified += 1

            if self_url and getattr(self.bank, "_startup_vault_synced", True) and self.bank.is_indexer_synced():
                with self.db.read_cursor() as rcur:
                    stats = self.db.query_dashboard_stats(rcur, now_ts, cfg=self.cfg)
                    eff_bond_sats = self.db.effective_vault_bond_sats(rcur)
                    peers_page, _ = self.db.query_peers_page_ro(rcur, self.cfg, now_ts, limit=8)

                eff_v = int(stats["eff_vault"])
                tot_l = int(stats["tot_liab"])
                if (
                    eff_v >= tot_l
                    and eff_v >= int(self.cfg.min_peer_bond_nahs)
                    and eff_bond_sats >= int(self.cfg.min_peer_bond_sats)
                ):
                    ann_payload = sign_peer_announcement(
                        self_url,
                        self.bank.channel_priv32,
                        self.bank.vault_priv32,
                        self.cfg.send_fee_ppm,
                        self.cfg.l1_exit_fee_sats,
                        max(0, eff_v - tot_l),
                        usable_sats=int(stats["usable_sats"]),
                        dual_open_fee_sats=self.cfg.dual_open_fee_sats,
                        timestamp=now_ts,
                        bond_utxo_hints=stats.get("bond_utxo_hints") or (),
                        allow_loopback_http=allow_loop,
                    )
                    ann_targets = []
                    for p in peers_page:
                        pu = p.get("station_url")
                        if pu and pu != self_url and pu not in ann_targets:
                            ann_targets.append(pu)
                    for su in (self.cfg.seed_peers or ()):
                        if su and su != self_url and su not in ann_targets:
                            ann_targets.append(su)
                    for tu in ann_targets[:8]:
                        try:
                            self.node.announce_to_peer_station(tu, ann_payload)
                            announced += 1
                        except Exception:
                            continue

            return {"probed": probed, "verified": verified, "announced": announced}
        finally:
            self._gossip_lock.release()

    # === 6. DAEMON BACKGROUND LOOP RUNNERS ===
    def run_guard_loop(self, shutdown_event):
        while not shutdown_event.is_set():
            self._beat("guard")
            try:
                if not getattr(self.bank, "_startup_vault_synced", True):
                    self.sync_vault_startup_spends()
                if self.safety_guard is not None:
                    self.safety_guard.run_safety_guard_pass()
            except Exception as exc:
                self._log_warn("GUARD", str(exc))
            self._beat("guard")
            shutdown_event.wait(GUARD_LOOP_INTERVAL_SEC)

    def run_healer_loop(self, shutdown_event):
        while not shutdown_event.is_set():
            self._beat("healer")
            try:
                if not getattr(self.bank, "_startup_vault_synced", True):
                    self.sync_vault_startup_spends()
                else:
                    self.sync_vault_and_prune(force=False)
                    self.heal_inflight_and_confirmations()
            except Exception as exc:
                self._log_warn("HEALER", str(exc))
            self._beat("healer")
            shutdown_event.wait(HEALER_LOOP_INTERVAL_SEC)

    def run_treasury_loop(self, shutdown_event):
        while not shutdown_event.is_set():
            self._beat("treasury")
            try:
                if getattr(self.bank, "_startup_vault_synced", True):
                    self.run_treasury_upkeep_pass()
            except Exception as exc:
                self._log_warn("TREASURY", str(exc))
            self._beat("treasury")
            shutdown_event.wait(TREASURY_LOOP_INTERVAL_SEC)

    def run_gossip_loop(self, shutdown_event):
        while not shutdown_event.is_set():
            self._beat("gossip")
            try:
                if getattr(self.bank, "_startup_vault_synced", True):
                    self.run_peer_discovery_and_gossip(force=False)
            except Exception as exc:
                self._log_warn("GOSSIP", str(exc))
            self._beat("gossip")
            shutdown_event.wait(GOSSIP_TICK_SEC)


def start_background_workers(worker, shutdown_event):
    """Marks daemon heartbeats active and spawns the 4 autonomous background worker threads."""
    worker.mark_threads_started()
    specs = (
        ("nah-guard", worker.run_guard_loop),
        ("nah-healer", worker.run_healer_loop),
        ("nah-treasury", worker.run_treasury_loop),
        ("nah-gossip", worker.run_gossip_loop),
    )
    threads = []
    for name, fn in specs:
        t = threading.Thread(target=fn, args=(shutdown_event,), name=name, daemon=True)
        t.start()
        threads.append(t)
    return threads


__all__ = [
    "BEACON_DISCOVERY_INTERVAL_SEC", "GOSSIP_TICK_SEC",
    "GUARD_LOOP_INTERVAL_SEC", "HEALER_LOOP_INTERVAL_SEC",
    "HOURLY_MAINTENANCE_INTERVAL_SEC", "MAX_EVACUATION_BATCHES",
    "PRUNED_SPENT_FINALITY_SEC", "SAT_FULL_SCAN_INTERVAL_SEC",
    "StationWorker", "TREASURY_LOOP_INTERVAL_SEC",
    "VAULT_SYNC_MIN_INTERVAL_SEC", "WORKER_MAX_HEARTBEAT_STALE_SEC",
    "start_background_workers", "verify_rolled_over_inflow_l1",
]


if __name__ == "__main__":
    print(f"nah_back_worker.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
