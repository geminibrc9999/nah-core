#!/usr/bin/env python3
"""
nah_back_worker.py (v8.0 — Startup Reconciler, Healer, Harvest Upkeep & Gossip)
Autonomous background operations engine (StationWorker, start_background_workers)
for the nah Micro-Bank Station: executes 32-hop external-input-aware post-crash
and post-restore startup Vault spend reconciliation; heals in-flight withdrawals,
3-confirmation deposits, 2-of-2 account opens, treasury transactions, and
expired locked-payment routes (with pruned Bitcoin Core chainstate support);
recognizes Cold-wallet and Day-1 hot-wallet Vault funding; orchestrates
83-byte-standard packet splits, yield-gated consolidations, non-collapsing Cold
profit sweeps, zero-spam lifetime-once Bitcoin directory announcements, and
offline Cold evacuations; and maintains the anti-Sybil peer Station mesh.
Requires Files 1, 2, 4, and 6 (keys, rules, vault, recovery).
"""

import json
import secrets
import threading
import time

from nah_back_keys import (
    BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, MAX_SNAPSHOT_WALK_HOPS,
    MAX_VAULT_MEMPOOL_DEPTH, MIN_L1_CONFIRMATIONS, QUORUM_MAX_TIP_DELTA_BLOCKS,
    REORG_DEMOTED_MEMPOOL_DEPTH, RUNE_BLOCK, STATION_VERSION,
    TERMINAL_CHANNEL_STATUSES_SQL, VAULT_EMERGENCY_SATS, confirmed_depth,
    decode_p2tr_address, is_hex64, parse_raw_segwit_tx,
)
from nah_back_rules import (
    normalize_peer_station_url, parse_change_candidates_json,
    parse_refund_candidates_json, safe_pos_float, sign_peer_announcement,
    unpulled_route_hold_remaining_sec, validate_peer_info_payload,
)
from nah_back_vault import (
    build_l1_beacon_announce_tx, plan_evacuation_sweep_batch,
    select_beacon_sat_coin, select_cold_sweep_plan, select_consolidation_plan,
    select_sat_fanout_plan, select_vault_split_plan,
)
from nah_back_recovery import (
    ABANDONED_BLACKLIST_PRUNE_SECONDS, BLACKLIST_CHECK_BATCH_LIMIT,
    BLACKLIST_RECHECK_INTERVAL_SECONDS, SINGLE_OPEN_MISSING_TTL_SECONDS,
    TOMBSTONE_REVIVE_AGE_SECONDS, inspect_unknown_vault_spend_tx,
)

# ==============================================================================
# IMMUTABLE WORKER CADENCE & HEALTH CONSTANTS
# ==============================================================================
GUARD_LOOP_INTERVAL_SEC = 5.0
HEALER_LOOP_INTERVAL_SEC = 8.0
TREASURY_LOOP_INTERVAL_SEC = 20.0
GOSSIP_TICK_SEC = 15.0
VAULT_SYNC_MIN_INTERVAL_SEC = 6.0
SAT_FULL_SCAN_INTERVAL_SEC = 60.0
HOURLY_MAINTENANCE_INTERVAL_SEC = 3_600.0
WORKER_MAX_HEARTBEAT_STALE_SEC = 180.0
MAX_EVACUATION_BATCHES = 16


def _wait_or_stop(shutdown_event, seconds):
    return bool(shutdown_event.wait(timeout=max(0.1, float(seconds))))


class StationWorker:
    """Hands-off background reconciler, healer, treasury harvester & peer mesh worker."""

    def __init__(self, bank, safety_guard=None):
        self.bank = bank
        self.cfg = bank.cfg
        self.db = bank.db
        self.node = bank.node
        self.safety_guard = safety_guard if safety_guard is not None else bank.safety_guard

        bank.worker = self
        if self.safety_guard is not None:
            bank.safety_guard = self.safety_guard

        self._sync_lock = threading.Lock()
        self._treasury_lock = threading.Lock()
        self._gossip_lock = threading.Lock()

        self._last_vault_sync_mono = 0.0
        self._last_full_sat_scan_mono = 0.0
        self._last_hourly_maint_mono = time.monotonic()
        self._last_gossip_mono = 0.0

        self._health_lock = threading.Lock()
        self._threads_started = False
        now_m = time.monotonic()
        self._loop_beats = {
            "guard": now_m,
            "healer": now_m,
            "treasury": now_m,
            "gossip": now_m,
        }

    # === 1. LOOP HEARTBEATS & KNOWN STATION TRANSACTION COLLECTOR ===
    def mark_threads_started(self):
        now_m = time.monotonic()
        with self._health_lock:
            self._threads_started = True
            for k in self._loop_beats:
                self._loop_beats[k] = now_m

    def _beat(self, loop_name):
        with self._health_lock:
            self._loop_beats[str(loop_name)] = time.monotonic()

    def get_loop_health(self):
        now_m = time.monotonic()
        with self._health_lock:
            started = bool(self._threads_started)
            ages = {k: round(max(0.0, now_m - v), 1) for k, v in self._loop_beats.items()}
        max_stale = max(WORKER_MAX_HEARTBEAT_STALE_SEC, float(self.cfg.peer_gossip_interval_sec) * 2.5)
        healthy = (not started) or all(
            age <= (max_stale if k == "gossip" else WORKER_MAX_HEARTBEAT_STALE_SEC)
            for k, age in ages.items()
        )
        return {
            "threads_started": started,
            "workers_healthy": bool(healthy),
            "startup_vault_synced": bool(self.bank._startup_vault_synced),
            "loop_heartbeat_age_sec": ages,
        }

    @staticmethod
    def _collect_known_station_txids_ro(rcur):
        """Collects every internal Station, ceremony, deposit, close & breach txid from SQLite."""
        known = set()

        def _add(val):
            s = str(val or "").strip().lower()
            if is_hex64(s):
                known.add(s)

        for r in rcur.execute("SELECT txid, tx_kind, parent_meta_json FROM vault_txs").fetchall():
            _add(r[0])
            if r[1] == "REFUND" and r[2]:
                for c in parse_refund_candidates_json(r[2]):
                    _add(c["txid"])

        for r in rcur.execute("SELECT txid FROM pending_withdrawals").fetchall():
            _add(r[0])

        for r in rcur.execute("SELECT txid FROM l1_deposits WHERE status != 'FAILED'").fetchall():
            _add(r[0])

        for r in rcur.execute(
            "SELECT funding_txid, closing_txid, latest_user_txid, latest_station_txid, "
            "station_delayed_swept_txid, htlc_swept_txid, closing_sat_change_json, "
            "station_delayed_changes_json, htlc_changes_json FROM channels"
        ).fetchall():
            for idx in range(6):
                _add(r[idx])
            for j_idx in range(6, 9):
                for c in parse_change_candidates_json(r[j_idx]):
                    _add(c["txid"])

        for r in rcur.execute("SELECT swept_penalty_txid, penalty_changes_json FROM revocations").fetchall():
            _add(r[0])
            for c in parse_change_candidates_json(r[1]):
                _add(c["txid"])

        return known

    def _confirmed_depth_safe(self, txid, block_height, dual_tip):
        bh = int(block_height or 0)
        if bh >= RUNE_BLOCK:
            return confirmed_depth(bh, dual_tip)
        if is_hex64(txid) and hasattr(self.node, "get_tx_confirmations_pruned_safe"):
            confs = int(self.node.get_tx_confirmations_pruned_safe(txid))
            if confs > 0:
                return min(confs, max(0, int(dual_tip) - RUNE_BLOCK + 1))
        return 0

    # === 2. 32-HOP STARTUP & POST-SNAPSHOT VAULT SPEND RECONCILIATION ===
    def sync_vault_startup_spends(self):
        """Reconciles post-crash / post-restore Vault spends up to 32 hops before opening traffic."""
        nah_tip, btc_tip = self.node.live_tips()
        if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            return False
        dual_tip = min(nah_tip, btc_tip)

        with self._sync_lock:
            # 1. Reconcile any PREPARED withdrawals or PRESIGNED channels that broadcast before a crash
            with self.db.read_cursor() as rcur:
                prep_ws = [
                    dict(r) for r in rcur.execute(
                        "SELECT * FROM pending_withdrawals WHERE status = 'PREPARED'"
                    ).fetchall()
                ]
                pres_chs = [
                    dict(r) for r in rcur.execute(
                        "SELECT * FROM channels WHERE status IN ('PRESIGNED', 'PRESIGNED_DUAL')"
                    ).fetchall()
                ]

            for w in prep_ws:
                w_tx = str(w["txid"]).lower()
                v_ops = json.loads(w["vault_outpoints_json"] or "[]")
                s_ops = json.loads(w["vault_sat_outpoints_json"] or "[]")
                specs = [
                    (op.split(":")[0], int(op.split(":")[1]))
                    for op in (*v_ops, *s_ops) if ":" in str(op)
                ]
                confs = self.node.get_tx_confirmations_pruned_safe(w_tx)
                on_l1 = (confs > 0) or bool(self.node.fetch_raw_tx_safe(w_tx))
                if not on_l1 and specs:
                    try:
                        sp_map = self.node.check_outspends_batch(specs, candidate_txids=(w_tx,))
                    except Exception:
                        return False
                    on_l1 = any(
                        st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and stx == w_tx
                        for st, stx, _ in sp_map.values()
                    )
                if on_l1:
                    with self.db.write_tx() as cur:
                        self.db.reconcile_post_snapshot_prepared_withdrawal_db(
                            cur, w, self.bank.channel_priv32, int(time.time()),
                            cfg=self.cfg, confirmed_l1=(confs >= MIN_L1_CONFIRMATIONS),
                        )

            for ch in pres_chs:
                f_tx = str(ch["funding_txid"]).lower()
                f_vo = int(ch["funding_vout"])
                try:
                    sp_st, _, _ = self.node.check_outspend(f_tx, f_vo)
                except Exception:
                    return False
                on_l1 = (
                    sp_st != "TX_MISSING"
                    or self.node.get_tx_confirmations_pruned_safe(f_tx) > 0
                    or bool(self.node.fetch_raw_tx_safe(f_tx))
                )
                if on_l1:
                    with self.db.write_tx() as cur:
                        self.db.reconcile_post_snapshot_presigned_channel_db(cur, ch, int(time.time()))

            # 2. Walk unknown post-snapshot Vault spends up to MAX_SNAPSHOT_WALK_HOPS (32 hops)
            for _ in range(MAX_SNAPSHOT_WALK_HOPS):
                with self.db.read_cursor() as rcur:
                    known_txs = self._collect_known_station_txids_ro(rcur)
                    v_map = {
                        r["outpoint"]: dict(r)
                        for r in rcur.execute(
                            "SELECT * FROM vault_utxos WHERE mempool_depth < ?",
                            (REORG_DEMOTED_MEMPOOL_DEPTH,),
                        ).fetchall()
                    }
                    s_map = {
                        r["outpoint"]: dict(r)
                        for r in rcur.execute(
                            "SELECT * FROM sat_utxos WHERE origin_id NOT LIKE 'reorg_%'"
                        ).fetchall()
                    }

                all_coins = {**s_map, **v_map}
                if not all_coins:
                    break
                specs = [(c["txid"], int(c["vout"])) for c in all_coins.values()]
                try:
                    sp_map = self.node.check_outspends_batch(specs)
                except Exception:
                    return False

                unknown_spenders = {}
                orphan_spent_ops = []
                for op, (st, sp_tx, sp_bh) in sp_map.items():
                    if st not in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                        continue
                    if is_hex64(sp_tx):
                        if sp_tx not in known_txs:
                            prev = unknown_spenders.get(sp_tx)
                            is_c = (st == "SPENT_CONFIRMED")
                            bh_i = int(sp_bh or 0)
                            if prev is None or (is_c and not prev[0]):
                                unknown_spenders[sp_tx] = (is_c, bh_i)
                    else:
                        orphan_spent_ops.append(op)

                if orphan_spent_ops:
                    with self.db.write_tx() as cur:
                        ts_w = int(time.time())
                        for oop in orphan_spent_ops:
                            cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (oop, ts_w))
                            cur.execute("DELETE FROM vault_utxos WHERE outpoint = ?", (oop,))
                            cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (oop,))

                if not unknown_spenders:
                    break

                progressed = False
                for sp_tx, (is_conf, sp_bh) in unknown_spenders.items():
                    raw_h = self.node.fetch_raw_tx_safe(sp_tx, block_height=sp_bh)
                    if not raw_h:
                        if getattr(self.node, "is_pruned_rpc_only", False):
                            # Pruned older spend: tombstone known spent inputs; live UTXOs arrive via chainstate scan
                            with self.db.write_tx() as cur:
                                ts_w = int(time.time())
                                for op_k, (st_k, tx_k, _) in sp_map.items():
                                    if tx_k == sp_tx and st_k in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                                        cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_k, ts_w))
                                        cur.execute("DELETE FROM vault_utxos WHERE outpoint = ?", (op_k,))
                                        cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op_k,))
                            progressed = True
                            continue
                        return False

                    try:
                        ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
                    except ValueError:
                        continue

                    in_v_nah, in_v_sats, ext_in_nah, max_d = 0, 0, 0, 0
                    all_vault, all_trusted, all_nah_known = True, True, True
                    for in_tx, in_vo, _ in ptx["inputs"]:
                        iop = f"{in_tx}:{int(in_vo)}"
                        if iop in v_map:
                            vc = v_map[iop]
                            in_v_nah += int(vc["nah_amount"])
                            in_v_sats += int(vc["sats_value"])
                            d_here = 0 if int(vc["confirmed_l1"]) == 1 else int(vc["mempool_depth"])
                            max_d = max(max_d, d_here)
                            if not (int(vc["confirmed_l1"]) == 1 or int(vc["trusted_internal"]) == 1):
                                all_trusted = False
                        elif iop in s_map:
                            sc = s_map[iop]
                            in_v_sats += int(sc["sats_value"])
                            if int(sc["confirmed_l1"]) != 1:
                                max_d = max(max_d, 1)
                        else:
                            all_vault = False
                            all_trusted = False
                            ext_n = (
                                self.node.query_confirmed_spent_input_nah(in_tx, int(in_vo))
                                if hasattr(self.node, "query_confirmed_spent_input_nah")
                                else None
                            )
                            if ext_n is None:
                                all_nah_known = False
                            else:
                                ext_in_nah += int(ext_n)

                    info = inspect_unknown_vault_spend_tx(
                        raw_h, in_v_nah, in_v_sats, self.bank.vault_pubkey32,
                        all_inputs_vault=all_vault,
                        forbidden_addrs=self.bank._forbidden_user_addrs,
                        all_inputs_trusted=all_trusted,
                        next_mempool_depth=(max_d + 1),
                        external_input_nah=ext_in_nah,
                        all_inputs_nah_known=all_nah_known,
                    )
                    out_vouts = [
                        int(o["vout"])
                        for o in (*info["vault_nah_outputs"], *info["vault_sat_outputs"])
                    ]
                    keep_vouts = set()
                    tombstone_outs = []
                    if out_vouts:
                        try:
                            out_sp = self.node.check_outspends_batch([(sp_tx, vo) for vo in out_vouts])
                        except Exception:
                            return False
                        for vo in out_vouts:
                            ost, otx, _ = out_sp.get(f"{sp_tx}:{vo}", ("UNSPENT", "", 0))
                            if ost == "UNSPENT":
                                keep_vouts.add(vo)
                            elif ost in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                                if is_hex64(otx) and otx not in known_txs:
                                    # Keep temporarily for next hop so exact input nah/sats propagate
                                    keep_vouts.add(vo)
                                else:
                                    tombstone_outs.append(f"{sp_tx}:{vo}")

                    is_3conf = bool(
                        is_conf and self._confirmed_depth_safe(sp_tx, sp_bh, dual_tip) >= MIN_L1_CONFIRMATIONS
                    )
                    with self.db.write_tx() as cur:
                        ts_w = int(time.time())
                        self.db.reconcile_post_snapshot_vault_spend_tx_db(
                            cur, info, keep_vouts, is_3conf,
                            self.bank.channel_priv32, ts_w, cfg=self.cfg,
                        )
                        for top in tombstone_outs:
                            cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (top, ts_w))

                    progressed = True

                if not progressed:
                    break

        if not self.sync_vault_and_prune(force=True):
            return False
        self.heal_inflight_and_confirmations()
        self.db.mark_startup_reconcile_complete()
        self.bank.set_startup_vault_synced(True)
        return True

    # === 3. VAULT UTXO SYNC, OPERATOR/DAY-1 FUNDING & IN-FLIGHT HEALING ===
    def sync_vault_and_prune(self, force=False):
        """Reconciles 3-conf Vault nah & BTC coins, exempts Cold/Day-1 funding & prunes 30-day rows."""
        now_m = time.monotonic()
        if not force and (now_m - self._last_vault_sync_mono) < VAULT_SYNC_MIN_INTERVAL_SEC:
            return True

        if not self._sync_lock.acquire(blocking=bool(force)):
            return True
        try:
            now_m = time.monotonic()
            if not force and (now_m - self._last_vault_sync_mono) < VAULT_SYNC_MIN_INTERVAL_SEC:
                return True

            now_ts = int(time.time())
            need_sat_scan = bool(
                force
                or self._last_full_sat_scan_mono == 0.0
                or (now_m - self._last_full_sat_scan_mono) >= SAT_FULL_SCAN_INTERVAL_SEC
            )

            with self.db.read_cursor() as rcur:
                known_txs = self._collect_known_station_txids_ro(rcur)
                conf_db_nah = [
                    dict(r) for r in rcur.execute(
                        "SELECT outpoint, txid, vout FROM vault_utxos "
                        "WHERE confirmed_l1 = 1 AND mempool_depth < ?",
                        (REORG_DEMOTED_MEMPOOL_DEPTH,),
                    ).fetchall()
                ]
                conf_db_sats = [
                    dict(r) for r in rcur.execute(
                        "SELECT outpoint, txid, vout FROM sat_utxos "
                        "WHERE confirmed_l1 = 1 AND origin_id NOT LIKE 'reorg_%'"
                    ).fetchall()
                ]
                snap_coins = [
                    (r[0], r[1], int(r[2]))
                    for r in rcur.execute(
                        "SELECT outpoint, txid, vout FROM vault_utxos WHERE confirmed_l1 = 0 AND origin_id LIKE 'snap_%' "
                        "UNION ALL "
                        "SELECT outpoint, txid, vout FROM sat_utxos WHERE confirmed_l1 = 0 AND origin_id LIKE 'snap_%'"
                    ).fetchall()
                ]
                recent_tombstones = {
                    r[0] for r in rcur.execute(
                        "SELECT outpoint FROM spent_outpoints WHERE spent_at >= ?",
                        (now_ts - TOMBSTONE_REVIVE_AGE_SECONDS,),
                    ).fetchall()
                }
                existing_tracked_ops = (
                    {r["outpoint"] for r in conf_db_nah}
                    | {r["outpoint"] for r in conf_db_sats}
                    | {
                        r[0] for r in rcur.execute(
                            "SELECT outpoint FROM external_vault_inflows "
                            "UNION SELECT outpoint FROM l1_deposits "
                            "UNION SELECT outpoint FROM spent_outpoints"
                        ).fetchall()
                    }
                )
                no_user_activity = not bool(
                    rcur.execute("SELECT 1 FROM l1_deposits LIMIT 1").fetchone()
                    or rcur.execute("SELECT 1 FROM pockets LIMIT 1").fetchone()
                    or rcur.execute("SELECT 1 FROM channels LIMIT 1").fetchone()
                    or rcur.execute("SELECT 1 FROM transfers LIMIT 1").fetchone()
                )
                due_blacklists = [
                    (r[0], int(r[1]))
                    for r in rcur.execute(
                        "SELECT outpoint, created_at FROM blacklisted_outpoints "
                        "WHERE last_checked_at <= ? ORDER BY last_checked_at ASC LIMIT ?",
                        (now_ts - BLACKLIST_RECHECK_INTERVAL_SECONDS, BLACKLIST_CHECK_BATCH_LIMIT),
                    ).fetchall()
                ]

            known_sat_ops = [r["outpoint"] for r in conf_db_sats]
            confirmed_nah, confirmed_sats = self.node.fetch_vault_l1_utxos(
                self.bank.vault_address, known_sat_ops=known_sat_ops, need_sat_scan=need_sat_scan
            )
            if confirmed_nah is None:
                return False

            nah_ops_on_l1 = {it[0] for it in confirmed_nah}
            sat_ops_on_l1 = {it[0] for it in (confirmed_sats or ())}

            # Verify missing confirmed DB coins are genuinely spent (pagination-safe)
            missing_nah = [r for r in conf_db_nah if r["outpoint"] not in nah_ops_on_l1]
            spent_nah_ops = []
            if missing_nah:
                try:
                    sp_n = self.node.check_outspends_batch([(r["txid"], int(r["vout"])) for r in missing_nah])
                except Exception:
                    sp_n = {}
                for r in missing_nah:
                    if sp_n.get(r["outpoint"], ("UNKNOWN", "", 0))[0] in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                        spent_nah_ops.append(r["outpoint"])

            spent_sat_ops = []
            if confirmed_sats is not None:
                missing_sats = [r for r in conf_db_sats if r["outpoint"] not in sat_ops_on_l1]
                if missing_sats:
                    try:
                        sp_s = self.node.check_outspends_batch([(r["txid"], int(r["vout"])) for r in missing_sats])
                    except Exception:
                        sp_s = {}
                    for r in missing_sats:
                        if sp_s.get(r["outpoint"], ("UNKNOWN", "", 0))[0] in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                            spent_sat_ops.append(r["outpoint"])

            # Revive recent tombstones only if confirmed back in the 3-conf UTXO set and still UNSPENT
            revive_cands = [op for op in recent_tombstones if (op in nah_ops_on_l1 or op in sat_ops_on_l1)]
            revived_ops = []
            if revive_cands:
                try:
                    sp_r = self.node.check_outspends_batch([
                        (op.split(":")[0], int(op.split(":")[1])) for op in revive_cands if ":" in op
                    ])
                except Exception:
                    sp_r = {}
                for op in revive_cands:
                    if sp_r.get(op, ("UNKNOWN", "", 0))[0] == "UNSPENT":
                        revived_ops.append(op)

            # Reconcile unconfirmed post-restore snap_* coins
            evicted_snap_ops, spent_snap_ops = [], []
            for sop, stx, svo in snap_coins:
                if sop in nah_ops_on_l1 or sop in sat_ops_on_l1:
                    continue
                try:
                    sst, _, _ = self.node.check_outspend(stx, svo)
                except Exception:
                    continue
                if sst in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                    spent_snap_ops.append(sop)
                elif sst == "TX_MISSING" and self.safety_guard is not None and self.safety_guard.is_tx_missing_on_l1(stx, svo):
                    evicted_snap_ops.append(sop)

            # Recognize Cold-wallet funding & multi-tx Day-1 hot-wallet bootstrap funding
            operator_funding_ops = []
            hold_exempt_ops = []
            checked_cold_txs = {}
            for op, tx_low, _, _, _ in confirmed_nah:
                if op in existing_tracked_ops or tx_low in known_txs:
                    continue
                is_cold = False
                if self.bank.cold_address != DEFAULT_COLD_ADDRESS:
                    is_cold = checked_cold_txs.get(tx_low)
                    if is_cold is None:
                        is_cold = self.node.is_tx_funded_by_address(tx_low, self.bank.cold_address)
                        checked_cold_txs[tx_low] = is_cold
                if is_cold:
                    operator_funding_ops.append(op)
                elif no_user_activity:
                    hold_exempt_ops.append(op)

            # Recheck blacklisted user outpoints
            conf_spent_bl, unspent_bl, missing_bl = [], [], []
            if due_blacklists:
                nah_tip, btc_tip = self.node.live_tips()
                dual_tip = min(nah_tip, btc_tip) if (nah_tip >= RUNE_BLOCK and btc_tip >= RUNE_BLOCK) else 0
                bl_specs = [(op.split(":")[0], int(op.split(":")[1])) for op, _ in due_blacklists if ":" in op]
                try:
                    bl_map = self.node.check_outspends_batch(bl_specs)
                except Exception:
                    bl_map = {}
                for bop, created_at in due_blacklists:
                    bst, btx, bbh = bl_map.get(bop, ("UNKNOWN", "", 0))
                    if bst == "SPENT_CONFIRMED" and dual_tip >= RUNE_BLOCK and self._confirmed_depth_safe(btx, bbh, dual_tip) >= MIN_L1_CONFIRMATIONS:
                        conf_spent_bl.append(bop)
                    elif bst == "UNSPENT":
                        unspent_bl.append(bop)
                    elif bst == "TX_MISSING" and (now_ts - created_at) >= ABANDONED_BLACKLIST_PRUNE_SECONDS:
                        tl, vi = bop.split(":")
                        if self.safety_guard is not None and self.safety_guard.is_tx_missing_on_l1(tl, int(vi)):
                            missing_bl.append(bop)

            self.db.prune_and_reconcile_l1(
                int(time.time()),
                confirmed_nah=confirmed_nah,
                confirmed_sats=confirmed_sats,
                spent_nah_ops=spent_nah_ops,
                spent_sat_ops=spent_sat_ops,
                revived_vault_ops=revived_ops,
                confirmed_spent_blacklists=conf_spent_bl,
                checked_unspent_blacklists=unspent_bl,
                missing_abandoned_blacklists=missing_bl,
                evicted_snap_ops=evicted_snap_ops,
                spent_snap_ops=spent_snap_ops,
                operator_funding_ops=operator_funding_ops,
                hold_exempt_ops=hold_exempt_ops,
                transfers_ring_limit=self.cfg.max_transfers_ring_buffer,
                dual_lock_sec=self.cfg.prep_lock_seconds,
                micro_tx_threshold_nah=self.cfg.pocket_micro_tx_threshold_nah,
                cfg=self.cfg,
            )
            done_m = time.monotonic()
            self._last_vault_sync_mono = done_m
            if confirmed_sats is not None and need_sat_scan:
                self._last_full_sat_scan_mono = done_m
            return True
        finally:
            self._sync_lock.release()

    def _heal_pending_withdrawals(self, dual_tip):
        with self.db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM pending_withdrawals WHERE status IN ('BROADCASTING', 'COMPLETED')"
                ).fetchall()
            ]

        for w in rows:
            wid = w["withdrawal_id"]
            w_tx = str(w["txid"]).lower()
            v_meta = json.loads(w["vault_inputs_meta_json"] or "[]")
            s_meta = json.loads(w["vault_sat_inputs_meta_json"] or "[]")
            u_ops = json.loads(w["user_sat_outpoints_json"] or "[]")
            in_specs = [(m["txid"], int(m["vout"])) for m in (*v_meta, *s_meta)]
            for uop in u_ops:
                if ":" in str(uop):
                    tl, vi = str(uop).lower().split(":", 1)
                    if is_hex64(tl) and vi.isdigit():
                        in_specs.append((tl, int(vi)))

            if w["status"] == "BROADCASTING":
                confs = self.node.get_tx_confirmations_pruned_safe(w_tx)
                if confs > 0 or self.node.fetch_raw_tx_safe(w_tx):
                    self.bank.resolve_broadcasting_withdrawal(w, "ACCEPTED")
                    if confs < MIN_L1_CONFIRMATIONS:
                        continue
                    with self.db.read_cursor() as rcur:
                        w_live = rcur.execute("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)).fetchone()
                        if w_live is None:
                            continue
                        w = dict(w_live)
                elif w["raw_tx_hex"]:
                    b_st, b_msg = self.node.broadcast_tx_hex(w["raw_tx_hex"])
                    self.bank.resolve_broadcasting_withdrawal(w, b_st, b_msg)
                    continue
                else:
                    self.bank.resolve_broadcasting_withdrawal(w, "REJECTED", "missing raw withdrawal hex")
                    continue

            if w["status"] != "COMPLETED":
                continue

            confs = self.node.get_tx_confirmations_pruned_safe(w_tx)
            sp_map = {}
            if confs < MIN_L1_CONFIRMATIONS and in_specs:
                try:
                    sp_map = self.node.check_outspends_batch(in_specs, candidate_txids=(w_tx,))
                except Exception:
                    continue
                for st, stx, sbh in sp_map.values():
                    if st == "SPENT_CONFIRMED" and stx == w_tx and self._confirmed_depth_safe(w_tx, sbh, dual_tip) >= MIN_L1_CONFIRMATIONS:
                        confs = MIN_L1_CONFIRMATIONS
                        break

            if confs >= MIN_L1_CONFIRMATIONS:
                with self.db.write_tx() as cur:
                    cur.execute(
                        "UPDATE vault_utxos SET confirmed_l1 = 1, mempool_depth = 0, trusted_internal = 1, origin_id = '' "
                        "WHERE (origin_id = ? OR txid = ?) AND mempool_depth < ?",
                        (wid, w_tx, REORG_DEMOTED_MEMPOOL_DEPTH),
                    )
                    cur.execute(
                        "UPDATE sat_utxos SET confirmed_l1 = 1, origin_id = '' "
                        "WHERE (origin_id = ? OR txid = ?) AND origin_id NOT LIKE 'reorg_%'",
                        (wid, w_tx),
                    )
                    cur.execute(
                        "UPDATE pending_withdrawals SET status = 'CONFIRMED_L1', raw_tx_hex = '' "
                        "WHERE withdrawal_id = ? AND status = 'COMPLETED'",
                        (wid,),
                    )
                continue

            # Check for mempool eviction or user fee-coin double-spend
            if confs == 0 and not self.node.fetch_raw_tx_safe(w_tx):
                if any(st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and stx == w_tx for st, stx, _ in sp_map.values()):
                    continue
                if w["raw_tx_hex"]:
                    b_st, _ = self.node.broadcast_tx_hex(w["raw_tx_hex"])
                    if b_st != "REJECTED":
                        continue
                    try:
                        sp_map = self.node.check_outspends_batch(in_specs, candidate_txids=(w_tx,)) if in_specs else {}
                    except Exception:
                        continue
                elif getattr(self.node, "is_pruned_rpc_only", False):
                    continue

                if not in_specs or any(st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and stx in ("", w_tx) for st, stx, _ in sp_map.values()):
                    continue
                if any(st == "UNKNOWN" for st, _, _ in sp_map.values()):
                    continue
                if any(
                    sp_map.get(vm["outpoint"], ("UNKNOWN", "", 0))[0] == "TX_MISSING"
                    and not (self.safety_guard.is_unconfirmed_vault_input_reverted(vm) if self.safety_guard else False)
                    for vm in v_meta
                ):
                    continue
                if any(sp_map.get(sm["outpoint"], ("UNKNOWN", "", 0))[0] == "TX_MISSING" for sm in s_meta):
                    continue
                if any(sp_map.get(str(uop).lower(), ("UNKNOWN", "", 0))[0] == "TX_MISSING" for uop in u_ops):
                    continue

                unspent_v = [
                    vm for vm in v_meta
                    if sp_map.get(vm["outpoint"], ("UNKNOWN", "", 0))[0] == "UNSPENT"
                    and not (self.safety_guard.is_unconfirmed_vault_input_reverted(vm) if self.safety_guard else False)
                ]
                unspent_s = [
                    sm for sm in s_meta
                    if sp_map.get(sm["outpoint"], ("UNKNOWN", "", 0))[0] == "UNSPENT"
                ]
                unspent_u = [
                    uop for uop in u_ops
                    if sp_map.get(str(uop).lower(), ("UNKNOWN", "", 0))[0] == "UNSPENT"
                ]
                u_conflict = any(
                    sp_map.get(str(uop).lower(), ("UNKNOWN", "", 0))[0] in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
                    and sp_map.get(str(uop).lower(), ("UNKNOWN", "", 0))[1] not in ("", w_tx)
                    for uop in u_ops
                )
                with self.bank.broadcast_guard(w_tx):
                    with self.db.write_tx() as cur:
                        self.db.revert_evicted_withdrawal_db(
                            cur, w, unspent_v, u_conflict, int(time.time()),
                            unspent_vault_sat_meta=unspent_s, cfg=self.cfg,
                            unspent_user_sat_ops=unspent_u,
                        )

    def _heal_confirming_deposits(self):
        with self.db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM l1_deposits WHERE status = 'CONFIRMING_L1'"
                ).fetchall()
            ]

        for dep in rows:
            dep_id = dep["deposit_id"]
            dep_tx = str(dep["txid"]).lower()
            dep_vo = int(dep["vout"])
            try:
                sp_st, _, _ = self.node.check_outspend(dep_tx, dep_vo)
            except Exception:
                continue

            b_st = "UNKNOWN"
            if sp_st == "TX_MISSING" and dep["raw_tx_hex"]:
                b_st, _ = self.node.broadcast_tx_hex(dep["raw_tx_hex"])
                try:
                    sp_st, _, _ = self.node.check_outspend(dep_tx, dep_vo)
                except Exception:
                    pass

            st_l1, _ = self.node.verify_l1_deposit_utxo(
                dep_tx, dep_vo, self.bank.vault_address,
                int(dep["sats_value"]), int(dep["amount_nah"]), allow_spent=True,
            )
            if st_l1 == "ACTIVE":
                coin_unspent = sp_st not in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
                with self.bank.broadcast_guard(dep["outpoint"]):
                    with self.db.write_tx() as cur:
                        self.db.credit_confirmed_l1_deposit_db(
                            cur, dep, self.bank.channel_priv32, int(time.time()),
                            dual_lock_sec=self.cfg.prep_lock_seconds, cfg=self.cfg,
                            coin_unspent_on_l1=coin_unspent,
                        )
                continue

            if st_l1 == "INVALID_FUNDING":
                with self.db.write_tx() as cur:
                    self.db.fail_l1_deposit_db(cur, dep_id, int(time.time()))
                continue

            if sp_st == "TX_MISSING":
                p_ins = ()
                if dep["raw_tx_hex"]:
                    try:
                        p_ins = parse_raw_segwit_tx(dep["raw_tx_hex"], consensus_permissive=True)["inputs"]
                    except ValueError:
                        p_ins = ()
                is_gone = (
                    b_st == "REJECTED"
                    or (self.safety_guard is not None and self.safety_guard.is_tx_missing_on_l1(dep_tx, dep_vo, parent_inputs=p_ins))
                )
                if is_gone and (b_st == "REJECTED" or (int(time.time()) - int(dep["created_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS):
                    with self.db.write_tx() as cur:
                        self.db.fail_l1_deposit_db(cur, dep_id, int(time.time()))

    def _heal_confirming_channels(self, now_ts):
        with self.db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM channels WHERE status = 'CONFIRMING_L1'"
                ).fetchall()
            ]

        for ch in rows:
            cid = ch["channel_id"]
            f_tx = str(ch["funding_txid"]).lower()
            f_vo = int(ch["funding_vout"])

            try:
                sp_st, _, _ = self.node.check_outspend(f_tx, f_vo)
            except Exception:
                continue

            b_st = "UNKNOWN"
            if sp_st == "TX_MISSING" and ch["pending_funding_hex"]:
                b_st, _ = self.node.broadcast_tx_hex(ch["pending_funding_hex"])
                try:
                    sp_st, _, _ = self.node.check_outspend(f_tx, f_vo)
                except Exception:
                    pass

            st_l1, _ = self.node.verify_funding_utxo(
                f_tx, f_vo, ch["funding_address"],
                int(ch["funding_sats"]), int(ch["total_nah"]),
            )
            if st_l1 == "ACTIVE":
                with self.bank.broadcast_guard(f_tx):
                    with self.db.write_tx() as cur:
                        now_w = int(time.time())
                        self.db.finalize_confirmed_dual_open_db(cur, ch, self.bank.channel_priv32, now_w)
                        if sp_st == "UNSPENT":
                            cur.execute(
                                "UPDATE channels SET status = 'ACTIVE', open_draft_json = '', "
                                "pending_funding_hex = '', updated_at = ? "
                                "WHERE channel_id = ? AND status = 'CONFIRMING_L1'",
                                (now_w, cid),
                            )
                        else:
                            cur.execute(
                                "UPDATE channels SET open_draft_json = '', pending_funding_hex = '', updated_at = ? "
                                "WHERE channel_id = ? AND status = 'CONFIRMING_L1'",
                                (now_w, cid),
                            )
                continue

            draft = json.loads(ch["open_draft_json"] or "{}") if ch["open_draft_json"] else {}
            v_meta = draft.get("vault_inputs_meta") or []
            u_meta = draft.get("user_inputs_meta") or []

            if st_l1 == "INVALID_FUNDING":
                unspent_v = []
                if v_meta:
                    try:
                        vm_sp = self.node.check_outspends_batch([(m["txid"], int(m["vout"])) for m in v_meta], candidate_txids=(f_tx,))
                    except Exception:
                        continue
                    unspent_v = [
                        vm for vm in v_meta
                        if vm_sp.get(vm["outpoint"], ("UNKNOWN", "", 0))[0] == "UNSPENT"
                        and not (self.safety_guard.is_unconfirmed_vault_input_reverted(vm) if self.safety_guard else False)
                    ]
                with self.bank.broadcast_guard(f_tx):
                    with self.db.write_tx() as cur:
                        self.db.rollback_dual_open_db(
                            cur, ch, False, int(time.time()), unspent_vault_meta=unspent_v, cfg=self.cfg
                        )
                continue

            if sp_st != "TX_MISSING":
                continue

            if int(ch["inbound_grant_nah"]) > 0:
                all_specs = [(m["txid"], int(m["vout"])) for m in (*v_meta, *u_meta)]
                if not all_specs:
                    continue
                try:
                    p_map = self.node.check_outspends_batch(all_specs, candidate_txids=(f_tx,))
                except Exception:
                    continue
                if self.node.fetch_raw_tx_safe(f_tx) or any(
                    st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and stx in ("", f_tx)
                    for st, stx, _ in p_map.values()
                ):
                    continue
                if any(st == "UNKNOWN" for st, _, _ in p_map.values()):
                    continue
                if any(
                    p_map.get(vm["outpoint"], ("UNKNOWN", "", 0))[0] == "TX_MISSING"
                    and not (self.safety_guard.is_unconfirmed_vault_input_reverted(vm) if self.safety_guard else False)
                    for vm in v_meta
                ):
                    continue

                u_conflict = any(
                    p_map.get(um["outpoint"], ("UNKNOWN", "", 0))[0] in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
                    and p_map.get(um["outpoint"], ("UNKNOWN", "", 0))[1] not in ("", f_tx)
                    for um in u_meta
                )
                if not (b_st == "REJECTED" or u_conflict or (now_ts - int(ch["created_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS):
                    continue
                unspent_v = [
                    vm for vm in v_meta
                    if p_map.get(vm["outpoint"], ("UNKNOWN", "", 0))[0] == "UNSPENT"
                    and not (self.safety_guard.is_unconfirmed_vault_input_reverted(vm) if self.safety_guard else False)
                ]
                with self.bank.broadcast_guard(f_tx):
                    with self.db.write_tx() as cur:
                        self.db.rollback_dual_open_db(
                            cur, ch, u_conflict, int(time.time()), unspent_vault_meta=unspent_v, cfg=self.cfg
                        )
            elif (now_ts - int(ch["created_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS:
                if self.safety_guard is not None and self.safety_guard.is_tx_missing_on_l1(f_tx, f_vo):
                    with self.bank.broadcast_guard(f_tx):
                        with self.db.write_tx() as cur:
                            self.db.rollback_dual_open_db(cur, ch, False, int(time.time()), cfg=self.cfg)

    def _heal_vault_txs(self, dual_tip, now_ts):
        with self.db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM vault_txs WHERE status = 'MEMPOOL'"
                ).fetchall()
            ]

        for vtx in rows:
            vid = vtx["vtx_id"]
            v_tx = str(vtx["txid"]).lower()
            kind = vtx["tx_kind"]

            if kind == "REFUND":
                p_op = str(vtx["parent_outpoint"] or "").lower()
                if ":" not in p_op:
                    continue
                tl, vi_s = p_op.split(":", 1)
                if not is_hex64(tl) or not vi_s.isdigit():
                    continue
                cands = [c["txid"] for c in parse_refund_candidates_json(vtx["parent_meta_json"])]
                if v_tx not in cands:
                    cands.append(v_tx)
                try:
                    sp_st, sp_tx, sp_bh = self.node.check_outspend(tl, int(vi_s), candidate_txids=cands)
                except Exception:
                    continue
                win_tx = sp_tx if is_hex64(sp_tx) else v_tx
                if sp_st == "SPENT_CONFIRMED" and self._confirmed_depth_safe(win_tx, sp_bh, dual_tip) >= MIN_L1_CONFIRMATIONS:
                    win_fee = self.db.lookup_refund_candidate_fee(
                        vtx["parent_meta_json"], sp_tx, v_tx, int(vtx["fee_sats"])
                    )
                    with self.db.write_tx() as cur:
                        cur.execute(
                            "UPDATE vault_txs SET txid = ?, fee_sats = ?, status = 'CONFIRMED_L1', "
                            "raw_tx_hex = '', updated_at = ? WHERE vtx_id = ? AND status = 'MEMPOOL'",
                            (win_tx, win_fee, int(time.time()), vid),
                        )
                elif sp_st == "UNSPENT" and vtx["raw_tx_hex"]:
                    b_st, _ = self.node.broadcast_tx_hex(vtx["raw_tx_hex"])
                    if b_st == "REJECTED" and (now_ts - int(vtx["updated_at"])) >= 300:
                        with self.db.write_tx() as cur:
                            cur.execute(
                                "UPDATE vault_txs SET status = 'REVERTED', raw_tx_hex = '', updated_at = ? "
                                "WHERE vtx_id = ? AND status = 'MEMPOOL'",
                                (int(time.time()), vid),
                            )
                continue

            # Treasury upkeep transaction (SPLIT, SAT_FANOUT, CONSOLIDATE, COLD_SWEEP, WITHDRAW_ALL, BEACON_ANNOUNCE)
            confs = self.node.get_tx_confirmations_pruned_safe(v_tx)
            p_specs = []
            try:
                pm = json.loads(vtx["parent_meta_json"] or "{}")
            except ValueError:
                pm = {}
            if isinstance(pm, dict):
                if isinstance(pm.get("lump"), dict) and is_hex64(pm["lump"].get("txid")):
                    p_specs.append((str(pm["lump"]["txid"]).lower(), int(pm["lump"]["vout"])))
                for arr_k in ("nah_inputs", "sats"):
                    for it in (pm.get(arr_k) or ()):
                        if isinstance(it, dict) and is_hex64(it.get("txid")):
                            p_specs.append((str(it["txid"]).lower(), int(it["vout"])))
            if not p_specs and ":" in str(vtx["parent_outpoint"] or ""):
                tl, vi_s = str(vtx["parent_outpoint"]).lower().split(":", 1)
                if is_hex64(tl) and vi_s.isdigit():
                    p_specs.append((tl, int(vi_s)))

            p_map = {}
            if confs < MIN_L1_CONFIRMATIONS and p_specs:
                try:
                    p_map = self.node.check_outspends_batch(p_specs, candidate_txids=(v_tx,))
                except Exception:
                    continue
                for st, stx, sbh in p_map.values():
                    if st == "SPENT_CONFIRMED" and stx == v_tx and self._confirmed_depth_safe(v_tx, sbh, dual_tip) >= MIN_L1_CONFIRMATIONS:
                        confs = MIN_L1_CONFIRMATIONS
                        break

            if confs >= MIN_L1_CONFIRMATIONS:
                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    cur.execute(
                        "UPDATE vault_utxos SET confirmed_l1 = 1, mempool_depth = 0, trusted_internal = 1, origin_id = '' "
                        "WHERE (origin_id = ? OR txid = ?) AND mempool_depth < ?",
                        (vid, v_tx, REORG_DEMOTED_MEMPOOL_DEPTH),
                    )
                    cur.execute(
                        "UPDATE sat_utxos SET confirmed_l1 = 1, origin_id = '' "
                        "WHERE (origin_id = ? OR txid = ?) AND origin_id NOT LIKE 'reorg_%'",
                        (vid, v_tx),
                    )
                    cur.execute(
                        "UPDATE vault_txs SET status = 'CONFIRMED_L1', raw_tx_hex = '', updated_at = ? "
                        "WHERE vtx_id = ? AND status = 'MEMPOOL'",
                        (now_w, vid),
                    )
                continue

            if confs == 0 and not self.node.fetch_raw_tx_safe(v_tx):
                if any(st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and stx == v_tx for st, stx, _ in p_map.values()):
                    continue
                if vtx["raw_tx_hex"]:
                    b_st, _ = self.node.broadcast_tx_hex(vtx["raw_tx_hex"])
                    if b_st != "REJECTED":
                        continue
                    try:
                        p_map = self.node.check_outspends_batch(p_specs, candidate_txids=(v_tx,)) if p_specs else {}
                    except Exception:
                        continue
                elif getattr(self.node, "is_pruned_rpc_only", False):
                    continue

                if not p_specs or any(st in ("UNKNOWN", "TX_MISSING") for st, _, _ in p_map.values()):
                    continue
                if any(st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and stx in ("", v_tx) for st, stx, _ in p_map.values()):
                    continue

                unspent_ops = {
                    f"{tl}:{vi}" for tl, vi in p_specs
                    if p_map.get(f"{tl}:{vi}", ("UNKNOWN", "", 0))[0] == "UNSPENT"
                }
                with self.bank.broadcast_guard(v_tx):
                    with self.db.write_tx() as cur:
                        self.db.revert_vault_tx_db(cur, vtx, int(time.time()), unspent_ops_set=unspent_ops)

    def _heal_expired_htlc_routes(self, btc_tip, now_ts):
        """Auto-releases expired unpulled routes & auto-refunds expired Pocket locked payments hands-off."""
        with self.db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM htlc_routes WHERE preimage_hex = '' "
                    "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT')"
                ).fetchall()
            ]

        for rt in rows:
            ph = rt["payment_hash_hex"]
            st = rt["route_status"]
            eff_down = int(rt["downstream_cltv"]) if int(rt["downstream_cltv"]) > 0 else int(rt["upstream_cltv"])

            should_release = False
            timed_out = False
            if st == "DOWNSTREAM_TIMED_OUT":
                should_release = (rt["source_type"] == "POCKET")
                timed_out = True
            elif st == "UPSTREAM_LOCKED":
                if unpulled_route_hold_remaining_sec(rt, btc_tip, now_ts) == 0:
                    should_release = True
                    timed_out = bool(rt["dest_station_url"] and rt["lock_ack_json"])
            elif st == "DOWNSTREAM_LOCKED" and rt["source_type"] == "POCKET" and rt["recipient_channel_id"] == "":
                exp_blk = int(rt["upstream_cltv"]) if rt["dest_station_url"] else eff_down
                if btc_tip >= RUNE_BLOCK and btc_tip >= exp_blk:
                    should_release = True
                    timed_out = True

            if not should_release:
                continue

            with self.db.write_tx() as cur:
                now_w = int(time.time())
                live = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph,)).fetchone()
                if live is None or live["preimage_hex"] != "" or live["route_status"] in ("SETTLED", "CANCELLED"):
                    continue
                if self.db.has_active_downstream_channel_htlc_ro(cur, ph):
                    continue
                if live["route_status"] == "UPSTREAM_LOCKED" and unpulled_route_hold_remaining_sec(live, btc_tip, now_w) > 0:
                    continue

                if live["source_type"] == "POCKET":
                    if timed_out and live["route_status"] != "DOWNSTREAM_TIMED_OUT":
                        cur.execute(
                            "UPDATE htlc_routes SET route_status = 'DOWNSTREAM_TIMED_OUT', updated_at = ? "
                            "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                            (now_w, ph),
                        )
                        live = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph,)).fetchone()
                    if live is not None:
                        self.bank.refund_pocket_route_db(cur, live, now_w)
                elif live["route_status"] == "UPSTREAM_LOCKED":
                    up_open = bool(
                        live["upstream_channel_id"]
                        and cur.execute(
                            f"SELECT 1 FROM channels WHERE channel_id = ? "
                            f"AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} LIMIT 1",
                            (live["upstream_channel_id"],),
                        ).fetchone()
                    )
                    next_st = "DOWNSTREAM_TIMED_OUT" if (timed_out and up_open) else "CANCELLED"
                    cur.execute(
                        "UPDATE htlc_routes SET route_status = ?, updated_at = ? "
                        "WHERE payment_hash_hex = ? AND route_status = 'UPSTREAM_LOCKED' AND preimage_hex = ''",
                        (next_st, now_w, ph),
                    )

    def heal_inflight_and_confirmations(self):
        """Heals pending withdrawals, deposits, channel opens, treasury txs & expired HTLC holds."""
        nah_tip, btc_tip = self.node.live_tips()
        if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            return False
        dual_tip = min(nah_tip, btc_tip)
        now_ts = int(time.time())

        self.db.sweep_expired_locks_committed(
            now_ts, dual_lock_sec=self.cfg.prep_lock_seconds, cfg=self.cfg
        )
        self._heal_pending_withdrawals(dual_tip)
        self._heal_confirming_deposits()
        self._heal_confirming_channels(now_ts)
        self._heal_vault_txs(dual_tip, now_ts)
        self._heal_expired_htlc_routes(btc_tip, now_ts)
        return True

    # === 4. HANDS-OFF TREASURY UPKEEP, COLD EVACUATION & DIRECTORY BEACON ===
    def announce_l1_beacon(self, feerate_sat_vb=None):
        """Publishes STATION_PUBLIC_URL to the Bitcoin directory at most once per domain (zero-spam precheck)."""
        self.bank.assert_vault_ready()
        pub_u = str(self.cfg.public_url or "").strip()
        if not pub_u:
            raise ValueError("Set STATION_PUBLIC_URL in nah_station.env before publishing a directory announcement")

        with self.db.read_cursor() as rcur:
            if self.db.get_announced_beacon_url_ro(rcur) == pub_u:
                return {
                    "public_url": pub_u,
                    "l1_beacon_address": BEACON_ADDRESS,
                    "already_announced": True,
                    "txid": "",
                    "vsize": 0,
                    "fee_sats": 0,
                }

        _, half_hr_rate, _ = self.node.feerates()
        rate = max(
            self.cfg.relay_feerate_floor(),
            float(safe_pos_float(feerate_sat_vb, half_hr_rate)),
        )
        self.sync_vault_and_prune(force=False)

        prot_sats = self.cfg.protected_vault_sat_floor()
        min_bond_sats = int(self.cfg.min_peer_bond_sats)

        # Verify local SQLite bond readiness BEFORE probing 4 pages of directory transactions
        with self.db.read_cursor() as rcur:
            now_ro = int(time.time())
            if self.db.get_announced_beacon_url_ro(rcur) == pub_u:
                return {
                    "public_url": pub_u,
                    "l1_beacon_address": BEACON_ADDRESS,
                    "already_announced": True,
                    "txid": "",
                    "vsize": 0,
                    "fee_sats": 0,
                }
            eff_v = self.db.effective_vault_nah(rcur, now_ro, self.cfg.prep_lock_seconds)
            b_sats = self.db.confirmed_vault_bond_sats(rcur)
            if eff_v < int(self.cfg.min_peer_bond_nahs) or b_sats < min_bond_sats:
                raise ValueError(
                    f"Fund at least {self.cfg.min_peer_bond_nahs:,} nah and {min_bond_sats:,} confirmed BTC sats "
                    f"in your Vault before publishing to the Bitcoin directory"
                )

        # Check timechain directory so existing beacons latch forever without spending sats
        existing_urls = self.node.fetch_l1_beacon_station_urls()
        if pub_u in existing_urls:
            with self.db.write_tx() as cur:
                self.db.set_announced_beacon_url_db(cur, pub_u)
            return {
                "public_url": pub_u,
                "l1_beacon_address": BEACON_ADDRESS,
                "already_announced": True,
                "txid": "",
                "vsize": 0,
                "fee_sats": 0,
            }

        vid = secrets.token_hex(16)
        with self._treasury_lock:
            with self.db.read_cursor() as rcur:
                now_ro = int(time.time())
                if self.db.get_announced_beacon_url_ro(rcur) == pub_u:
                    return {
                        "public_url": pub_u,
                        "l1_beacon_address": BEACON_ADDRESS,
                        "already_announced": True,
                        "txid": "",
                        "vsize": 0,
                        "fee_sats": 0,
                    }
                eff_v = self.db.effective_vault_nah(rcur, now_ro, self.cfg.prep_lock_seconds)
                b_sats = self.db.confirmed_vault_bond_sats(rcur)
                if eff_v < int(self.cfg.min_peer_bond_nahs) or b_sats < min_bond_sats:
                    raise ValueError(
                        f"Fund at least {self.cfg.min_peer_bond_nahs:,} nah and {min_bond_sats:,} confirmed BTC sats "
                        f"in your Vault before publishing to the Bitcoin directory"
                    )
                free_sats = self.db.query_unlocked_confirmed_sats_ro(rcur, now_ro, exclude_nonterminal_channels=True)
                sat_coin, min_chg = select_beacon_sat_coin(
                    free_sats, protected_sat_floor=prot_sats,
                    total_vault_bond_sats=b_sats, min_peer_bond_sats=min_bond_sats,
                    feerate_sat_vb=rate,
                )

            plan = build_l1_beacon_announce_tx(
                pub_u, sat_coin, rate, self.bank.vault_priv32,
                min_vault_sat_change=min_chg,
                allow_loopback_http=self.cfg.allow_loopback_peers,
                min_relay_feerate=self.cfg.relay_feerate_floor(),
            )
            meta_json = json.dumps({
                "sats": [{
                    "outpoint": sat_coin["outpoint"],
                    "txid": str(sat_coin["txid"]).lower(),
                    "vout": int(sat_coin["vout"]),
                    "sats_value": int(sat_coin["sats_value"]),
                    "confirmed_l1": 1,
                    "origin_id": "",
                }]
            }, separators=(",", ":"))

            with self.bank.broadcast_guard(plan["txid"]):
                b_st, b_msg = self.node.broadcast_tx_hex(plan["raw_hex"])
                if b_st == "REJECTED":
                    raise ValueError(f"Bitcoin network rejected directory announcement: {b_msg}")
                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    self.db.commit_vault_tx_db(
                        cur, vid, "BEACON_ANNOUNCE", plan, meta_json, now_w,
                        dual_lock_sec=self.cfg.prep_lock_seconds,
                        announced_url=pub_u,
                    )

        return {
            "public_url": pub_u,
            "l1_beacon_address": BEACON_ADDRESS,
            "already_announced": False,
            "txid": plan["txid"],
            "raw_tx_hex": plan["raw_hex"],
            "vsize": plan["vsize"],
            "fee_sats": plan["fee_sats"],
        }

    def _maybe_auto_announce_beacon(self, half_hr_rate, now_ts):
        if not bool(getattr(self.cfg, "auto_announce_beacon", False)) or not self.cfg.public_url:
            return False
        rate = max(self.cfg.relay_feerate_floor(), float(half_hr_rate))
        if float(half_hr_rate) > float(self.cfg.cold_sweep_max_feerate):
            return False

        prot_sats = self.cfg.protected_vault_sat_floor()
        min_bond_sats = int(self.cfg.min_peer_bond_sats)
        with self.db.read_cursor() as rcur:
            if self.db.get_announced_beacon_url_ro(rcur) == self.cfg.public_url:
                return False
            if self.db.is_restore_hold_active(rcur, now_ts):
                return False
            if rcur.execute(
                "SELECT 1 FROM vault_txs WHERE status = 'MEMPOOL' AND tx_kind != 'REFUND' LIMIT 1"
            ).fetchone():
                return False
            eff_v = self.db.effective_vault_nah(rcur, now_ts, self.cfg.prep_lock_seconds)
            b_sats = self.db.confirmed_vault_bond_sats(rcur)
            if eff_v < int(self.cfg.min_peer_bond_nahs) or b_sats < min_bond_sats:
                return False
            free_sats = self.db.query_unlocked_confirmed_sats_ro(rcur, now_ts, exclude_nonterminal_channels=True)
            try:
                select_beacon_sat_coin(
                    free_sats, protected_sat_floor=prot_sats,
                    total_vault_bond_sats=b_sats, min_peer_bond_sats=min_bond_sats,
                    feerate_sat_vb=rate,
                )
            except ValueError:
                return False

        try:
            res = self.announce_l1_beacon(feerate_sat_vb=rate)
            return not bool(res.get("already_announced", True))
        except Exception:
            return False

    def run_treasury_upkeep_pass(self):
        """Executes at most one self-funding split, fanout, consolidation, or Cold profit sweep per pass."""
        if not self.bank._startup_vault_synced:
            return None
        nah_tip, btc_tip = self.node.live_tips()
        if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            return None

        _, half_hr_rate, _ = self.node.feerates()
        now_ts = int(time.time())
        if self._maybe_auto_announce_beacon(half_hr_rate, now_ts):
            return "BEACON_ANNOUNCE"

        if not self._treasury_lock.acquire(blocking=False):
            return None
        try:
            with self.db.read_cursor() as rcur:
                if rcur.execute(
                    "SELECT 1 FROM vault_txs WHERE status = 'MEMPOOL' AND tx_kind != 'REFUND' LIMIT 1"
                ).fetchone():
                    return None
                conf_vault, conf_sats, tot_liab, pend_holds = self.db.query_confirmed_sweepable_utxos(
                    rcur, now_ts, dual_lock_sec=self.cfg.prep_lock_seconds
                )
                bond_sats = self.db.confirmed_vault_bond_sats(rcur) if self.cfg.public_url else None
                restore_hold = self.db.is_restore_hold_active(rcur, now_ts)

            kind, plan, meta_json = "", None, ""
            split_cap = (
                float(self.cfg.bootstrap_split_max_feerate)
                if len(conf_vault) <= 1 else float(self.cfg.auto_split_max_feerate)
            )
            if float(half_hr_rate) <= split_cap:
                plan, meta_json = select_vault_split_plan(
                    conf_vault, conf_sats, self.cfg, half_hr_rate,
                    self.bank.vault_priv32, total_vault_bond_sats=bond_sats,
                )
                if plan is not None:
                    kind = "SPLIT"

            if plan is None and float(half_hr_rate) <= float(self.cfg.auto_split_max_feerate):
                plan, meta_json = select_sat_fanout_plan(
                    conf_sats, self.cfg, half_hr_rate,
                    self.bank.vault_priv32, total_vault_bond_sats=bond_sats,
                )
                if plan is not None:
                    kind = "SAT_FANOUT"

            if plan is None and float(half_hr_rate) <= float(self.cfg.auto_split_max_feerate):
                plan, meta_json = select_consolidation_plan(
                    conf_vault, conf_sats, self.cfg, half_hr_rate,
                    self.bank.vault_priv32, total_vault_bond_sats=bond_sats,
                )
                if plan is not None:
                    kind = "CONSOLIDATE"

            if (
                plan is None
                and not restore_hold
                and self.bank.cold_address != DEFAULT_COLD_ADDRESS
                and float(half_hr_rate) <= float(self.cfg.cold_sweep_max_feerate)
            ):
                cold_pk32 = decode_p2tr_address(self.bank.cold_address)
                plan, meta_json = select_cold_sweep_plan(
                    conf_vault, conf_sats, tot_liab, pend_holds, self.cfg,
                    half_hr_rate, self.bank.vault_priv32, cold_pk32,
                    total_vault_bond_sats=bond_sats,
                )
                if plan is not None:
                    kind = "COLD_SWEEP"

            if plan is None:
                return None

            vid = secrets.token_hex(16)
            with self.bank.broadcast_guard(plan["txid"]):
                b_st, _ = self.node.broadcast_tx_hex(plan["raw_hex"])
                if b_st == "REJECTED":
                    return None
                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    if cur.execute(
                        "SELECT 1 FROM vault_txs WHERE status = 'MEMPOOL' AND tx_kind != 'REFUND' LIMIT 1"
                    ).fetchone():
                        return None
                    busy_now = self.db.collect_busy_vault_outpoints(cur, include_channel_boosts=True)
                    if any(str(op).lower() in busy_now for op in (plan.get("spent_outpoints") or ())):
                        return None
                    self.db.commit_vault_tx_db(
                        cur, vid, kind, plan, meta_json, now_w,
                        dual_lock_sec=self.cfg.prep_lock_seconds,
                    )
            return kind
        finally:
            self._treasury_lock.release()

    def withdraw_all_to_cold(
        self, feerate_sat_vb=None, keep_emergency_sats=None, ignore_unclaimed_holds=False
    ):
        """Sweeps all unreserved confirmed Vault nah & piggybacked/plain BTC sats to Cold Wallet."""
        self.bank.assert_vault_ready()
        if self.bank.cold_address == DEFAULT_COLD_ADDRESS:
            raise ValueError(
                "Configure STATION_COLD_ADDRESS in nah_station.env (or run --setup) before sweeping to Cold Wallet"
            )
        cold_pk32 = decode_p2tr_address(self.bank.cold_address)
        _, half_hr_rate, _ = self.node.feerates()
        rate = max(
            self.cfg.relay_feerate_floor(),
            float(safe_pos_float(feerate_sat_vb, half_hr_rate)),
        )
        self.sync_vault_and_prune(force=True)

        txids = []
        tot_swept_nah, tot_swept_sats, tot_fee_sats = 0, 0, 0
        kept_sats_prior = 0

        with self._treasury_lock:
            for _ in range(MAX_EVACUATION_BATCHES):
                now_ts = int(time.time())
                with self.db.read_cursor() as rcur:
                    conf_vault, conf_sats, tot_liab, pend_holds = self.db.query_confirmed_sweepable_utxos(
                        rcur, now_ts, dual_lock_sec=self.cfg.prep_lock_seconds,
                        include_unclaimed_inflow_hold=(not bool(ignore_unclaimed_holds)),
                    )
                    has_open_ch = bool(
                        rcur.execute(
                            f"SELECT 1 FROM channels WHERE status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} "
                            f"AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL') LIMIT 1"
                        ).fetchone()
                    )
                    trusted_unconf_nah = int(rcur.execute(
                        "SELECT COALESCE(SUM(v.nah_amount), 0) FROM vault_utxos v "
                        "WHERE v.confirmed_l1 = 0 AND v.trusted_internal = 1 AND v.mempool_depth <= ? "
                        "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
                        (MAX_VAULT_MEMPOOL_DEPTH,),
                    ).fetchone()[0])

                prot_total_nah = tot_liab + pend_holds
                need_emerg = bool(prot_total_nah > 0 or has_open_ch)
                min_floor = VAULT_EMERGENCY_SATS if need_emerg else 0
                target_keep_sats = (
                    min_floor if keep_emergency_sats is None
                    else max(min_floor, int(keep_emergency_sats))
                )
                eff_prot_nah = max(0, prot_total_nah - trusted_unconf_nah)
                eff_keep_sats = max(0, target_keep_sats - kept_sats_prior)

                plan, meta_json = plan_evacuation_sweep_batch(
                    conf_vault, conf_sats, eff_prot_nah, eff_keep_sats,
                    rate, self.bank.vault_priv32, cold_pk32,
                    min_relay_feerate=self.cfg.relay_feerate_floor(),
                )
                if plan is None:
                    break

                vid = secrets.token_hex(16)
                with self.bank.broadcast_guard(plan["txid"]):
                    b_st, b_msg = self.node.broadcast_tx_hex(plan["raw_hex"])
                    if b_st == "REJECTED":
                        if not txids:
                            raise ValueError(f"Bitcoin network rejected Cold sweep transaction: {b_msg}")
                        break
                    with self.db.write_tx() as cur:
                        self.db.commit_vault_tx_db(
                            cur, vid, "WITHDRAW_ALL", plan, meta_json, int(time.time()),
                            dual_lock_sec=self.cfg.prep_lock_seconds,
                        )

                txids.append(plan["txid"])
                tot_swept_nah += int(plan["swept_nah"])
                tot_swept_sats += int(plan["swept_sats"]) + int(plan.get("cold_nah_carrier_sats", 0))
                tot_fee_sats += int(plan["fee_sats"])
                if isinstance(plan.get("sat_change_output"), dict):
                    kept_sats_prior += int(plan["sat_change_output"]["sats_value"])

        with self.db.read_cursor() as rcur:
            now_end = int(time.time())
            tot_liab_end = self.db.total_pocket_liabilities(rcur)
            kept_end = self.db.usable_vault_sats(rcur, now_end) + kept_sats_prior
            unconf_n, unconf_s = self.db.query_unconfirmed_vault_totals_ro(rcur)

        return {
            "status": "BROADCASTED" if txids else "NOTHING_TO_WITHDRAW",
            "cold_address": self.bank.cold_address,
            "batch_count": len(txids),
            "txids": txids,
            "swept_nah": tot_swept_nah,
            "swept_sats": tot_swept_sats,
            "total_fee_sats": tot_fee_sats,
            "protected_por_liabilities_nah": tot_liab_end,
            "kept_sats": kept_end,
            "pending_unconfirmed_nah": unconf_n,
            "pending_unconfirmed_sats": unconf_s,
        }

    # === 5. ANTI-SYBIL PEER DISCOVERY, JIT VERIFICATION & GOSSIP ===
    def _probe_and_store_peer(self, peer_url, now_ts):
        """Probes one peer Station's /info, Vault ownership proof & 4-hop Bitcoin Vault bond."""
        allow_loop = bool(self.cfg.allow_loopback_peers)
        try:
            norm_u = normalize_peer_station_url(peer_url, allow_loopback_http=allow_loop)
        except ValueError:
            return False
        if self.cfg.public_url and norm_u == self.cfg.public_url:
            return False

        try:
            info, lat_ms = self.node.probe_peer_station_info(norm_u)
            v_addr = info.get("vault_address")
            hints = info.get("bond_utxo_hints") or ()
            bond_pair = self.node.verify_peer_vault_bond(v_addr, bond_utxo_hints=hints)
            if bond_pair is None:
                raise ValueError("Peer Bitcoin Vault bond check unavailable")
            bond_nah, bond_sats = int(bond_pair[0]), int(bond_pair[1])
            validated = validate_peer_info_payload(
                info, bond_nah, bond_sats,
                min_bond_nahs=self.cfg.min_peer_bond_nahs,
                min_bond_sats=self.cfg.min_peer_bond_sats,
                forbidden_addrs=self.bank._forbidden_user_addrs,
                now_ts=int(time.time()), expected_station_url=norm_u,
                allow_loopback_http=allow_loop,
            )
            with self.db.write_tx() as cur:
                stored = self.db.upsert_verified_peer_db(
                    cur, {"station_url": norm_u, **validated},
                    bond_nah, True, lat_ms, int(time.time()),
                    confirmed_bond_sats=bond_sats, is_signed_announce=False, cfg=self.cfg,
                )
            return bool(stored)
        except Exception:
            with self.db.write_tx() as cur:
                self.db.record_peer_probe_failure_db(cur, norm_u, int(now_ts))
            return False

    def jit_verify_peer_url(self, peer_url, now_ts=None):
        ts = int(time.time()) if now_ts is None else int(now_ts)
        with self.node.jit_probe_guard(peer_url) as acquired:
            if not acquired:
                return False
            ok = self._probe_and_store_peer(peer_url, ts)
            self.node.mark_jit_probe_result(peer_url, ok)
            return ok

    def run_peer_discovery_and_gossip(self, force=False):
        """Refreshes seed/directory/beacon peers & gossips dual-signed announcements if public."""
        now_m = time.monotonic()
        if not force and (now_m - self._last_gossip_mono) < float(self.cfg.peer_gossip_interval_sec):
            return {"probed": 0, "verified": 0, "announced": 0}
        if not self._gossip_lock.acquire(blocking=bool(force)):
            return {"probed": 0, "verified": 0, "announced": 0}

        try:
            self._last_gossip_mono = time.monotonic()
            with self.db.read_cursor() as rcur:
                cands = self.db.list_peers_for_refresh_ro(rcur, self.cfg, limit=8)
                sticky_urls = self.db.list_seed_and_sticky_peer_urls_ro(rcur, self.cfg)

            for s_url in sticky_urls[:3]:
                try:
                    entries = self.node.fetch_peer_directory(s_url, limit=24, offset=0)
                    for ent in entries:
                        u = ent.get("station_url") if isinstance(ent, dict) else ""
                        if u and u != self.cfg.public_url and u not in cands and len(cands) < 16:
                            cands.append(u)
                except Exception:
                    continue

            try:
                for b_url in self.node.fetch_l1_beacon_station_urls()[:12]:
                    if b_url != self.cfg.public_url and b_url not in cands and len(cands) < 20:
                        cands.append(b_url)
            except Exception:
                pass

            probed, verified = 0, 0
            for url in cands[:12]:
                probed += 1
                if self._probe_and_store_peer(url, int(time.time())):
                    verified += 1

            announced = 0
            if self.cfg.public_url and self.bank._startup_vault_synced:
                with self.db.read_cursor() as rcur:
                    now_a = int(time.time())
                    eff_v = self.db.effective_vault_nah(rcur, now_a, self.cfg.prep_lock_seconds)
                    tot_l = self.db.total_pocket_liabilities(rcur)
                    u_sats = self.db.usable_vault_sats(rcur, now_a)
                    b_sats = self.db.effective_vault_bond_sats(rcur)
                    hints = self.db.query_bond_utxo_hints(rcur)
                    targets, _ = self.db.query_peers_page_ro(rcur, self.cfg, now_a, limit=8)

                if eff_v >= max(tot_l, int(self.cfg.min_peer_bond_nahs)) and b_sats >= int(self.cfg.min_peer_bond_sats):
                    ann_payload = sign_peer_announcement(
                        self.cfg.public_url, self.bank.channel_priv32, self.bank.vault_priv32,
                        self.cfg.send_fee_ppm, self.cfg.l1_exit_fee_sats,
                        max(0, eff_v - tot_l), usable_sats=u_sats,
                        dual_open_fee_sats=self.cfg.dual_open_fee_sats,
                        timestamp=int(time.time()), bond_utxo_hints=hints,
                        allow_loopback_http=self.cfg.allow_loopback_peers,
                    )
                    target_urls = [
                        t["station_url"] for t in targets
                        if not t.get("is_self") and t.get("station_url")
                    ]
                    for su in sticky_urls:
                        if su not in target_urls:
                            target_urls.append(su)
                    for t_url in target_urls[:8]:
                        try:
                            self.node.announce_to_peer_station(t_url, ann_payload)
                            announced += 1
                        except Exception:
                            continue

            return {"probed": probed, "verified": verified, "announced": announced}
        finally:
            self._gossip_lock.release()

    # === 6. DAEMON WORKER LOOP BODIES ===
    def run_guard_loop(self, shutdown_event):
        while not shutdown_event.is_set():
            try:
                if not self.bank._startup_vault_synced:
                    self.sync_vault_startup_spends()
                if self.safety_guard is not None:
                    self.safety_guard.run_safety_guard_pass()
                self.bank.session_pool.sweep_expired()
            except Exception:
                pass
            self._beat("guard")
            if _wait_or_stop(shutdown_event, GUARD_LOOP_INTERVAL_SEC):
                break

    def run_healer_loop(self, shutdown_event):
        while not shutdown_event.is_set():
            try:
                if self.bank._startup_vault_synced:
                    self.heal_inflight_and_confirmations()
            except Exception:
                pass
            self._beat("healer")
            if _wait_or_stop(shutdown_event, HEALER_LOOP_INTERVAL_SEC):
                break

    def run_treasury_loop(self, shutdown_event):
        while not shutdown_event.is_set():
            try:
                if self.bank._startup_vault_synced:
                    self.sync_vault_and_prune(force=False)
                    self.run_treasury_upkeep_pass()
                now_m = time.monotonic()
                if (now_m - self._last_hourly_maint_mono) >= HOURLY_MAINTENANCE_INTERVAL_SEC:
                    self.db.run_hourly_maintenance()
                    self._last_hourly_maint_mono = now_m
            except Exception:
                pass
            self._beat("treasury")
            if _wait_or_stop(shutdown_event, TREASURY_LOOP_INTERVAL_SEC):
                break

    def run_gossip_loop(self, shutdown_event):
        while not shutdown_event.is_set():
            try:
                if self.bank._startup_vault_synced:
                    self.run_peer_discovery_and_gossip(force=False)
            except Exception:
                pass
            self._beat("gossip")
            if _wait_or_stop(shutdown_event, GOSSIP_TICK_SEC):
                break


def start_background_workers(worker, shutdown_event):
    """Spawns the 4 hands-off Station daemon threads (guard, healer, treasury, gossip)."""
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
    "GOSSIP_TICK_SEC", "GUARD_LOOP_INTERVAL_SEC", "HEALER_LOOP_INTERVAL_SEC",
    "SAT_FULL_SCAN_INTERVAL_SEC", "StationWorker", "TREASURY_LOOP_INTERVAL_SEC",
    "VAULT_SYNC_MIN_INTERVAL_SEC", "WORKER_MAX_HEARTBEAT_STALE_SEC",
    "start_background_workers",
]


if __name__ == "__main__":
    print(f"nah_back_worker.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
