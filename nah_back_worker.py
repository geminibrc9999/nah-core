#!/usr/bin/env python3
"""
nah_back_worker.py (v8.0 — Healer, Hands-Off Treasury, Auto-Beacon & Hot-Reload)
Autonomous background treasury, confirmation-healing, peer-gossip, and live
configuration hot-reload daemon (StationWorker) for the nah Micro-Bank Station:
  1. Zero-restart nah_station.env hot-reload: watches file mtime/size every 20s
     and atomically swaps updated appreciation bounds, fees, and sweep thresholds
     into live memory (retaining the last valid config if a typo is saved).
  2. Confirmation & conflict healer: promotes 3-confirmation Pocket deposits,
     single/shared 2-of-2 opens, withdrawals, and Vault maintenance transactions,
     while cleanly rolling back evicted or double-spent mempool ceremonies and
     refunding expired Pocket locked payments.
  3. Periodic L1 Vault reconciliation & 30-day SQLite retention pruning.
  4. Hands-off treasury upkeep: HTTPS-self-verified automatic L1 NAH1 directory
     beacon, 83-byte-standard Vault packet splits, plain-BTC fee-coin fanouts,
     yield-gated consolidations, and non-cannibalizing Cold Wallet profit sweeps.
  5. Decentralized peer discovery: starvation-proof L1 beacon scanning, locally
     bond-filtered paginated /peers crawling, adaptive 4-hop peer bond refresh,
     and dual-key Schnorr peer gossip announcements.
Requires Files 1, 2, 4, 5, and 8 (keys, rules, vault, pockets, network).
"""

import collections
import json
import math
import os
import secrets
import sys
import threading
import time

from nah_back_keys import (
    DEFAULT_COLD_ADDRESS, DEFAULT_PEER_GOSSIP_INTERVAL_SEC,
    INTERNAL_CARRIER_SATS, MIN_L1_CONFIRMATIONS, RUNE_BLOCK, STATION_VERSION,
    assert_not_symlink, confirmed_depth, decode_p2tr_address,
    derive_2of2_funding_output, is_hex64, p2tr_spk,
)
from nah_back_rules import (
    PEER_MAX_CONSEC_FAILS, extract_utxo_txid_vout,
    is_pocket_htlc_refund_ready, normalize_peer_station_url,
    parse_refund_candidates_json, route_has_lock_ack, safe_nonneg_int,
    sanitize_log_str, unpulled_route_hold_remaining_sec,
)
from nah_back_vault import (
    build_l1_beacon_announce_tx, select_beacon_sat_coin,
    select_cold_sweep_plan, select_consolidation_plan, select_sat_fanout_plan,
    select_vault_split_plan,
)
from nah_back_pockets import SINGLE_OPEN_MISSING_TTL_SECONDS
from nah_back_network import PeerHttpError, StationNodeClient

# ==============================================================================
# IMMUTABLE WORKER CADENCE & HEALTH CONSTANTS
# ==============================================================================
DEFAULT_TREASURY_INTERVAL_SEC = 20.0
WORKER_HEALTH_MAX_AGE_SEC = 180.0
VAULT_RECONCILE_INTERVAL_SEC = 60.0
HOURLY_MAINTENANCE_INTERVAL_SEC = 3_600.0
BEACON_VERIFY_RETRY_SEC = 60.0
WITHDRAW_MISSING_REVERT_GRACE_SEC = 60
MAX_GOSSIP_PROBES_PER_CYCLE = 8

_MAX_ADAPTIVE_SOVEREIGN_PROBES = 24
_PEER_REFRESH_TARGET_WINDOW_SEC = 2 * 86_400
_GOSSIP_DISCOVERY_RESERVE_SLOTS = 4
_CRAWL_PAGE_LIMIT = 100
_FAILED_DISCOVERY_COOLDOWN_SEC = 1_800
_MAX_COOLDOWN_RETRIES_PER_CYCLE = 2
_MAX_FAILED_DISCOVERY_CACHE = 4_096
_MAX_CRAWL_OFFSET_PEERS = 256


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

        self._beacon_cursor = 0
        self._crawl_peer_cursor = 0
        self._announce_cursor = 0
        self._sticky_announce_cursor = 0
        self._crawl_offsets = collections.OrderedDict()
        self._failed_discovery_until = collections.OrderedDict()

    @staticmethod
    def _stat_env_sig(path):
        if not path or not os.path.exists(path):
            return None
        try:
            assert_not_symlink(path)
            st = os.stat(path)
            return (int(st.st_mtime_ns), int(st.st_size))
        except (OSError, ValueError):
            return None

    def _log_note(self, msg):
        if not self._quiet:
            sys.stderr.write(f"[nah-worker] {sanitize_log_str(msg, 200)}\n")
            sys.stderr.flush()

    def start(self):
        if self._closed:
            raise RuntimeError("StationWorker is already closed")
        now_m = time.monotonic()
        self._stop_evt.clear()
        self._last_treasury_ok_mono = now_m

        if self._treasury_thread is None or not self._treasury_thread.is_alive():
            self._treasury_thread = threading.Thread(
                target=self._treasury_loop, name="nah-station-treasury", daemon=True
            )
            self._treasury_thread.start()

        if self._gossip_thread is None or not self._gossip_thread.is_alive():
            self._gossip_thread = threading.Thread(
                target=self._gossip_loop, name="nah-station-gossip", daemon=True
            )
            self._gossip_thread.start()

    def stop(self, timeout=8.0):
        self._stop_evt.set()
        wait_each = max(0.5, float(timeout) / 2.0)
        for attr in ("_treasury_thread", "_gossip_thread"):
            th = getattr(self, attr, None)
            if th is not None and th.is_alive() and th is not threading.current_thread():
                th.join(timeout=wait_each)
            setattr(self, attr, None)

    def close(self):
        self.stop()
        with self._treasury_lock:
            self._closed = True
        with self._gossip_lock:
            self._crawl_offsets.clear()
            self._failed_discovery_until.clear()

    def is_healthy(self):
        if self._closed:
            return False
        t_th = self._treasury_thread
        g_th = self._gossip_thread
        if t_th is not None:
            if not t_th.is_alive():
                return False
            if (time.monotonic() - self._last_treasury_ok_mono) > WORKER_HEALTH_MAX_AGE_SEC:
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
        while not self._stop_evt.is_set():
            try:
                self.run_treasury_cycle()
            except Exception as exc:
                self._last_error = sanitize_log_str(exc, 140)
            self._stop_evt.wait(self.treasury_interval_sec)

    def _gossip_loop(self):
        # Short initial delay so HTTP server finishes binding before self/peer gossip
        if self._stop_evt.wait(3.0):
            return
        while not self._stop_evt.is_set():
            try:
                self.run_gossip_cycle()
            except Exception as exc:
                self._last_error = sanitize_log_str(exc, 140)
            interval = max(
                15.0,
                float(getattr(self.bank.cfg, "peer_gossip_interval_sec", DEFAULT_PEER_GOSSIP_INTERVAL_SEC)),
            )
            self._stop_evt.wait(interval)

    # === 1. ZERO-RESTART nah_station.env HOT-RELOAD ===
    def check_hot_reload(self, force=False):
        """Checks nah_station.env for edits and atomically applies updated appreciation/fee constants."""
        cur_cfg = self.bank.cfg
        path = self._env_path or str(getattr(cur_cfg, "env_path", "") or "").strip()
        if path:
            path = os.path.abspath(os.path.expanduser(path))
            self._env_path = path
        if not path or not os.path.exists(path):
            return {"reloaded": False, "changed_keys": []}

        try:
            assert_not_symlink(path)
            st = os.stat(path)
            sig = (int(st.st_mtime_ns), int(st.st_size))
        except (OSError, ValueError) as exc:
            self._last_reload_error = sanitize_log_str(exc, 140)
            return {"reloaded": False, "changed_keys": [], "error": self._last_reload_error}

        if not force and self._last_env_sig is not None and sig == self._last_env_sig:
            return {"reloaded": False, "changed_keys": []}

        self._last_env_sig = sig
        try:
            if self._config_loader is not None:
                res = self._config_loader(path, cur_cfg)
                if isinstance(res, tuple) and len(res) == 2:
                    new_cfg, changed_keys = res[0], list(res[1] or ())
                else:
                    new_cfg, changed_keys = res, []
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

    # === 2. MAIN TREASURY, HEALER & RECONCILIATION CYCLE ===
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
        cnt = 0
        cnt += self._heal_confirming_deposits(eff_tip, now_ts, cfg)
        cnt += self._heal_confirming_channels(eff_tip, now_ts, cfg)
        cnt += self._heal_pending_withdrawals(eff_tip, now_ts, cfg)
        cnt += self._heal_mempool_vault_txs(eff_tip, now_ts, cfg)
        cnt += self._heal_expired_htlc_routes(eff_tip, now_ts, cfg)
        return cnt

    def _heal_confirming_deposits(self, eff_tip, now_ts, cfg):
        db = self.bank.db
        node = self.bank.node
        vault_spk = p2tr_spk(self.bank.vault_pubkey32)

        with db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM l1_deposits WHERE status = 'CONFIRMING_L1' ORDER BY created_at ASC"
                ).fetchall()
            ]

        healed = 0
        for dep in rows:
            dep_id = dep["deposit_id"]
            tx_l = str(dep["txid"]).lower()
            vo_i = int(dep["vout"])
            exp_sats = int(dep["sats_value"])
            exp_nah = int(dep["amount_nah"])

            insp = node.inspect_funding_outpoint(tx_l, vo_i, vault_spk, exp_sats, exp_nah)
            state = insp["state"]
            if state == "UNAVAILABLE":
                continue

            if state == "CONFIRMED_MATCH":
                try:
                    with db.write_tx() as cur:
                        if db.credit_confirmed_l1_deposit_db(
                            cur, dep, self.bank._channel_priv32, now_ts,
                            dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg,
                            coin_unspent_on_l1=True,
                        ):
                            healed += 1
                except ValueError:
                    pass
                continue

            if state == "CONFIRMED_MISMATCH":
                with db.write_tx() as cur:
                    db.fail_l1_deposit_db(cur, dep_id, now_ts)
                healed += 1
                continue

            if state == "SPENT":
                tx_st = node.get_tx_status(tx_l)
                if tx_st is None:
                    continue
                bh = int(tx_st.get("block_height") or 0)
                confs = confirmed_depth(bh, eff_tip) if (tx_st.get("confirmed") and bh > 0) else 0
                if confs >= MIN_L1_CONFIRMATIONS:
                    n_amt, n_known, _ = node.resolve_confirmed_outpoint_nah(tx_l, vo_i, block_height=bh)
                    if not n_known:
                        continue
                    if int(n_amt) == exp_nah and exp_sats >= INTERNAL_CARRIER_SATS:
                        try:
                            with db.write_tx() as cur:
                                if db.credit_confirmed_l1_deposit_db(
                                    cur, dep, self.bank._channel_priv32, now_ts,
                                    dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg,
                                    coin_unspent_on_l1=False,
                                ):
                                    healed += 1
                        except ValueError:
                            pass
                    else:
                        with db.write_tx() as cur:
                            db.fail_l1_deposit_db(cur, dep_id, now_ts)
                        healed += 1
                continue

            if state == "MISSING":
                if dep["raw_tx_hex"]:
                    b_res = node.broadcast_raw_tx(dep["raw_tx_hex"])
                    if b_res["accepted"] or b_res["transient"]:
                        continue
                    if b_res["conflict"] or (now_ts - int(dep["created_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS:
                        with db.write_tx() as cur:
                            db.fail_l1_deposit_db(cur, dep_id, now_ts)
                        healed += 1
                elif (now_ts - int(dep["created_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS:
                    with db.write_tx() as cur:
                        db.fail_l1_deposit_db(cur, dep_id, now_ts)
                    healed += 1
        return healed

    def _rollback_failed_dual_open(self, ch, user_rbf_evicted, now_ts, cfg):
        draft = json.loads(ch["open_draft_json"] or "{}") if ch["open_draft_json"] else {}
        unspent_v = []
        for vm in (draft.get("vault_inputs_meta") or ()):
            live = self.bank.node.get_live_outpoint(vm["txid"], vm["vout"], include_mempool=True)
            if live is None:
                return False
            if live.get("unspent"):
                unspent_v.append(vm)
        with self.bank.db.write_tx() as cur:
            return self.bank.db.rollback_dual_open_db(
                cur, ch, bool(user_rbf_evicted), now_ts,
                unspent_vault_meta=unspent_v, cfg=cfg,
            )

    def _heal_confirming_channels(self, eff_tip, now_ts, cfg):
        _ = eff_tip
        db = self.bank.db
        node = self.bank.node

        with db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM channels WHERE status = 'CONFIRMING_L1' ORDER BY created_at ASC"
                ).fetchall()
            ]

        healed = 0
        for ch in rows:
            cid = ch["channel_id"]
            is_dual = (int(ch["inbound_grant_nah"]) > 0)
            pk_u32 = bytes.fromhex(ch["user_pubkey"])
            _, funding_spk, _ = derive_2of2_funding_output(pk_u32, self.bank.channel_pubkey32)

            insp = node.inspect_funding_outpoint(
                ch["funding_txid"], int(ch["funding_vout"]),
                funding_spk, int(ch["funding_sats"]), int(ch["total_nah"]),
            )
            state = insp["state"]
            if state == "UNAVAILABLE":
                continue

            # Activate on 3-conf match, OR if the 2-of-2 funding output was already spent on L1
            # so StationGuard immediately enforces the unilateral/mutual close spend.
            if state in ("CONFIRMED_MATCH", "SPENT"):
                with db.write_tx() as cur:
                    if is_dual:
                        db.finalize_confirmed_dual_open_db(
                            cur, ch, self.bank._channel_priv32, now_ts, activate_channel=True
                        )
                    else:
                        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))
                        cur.execute(
                            "UPDATE channels SET status = 'ACTIVE', open_draft_json = '', "
                            "pending_funding_hex = '', updated_at = ? "
                            "WHERE channel_id = ? AND status = 'CONFIRMING_L1'",
                            (now_ts, cid),
                        )
                        if cur.rowcount == 1 and int(ch["user_nah"]) > 0:
                            db.record_signed_transfer(
                                cur, cid, ch["user_address"], ch["user_address"],
                                int(ch["user_nah"]), 0, "SINGLE_OPEN",
                                self.bank._channel_priv32, now_ts,
                            )
                healed += 1
                continue

            if state == "CONFIRMED_MISMATCH":
                if is_dual:
                    if self._rollback_failed_dual_open(ch, False, now_ts, cfg):
                        healed += 1
                else:
                    with db.write_tx() as cur:
                        if db.rollback_single_open_db(cur, cid, now_ts, cfg=cfg):
                            healed += 1
                continue

            if state == "MISSING":
                if ch["pending_funding_hex"]:
                    b_res = node.broadcast_raw_tx(ch["pending_funding_hex"])
                    if b_res["accepted"] or b_res["transient"]:
                        continue
                    age_expired = (now_ts - int(ch["created_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS
                    if b_res["conflict"] or age_expired:
                        if is_dual:
                            if self._rollback_failed_dual_open(ch, bool(b_res["conflict"]), now_ts, cfg):
                                healed += 1
                        else:
                            with db.write_tx() as cur:
                                if db.rollback_single_open_db(cur, cid, now_ts, cfg=cfg):
                                    healed += 1
                elif (now_ts - int(ch["created_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS:
                    if is_dual:
                        if self._rollback_failed_dual_open(ch, False, now_ts, cfg):
                            healed += 1
                    else:
                        with db.write_tx() as cur:
                            if db.rollback_single_open_db(cur, cid, now_ts, cfg=cfg):
                                healed += 1
        return healed

    def _heal_pending_withdrawals(self, eff_tip, now_ts, cfg):
        db = self.bank.db
        node = self.bank.node

        with db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM pending_withdrawals "
                    "WHERE status IN ('BROADCASTING', 'COMPLETED') ORDER BY created_at ASC"
                ).fetchall()
            ]

        healed = 0
        for w in rows:
            wid = w["withdrawal_id"]
            w_tx = str(w["txid"]).lower()
            st = node.get_tx_status(w_tx)
            if st is None:
                continue

            if st["seen"]:
                bh = int(st.get("block_height") or 0)
                confs = confirmed_depth(bh, eff_tip) if (st.get("confirmed") and bh > 0) else int(st.get("confirmations") or 0)
                if confs >= MIN_L1_CONFIRMATIONS:
                    with db.write_tx() as cur:
                        db.promote_origin_vault_coins_db(cur, wid, w_tx)
                        cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
                        cur.execute(
                            "UPDATE pending_withdrawals SET status = 'CONFIRMED_L1', raw_tx_hex = '' "
                            "WHERE withdrawal_id = ?",
                            (wid,),
                        )
                    healed += 1
                elif w["status"] == "BROADCASTING":
                    with db.write_tx() as cur:
                        cur.execute(
                            "UPDATE pending_withdrawals SET status = 'COMPLETED' "
                            "WHERE withdrawal_id = ? AND status = 'BROADCASTING'",
                            (wid,),
                        )
                    healed += 1
                continue

            b_conflict = False
            if w["raw_tx_hex"]:
                b_res = node.broadcast_raw_tx(w["raw_tx_hex"])
                if b_res["accepted"]:
                    if w["status"] == "BROADCASTING":
                        with db.write_tx() as cur:
                            cur.execute(
                                "UPDATE pending_withdrawals SET status = 'COMPLETED' "
                                "WHERE withdrawal_id = ? AND status = 'BROADCASTING'",
                                (wid,),
                            )
                        healed += 1
                    continue
                if b_res["transient"]:
                    continue
                b_conflict = bool(b_res["conflict"])

            if not b_conflict and (now_ts - int(w["created_at"])) < WITHDRAW_MISSING_REVERT_GRACE_SEC:
                continue

            v_metas = json.loads(w["vault_inputs_meta_json"] or "[]")
            vs_metas = json.loads(w["vault_sat_inputs_meta_json"] or "[]")
            u_ops = json.loads(w["user_sat_outpoints_json"] or "[]")

            abort_revert = False
            unspent_vn, unspent_vs, unspent_uo = [], [], []
            user_conflict = b_conflict

            for vm in v_metas:
                live = node.get_live_outpoint(vm["txid"], vm["vout"], include_mempool=True)
                if live is None:
                    abort_revert = True
                    break
                if live.get("unspent"):
                    unspent_vn.append(vm)
                else:
                    sp = node.get_outpoint_spend(vm["txid"], vm["vout"])
                    if sp is None or str(sp.get("spending_txid") or "").lower() == w_tx:
                        abort_revert = True
                        break

            if abort_revert:
                continue

            for sm in vs_metas:
                live = node.get_live_outpoint(sm["txid"], sm["vout"], include_mempool=True)
                if live is None:
                    abort_revert = True
                    break
                if live.get("unspent"):
                    unspent_vs.append(sm)
                else:
                    sp = node.get_outpoint_spend(sm["txid"], sm["vout"])
                    if sp is None or str(sp.get("spending_txid") or "").lower() == w_tx:
                        abort_revert = True
                        break

            if abort_revert:
                continue

            for uop in u_ops:
                tl, vi = extract_utxo_txid_vout(uop)
                if not tl or vi < 0:
                    continue
                live = node.get_live_outpoint(tl, vi, include_mempool=True)
                if live is None:
                    abort_revert = True
                    break
                if live.get("unspent"):
                    unspent_uo.append(f"{tl}:{vi}")
                else:
                    sp = node.get_outpoint_spend(tl, vi)
                    if sp is None or str(sp.get("spending_txid") or "").lower() == w_tx:
                        abort_revert = True
                        break
                    user_conflict = True

            if abort_revert:
                continue

            with db.write_tx() as cur:
                if db.revert_evicted_withdrawal_db(
                    cur, w, unspent_vn, user_conflict, now_ts,
                    unspent_vault_sat_meta=unspent_vs, cfg=cfg,
                    unspent_user_sat_ops=unspent_uo,
                ):
                    healed += 1
        return healed

    def _heal_mempool_vault_txs(self, eff_tip, now_ts, cfg):
        _ = cfg
        db = self.bank.db
        node = self.bank.node

        with db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM vault_txs WHERE status = 'MEMPOOL' ORDER BY created_at ASC"
                ).fetchall()
            ]

        healed = 0
        for vtx in rows:
            vid = vtx["vtx_id"]
            v_tx = str(vtx["txid"]).lower()

            if vtx["tx_kind"] == "REFUND":
                p_tx, p_vo = extract_utxo_txid_vout(vtx["parent_outpoint"])
                if p_tx and p_vo >= 0:
                    sp = node.get_outpoint_spend(p_tx, p_vo)
                    if sp is None:
                        continue
                    if sp.get("spent") and sp.get("confirmed"):
                        sp_bh = int(sp.get("block_height") or 0)
                        if sp_bh == 0 or confirmed_depth(sp_bh, eff_tip) >= MIN_L1_CONFIRMATIONS:
                            cands = {c["txid"] for c in parse_refund_candidates_json(vtx["parent_meta_json"])}
                            cands.add(v_tx)
                            win_tx = str(sp.get("spending_txid") or "").lower()
                            new_st = "CONFIRMED_L1" if (not win_tx or win_tx in cands) else "REVERTED"
                            with db.write_tx() as cur:
                                cur.execute(
                                    "UPDATE vault_txs SET status = ?, raw_tx_hex = '', updated_at = ? "
                                    "WHERE vtx_id = ? AND status = 'MEMPOOL'",
                                    (new_st, now_ts, vid),
                                )
                            healed += 1
                            continue
                if vtx["raw_tx_hex"]:
                    st_r = node.get_tx_status(v_tx)
                    if isinstance(st_r, dict) and not st_r.get("seen"):
                        b_res = node.broadcast_raw_tx(vtx["raw_tx_hex"])
                        if b_res["conflict"] and (now_ts - int(vtx["updated_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS:
                            with db.write_tx() as cur:
                                db.revert_vault_tx_db(cur, vtx, now_ts)
                            healed += 1
                continue

            st = node.get_tx_status(v_tx)
            if st is None:
                continue
            if st["seen"]:
                bh = int(st.get("block_height") or 0)
                confs = confirmed_depth(bh, eff_tip) if (st.get("confirmed") and bh > 0) else int(st.get("confirmations") or 0)
                if confs >= MIN_L1_CONFIRMATIONS:
                    with db.write_tx() as cur:
                        db.promote_origin_vault_coins_db(cur, vid, v_tx)
                        cur.execute(
                            "UPDATE vault_txs SET status = 'CONFIRMED_L1', raw_tx_hex = '', updated_at = ? "
                            "WHERE vtx_id = ?",
                            (now_ts, vid),
                        )
                    healed += 1
                continue

            if vtx["raw_tx_hex"]:
                b_res = node.broadcast_raw_tx(vtx["raw_tx_hex"])
                if b_res["accepted"] or b_res["transient"]:
                    continue

            try:
                pm = json.loads(vtx["parent_meta_json"] or "{}")
            except ValueError:
                pm = {}
            parent_items = list(pm.get("nah_inputs") or ()) + list(pm.get("sats") or ())
            if isinstance(pm.get("lump"), dict):
                parent_items.append(pm["lump"])

            abort_rev = False
            unspent_ops = set()
            for it in parent_items:
                tl, vi = extract_utxo_txid_vout(it)
                if not tl or vi < 0:
                    continue
                live = node.get_live_outpoint(tl, vi, include_mempool=True)
                if live is None:
                    abort_rev = True
                    break
                if live.get("unspent"):
                    unspent_ops.add(f"{tl}:{vi}")
                else:
                    sp = node.get_outpoint_spend(tl, vi)
                    if sp is None or str(sp.get("spending_txid") or "").lower() == v_tx:
                        abort_rev = True
                        break
            if abort_rev:
                continue

            with db.write_tx() as cur:
                if db.revert_vault_tx_db(cur, vtx, now_ts, unspent_ops_set=unspent_ops):
                    healed += 1
        return healed

    def _heal_expired_htlc_routes(self, eff_tip, now_ts, cfg):
        db = self.bank.db
        with db.read_cursor() as rcur:
            rows = [
                dict(r) for r in rcur.execute(
                    "SELECT * FROM htlc_routes WHERE preimage_hex = '' "
                    "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT') "
                    "ORDER BY created_at ASC"
                ).fetchall()
            ]

        healed = 0
        for rt in rows:
            ph = rt["payment_hash_hex"]
            if rt["source_type"] == "POCKET":
                if not is_pocket_htlc_refund_ready(rt, eff_tip, now_ts):
                    continue
                with db.write_tx() as cur:
                    if db.has_active_downstream_channel_htlc_ro(cur, ph):
                        continue
                    if db.refund_pocket_route_db(cur, rt, now_ts, cfg=cfg):
                        healed += 1
            elif rt["source_type"] == "CHANNEL" and rt["route_status"] == "UPSTREAM_LOCKED":
                if route_has_lock_ack(rt):
                    eff_down = int(rt["downstream_cltv"]) if int(rt["downstream_cltv"]) > 0 else int(rt["upstream_cltv"])
                    expired = (eff_tip >= eff_down)
                else:
                    expired = (unpulled_route_hold_remaining_sec(rt, eff_tip, now_ts) == 0)
                if not expired:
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

    # === 3. VAULT L1 RECONCILIATION & HANDS-OFF TREASURY UPKEEP ===
    def sync_vault_and_prune(self, now_ts=None):
        """Scans L1 for 3-conf operator top-ups/spends and runs 30-day SQLite retention pruning."""
        ts = int(time.time()) if now_ts is None else int(now_ts)
        cfg = self.bank.cfg
        db = self.bank.db

        with db.read_cursor() as rcur:
            v_rows = [dict(r) for r in rcur.execute("SELECT * FROM vault_utxos").fetchall()]
            s_rows = [dict(r) for r in rcur.execute("SELECT * FROM sat_utxos").fetchall()]
            bl_rows = [dict(r) for r in rcur.execute("SELECT * FROM blacklisted_outpoints").fetchall()]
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

    def _commit_and_broadcast_treasury_plan(self, tx_kind, plan, meta_json, now_ts, cfg, announced_url=""):
        db = self.bank.db
        vid = secrets.token_hex(16)
        with db.write_tx() as cur:
            # Re-verify no concurrent treasury tx entered MEMPOOL
            if cur.execute(
                "SELECT 1 FROM vault_txs WHERE status = 'MEMPOOL' AND tx_kind != 'REFUND' LIMIT 1"
            ).fetchone():
                return ""
            busy = db.collect_busy_vault_outpoints(cur, include_channel_boosts=True)
            spent_ops = list(
                plan.get("spent_outpoints")
                or ([plan["spent_sat_outpoint"]] if plan.get("spent_sat_outpoint") else ())
            )
            if any(str(op).lower() in busy for op in spent_ops):
                return ""
            db.commit_vault_tx_db(
                cur, vid, tx_kind, plan, meta_json, now_ts,
                dual_lock_sec=cfg.prep_lock_seconds, announced_url=announced_url,
            )

        b_res = self.bank.node.broadcast_raw_tx(plan["raw_hex"])
        if not b_res["accepted"] and not b_res["transient"]:
            unspent = {
                str(op).lower() for op in (
                    plan.get("spent_outpoints")
                    or ([plan["spent_sat_outpoint"]] if plan.get("spent_sat_outpoint") else ())
                )
            }
            with db.write_tx() as cur:
                v_row = cur.execute("SELECT * FROM vault_txs WHERE vtx_id = ?", (vid,)).fetchone()
                if v_row is not None:
                    db.revert_vault_tx_db(cur, v_row, int(time.time()), unspent_ops_set=unspent)
            return ""
        return tx_kind

    def _try_auto_beacon_announce(self, conf_vault, conf_sats, tot_liab, bond_sats, econ_rate, now_ts, cfg):
        pub_u = str(cfg.public_url or "").strip()
        if not pub_u or not conf_sats:
            return ""

        db = self.bank.db
        with db.read_cursor() as rcur:
            if db.get_announced_beacon_url_ro(rcur) == pub_u:
                return ""
            eff_v = db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds)
            if eff_v < tot_liab:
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

        # Check L1 BEACON_ADDRESS first so an already-published URL is recorded with 0 extra txs
        b_scan = self.bank.node.scan_l1_directory_beacons(max_txs=64)
        if pub_u in (b_scan.get("urls") or ()):
            with db.write_tx() as cur:
                db.set_announced_beacon_url_db(cur, pub_u)
            return "BEACON_ALREADY_ON_L1"
        if not b_scan.get("complete", False):
            return ""

        ok_pub, _ = self.bank.verify_self_public_info_reachable()
        if not ok_pub:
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

        meta_json = json.dumps({
            "sats": [{
                "outpoint": sat_coin["outpoint"],
                "txid": sat_coin["txid"],
                "vout": int(sat_coin["vout"]),
                "sats_value": int(sat_coin["sats_value"]),
                "confirmed_l1": 1,
            }],
        }, separators=(",", ":"))
        return self._commit_and_broadcast_treasury_plan(
            "BEACON_ANNOUNCE", plan, meta_json, now_ts, cfg, announced_url=pub_u
        )

    def _run_treasury_upkeep(self, now_ts, cfg):
        db = self.bank.db
        with db.read_cursor() as rcur:
            if rcur.execute(
                "SELECT 1 FROM vault_txs WHERE status = 'MEMPOOL' AND tx_kind != 'REFUND' LIMIT 1"
            ).fetchone():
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

        fees = self.bank.node.get_fee_estimates()
        econ_rate = float(fees["economy_sat_vb"])

        # 1. Hands-off self-verified L1 NAH1 directory beacon
        beacon_res = self._try_auto_beacon_announce(
            conf_vault, conf_sats, tot_liab, bond_sats, econ_rate, now_ts, cfg
        )
        if beacon_res:
            return beacon_res

        # 2. Parallel Vault nah packet split
        split_cap = (
            float(cfg.bootstrap_split_max_feerate)
            if len(conf_vault) == 1 else float(cfg.auto_split_max_feerate)
        )
        if conf_vault and econ_rate <= split_cap:
            plan, meta_j = select_vault_split_plan(
                conf_vault, conf_sats, cfg, econ_rate,
                self.bank._vault_priv32, total_vault_bond_sats=bond_sats,
            )
            if plan is not None:
                act = self._commit_and_broadcast_treasury_plan("SPLIT", plan, meta_j, now_ts, cfg)
                if act:
                    return act

        # 3. Parallel plain-BTC fee-coin fanout
        fan_cap = (
            float(cfg.bootstrap_split_max_feerate)
            if len(conf_sats) == 1 else float(cfg.auto_split_max_feerate)
        )
        if conf_sats and econ_rate <= fan_cap:
            plan, meta_j = select_sat_fanout_plan(
                conf_sats, cfg, econ_rate,
                self.bank._vault_priv32, total_vault_bond_sats=bond_sats,
            )
            if plan is not None:
                act = self._commit_and_broadcast_treasury_plan("SAT_FANOUT", plan, meta_j, now_ts, cfg)
                if act:
                    return act

        # 4. Self-funding deposit packet & >=50%-yield fee-coin consolidation
        if econ_rate <= float(cfg.auto_split_max_feerate):
            plan, meta_j = select_consolidation_plan(
                conf_vault, conf_sats, cfg, econ_rate,
                self.bank._vault_priv32, total_vault_bond_sats=bond_sats,
            )
            if plan is not None:
                act = self._commit_and_broadcast_treasury_plan("CONSOLIDATE", plan, meta_j, now_ts, cfg)
                if act:
                    return act

        # 5. Hands-off Cold Wallet surplus harvest sweep
        cold_addr = str(cfg.cold_address or "").strip().lower()
        if cold_addr and cold_addr != DEFAULT_COLD_ADDRESS and econ_rate <= float(cfg.cold_sweep_max_feerate):
            cold_pk32 = decode_p2tr_address(cold_addr)
            if cold_pk32 is not None:
                plan, meta_j = select_cold_sweep_plan(
                    conf_vault, conf_sats, tot_liab, dual_hold, cfg, econ_rate,
                    self.bank._vault_priv32, cold_pk32, total_vault_bond_sats=bond_sats,
                )
                if plan is not None:
                    act = self._commit_and_broadcast_treasury_plan("COLD_SWEEP", plan, meta_j, now_ts, cfg)
                    if act:
                        return act
        return ""

    # === 4. L1 BEACON DISCOVERY, PAGINATED PEER CRAWLER & DUAL-KEY PEER GOSSIP ===
    def _prune_failed_discovery_cache(self, now_ts):
        ts = int(now_ts)
        max_future = ts + _FAILED_DISCOVERY_COOLDOWN_SEC + 60
        expired = [
            u for u, until_ts in self._failed_discovery_until.items()
            if int(until_ts) <= ts or int(until_ts) > max_future
        ]
        for u in expired:
            self._failed_discovery_until.pop(u, None)

    def _record_discovery_failure(self, url, now_ts):
        u = str(url or "").strip()
        if not u:
            return
        self._failed_discovery_until.pop(u, None)
        self._failed_discovery_until[u] = int(now_ts) + _FAILED_DISCOVERY_COOLDOWN_SEC
        while len(self._failed_discovery_until) > _MAX_FAILED_DISCOVERY_CACHE:
            self._failed_discovery_until.popitem(last=False)

    def _crawl_one_peer_directory_page(self, cfg, pub_u):
        """Crawls one paginated /station/v1/peers page and locally pre-filters unbonded/clone URLs."""
        if self._stop_evt.is_set():
            return []
        with self.bank.db.read_cursor() as rcur:
            rows = rcur.execute(
                "SELECT station_url FROM peer_stations "
                "WHERE por_solvent = 1 AND fail_count < ? AND verified_at > 0 "
                "ORDER BY is_sticky DESC, confirmed_bond_nahs DESC, verified_at DESC, station_url ASC LIMIT 32",
                (PEER_MAX_CONSEC_FAILS,),
            ).fetchall()
        sources = [r[0] for r in rows if r[0] and r[0] != pub_u]
        for s_u in (getattr(cfg, "seed_peers", ()) or ()):
            if s_u and s_u != pub_u and s_u not in sources:
                sources.append(s_u)
        if not sources:
            return []

        src_u = sources[self._crawl_peer_cursor % len(sources)]
        self._crawl_peer_cursor = (self._crawl_peer_cursor + 1) % 1_000_000
        off = int(self._crawl_offsets.get(src_u, 0))

        try:
            payload, _ = self.bank.node.fetch_peer_json(
                src_u, f"/station/v1/peers?limit={_CRAWL_PAGE_LIMIT}&offset={off}"
            )
        except Exception:
            return []
        if not isinstance(payload, dict) or not isinstance(payload.get("peers"), list):
            return []

        raw_peers = payload["peers"]
        total = safe_nonneg_int(payload.get("total"))
        if (
            len(raw_peers) < _CRAWL_PAGE_LIMIT
            or (total is not None and (off + len(raw_peers)) >= int(total))
        ):
            next_off = 0
        else:
            next_off = off + _CRAWL_PAGE_LIMIT
            if next_off > 1_000_000:
                next_off = 0
        self._crawl_offsets[src_u] = next_off
        self._crawl_offsets.move_to_end(src_u)
        while len(self._crawl_offsets) > _MAX_CRAWL_OFFSET_PEERS:
            self._crawl_offsets.popitem(last=False)

        allow_loop = bool(getattr(cfg, "allow_loopback_peers", False))
        forbidden = set(self.bank.forbidden_user_addresses())
        min_bn = int(getattr(cfg, "min_peer_bond_nahs", 0))
        min_bs = int(getattr(cfg, "min_peer_bond_sats", 0))
        node = self.bank.node
        use_local_nah = (
            getattr(node, "_local_nah", None) is not None
            and getattr(node, "sync_mode", "") in ("SOVEREIGN_NODE", "HYBRID_NODE")
            and type(node).verify_peer_vault_bond is StationNodeClient.verify_peer_vault_bond
            and "verify_peer_vault_bond" not in getattr(node, "__dict__", {})
        )
        local_nah = node._local_nah if use_local_nah else None

        parsed_cands = []
        seen_urls = set()
        for item in raw_peers[:_CRAWL_PAGE_LIMIT]:
            if not isinstance(item, dict) or item.get("proof_of_reserves_solvent") is False:
                continue
            rep_bn = safe_nonneg_int(item.get("confirmed_bond_nahs"))
            if rep_bn is not None and int(rep_bn) < min_bn:
                continue
            rep_bs = safe_nonneg_int(item.get("confirmed_bond_sats"))
            if rep_bs is not None and int(rep_bs) < min_bs:
                continue
            try:
                cand_u = normalize_peer_station_url(
                    item.get("station_url"), allow_loopback_http=allow_loop
                )
            except ValueError:
                continue
            if not cand_u or cand_u == pub_u or cand_u in seen_urls:
                continue
            raw_v = str(item.get("vault_address") or "").strip().lower()
            raw_pk = str(item.get("channel_pubkey_hex") or "").strip().lower()
            if decode_p2tr_address(raw_v) is None or raw_v in forbidden or not is_hex64(raw_pk):
                continue
            seen_urls.add(cand_u)
            parsed_cands.append((cand_u, raw_v, raw_pk))

        if not parsed_cands:
            return []

        with self.bank.db.read_cursor() as rcur:
            db_filtered = []
            for cand_u, raw_v, raw_pk in parsed_cands:
                if rcur.execute(
                    "SELECT 1 FROM peer_stations WHERE station_url = ? LIMIT 1", (cand_u,)
                ).fetchone():
                    continue
                if rcur.execute(
                    "SELECT 1 FROM peer_stations "
                    "WHERE (vault_address = ? OR channel_pubkey_hex = ?) "
                    "AND por_solvent = 1 AND fail_count < ? LIMIT 1",
                    (raw_v, raw_pk, PEER_MAX_CONSEC_FAILS),
                ).fetchone():
                    continue
                db_filtered.append((cand_u, raw_v))

        out = []
        for cand_u, raw_v in db_filtered:
            if local_nah is not None and min_bn > 0:
                try:
                    unspent_nah = sum(
                        int(r["nah_amount"])
                        for r in local_nah.get_unspent_address_nah(raw_v)
                    )
                    if unspent_nah < min_bn:
                        continue
                except Exception:
                    pass
            out.append(cand_u)
        return out

    def _build_gossip_probe_queue(self, cfg, pub_u, beacon_urls, crawled_urls, now_ts):
        """Builds a starvation-proof probe queue balancing active peer refreshes and new discovery."""
        self._prune_failed_discovery_cache(now_ts)

        if beacon_urls:
            start = self._beacon_cursor % len(beacon_urls)
            rot_beacons = beacon_urls[start:] + beacon_urls[:start]
            self._beacon_cursor = (start + _GOSSIP_DISCOVERY_RESERVE_SLOTS) % max(1, len(beacon_urls))
        else:
            rot_beacons = []

        interval_sec = max(
            15.0,
            float(getattr(cfg, "peer_gossip_interval_sec", DEFAULT_PEER_GOSSIP_INTERVAL_SEC)),
        )
        is_sovereign = getattr(self.bank.node, "sync_mode", "") in ("SOVEREIGN_NODE", "HYBRID_NODE")

        with self.bank.db.read_cursor() as rcur:
            tracked_cnt = int(rcur.execute("SELECT COUNT(*) FROM peer_stations").fetchone()[0])
            if is_sovereign and tracked_cnt > 0:
                cycles_per_window = max(1.0, _PEER_REFRESH_TARGET_WINDOW_SEC / interval_sec)
                req_refresh = int(math.ceil(tracked_cnt / cycles_per_window))
                cycle_limit = min(
                    _MAX_ADAPTIVE_SOVEREIGN_PROBES,
                    max(MAX_GOSSIP_PROBES_PER_CYCLE, req_refresh + _GOSSIP_DISCOVERY_RESERVE_SLOTS),
                )
            else:
                cycle_limit = MAX_GOSSIP_PROBES_PER_CYCLE

            refresh_db_urls = [
                r[0] for r in rcur.execute(
                    "SELECT station_url FROM peer_stations "
                    "ORDER BY last_seen_at ASC, verified_at ASC, station_url ASC LIMIT ?",
                    (cycle_limit * 2,),
                ).fetchall()
                if r[0] and r[0] != pub_u
            ]

            unbootstrapped_seeds = []
            for s_u in (getattr(cfg, "seed_peers", ()) or ()):
                if not s_u or s_u == pub_u or s_u in unbootstrapped_seeds:
                    continue
                if not rcur.execute(
                    "SELECT 1 FROM peer_stations WHERE station_url = ? LIMIT 1", (s_u,)
                ).fetchone():
                    unbootstrapped_seeds.append(s_u)

            unseen_discovery = []
            for d_u in (*rot_beacons, *crawled_urls):
                if not d_u or d_u == pub_u or d_u in unseen_discovery or d_u in unbootstrapped_seeds:
                    continue
                if not rcur.execute(
                    "SELECT 1 FROM peer_stations WHERE station_url = ? LIMIT 1", (d_u,)
                ).fetchone():
                    unseen_discovery.append(d_u)

        fresh_seeds = [u for u in unbootstrapped_seeds if u not in self._failed_discovery_until]
        fresh_discovery = [u for u in unseen_discovery if u not in self._failed_discovery_until]

        untracked_set = set(unbootstrapped_seeds) | set(unseen_discovery)
        cooldown_retries = [
            u for u in self._failed_discovery_until
            if u in untracked_set and u != pub_u
        ]

        probe_queue = []

        def _append_up_to(items, max_total):
            for item_u in items:
                if len(probe_queue) >= max_total:
                    break
                if item_u and item_u != pub_u and item_u not in probe_queue:
                    probe_queue.append(item_u)

        # 1. Unbootstrapped seed peers get initial mesh entry priority (capped at 2 if busy)
        _append_up_to(fresh_seeds, min(cycle_limit, 2))

        # 2. Reserve refresh slots so L1 beacon spam or crawl bursts never starve active peers
        if fresh_discovery:
            refresh_cap = max(
                min(cycle_limit, MAX_GOSSIP_PROBES_PER_CYCLE // 2),
                cycle_limit - _GOSSIP_DISCOVERY_RESERVE_SLOTS,
            )
        else:
            refresh_cap = cycle_limit
        _append_up_to(refresh_db_urls, refresh_cap)

        # 3. Fill discovery slots with unseen L1 beacons & locally pre-filtered crawled peers
        _append_up_to(fresh_discovery, cycle_limit)

        # 4. Backfill any remaining room with extra refresh peers, extra seeds, then FIFO retries
        _append_up_to(refresh_db_urls, cycle_limit)
        _append_up_to(fresh_seeds, cycle_limit)
        if len(probe_queue) < cycle_limit and cooldown_retries:
            retry_cap = (
                cycle_limit
                if tracked_cnt == 0
                else min(cycle_limit, len(probe_queue) + _MAX_COOLDOWN_RETRIES_PER_CYCLE)
            )
            _append_up_to(cooldown_retries, retry_cap)

        return probe_queue

    def _select_announce_targets(self, cfg, pub_u):
        """Selects seed/sticky peers plus rotating capital-bonded peers for outbound gossip pushes."""
        with self.bank.db.read_cursor() as rcur:
            seed_sticky = self.bank.db.list_seed_and_sticky_peer_urls_ro(rcur, cfg)
            total_healthy = int(rcur.execute(
                "SELECT COUNT(*) FROM peer_stations WHERE por_solvent = 1 AND fail_count < ?",
                (PEER_MAX_CONSEC_FAILS,),
            ).fetchone()[0])
            rot_extra = []
            if total_healthy > 0:
                off = self._announce_cursor % total_healthy
                self._announce_cursor = (off + 4) % max(1, total_healthy)
                rot_extra = [
                    r[0] for r in rcur.execute(
                        "SELECT station_url FROM peer_stations "
                        "WHERE por_solvent = 1 AND fail_count < ? "
                        "ORDER BY confirmed_bond_nahs DESC, station_url ASC LIMIT ? OFFSET ?",
                        (PEER_MAX_CONSEC_FAILS, MAX_GOSSIP_PROBES_PER_CYCLE, off),
                    ).fetchall()
                    if r[0] and r[0] != pub_u
                ]

        if len(seed_sticky) <= 4:
            sticky_pick = seed_sticky
        else:
            s_off = self._sticky_announce_cursor % len(seed_sticky)
            self._sticky_announce_cursor = (s_off + 4) % len(seed_sticky)
            sticky_pick = (seed_sticky[s_off:] + seed_sticky[:s_off])[:4]

        targets = []
        for u in (*sticky_pick, *rot_extra, *seed_sticky):
            if u and u != pub_u and u not in targets:
                targets.append(u)
            if len(targets) >= MAX_GOSSIP_PROBES_PER_CYCLE:
                break
        return targets

    def run_gossip_cycle(self, now_ts=None):
        if self._closed or not self._gossip_lock.acquire(blocking=False):
            return {"skipped": True}
        try:
            if not self.bank.node.is_indexer_synced():
                return {"skipped": True, "reason": "syncing"}

            ts = int(time.time()) if now_ts is None else int(now_ts)
            cfg = self.bank.cfg
            pub_u = str(cfg.public_url or "").strip()

            b_scan = self.bank.node.scan_l1_directory_beacons(max_txs=64)
            beacon_urls = [u for u in (b_scan.get("urls") or ()) if u and u != pub_u]

            if pub_u and pub_u in (b_scan.get("urls") or ()):
                with self.bank.db.read_cursor() as rcur:
                    cur_ann = self.bank.db.get_announced_beacon_url_ro(rcur)
                if cur_ann != pub_u:
                    with self.bank.db.write_tx() as cur:
                        self.bank.db.set_announced_beacon_url_db(cur, pub_u)

            crawled_urls = self._crawl_one_peer_directory_page(cfg, pub_u)
            probe_queue = self._build_gossip_probe_queue(
                cfg, pub_u, beacon_urls, crawled_urls, ts
            )

            verified_cnt = 0
            for u in probe_queue:
                if self._stop_evt.is_set():
                    break
                res = self.bank.probe_and_verify_peer_url(u, raise_on_error=False)
                if res.get("verified"):
                    verified_cnt += 1
                    self._failed_discovery_until.pop(u, None)
                else:
                    self._record_discovery_failure(u, ts)

            pushed_cnt = 0
            if pub_u and not self._stop_evt.is_set():
                ann = self.bank.build_signed_self_announcement(now_ts=int(time.time()))
                if ann is not None:
                    targets = self._select_announce_targets(cfg, pub_u)
                    for tgt_u in targets:
                        if self._stop_evt.is_set():
                            break
                        try:
                            self.bank.node.post_peer_json(
                                tgt_u, "/station/v1/peers/announce", ann
                            )
                            pushed_cnt += 1
                        except (PeerHttpError, ValueError):
                            continue

            self._gossip_cycles += 1
            self._last_gossip_ok_ts = ts
            return {
                "skipped": False,
                "probed": len(probe_queue),
                "verified": verified_cnt,
                "announced": pushed_cnt,
            }
        finally:
            self._gossip_lock.release()


__all__ = [
    "BEACON_VERIFY_RETRY_SEC", "DEFAULT_TREASURY_INTERVAL_SEC",
    "HOURLY_MAINTENANCE_INTERVAL_SEC", "MAX_GOSSIP_PROBES_PER_CYCLE",
    "StationWorker", "VAULT_RECONCILE_INTERVAL_SEC",
    "WITHDRAW_MISSING_REVERT_GRACE_SEC", "WORKER_HEALTH_MAX_AGE_SEC",
]


if __name__ == "__main__":
    print(f"nah_back_worker.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
