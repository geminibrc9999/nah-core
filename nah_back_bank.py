#!/usr/bin/env python3
"""
nah_back_bank.py (v8.0 — Micro-Bank Coordinator, Pocket Payments & Withdrawals)
Primary banking coordinator (StationBank, inheriting AccountsCoordinatorMixin
and BridgeAndQuoteMixin) for the nah Micro-Bank Station: manages zero-wiping
dual-key isolation, Vault-bound MVCC 1-for-1 Sparse Merkle-Sum proof snapshots,
IPv6-aware sliding rate limits, Sybil-guarded instant sub-sat Pocket transfers,
reorg-verified pruned-node and rolled-over-inflow-verified 3-confirmation
Pocket deposits, local and cross-Station locked payments, 3-conf-conflict-
guarded carrier-accreting 2-round Bitcoin withdrawals, full-sweep-compatible
public-bond-safe 1-round zero-BTC withdrawals, read-only 0-to-2-confirmation
wallet coin progress views, and unified Station harvest reporting.
Requires Files 1..3, 5, and 10..13 (keys, rules, signing, pockets, accounts, peers, worker).
"""

import collections
import contextlib
import json
import secrets
import threading
import time

from nah_back_keys import (
    BEACON_ADDRESS, EXTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS,
    MAX_SAFE_FEE_SATS, MAX_USER_SAT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_INPUTS_PER_WITHDRAW, MAX_VAULT_MEMPOOL_DEPTH,
    MIN_L1_CONFIRMATIONS, MIN_USER_SAT_UTXO, MIN_WITHDRAW_FEE_SATS,
    PROTOCOL_TAG_V, QUORUM_MAX_TIP_DELTA_BLOCKS, REORG_DEMOTED_MEMPOOL_DEPTH,
    RUNE_BLOCK, SPONSORED_WITHDRAW_COOLDOWN_SECONDS, STATION_VERSION,
    confirmed_depth, decode_p2tr_address, encode_bech32m_p2tr, is_hex64,
    parse_optional_user_p2tr, parse_raw_segwit_tx, parse_strict_hex,
    parse_strict_int, sha256, validate_distinct_user_p2tr,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    BoundedLRUBuckets, MuSigSessionPool, ScopedNonceReplayRing,
    check_rate_limit, compute_fee_summary, compute_por_lease_headroom_nah,
    compute_required_vault_sat_change, compute_sponsored_exit_quote,
    enforce_payment_nah_cap, extract_utxo_txid_vout,
    format_station_info_payload, is_pocket_htlc_refund_ready,
    pack_sat_input_meta, pack_vault_input_meta, parse_sat_hints_query,
    resolve_carrier_peel_threshold_sats, resolve_effective_pocket_exit_sats,
    resolve_live_station_health, resolve_pocket_send_fees, route_has_lock_ack,
    unpulled_route_hold_remaining_sec, validate_stateless_pocket_fee_range,
    verify_htlc_target_auth, verify_user_auth_address,
)
from nah_back_signing import (
    build_sponsored_withdraw_tx, build_vault_withdraw_tx,
    compute_user_ceremony_min_fee_sats, select_sponsored_sat_inputs,
    verify_and_assemble_signed_withdrawal, verify_and_extract_l1_deposit_tx,
)
from nah_back_pockets import (
    CANCEL_WITHDRAW_COOLDOWN_SECONDS, DUAL_OPEN_LOCK_SECONDS,
)
from nah_back_accounts import AccountsCoordinatorMixin
from nah_back_peers import BridgeAndQuoteMixin
from nah_back_worker import StationWorker, verify_rolled_over_inflow_l1

# ==============================================================================
# IMMUTABLE COORDINATOR & CEREMONY RATE-LIMIT CONSTANTS
# ==============================================================================
SAFETY_GUARD_MAX_STALE_SEC = 45.0
WITHDRAW_PREP_LIMIT_PER_MIN = 12
DEPOSIT_REGISTER_LIMIT_PER_MIN = 20
_BCAST_LOCK_RING_MAX = 4_096


def _parse_user_sat_outpoint_specs(body):
    raw = (
        body.get("user_sat_utxos")
        if body.get("user_sat_utxos") is not None
        else (body.get("user_inputs") if body.get("user_inputs") is not None else body.get("user_sat_outpoint"))
    )
    if raw is None:
        raise ValueError("Select at least 1 plain-BTC fee coin from your wallet")
    items = [raw] if isinstance(raw, (str, dict)) else (list(raw) if isinstance(raw, (list, tuple)) else None)
    if not items:
        raise ValueError("Select at least 1 plain-BTC fee coin from your wallet")
    if len(items) > MAX_USER_SAT_INPUTS_PER_WITHDRAW:
        raise ValueError(f"Select at most {MAX_USER_SAT_INPUTS_PER_WITHDRAW} plain-BTC fee coins per withdrawal")

    pairs = []
    seen = set()
    for it in items:
        tl, vi = extract_utxo_txid_vout(it)
        if not is_hex64(tl) or vi < 0:
            raise ValueError("Each BTC fee coin must be formatted as transaction_id:output_number")
        op = f"{tl}:{vi}"
        if op in seen:
            raise ValueError(f"Duplicate BTC fee coin selected ({op})")
        seen.add(op)
        pairs.append((tl, vi))
    return pairs


# === 1. UNIFIED MICRO-BANK STATION COORDINATOR ===
class StationBank(AccountsCoordinatorMixin, BridgeAndQuoteMixin):
    """Coordinates Pocket payments, Bitcoin deposits/withdrawals, 2-of-2 accounts & peer routing."""

    def __init__(self, cfg, db, node, channel_priv32, vault_priv32, rev_seed32):
        self.cfg = cfg
        self.db = db
        if getattr(self.db, "cfg", None) is None:
            self.db.cfg = cfg
        self.node = node
        self.channel_priv32 = bytearray(channel_priv32)
        self.vault_priv32 = bytearray(vault_priv32)
        self.rev_seed32 = bytearray(rev_seed32)

        try:
            self.channel_pubkey32 = xonly_pubkey_from_priv(self.channel_priv32)
            self.vault_pubkey32 = xonly_pubkey_from_priv(self.vault_priv32)
            if self.channel_pubkey32 == self.vault_pubkey32:
                raise ValueError("Station 2-of-2 account key and Vault key must be two different keys")
            self.channel_station_address = encode_bech32m_p2tr(self.channel_pubkey32)
            self.vault_address = encode_bech32m_p2tr(self.vault_pubkey32)
            self.cold_address = cfg.cold_address
            if self.cold_address in (self.vault_address, self.channel_station_address):
                raise ValueError(
                    "Cold Savings Wallet address must be separate from your live Station Vault and account keys"
                )
        except BaseException:
            zero_wipe_bytes(self.channel_priv32)
            zero_wipe_bytes(self.vault_priv32)
            zero_wipe_bytes(self.rev_seed32)
            raise

        self._forbidden_user_addrs = frozenset((
            BEACON_ADDRESS, self.vault_address, self.channel_station_address,
        ))
        if hasattr(self.node, "set_station_forbidden_addrs"):
            self.node.set_station_forbidden_addrs(self._forbidden_user_addrs)

        self._addr_buckets = BoundedLRUBuckets()
        self._pocket_micro_buckets = BoundedLRUBuckets()
        self._dual_open_buckets = BoundedLRUBuckets()
        self._withdraw_prep_buckets = BoundedLRUBuckets()
        self._deposit_buckets = BoundedLRUBuckets()
        self._peer_announce_buckets = BoundedLRUBuckets()
        self._bridge_buckets = BoundedLRUBuckets()
        self._bridge_ack_buckets = BoundedLRUBuckets()

        self.nonce_ring = ScopedNonceReplayRing()
        self.session_pool = MuSigSessionPool()
        self._funding_unspent_lock = threading.Lock()
        self._funding_unspent_cache = collections.OrderedDict()
        self._bcast_locks_guard = threading.Lock()
        self._bcast_locks = collections.OrderedDict()

        self.safety_guard = None
        self.worker = None
        self._startup_vault_synced = not bool(
            getattr(db, "needs_startup_reconcile", False)
            or getattr(db, "boot_snapshot_detected", False)
        )
        self._guard_last_ok_mono = time.monotonic()

        self.db.init_por_tree(
            self.rev_seed32, self.channel_priv32,
            self.vault_address, vault_priv32=self.vault_priv32,
        )

    def close_keys_only(self):
        zero_wipe_bytes(self.channel_priv32)
        zero_wipe_bytes(self.vault_priv32)
        zero_wipe_bytes(self.rev_seed32)
        self.session_pool.clear()
        self.nonce_ring.clear()

    def close(self):
        self.close_keys_only()
        self.db.close()
        self.node.close()

    # === 2. HEALTH GATES, CONCURRENCY LOCKS, LEDGER DELEGATES & VAULT SELECTORS ===
    def _prep_lock_seconds(self):
        return int(getattr(self.cfg, "prep_lock_seconds", DUAL_OPEN_LOCK_SECONDS))

    def _wallet_tx_limit_per_min(self):
        return int(getattr(self.cfg, "wallet_tx_limit_per_min", 60))

    def _micro_tx_threshold_nah(self):
        return int(getattr(self.cfg, "pocket_micro_tx_threshold_nah", 10_000))

    def _pocket_micro_limit_per_min(self):
        return int(getattr(self.cfg, "pocket_micro_tx_limit_per_min", 20))

    def _protected_sat_floor(self):
        return self.cfg.protected_vault_sat_floor()

    def _sponsored_base_ksat(self):
        return int(getattr(self.cfg, "sponsored_nah_per_ksat", 0))

    def _get_worker_loop_health(self):
        if self.worker is not None:
            return self.worker.get_loop_health()
        return {
            "threads_started": False,
            "workers_healthy": True,
            "startup_vault_synced": bool(self._startup_vault_synced),
            "loop_heartbeat_age_sec": {},
        }

    def set_startup_vault_synced(self, synced):
        self._startup_vault_synced = bool(synced)

    def is_indexer_synced(self):
        try:
            nah_tip, btc_tip = self.node.live_tips()
        except Exception:
            return False
        return bool(
            nah_tip >= RUNE_BLOCK
            and btc_tip >= RUNE_BLOCK
            and abs(btc_tip - nah_tip) <= QUORUM_MAX_TIP_DELTA_BLOCKS
        )

    def mark_safety_guard_healthy(self):
        self._guard_last_ok_mono = time.monotonic()

    def is_safety_guard_healthy(self):
        return (time.monotonic() - float(self._guard_last_ok_mono)) <= SAFETY_GUARD_MAX_STALE_SEC

    def _require_safety_guard_ready(self):
        if not self.is_safety_guard_healthy():
            raise ValueError(
                "Station background Bitcoin safety watcher is refreshing — try again in a few seconds"
            )

    def assert_vault_ready(self):
        if not self._startup_vault_synced:
            raise ValueError(
                "Station is finishing its initial Bitcoin sync — try again in a few seconds"
            )
        if not self.is_indexer_synced():
            raise ValueError(
                "Station is catching up with the latest Bitcoin block — try again in a few seconds"
            )
        self._require_safety_guard_ready()
        if not bool(self._get_worker_loop_health().get("workers_healthy", True)):
            raise ValueError(
                "Station background service is refreshing — try again in a few seconds"
            )
        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            eff_v = self.db.effective_vault_nah(rcur, now_ts, self._prep_lock_seconds())
            tot_l = self.db.total_pocket_liabilities(rcur)
        if eff_v < tot_l:
            raise ValueError(
                "Station Vault reserves are temporarily paused while 1-for-1 Pocket backing reconciles"
            )

    def _verify_with_tip_refresh(self, verify_fn):
        code_obj = getattr(verify_fn, "__code__", None)
        raw_argc = getattr(code_obj, "co_argcount", 0)
        eff_argc = raw_argc - (1 if getattr(verify_fn, "__self__", None) is not None else 0)

        def _invoke(force_tips=False):
            if eff_argc >= 1:
                _, btc_tip = self.node.live_tips(force=force_tips)
                return verify_fn(btc_tip)
            if force_tips:
                self.node.live_tips(force=True)
            return verify_fn()

        try:
            res = _invoke(force_tips=False)
        except ValueError:
            return _invoke(force_tips=True)
        if isinstance(res, tuple) and len(res) >= 1 and res[0] == "CONFIRMING_L1":
            return _invoke(force_tips=True)
        return res

    @contextlib.contextmanager
    def broadcast_guard(self, key_str):
        k = str(key_str or "global")
        with self._bcast_locks_guard:
            lk = self._bcast_locks.get(k)
            if lk is None:
                lk = threading.RLock()
                self._bcast_locks[k] = lk
            else:
                self._bcast_locks.move_to_end(k)
            while len(self._bcast_locks) > _BCAST_LOCK_RING_MAX:
                oldest_k, oldest_lk = next(iter(self._bcast_locks.items()))
                if oldest_k == k:
                    break
                if oldest_lk.acquire(blocking=False):
                    oldest_lk.release()
                    self._bcast_locks.pop(oldest_k, None)
                else:
                    break
        with lk:
            yield

    def _ensure_worker(self):
        if self.worker is None:
            self.worker = StationWorker(self, safety_guard=self.safety_guard)
        return self.worker

    def _emit_signed_transfer(
        self, cur, sender, recipient, amount_nah, operator_fee_nah,
        rail, now_ts, station_fee_sats=0, transfer_id="",
    ):
        tid = str(transfer_id or "").strip().lower() or secrets.token_hex(16)
        return self.db.record_signed_transfer(
            cur, tid, sender, recipient, amount_nah, operator_fee_nah,
            rail, self.channel_priv32, now_ts,
            station_fee_sats=station_fee_sats,
        )

    def mark_route_settled_db(
        self, cur, payment_hash_hex, preimage_hex, now_ts,
        btc_tip=0, from_onchain=False, settling_channel_id="",
    ):
        return self.db.mark_route_settled_db(
            cur, payment_hash_hex, preimage_hex, now_ts,
            self.channel_priv32, cfg=self.cfg, btc_tip=btc_tip,
            from_onchain=from_onchain,
            settling_channel_id=settling_channel_id,
        )

    def refund_pocket_route_db(self, cur, rt_row, now_ts, out_terms=None):
        return self.db.refund_pocket_route_db(
            cur, rt_row, now_ts, cfg=self.cfg, out_terms=out_terms
        )

    def _query_free_sponsored_sats(self, cur, now_ts):
        return self.db.query_unlocked_confirmed_sats_ro(
            cur, now_ts, exclude_nonterminal_channels=True
        )

    def _carrier_peel_threshold_sats(self, cur, now_ts):
        free_s = self._query_free_sponsored_sats(cur, now_ts)
        u_sats = sum(int(s["sats_value"]) for s in free_s)
        return resolve_carrier_peel_threshold_sats(
            usable_sats=u_sats,
            protected_sat_floor=self._protected_sat_floor(),
            sat_utxo_count=len(free_s),
            target_sat_utxos=self.cfg.target_sat_utxos,
        )

    def _query_available_vault_nah_packets_ro(
        self, cur, now_ts, max_in_depth=MAX_VAULT_MEMPOOL_DEPTH - 1
    ):
        ts = int(now_ts)
        busy = self.db.collect_busy_vault_outpoints(cur, include_channel_boosts=True)
        rows = cur.execute(
            "SELECT v.*, "
            "EXISTS (SELECT 1 FROM external_vault_inflows e WHERE e.outpoint = v.outpoint "
            "AND e.claimed_deposit_id = '' AND e.hold_exempt = 0) AS has_inflow_hold "
            "FROM vault_utxos v "
            "WHERE v.locked_until <= ? AND v.mempool_depth < ? "
            "AND (v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= ?)) "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1') "
            "ORDER BY has_inflow_hold ASC, v.confirmed_l1 DESC, v.mempool_depth ASC, v.nah_amount DESC",
            (ts, REORG_DEMOTED_MEMPOOL_DEPTH, int(max_in_depth)),
        ).fetchall()
        return [dict(r) for r in rows if r["outpoint"] not in busy]

    def _select_vault_nah_packets_ro(
        self, cur, required_nah, now_ts,
        max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
        max_in_depth=MAX_VAULT_MEMPOOL_DEPTH - 1,
    ):
        """Pure read-only Vault packet selector (safe on query_only=ON cursors with zero DB writes)."""
        req = int(required_nah or 0)
        if req <= 0 or req > MAX_CIRCULATING_NAHS:
            return []

        avail = self._query_available_vault_nah_packets_ro(cur, now_ts, max_in_depth=max_in_depth)
        tot_avail = sum(int(r["nah_amount"]) for r in avail)
        if tot_avail < req:
            return []

        # Prefer smallest single confirmed/unheld packet covering req before combining multiple inputs
        single_fits = [
            r for r in avail
            if int(r["nah_amount"]) >= req and not int(r.get("has_inflow_hold", 0))
        ]
        if single_fits:
            single_fits.sort(
                key=lambda r: (-int(r["confirmed_l1"]), int(r["mempool_depth"]), int(r["nah_amount"]))
            )
            picks = [dict(single_fits[0])]
        else:
            picks = []
            acc = 0
            for r in avail:
                picks.append(dict(r))
                acc += int(r["nah_amount"])
                if acc >= req or len(picks) >= int(max_inputs):
                    break
            if acc < req:
                return []

        for p in picks:
            p.pop("has_inflow_hold", None)
        return picks

    def _select_withdraw_vault_packets(self, cur, amount_nah, now_ts):
        """Pure read-only withdrawal packet selector used by /quote (never mutates vault_utxos)."""
        return self._select_vault_nah_packets_ro(
            cur, amount_nah, now_ts,
            max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
            max_in_depth=MAX_VAULT_MEMPOOL_DEPTH - 1,
        )

    def _require_withdraw_vault_packets_db(self, cur, amount_nah, now_ts, lock_coins=False):
        """Selects (and optionally locks) Vault packets inside write_tx(), raising actionable errors if busy."""
        req = parse_strict_int(amount_nah, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
        picks = self._select_vault_nah_packets_ro(
            cur, req, now_ts,
            max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
            max_in_depth=MAX_VAULT_MEMPOOL_DEPTH - 1,
        )
        if not picks:
            avail = self._query_available_vault_nah_packets_ro(
                cur, now_ts, max_in_depth=MAX_VAULT_MEMPOOL_DEPTH - 1
            )
            if sum(int(r["nah_amount"]) for r in avail) >= req:
                raise ValueError(
                    f"Withdrawal amount ({req:,} nah) spans more than {MAX_VAULT_INPUTS_PER_WITHDRAW} "
                    f"Station Vault coins in one transaction — withdraw in two smaller steps or wait for automatic coin consolidation"
                )
            raise ValueError(
                "Station Vault coins are busy confirming on Bitcoin — wait a few blocks and retry"
            )

        if lock_coins:
            lock_until = int(now_ts) + self._prep_lock_seconds()
            for p in picks:
                cur.execute(
                    "UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?",
                    (lock_until, p["outpoint"]),
                )
                p["locked_until"] = lock_until
        return picks

    def _select_dual_open_vault_packets(self, cur, grant_nah, now_ts):
        """Pure read-only receiving-room packet selector (safe on /quote read cursors; locked by caller on write)."""
        grant = int(grant_nah or 0)
        if grant < int(self.cfg.min_inbound_grant_nahs) or grant > int(self.cfg.max_inbound_grant_nahs):
            return []
        ts = int(now_ts)
        eff_v = self.db.effective_vault_nah(cur, ts, self._prep_lock_seconds())
        tot_l = self.db.total_pocket_liabilities(cur)
        inflow_hold = self.db.unclaimed_inflow_hold_nah(cur, ts)
        v_cnt = max(1, self.db.count_effective_vault_packets_ro(cur))
        hr = compute_por_lease_headroom_nah(
            max(0, eff_v - inflow_hold), tot_l, self.cfg.min_por_reserve_bps, v_cnt
        )
        if grant > int(hr["max_single_grant_nahs"]):
            return []
        if self.cfg.public_url and (eff_v - grant) < int(self.cfg.min_peer_bond_nahs):
            return []
        return self._select_vault_nah_packets_ro(
            cur, grant, ts,
            max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
            max_in_depth=MAX_VAULT_MEMPOOL_DEPTH - 1,
        )

    # === 3. READ-ONLY STATION STATUS, WALLET STATE, RECEIPT & PREIMAGE VIEWS ===
    def get_info(self):
        now_ts = int(time.time())
        idx_ok = self.is_indexer_synced()
        guard_ok = self.is_safety_guard_healthy()
        lh = self._get_worker_loop_health()
        fee_snap = self.node.feerates_snapshot()
        with self.db.read_cursor() as rcur:
            stats = self.db.query_dashboard_stats(rcur, now_ts, cfg=self.cfg)
            por_meta = self.db.get_por_snapshot_for_cursor(
                rcur, self.rev_seed32, self.channel_priv32, self.vault_address,
                expected_total_nah=int(stats["tot_liab"]), now_ts=now_ts,
                vault_priv32=self.vault_priv32,
            )
        return format_station_info_payload(
            self.cfg, now_ts, self.channel_pubkey32, self.vault_address,
            self.cold_address, idx_ok, guard_ok, stats,
            fee_snap=fee_snap, loop_health=lh, por_tree=por_meta,
            vault_bind_sig_hex=str(por_meta.get("vault_bind_sig_hex") or ""),
        )

    def get_healthz(self):
        now_ts = int(time.time())
        idx_ok = self.is_indexer_synced()
        guard_ok = self.is_safety_guard_healthy()
        lh = self._get_worker_loop_health()
        startup_ok = bool(lh.get("startup_vault_synced", self._startup_vault_synced))
        workers_ok = bool(lh.get("workers_healthy", True))

        with self.db.read_cursor() as rcur:
            eff_v = self.db.effective_vault_nah(rcur, now_ts, self._prep_lock_seconds())
            tot_l = self.db.total_pocket_liabilities(rcur)
            db_st, db_note = self.db.compute_station_status(
                rcur, self.cfg, now_ts, eff_v=eff_v, tot_l=tot_l
            )

        solvent = bool(eff_v >= tot_l)
        st_code, st_note = resolve_live_station_health(
            db_st, db_note, solvent, idx_ok, guard_ok, startup_ok, workers_ok,
            deficit_nah=max(0, tot_l - eff_v),
        )
        ok = bool(solvent and idx_ok and guard_ok and startup_ok and workers_ok)
        return {
            "ok": ok,
            "status": st_code,
            "status_note": st_note,
            "station_version": STATION_VERSION,
            "server_unix_time": now_ts,
            "proof_of_reserves_solvent": solvent,
            "indexer_synced": idx_ok,
            "safety_guard_healthy": guard_ok,
            "startup_vault_synced": startup_ok,
            "workers_healthy": workers_ok,
            "tip_freshness": self.node.tip_freshness(),
            "node_indexer_health": self.node.node_indexer_health(),
            "bitcoin_upstream_health": self.node.upstream_health(),
            "peer_rpc_health": self.node.peer_stations_rpc_health(),
            "worker_loops": lh,
        }

    def get_address_state(self, raw_address):
        clean_addr = validate_distinct_user_p2tr(
            raw_address, self._forbidden_user_addrs, field_name="Wallet address"
        )
        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            eff_v = self.db.effective_vault_nah(rcur, now_ts, self._prep_lock_seconds())
            tot_l = self.db.total_pocket_liabilities(rcur)
            hints = self.db.query_bond_utxo_hints(rcur)
            br = self.db.query_por_account_breakdown(rcur, clean_addr)
            exp_liab = int(br["por_account_liability_nah"])
            proof = self.db.get_por_account_proof(
                clean_addr, self.rev_seed32, self.channel_priv32,
                self.vault_address, now_ts=now_ts, rcur=rcur,
                expected_account_nah=exp_liab, vault_priv32=self.vault_priv32,
            )
            pocket_row, escrows, pend_w, txs = self.db.query_address_activity(
                rcur, clean_addr, now_ts=now_ts
            )
            inbound_htlcs, pend_deps = self.db.query_inbound_pocket_htlcs_and_deposits(rcur, clean_addr)
            ch_views = self.query_address_channels_view(rcur, clean_addr, now_ts)
            sync_st = self.db.read_pocket_sync_state(rcur, clean_addr)
            bounds = self.db.compute_pocket_spendable_bounds(
                rcur, clean_addr, pocket_row, self.cfg.send_fee_ppm, self.cfg
            )

        cd_rem = max(0, int(pocket_row["cooldown_until"]) - now_ts) if pocket_row is not None else 0
        w_cd_rem = max(0, int(pocket_row["withdraw_cooldown_until"]) - now_ts) if pocket_row is not None else 0
        solvent = bool(eff_v >= tot_l)
        return {
            "station_version": STATION_VERSION,
            "server_unix_time": now_ts,
            "address": clean_addr,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "vault_address": self.vault_address,
            "public_url": self.cfg.public_url,
            "vault_nahs": eff_v,
            "proof_of_reserves_solvent": solvent,
            "vault_bind_sig_hex": str(proof.get("vault_bind_sig_hex") or ""),
            "bond_utxo_hints": hints,
            **sync_st,
            "cooldown_remaining_sec": cd_rem,
            "withdraw_cooldown_remaining_sec": w_cd_rem,
            "spendable_bounds": bounds,
            "por_account_liability_nah": exp_liab,
            "outbound_pocket_htlc_nah": int(br["outbound_pocket_htlc_nah"]),
            "inbound_channel_to_pocket_htlc_nah": int(br["inbound_channel_to_pocket_htlc_nah"]),
            "por_merkle_proof": proof,
            "channels": ch_views,
            "inbound_htlcs": inbound_htlcs,
            "outbound_htlc_escrows": escrows,
            "pending_deposits": pend_deps,
            "pending_withdrawals": pend_w,
            "recent_transfers": txs,
        }

    def get_address_utxos(self, raw_address, query_params=None):
        clean_addr = validate_distinct_user_p2tr(
            raw_address, self._forbidden_user_addrs, field_name="Wallet address"
        )
        q = query_params if isinstance(query_params, dict) else {}
        hints = parse_sat_hints_query(q.get("sat_hints") or q.get("hints") or "")
        view = self.node.fetch_user_l1_utxos(clean_addr, sat_hints=hints)
        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            nah_avail = self.db.filter_available_user_utxos_ro(
                rcur, view["nah_utxos"], now_ts, caller_addr=clean_addr
            )
            sat_avail = self.db.filter_available_user_utxos_ro(
                rcur, view["sat_utxos"], now_ts, caller_addr=clean_addr
            )
            confirming_avail = self.db.filter_available_user_utxos_ro(
                rcur, view.get("confirming_utxos") or (), now_ts, caller_addr=clean_addr
            )
        return {
            "station_version": STATION_VERSION,
            "address": clean_addr,
            "synced_tip_height": int(view["synced_tip_height"]),
            "nah_utxos": nah_avail,
            "sat_utxos": sat_avail,
            "confirming_utxos": confirming_avail,
        }

    def get_receipt(self, raw_transfer_id):
        with self.db.read_cursor() as rcur:
            rec = self.db.resolve_or_sign_transfer_receipt_ro(
                rcur, raw_transfer_id, self.channel_pubkey32,
                station_priv32=self.channel_priv32,
            )
        if rec is None:
            raise ValueError("Payment receipt was not found on this Station")
        return {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            **rec,
        }

    def get_htlc_preimage(self, raw_payment_hash):
        ph = parse_strict_hex(raw_payment_hash, 32, "Payment lock ID").hex()
        with self.db.read_cursor() as rcur:
            rt = rcur.execute(
                "SELECT payment_hash_hex, preimage_hex, route_status, settled_transfer_id "
                "FROM htlc_routes WHERE payment_hash_hex = ?",
                (ph,),
            ).fetchone()
        if rt is None:
            return {
                "station_version": STATION_VERSION,
                "payment_hash_hex": ph,
                "found": False,
                "settled": False,
                "preimage_hex": "",
                "route_status": "NOT_FOUND",
                "settled_transfer_id": "",
            }
        pre = str(rt["preimage_hex"] or "")
        return {
            "station_version": STATION_VERSION,
            "payment_hash_hex": ph,
            "found": True,
            "settled": bool(pre),
            "preimage_hex": pre,
            "route_status": str(rt["route_status"]),
            "settled_transfer_id": str(rt["settled_transfer_id"] or ""),
        }

    # === 4. INSTANT POCKET TRANSFERS, L1 DEPOSITS & LOCKED PAYMENTS ===
    def execute_pocket_pay(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        recipient_addr = validate_distinct_user_p2tr(
            body.get("recipient_address") or body.get("recipient"),
            self._forbidden_user_addrs,
            field_name="Recipient address",
        )
        amount_nah = parse_strict_int(
            body.get("amount_nah"), "Payment amount",
            self.cfg.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        enforce_payment_nah_cap(
            amount_nah, self.cfg.max_payment_nahs, self.cfg.cold_wallet_url, label="Pocket payment"
        )
        signed_fee_nah = parse_strict_int(
            body.get("operator_fee_nah", 0), "Payment fee", 0, MAX_CIRCULATING_NAHS
        )
        validate_stateless_pocket_fee_range(amount_nah, signed_fee_nah, self.cfg.send_fee_ppm)
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Wallet step number", 1, 1 << 62)

        sender_addr, _, now_ts = verify_user_auth_address(
            body.get("sender_address") or body.get("sender"),
            self._forbidden_user_addrs,
            body,
            lambda clean_s, ts: (
                f"nah_pocket_pay_{PROTOCOL_TAG_V}|{clean_s}|{recipient_addr}|"
                f"{amount_nah}|{signed_fee_nah}|{auth_nonce}|{ts}"
            ),
            self.channel_pubkey32,
            field_name="Sender address",
        )
        if sender_addr == recipient_addr:
            raise ValueError("Sender and recipient must be two different wallet addresses")

        check_rate_limit(self._addr_buckets, f"pay:{sender_addr}", self._wallet_tx_limit_per_min())
        if amount_nah < self._micro_tx_threshold_nah():
            check_rate_limit(self._pocket_micro_buckets, sender_addr, self._pocket_micro_limit_per_min())
        self.assert_vault_ready()

        with self.db.write_tx() as cur:
            self.db.assert_recipient_pocket_can_receive_ro(
                cur, recipient_addr, amount_nah, self.cfg
            )
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, sender_addr, amount_nah + signed_fee_nah, now_ts, auth_nonce=auth_nonce
            )
            loc_fee, _, tot_fee = resolve_pocket_send_fees(
                amount_nah, signed_fee_nah, int(p_row["nah_balance"]),
                self.cfg.send_fee_ppm, bridge_fee_ppm=0,
                locked_fee_ppm=int(p_row["locked_send_fee_ppm"]),
                grandfathered_nah=int(p_row["grandfathered_nah"]),
            )
            self.db.debit_pocket_balance_db(
                cur, sender_addr, amount_nah + tot_fee, self.cfg, now_ts, bump_nonce=True
            )
            self.db.credit_pocket_balance_db(
                cur, recipient_addr, amount_nah, self.cfg, now_ts, enforce_floor=True
            )
            tid = secrets.token_hex(16)
            rec = self.db.record_signed_transfer(
                cur, tid, sender_addr, recipient_addr,
                amount_nah, loc_fee, "POCKET", self.channel_priv32, now_ts,
            )
            sync_st = self.db.read_pocket_sync_state(cur, sender_addr)

        return {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            **rec,
            **sync_st,
            "fee_summary": compute_fee_summary(amount_nah, loc_fee, 0, 0, "POCKET"),
        }

    def register_pocket_deposit(self, body):
        """Registers or credits a 3-conf Bitcoin Pocket deposit (re-verifying both unrolled and rolled-over inflows against shallow reorgs)."""
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        raw_hex = str(body.get("raw_deposit_tx_hex") or body.get("raw_tx_hex") or "").strip()
        if not raw_hex:
            raise ValueError("Signed Bitcoin deposit transaction is required")

        dep_vout = parse_strict_int(
            body.get("deposit_vout") if body.get("deposit_vout") is not None else body.get("vout"),
            "Deposit output number", 0, 65535,
        )
        amount_nah = parse_strict_int(
            body.get("amount_nah"), "Deposit nah amount", 1, MAX_CIRCULATING_NAHS
        )

        _, btc_tip = self.node.live_tips()
        now_pre = int(time.time())
        parsed_tx = parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
        dep_info = verify_and_extract_l1_deposit_tx(
            raw_hex, dep_vout, amount_nah, self.vault_pubkey32,
            current_height=btc_tip, current_time=now_pre, parsed_tx=parsed_tx,
        )
        tx_low = dep_info["txid"]
        if body.get("deposit_txid") or body.get("txid"):
            exp_tx = parse_strict_hex(
                body.get("deposit_txid") or body.get("txid"), 32, "Deposit transaction ID"
            ).hex()
            if exp_tx != tx_low:
                raise ValueError("Deposit transaction ID does not match signed transaction bytes")
        outpoint = f"{tx_low}:{dep_vout}"
        sats_val = int(dep_info["sats_value"])

        depositor_addr, _, now_ts = verify_user_auth_address(
            body.get("depositor_address") or body.get("user_address") or body.get("address"),
            self._forbidden_user_addrs,
            body,
            lambda clean_d, ts: (
                f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{clean_d}|{outpoint}|{amount_nah}|{ts}"
            ),
            self.channel_pubkey32,
            field_name="Depositor address",
        )
        check_rate_limit(self._deposit_buckets, depositor_addr, DEPOSIT_REGISTER_LIMIT_PER_MIN)
        self.assert_vault_ready()

        with self.db.read_cursor() as rcur:
            ex_dep = rcur.execute("SELECT * FROM l1_deposits WHERE outpoint = ?", (outpoint,)).fetchone()
            if ex_dep is not None and ex_dep["status"] in ("CREDITED", "CONFIRMING_L1"):
                if ex_dep["depositor_address"] != depositor_addr:
                    raise ValueError("This deposit coin is already registered to a different wallet")
                if int(ex_dep["amount_nah"]) != amount_nah:
                    raise ValueError("Deposit nah amount does not match existing registration")
                if ex_dep["status"] == "CREDITED":
                    sync_st = self.db.read_pocket_sync_state(rcur, depositor_addr)
                    rec = self.db.resolve_or_sign_transfer_receipt_ro(
                        rcur, ex_dep["deposit_id"], self.channel_pubkey32,
                        station_priv32=self.channel_priv32,
                    )
                    res = {
                        "station_version": STATION_VERSION,
                        "station_pubkey_hex": self.channel_pubkey32.hex(),
                        "deposit_id": ex_dep["deposit_id"],
                        "outpoint": outpoint,
                        "txid": tx_low,
                        "vout": dep_vout,
                        "depositor_address": depositor_addr,
                        "amount_nah": amount_nah,
                        "sats_value": sats_val,
                        "status": "CREDITED",
                        "already_registered": True,
                        **sync_st,
                    }
                    if rec is not None:
                        res["transfer_id"] = rec["transfer_id"]
                        res["receipt_sig_hex"] = rec["receipt_sig_hex"]
                        res["created_at"] = int(rec["created_at"])
                    return res

            self.db.assert_external_inputs_not_station_owned(rcur, dep_info["inputs"])
            inflow_ro = rcur.execute(
                "SELECT nah_amount, sats_value, claimed_deposit_id, discovered_at "
                "FROM external_vault_inflows WHERE outpoint = ?",
                (outpoint,),
            ).fetchone()
            has_verified_inflow = bool(
                inflow_ro is not None
                and inflow_ro["claimed_deposit_id"] == ""
                and int(inflow_ro["nah_amount"]) == amount_nah
                and int(inflow_ro["sats_value"]) == sats_val
            )
            inflow_discovered_at = int(inflow_ro["discovered_at"]) if has_verified_inflow else 0
            is_rolled_over = bool(
                rcur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (outpoint,)).fetchone()
            )

        _, owner_tx, owner_vo = self._verify_with_tip_refresh(
            lambda tip_h: self.node.verify_deposit_input_ownership(
                raw_hex, depositor_addr, return_input=True,
                forbidden_addrs=self._forbidden_user_addrs,
                parsed_tx=parsed_tx, current_height=tip_h, current_time=now_ts,
            )
        )
        dep_info = {
            **dep_info,
            "owner_input_txid": owner_tx,
            "owner_input_vout": int(owner_vo),
        }

        sp_st, _, _ = self.node.check_outspend(tx_low, dep_vout)
        if has_verified_inflow and is_rolled_over:
            # Re-verify L1 3-confirmation finality even when rolled over in spent_outpoints
            v_st, v_msg, coin_unspent = self._verify_with_tip_refresh(
                lambda: verify_rolled_over_inflow_l1(
                    self.node, self.vault_address, tx_low, dep_vout,
                    sats_val, amount_nah,
                    discovered_at=inflow_discovered_at, now_ts=now_ts,
                )
            )
            if v_st == "INVALID_FUNDING":
                raise ValueError(v_msg)
            if v_st == "CONFIRMING_L1" and sp_st == "TX_MISSING":
                with self.broadcast_guard(f"dep:{outpoint}"):
                    b_st, b_msg = self.node.broadcast_tx_hex(raw_hex)
                if b_st == "REJECTED":
                    raise ValueError(f"Bitcoin deposit transaction was rejected: {b_msg}")
        elif has_verified_inflow:
            if sp_st == "TX_MISSING":
                with self.broadcast_guard(f"dep:{outpoint}"):
                    b_st, b_msg = self.node.broadcast_tx_hex(raw_hex)
                if b_st == "REJECTED":
                    raise ValueError(f"Bitcoin deposit transaction was rejected: {b_msg}")
                v_st = "CONFIRMING_L1"
                coin_unspent = True
            else:
                v_st, v_msg = self._verify_with_tip_refresh(
                    lambda: self.node.verify_l1_deposit_utxo(
                        tx_low, dep_vout, self.vault_address, sats_val, amount_nah, allow_spent=True
                    )
                )
                if v_st == "INVALID_FUNDING":
                    raise ValueError(v_msg)
                coin_unspent = sp_st not in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
        else:
            if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                raise ValueError("Deposit coin was already spent on Bitcoin")
            if sp_st == "TX_MISSING":
                with self.broadcast_guard(f"dep:{outpoint}"):
                    b_st, b_msg = self.node.broadcast_tx_hex(raw_hex)
                if b_st == "REJECTED":
                    raise ValueError(f"Bitcoin deposit transaction was rejected: {b_msg}")
            v_st, v_msg = self._verify_with_tip_refresh(
                lambda: self.node.verify_l1_deposit_utxo(
                    tx_low, dep_vout, self.vault_address, sats_val, amount_nah, allow_spent=False
                )
            )
            if v_st == "INVALID_FUNDING":
                raise ValueError(v_msg)
            coin_unspent = True

        dep_id = sha256(f"l1_dep|{outpoint}".encode("ascii")).hex()[:32]
        with self.db.write_tx() as cur:
            self.db.assert_external_inputs_not_station_owned(cur, dep_info["inputs"])
            rolled_rw = bool(
                cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (outpoint,)).fetchone()
            )
            if not is_rolled_over and rolled_rw:
                # Concurrent treasury upkeep rolled over this 3-conf coin between L1 check and write_tx
                coin_unspent = False
            elif is_rolled_over and coin_unspent and rolled_rw:
                # Coin was verified UNSPENT on L1; keep coin_unspent=False only if an active in-flight tx still claims it
                busy_ops = self.db.collect_busy_vault_outpoints(cur, include_channel_boosts=False)
                if outpoint in busy_ops:
                    coin_unspent = False
                else:
                    cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (outpoint,))

            dep_rec, already_reg = self.db.register_l1_deposit_db(
                cur, dep_id, dep_info, depositor_addr, raw_hex,
                self.cfg, now_ts, station_priv32=self.channel_priv32,
                coin_unspent_on_l1=coin_unspent,
                confirmed_active=bool(v_st == "ACTIVE"),
                dual_lock_sec=self._prep_lock_seconds(),
            )
            sync_st = self.db.read_pocket_sync_state(cur, depositor_addr)
            rec = None
            if dep_rec["status"] == "CREDITED":
                rec_tid = str(dep_rec.get("transfer_id") or dep_rec["deposit_id"])
                rec = self.db.resolve_or_sign_transfer_receipt_ro(
                    cur, rec_tid, self.channel_pubkey32, station_priv32=self.channel_priv32
                )

        out = {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "deposit_id": dep_rec["deposit_id"],
            "outpoint": outpoint,
            "txid": tx_low,
            "vout": dep_vout,
            "depositor_address": depositor_addr,
            "amount_nah": amount_nah,
            "sats_value": sats_val,
            "status": dep_rec["status"],
            "already_registered": bool(already_reg),
            **sync_st,
        }
        if rec is not None:
            out["transfer_id"] = rec["transfer_id"]
            out["receipt_sig_hex"] = rec["receipt_sig_hex"]
            out["created_at"] = int(rec["created_at"])
        return out

    def lock_pocket_htlc(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        t_fields = self._parse_htlc_target_fields(body, require_target=True)
        amount_nah = parse_strict_int(
            body.get("amount_nah"), "Payment amount",
            self.cfg.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        enforce_payment_nah_cap(
            amount_nah, self.cfg.max_payment_nahs, self.cfg.cold_wallet_url, label="Locked payment"
        )
        signed_fee_nah = parse_strict_int(
            body.get("operator_fee_nah", 0), "Payment fee", 0, MAX_CIRCULATING_NAHS
        )
        pay_hash_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        cltv_expiry = parse_strict_int(
            body.get("cltv_expiry"), "Locked-payment timeout block", RUNE_BLOCK, 10_000_000
        )
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Wallet step number", 1, 1 << 62)

        sender_addr = validate_distinct_user_p2tr(
            body.get("sender_address") or body.get("sender"),
            self._forbidden_user_addrs,
            field_name="Sender address",
        )
        pk_sender32 = decode_p2tr_address(sender_addr)
        now_ts = verify_htlc_target_auth(
            pk_sender32, body,
            t_fields["recip_ch_id"], t_fields["recip_addr"], t_fields["dest_url"],
            lambda tid, ts: (
                f"nah_pocket_htlc_{PROTOCOL_TAG_V}|{sender_addr}|{tid}|"
                f"{amount_nah}|{signed_fee_nah}|{pay_hash_hex}|{cltv_expiry}|{auth_nonce}|{ts}"
            ),
            self.channel_pubkey32,
        )

        check_rate_limit(self._addr_buckets, f"htlc:{sender_addr}", self._wallet_tx_limit_per_min())
        if amount_nah < self._micro_tx_threshold_nah():
            check_rate_limit(self._pocket_micro_buckets, sender_addr, self._pocket_micro_limit_per_min())
        self.assert_vault_ready()

        _, btc_tip = self.node.live_tips()
        plan = self._plan_outbound_htlc_route(
            "POCKET", sender_addr, amount_nah, self.cfg.send_fee_ppm,
            pay_hash_hex, cltv_expiry, btc_tip, now_ts, t_fields, body,
            upstream_cid="",
        )
        br_ppm = int(plan.get("bridge_ppm", 0))
        validate_stateless_pocket_fee_range(
            amount_nah, signed_fee_nah, self.cfg.send_fee_ppm, bridge_fee_ppm=br_ppm
        )

        with self.db.write_tx() as cur:
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, sender_addr, amount_nah + signed_fee_nah, now_ts, auth_nonce=auth_nonce
            )
            loc_fee, br_fee, tot_fee = resolve_pocket_send_fees(
                amount_nah, signed_fee_nah, int(p_row["nah_balance"]),
                self.cfg.send_fee_ppm, bridge_fee_ppm=br_ppm,
                locked_fee_ppm=int(p_row["locked_send_fee_ppm"]),
                grandfathered_nah=int(p_row["grandfathered_nah"]),
            )
            tot_locked_nah = amount_nah + tot_fee
            gf_used, gf_ppm, gf_ex = self.db.debit_pocket_balance_db(
                cur, sender_addr, tot_locked_nah, self.cfg, now_ts, bump_nonce=True
            )
            route_id = secrets.token_hex(16)
            route_amt = amount_nah + br_fee
            plan = {**plan, "loc_fee": loc_fee, "br_fee": br_fee, "route_amt": route_amt}
            signed_local_ack, init_st = self.db.insert_outbound_htlc_route_db(
                cur, route_id, "POCKET", sender_addr, "", pay_hash_hex,
                plan["target_ch_id"], plan["target_addr"], plan["final_recip_addr"],
                plan["dest_url"], amount_nah, route_amt, loc_fee, br_fee,
                gf_used, gf_ppm, gf_ex, cltv_expiry, int(plan["down_cltv"]),
                plan["fwd_env_json"], bool(plan["emit_ack"]),
                self.channel_priv32, self.cfg, now_ts,
            )
            sync_st = self.db.read_pocket_sync_state(cur, sender_addr)

        base_fields = {
            "station_version": STATION_VERSION,
            "sender_address": sender_addr,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            **sync_st,
        }
        return self._format_outbound_htlc_response(
            base_fields, route_id, pay_hash_hex, plan,
            amount_nah, tot_fee, tot_locked_nah, cltv_expiry,
            init_st, signed_local_ack,
        )

    def claim_pocket_htlc(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        pay_hash_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        pre_bytes = parse_strict_hex(body.get("preimage_hex"), 32, "Payment unlock code")
        pre_hex = pre_bytes.hex()
        if sha256(pre_bytes).hex() != pay_hash_hex:
            raise ValueError("Payment unlock code does not match payment lock ID")

        req_r_addr = parse_optional_user_p2tr(
            body.get("recipient_address") or body.get("recipient") or body.get("address"),
            self._forbidden_user_addrs,
            field_name="Recipient address",
        )
        if not req_r_addr:
            with self.db.read_cursor() as rcur:
                rt_pre = rcur.execute(
                    "SELECT recipient_address FROM htlc_routes WHERE payment_hash_hex = ?",
                    (pay_hash_hex,),
                ).fetchone()
            if rt_pre is None:
                raise ValueError("No matching incoming Pocket locked payment found for this wallet address")
            raw_r_addr = rt_pre["recipient_address"]
        else:
            raw_r_addr = req_r_addr

        recip_addr, _, now_ts = verify_user_auth_address(
            raw_r_addr,
            self._forbidden_user_addrs,
            body,
            lambda clean_r, ts: (
                f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{clean_r}|{pay_hash_hex}|{pre_hex}|{ts}"
            ),
            self.channel_pubkey32,
            field_name="Recipient address",
        )
        check_rate_limit(self._addr_buckets, f"claim:{recip_addr}", self._wallet_tx_limit_per_min())
        self.assert_vault_ready()
        _, btc_tip = self.node.live_tips()

        with self.db.write_tx() as cur:
            claim_res = self.db.claim_pocket_htlc_db(
                cur, pay_hash_hex, recip_addr, pre_bytes,
                self.channel_priv32, now_ts, cfg=self.cfg, btc_tip=btc_tip,
            )
            sync_st = self.db.read_pocket_sync_state(cur, recip_addr)

        return {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "payment_hash_hex": pay_hash_hex,
            "preimage_hex": pre_hex,
            **claim_res,
            **sync_st,
            "fee_summary": compute_fee_summary(
                int(claim_res["amount_nah"]),
                int(claim_res["operator_fee_nah"]),
                0, 0, str(claim_res["rail"]),
            ),
        }

    def cancel_pocket_htlc(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        pay_hash_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        req_s_addr = parse_optional_user_p2tr(
            body.get("sender_address") or body.get("sender") or body.get("address"),
            self._forbidden_user_addrs,
            field_name="Sender address",
        )
        if not req_s_addr:
            with self.db.read_cursor() as rcur:
                rt_pre = rcur.execute(
                    "SELECT sender_address FROM htlc_routes WHERE payment_hash_hex = ? AND source_type = 'POCKET'",
                    (pay_hash_hex,),
                ).fetchone()
            if rt_pre is None:
                raise ValueError("No matching Pocket locked payment found")
            raw_s_addr = rt_pre["sender_address"]
        else:
            raw_s_addr = req_s_addr

        sender_addr, _, now_ts = verify_user_auth_address(
            raw_s_addr,
            self._forbidden_user_addrs,
            body,
            lambda clean_s, ts: (
                f"nah_pocket_htlc_cancel_{PROTOCOL_TAG_V}|{clean_s}|{pay_hash_hex}|{ts}"
            ),
            self.channel_pubkey32,
            field_name="Sender address",
        )
        check_rate_limit(self._addr_buckets, f"cancel_htlc:{sender_addr}", self._wallet_tx_limit_per_min())
        self.assert_vault_ready()
        _, btc_tip = self.node.live_tips()

        terms = {}
        with self.db.write_tx() as cur:
            rt = cur.execute(
                "SELECT * FROM htlc_routes WHERE payment_hash_hex = ?",
                (pay_hash_hex,),
            ).fetchone()
            if rt is None or rt["source_type"] != "POCKET":
                raise ValueError("No matching Pocket locked payment found")
            if rt["sender_address"] != sender_addr:
                raise ValueError("Locked payment belongs to a different sender address")
            if rt["preimage_hex"] != "" or rt["route_status"] == "SETTLED":
                raise ValueError("Locked payment was already claimed with a valid unlock code")

            if rt["route_status"] == "CANCELLED":
                sync_st = self.db.read_pocket_sync_state(cur, sender_addr)
                return {
                    "station_version": STATION_VERSION,
                    "sender_address": sender_addr,
                    "payment_hash_hex": pay_hash_hex,
                    "route_status": "CANCELLED",
                    "already_cancelled": True,
                    "sender_refund_nah": 0,
                    "station_hold_fee_nah": 0,
                    "bridge_jam_fee_nah": 0,
                    **sync_st,
                }

            if self.db.has_active_downstream_channel_htlc_ro(cur, pay_hash_hex):
                raise ValueError(
                    "Locked payment is still active on the recipient's 2-of-2 account until its timeout block"
                )

            rcid = str(rt["recipient_channel_id"] or "").strip()
            if rt["route_status"] == "DOWNSTREAM_LOCKED" and rcid:
                raise ValueError(
                    "Locked payment is committed to the recipient's 2-of-2 account until Bitcoin timeout recovery completes"
                )

            if not is_pocket_htlc_refund_ready(rt, btc_tip, now_ts):
                has_ack = route_has_lock_ack(rt)
                if rt["route_status"] == "UPSTREAM_LOCKED" and not has_ack and (rt["dest_station_url"] or rcid):
                    rem_s = unpulled_route_hold_remaining_sec(rt, btc_tip, now_ts)
                    if rem_s > 0:
                        raise ValueError(f"Recipient pickup window is still active ({rem_s}s remaining)")
                eff_down = int(rt["downstream_cltv"]) if int(rt["downstream_cltv"]) > 0 else int(rt["upstream_cltv"])
                raise ValueError(
                    f"Locked payment cannot be cancelled until Bitcoin block {eff_down} (current block {btc_tip})"
                )

            self.db.refund_pocket_route_db(cur, rt, now_ts, cfg=self.cfg, out_terms=terms)
            sync_st = self.db.read_pocket_sync_state(cur, sender_addr)

        return {
            "station_version": STATION_VERSION,
            "sender_address": sender_addr,
            "payment_hash_hex": pay_hash_hex,
            "route_status": "CANCELLED",
            "already_cancelled": False,
            "sender_refund_nah": int(terms.get("sender_refund_nah", 0)),
            "station_hold_fee_nah": int(terms.get("station_hold_fee_nah", 0)),
            "bridge_jam_fee_nah": int(terms.get("bridge_jam_fee_nah", 0)),
            **sync_st,
        }

    # === 5. BITCOIN TIMECHAIN WITHDRAWALS, ZERO-BTC EXITS & TREASURY PASS-THROUGHS ===
    def prepare_pocket_withdraw(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        pairs = _parse_user_sat_outpoint_specs(body)
        ops_csv = ",".join(f"{t}:{v}" for t, v in pairs)
        amount_nah = parse_strict_int(
            body.get("amount_nah"), "Withdrawal amount",
            self.cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS,
        )
        fee_sats = parse_strict_int(
            body.get("fee_sats"), "Bitcoin network fee (sats)",
            MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS,
        )

        user_addr, pk_user32, now_ts = verify_user_auth_address(
            body.get("user_address") or body.get("sender_address") or body.get("address"),
            self._forbidden_user_addrs,
            body,
            lambda clean_u, ts: (
                f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{clean_u}|{ops_csv}|{amount_nah}|{fee_sats}|{ts}"
            ),
            self.channel_pubkey32,
            field_name="Wallet address",
        )
        check_rate_limit(self._withdraw_prep_buckets, user_addr, WITHDRAW_PREP_LIMIT_PER_MIN)
        self.assert_vault_ready()

        with self.db.read_cursor() as rcur:
            self.db.assert_pocket_ready_for_spend(
                rcur, user_addr, amount_nah, now_ts,
                check_withdraw_cooldown=True, check_inflight_withdrawal=True,
            )
            for tl, vi in pairs:
                self.db.assert_user_outpoint_available(rcur, f"{tl}:{vi}", now_ts, caller_addr=user_addr)

        verified_u_sats = self._verify_with_tip_refresh(
            lambda: self.node.verify_confirmed_user_sat_utxos_batch(
                user_addr, pairs,
                min_each_sats=EXTERNAL_CARRIER_SATS,
                min_total_sats=MIN_USER_SAT_UTXO,
            )
        )
        _, half_hr_rate, min_mem_rate = self.node.feerates()
        relay_fl = self.cfg.relay_feerate_floor()

        with self.db.write_tx() as cur:
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, user_addr, amount_nah, now_ts,
                check_withdraw_cooldown=True, check_inflight_withdrawal=True,
            )
            for tl, vi in pairs:
                self.db.assert_user_outpoint_available(cur, f"{tl}:{vi}", now_ts, caller_addr=user_addr)

            st_fee_sats = resolve_effective_pocket_exit_sats(
                self.cfg.l1_exit_fee_sats,
                int(p_row["locked_exit_fee_sats"]),
                int(p_row["nah_balance"]),
                grandfathered_nah=int(p_row["grandfathered_nah"]),
                withdraw_amount_nah=amount_nah,
            )
            v_picks = self._require_withdraw_vault_packets_db(
                cur, amount_nah, now_ts, lock_coins=True
            )
            peel_th = self._carrier_peel_threshold_sats(cur, now_ts)
            art = build_vault_withdraw_tx(
                v_picks, verified_u_sats, pk_user32, self.vault_pubkey32,
                amount_nah, fee_sats, station_fee_sats=st_fee_sats,
                min_relay_feerate=relay_fl,
                peel_threshold_sats=peel_th,
            )
            eff_fee = int(art["effective_fee_sats"])
            user_paid_fee = int(art.get("user_paid_fee_sats", eff_fee))
            req_fee = compute_user_ceremony_min_fee_sats(
                art["vsize"], half_hr_rate, min_mempool_rate=min_mem_rate,
                min_relay_feerate=relay_fl, floor_sats=MIN_WITHDRAW_FEE_SATS,
            )
            if user_paid_fee < req_fee:
                raise ValueError(
                    f"Bitcoin network fees rose while you were reviewing this withdrawal "
                    f"(quoted {user_paid_fee} sats, current minimum {req_fee} sats) — refresh your quote and confirm again"
                )

            max_unconf_d = max(
                (int(v["mempool_depth"]) for v in v_picks if not int(v["confirmed_l1"])),
                default=0,
            )
            next_depth = max_unconf_d + 1
            wid = secrets.token_hex(16)
            exp_at = now_ts + self._prep_lock_seconds()

            u_ops_list = [u["outpoint"] for u in verified_u_sats]
            for uop in u_ops_list:
                cur.execute(
                    "INSERT OR REPLACE INTO user_outpoint_locks "
                    "(outpoint, user_address, channel_id, withdrawal_id, verified_owner, locked_until) "
                    "VALUES (?, ?, '', ?, 1, ?)",
                    (uop, user_addr, wid, exp_at),
                )

            v_ops_list = [v["outpoint"] for v in v_picks]
            v_meta_list = [pack_vault_input_meta(v) for v in v_picks]
            nah_chgs = list(art.get("vault_nah_change_outputs") or ())
            v_chg_nah = sum(int(c["nah_amount"]) for c in nah_chgs)
            sat_rec = art.get("vault_sat_recycle_output")

            inputs_ser = [
                [
                    str(t).lower(), int(v), int(s),
                    (bytes(spk).hex() if isinstance(spk, (bytes, bytearray, memoryview)) else str(spk)),
                    int(seq),
                ]
                for t, v, s, spk, seq in art["inputs"]
            ]
            outputs_ser = [
                [
                    int(val),
                    (bytes(spk).hex() if isinstance(spk, (bytes, bytearray, memoryview)) else str(spk)),
                ]
                for val, spk in art["outputs"]
            ]
            sh_v_ser = [
                bytes(h).hex() if isinstance(h, (bytes, bytearray, memoryview)) else str(h)
                for h in art["sighashes_vault"]
            ]
            sh_u_ser = [
                bytes(h).hex() if isinstance(h, (bytes, bytearray, memoryview)) else str(h)
                for h in art["sighashes_user"]
            ]
            eff_st_fee = int(art["station_fee_sats"])

            cur.execute(
                "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, "
                "operator_fee_nah, vault_change_nah, fee_sats, station_fee_sats, is_sponsored, "
                "user_sat_outpoints_json, vault_sat_outpoints_json, vault_sat_inputs_meta_json, "
                "vault_outpoints_json, vault_inputs_meta_json, vault_nah_changes_json, "
                "vault_sat_recycle_json, vault_next_depth, txid, inputs_json, outputs_json, "
                "sighashes_vault_json, sighashes_user_json, raw_tx_hex, status, expires_at, created_at) "
                "VALUES (?, ?, ?, 0, ?, ?, ?, 0, ?, '[]', '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 'PREPARED', ?, ?)",
                (
                    wid, user_addr, amount_nah, v_chg_nah, eff_fee, eff_st_fee,
                    json.dumps(u_ops_list, separators=(",", ":")),
                    json.dumps(v_ops_list, separators=(",", ":")),
                    json.dumps(v_meta_list, separators=(",", ":")),
                    json.dumps(nah_chgs, separators=(",", ":")),
                    (json.dumps(sat_rec, separators=(",", ":")) if sat_rec else ""),
                    next_depth, art["txid"],
                    json.dumps(inputs_ser, separators=(",", ":")),
                    json.dumps(outputs_ser, separators=(",", ":")),
                    json.dumps(sh_v_ser, separators=(",", ":")),
                    json.dumps(sh_u_ser, separators=(",", ":")),
                    exp_at, now_ts,
                ),
            )

        return {
            "station_version": STATION_VERSION,
            "withdrawal_id": wid,
            "txid": art["txid"],
            "unsigned_tx_hex": art["unsigned_hex"],
            "user_sat_sighashes_hex": sh_u_ser,
            "amount_nah": amount_nah,
            "effective_fee_sats": eff_fee,
            "user_paid_fee_sats": user_paid_fee,
            "station_fee_sats": eff_st_fee,
            "vsize": int(art["vsize"]),
            "expires_at": exp_at,
            "expires_in_seconds": max(0, exp_at - now_ts),
            "fee_summary": compute_fee_summary(
                amount_nah, 0, user_paid_fee, eff_st_fee, "POCKET_WITHDRAW"
            ),
        }

    def inspect_withdrawal_inputs_l1(self, w_row, btc_tip=0):
        """Inspects Vault & user withdrawal inputs on Bitcoin, separating 0-to-2-conf vs 3+-conf conflicts and missing reorged parents."""
        w_tx = str(w_row["txid"]).strip().lower()
        v_meta = [m for m in json.loads(w_row["vault_inputs_meta_json"] or "[]") if isinstance(m, dict)]
        vs_meta = [m for m in json.loads(w_row["vault_sat_inputs_meta_json"] or "[]") if isinstance(m, dict)]
        u_ops = json.loads(w_row["user_sat_outpoints_json"] or "[]")

        seen_on_l1 = False
        max_seen_confs = 0
        parent_conflict = False
        confirmed_parent_conflict = False
        parent_reverted = False
        user_conflict = False
        confirmed_user_conflict = False
        unaccounted_vault_input = False

        pruned_only = bool(getattr(self.node, "is_pruned_rpc_only", False))
        tip = int(btc_tip or 0)
        if tip < RUNE_BLOCK:
            try:
                _, tip = self.node.live_tips()
            except Exception:
                tip = 0

        def _conflict_is_confirmed(ist, isp_tx, isp_bh):
            if ist != "SPENT_CONFIRMED" or not is_hex64(isp_tx) or isp_tx == w_tx:
                return False
            if int(isp_bh or 0) >= RUNE_BLOCK and tip >= RUNE_BLOCK:
                return confirmed_depth(isp_bh, tip) >= MIN_L1_CONFIRMATIONS
            return int(self.node.get_tx_confirmations_pruned_safe(isp_tx)) >= MIN_L1_CONFIRMATIONS

        def _scan_vault_metas(meta_list):
            nonlocal seen_on_l1, max_seen_confs, parent_conflict, confirmed_parent_conflict
            nonlocal parent_reverted, unaccounted_vault_input
            unspent = []
            for m in meta_list:
                ist, isp_tx, isp_bh = self.node.check_outspend(
                    m["txid"], int(m["vout"]), candidate_txids=(w_tx,)
                )
                if ist == "UNSPENT":
                    unspent.append(m)
                elif ist in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and isp_tx == w_tx:
                    seen_on_l1 = True
                    if ist == "SPENT_CONFIRMED" and isp_bh >= RUNE_BLOCK and tip >= RUNE_BLOCK:
                        max_seen_confs = max(max_seen_confs, confirmed_depth(isp_bh, tip))
                elif ist in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and is_hex64(isp_tx) and isp_tx != w_tx:
                    parent_conflict = True
                    if _conflict_is_confirmed(ist, isp_tx, isp_bh):
                        confirmed_parent_conflict = True
                    else:
                        unaccounted_vault_input = True
                elif (
                    ist == "TX_MISSING"
                    and (
                        (
                            not int(m.get("confirmed_l1", 1))
                            and self.safety_guard is not None
                            and self.safety_guard.is_unconfirmed_vault_input_reverted(m)
                        )
                        or (
                            not pruned_only
                            and (
                                self.safety_guard is None
                                or self.safety_guard.is_tx_missing_on_l1(m["txid"], int(m["vout"]))
                            )
                        )
                    )
                ):
                    parent_reverted = True
                else:
                    unaccounted_vault_input = True
            return unspent

        try:
            confs_direct = int(self.node.get_tx_confirmations_pruned_safe(w_tx))
            if confs_direct > 0:
                seen_on_l1 = True
                max_seen_confs = confs_direct
            elif bool(self.node.fetch_raw_tx_safe(w_tx)):
                seen_on_l1 = True

            unspent_v_meta = _scan_vault_metas(v_meta)
            unspent_vs_meta = _scan_vault_metas(vs_meta)

            unspent_u_ops = []
            for uop in u_ops:
                tl, vi = extract_utxo_txid_vout(uop)
                if not tl or vi < 0:
                    continue
                ist, isp_tx, isp_bh = self.node.check_outspend(tl, vi, candidate_txids=(w_tx,))
                if ist == "UNSPENT":
                    unspent_u_ops.append(f"{tl}:{vi}")
                elif ist in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                    if isp_tx == w_tx:
                        seen_on_l1 = True
                    elif is_hex64(isp_tx):
                        user_conflict = True
                        if _conflict_is_confirmed(ist, isp_tx, isp_bh):
                            confirmed_user_conflict = True
        except ValueError:
            return None

        has_confirmed_vault_in = any(int(m.get("confirmed_l1", 1)) == 1 for m in (*v_meta, *vs_meta))
        pruned_spent_complete = bool(
            not seen_on_l1
            and pruned_only
            and has_confirmed_vault_in
            and unaccounted_vault_input
            and not unspent_v_meta
            and not unspent_vs_meta
            and not parent_conflict
            and not user_conflict
        )
        return {
            "seen_on_l1": seen_on_l1,
            "max_seen_confs": max_seen_confs,
            "pruned_spent_complete": pruned_spent_complete,
            "unaccounted_vault_input": unaccounted_vault_input,
            "parent_conflict": parent_conflict,
            "confirmed_parent_conflict": confirmed_parent_conflict,
            "parent_reverted": parent_reverted,
            "user_conflict": user_conflict,
            "confirmed_user_conflict": confirmed_user_conflict,
            "unspent_v_meta": unspent_v_meta,
            "unspent_vs_meta": unspent_vs_meta,
            "unspent_u_ops": unspent_u_ops,
        }

    def resolve_broadcasting_withdrawal(
        self, w_row, broadcast_status, broadcast_msg="", initial_broadcast=False
    ):
        _ = broadcast_msg
        wid = str(w_row["withdrawal_id"])
        b_st = str(broadcast_status or "").strip().upper()
        now_ts = int(time.time())

        if b_st == "REJECTED":
            insp = self.inspect_withdrawal_inputs_l1(w_row)
            if insp is None:
                return ("BROADCASTING", None)
            if insp["seen_on_l1"] or insp["pruned_spent_complete"]:
                b_st = "ACCEPTED"
            elif insp["unaccounted_vault_input"]:
                return ("BROADCASTING", None)
            else:
                can_revert = bool(
                    insp["confirmed_user_conflict"]
                    or insp["confirmed_parent_conflict"]
                    or insp["parent_reverted"]
                    or (
                        bool(initial_broadcast)
                        and w_row.get("status") == "BROADCASTING"
                        and not insp["user_conflict"]
                        and not insp["parent_conflict"]
                    )
                )
                if not can_revert:
                    return ("BROADCASTING", None)
                with self.db.write_tx() as cur:
                    cur_w = cur.execute(
                        "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                        (wid,),
                    ).fetchone()
                    if cur_w is not None and cur_w["status"] in ("BROADCASTING", "COMPLETED"):
                        self.db.revert_evicted_withdrawal_db(
                            cur, cur_w, insp["unspent_v_meta"],
                            bool(insp["confirmed_user_conflict"]), now_ts,
                            unspent_vault_sat_meta=insp["unspent_vs_meta"],
                            cfg=self.cfg, unspent_user_sat_ops=insp["unspent_u_ops"],
                        )
                return ("EVICTED_REVERTED", None)

        if b_st == "ACCEPTED":
            with self.db.write_tx() as cur:
                cur_w = cur.execute(
                    "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                    (wid,),
                ).fetchone()
                if cur_w is None:
                    return ("BROADCASTING", None)
                if cur_w["status"] in ("COMPLETED", "CONFIRMED_L1"):
                    rec = self.db.resolve_or_sign_transfer_receipt_ro(
                        cur, wid, self.channel_pubkey32, station_priv32=self.channel_priv32
                    )
                    return ("BROADCASTED", rec)
                if cur_w["status"] == "BROADCASTING":
                    cur.execute(
                        "UPDATE pending_withdrawals SET status = 'COMPLETED' "
                        "WHERE withdrawal_id = ? AND status = 'BROADCASTING'",
                        (wid,),
                    )
                    is_spons = bool(int(cur_w["is_sponsored"]))
                    rail = "SPONSORED_WITHDRAW" if is_spons else "POCKET_WITHDRAW"
                    st_sats = 0 if is_spons else int(cur_w["station_fee_sats"])
                    rec = self.db.record_signed_transfer(
                        cur, wid, cur_w["user_address"], cur_w["user_address"],
                        int(cur_w["amount_nah"]), int(cur_w["operator_fee_nah"]),
                        rail, self.channel_priv32, now_ts,
                        station_fee_sats=st_sats,
                    )
                    return ("BROADCASTED", rec)

        return ("BROADCASTING", None)

    def finalize_pocket_withdraw(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Wallet step number", 1, 1 << 62)
        req_u_addr = parse_optional_user_p2tr(
            body.get("user_address") or body.get("sender_address") or body.get("address"),
            self._forbidden_user_addrs,
            field_name="Wallet address",
        )

        with self.db.read_cursor() as rcur:
            w_pre = rcur.execute(
                "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                (wid,),
            ).fetchone()
        if w_pre is None or (req_u_addr and w_pre["user_address"] != req_u_addr):
            raise ValueError("Prepared withdrawal not found for this wallet")

        user_addr, _, now_ts = verify_user_auth_address(
            req_u_addr or w_pre["user_address"],
            self._forbidden_user_addrs,
            body,
            lambda clean_u, ts: (
                f"nah_withdraw_final_{PROTOCOL_TAG_V}|{clean_u}|{wid}|{auth_nonce}|{ts}"
            ),
            self.channel_pubkey32,
            field_name="Wallet address",
        )
        check_rate_limit(self._addr_buckets, f"wd_fin:{user_addr}", self._wallet_tx_limit_per_min())
        self.assert_vault_ready()

        with self.broadcast_guard(f"wd:{wid}"):
            with self.db.read_cursor() as rcur:
                w_live = rcur.execute(
                    "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                    (wid,),
                ).fetchone()
            if w_live is None or w_live["user_address"] != user_addr:
                raise ValueError("Prepared withdrawal not found for this wallet")

            if w_live["status"] == "BROADCASTING":
                b_st, b_msg = (
                    self.node.broadcast_tx_hex(w_live["raw_tx_hex"])
                    if w_live["raw_tx_hex"] else ("UNKNOWN", "")
                )
                res_retry, _ = self.resolve_broadcasting_withdrawal(
                    dict(w_live), b_st, b_msg, initial_broadcast=False
                )
                if res_retry == "EVICTED_REVERTED":
                    raise ValueError(
                        f"Bitcoin withdrawal broadcast was rejected and your Pocket balance was restored: {b_msg}"
                    )
                with self.db.read_cursor() as rcur:
                    w_live = rcur.execute(
                        "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                        (wid,),
                    ).fetchone()

            if w_live is not None and w_live["status"] in ("COMPLETED", "CONFIRMED_L1", "BROADCASTING"):
                with self.db.read_cursor() as rcur:
                    sync_st = self.db.read_pocket_sync_state(rcur, user_addr)
                    rec = self.db.resolve_or_sign_transfer_receipt_ro(
                        rcur, wid, self.channel_pubkey32, station_priv32=self.channel_priv32
                    )
                ret_st = "BROADCASTED" if w_live["status"] in ("COMPLETED", "CONFIRMED_L1") else "BROADCASTING"
                res = {
                    "station_version": STATION_VERSION,
                    "station_pubkey_hex": self.channel_pubkey32.hex(),
                    "withdrawal_id": wid,
                    "txid": w_live["txid"],
                    "status": ret_st,
                    "already_finalized": True,
                    "amount_nah": int(w_live["amount_nah"]),
                    "effective_fee_sats": int(w_live["fee_sats"]),
                    "station_fee_sats": int(w_live["station_fee_sats"]),
                    **sync_st,
                    "fee_summary": compute_fee_summary(
                        int(w_live["amount_nah"]), int(w_live["operator_fee_nah"]),
                        int(w_live["fee_sats"]), int(w_live["station_fee_sats"]),
                        "POCKET_WITHDRAW",
                    ),
                }
                if w_live["raw_tx_hex"] and ret_st == "BROADCASTED":
                    res["raw_tx_hex"] = w_live["raw_tx_hex"]
                if rec is not None:
                    res["transfer_id"] = rec["transfer_id"]
                    res["receipt_sig_hex"] = rec["receipt_sig_hex"]
                    res["created_at"] = int(rec["created_at"])
                return res

            if w_live is None or w_live["status"] != "PREPARED":
                raise ValueError("This prepared withdrawal is no longer active")
            if int(w_live["expires_at"]) < now_ts:
                raise ValueError("Prepared withdrawal lock expired — prepare a fresh withdrawal")

            # Verify user BTC fee inputs are still unspent on Bitcoin BEFORE signing with vault_priv32
            u_ops_pre = json.loads(w_live["user_sat_outpoints_json"] or "[]")
            u_specs_pre = []
            for uop in u_ops_pre:
                tl, vi = extract_utxo_txid_vout(uop)
                if tl and vi >= 0:
                    u_specs_pre.append((tl, vi))
            w_exp_tx = str(w_live["txid"]).strip().lower()
            if u_specs_pre:
                try:
                    sp_pre = self.node.check_outspends_batch(
                        u_specs_pre, candidate_txids=(w_exp_tx,)
                    )
                except Exception:
                    raise ValueError("Bitcoin spend check unavailable — try again in a moment")
                for tl, vi in u_specs_pre:
                    op_k = f"{tl}:{vi}"
                    ust, utx, _ = sp_pre.get(op_k, ("UNKNOWN", "", 0))
                    if ust != "UNSPENT" and utx != w_exp_tx:
                        raise ValueError(f"Your BTC fee coin {op_k} was already spent on Bitcoin")

            txid, raw_tx_hex = verify_and_assemble_signed_withdrawal(
                dict(w_live), body, self.vault_priv32, self.vault_pubkey32
            )

            with self.db.write_tx() as cur:
                cur_w = cur.execute(
                    "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                    (wid,),
                ).fetchone()
                if cur_w is None or cur_w["status"] != "PREPARED":
                    raise ValueError("Prepared withdrawal state changed — refresh and retry")
                if int(cur_w["expires_at"]) < now_ts:
                    raise ValueError("Prepared withdrawal lock expired — prepare a fresh withdrawal")
                other_bcast = cur.execute(
                    "SELECT 1 FROM pending_withdrawals WHERE user_address = ? "
                    "AND withdrawal_id != ? AND status = 'BROADCASTING' LIMIT 1",
                    (user_addr, wid),
                ).fetchone()
                if other_bcast is not None:
                    raise ValueError("Another withdrawal is currently broadcasting for this wallet")

                amt = int(cur_w["amount_nah"])
                self.db.assert_pocket_ready_for_spend(
                    cur, user_addr, amt, now_ts, auth_nonce=auth_nonce,
                    check_withdraw_cooldown=True, check_inflight_withdrawal=False,
                )
                gf_used, gf_ppm, gf_ex = self.db.debit_pocket_balance_db(
                    cur, user_addr, amt, self.cfg, now_ts, bump_nonce=True
                )

                v_ops = json.loads(cur_w["vault_outpoints_json"] or "[]")
                u_ops = json.loads(cur_w["user_sat_outpoints_json"] or "[]")
                nah_chgs = json.loads(cur_w["vault_nah_changes_json"] or "[]")
                sat_rec = (
                    json.loads(cur_w["vault_sat_recycle_json"])
                    if cur_w["vault_sat_recycle_json"] else None
                )
                self.db.spend_and_recycle_vault_coins_db(
                    cur, txid, now_ts,
                    vault_ops=v_ops, sat_ops=(), user_ops=u_ops,
                    nah_changes=nah_chgs, sat_recycle=sat_rec,
                    next_depth=int(cur_w["vault_next_depth"]),
                    trusted_internal=0, confirmed_l1=0, origin_id=wid,
                )
                cur.execute(
                    "UPDATE pending_withdrawals SET status = 'BROADCASTING', raw_tx_hex = ?, "
                    "gf_nah_locked = ?, gf_send_ppm = ?, gf_exit_sats = ? "
                    "WHERE withdrawal_id = ? AND status = 'PREPARED'",
                    (raw_tx_hex, gf_used, gf_ppm, gf_ex, wid),
                )
                w_bcast = dict(
                    cur.execute(
                        "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                        (wid,),
                    ).fetchone()
                )

            b_st, b_msg = self.node.broadcast_tx_hex(raw_tx_hex)
            res_st, rec = self.resolve_broadcasting_withdrawal(
                w_bcast, b_st, b_msg, initial_broadcast=True
            )
            if res_st == "EVICTED_REVERTED":
                raise ValueError(
                    f"Bitcoin withdrawal broadcast was rejected and your Pocket balance was restored: {b_msg}"
                )
            if b_st == "REJECTED" and res_st != "BROADCASTED":
                raise ValueError(
                    "Your BTC fee coin has an unconfirmed conflicting transaction on Bitcoin — "
                    "withdrawal held until 3 Bitcoin confirmations resolve the conflict"
                )

        with self.db.read_cursor() as rcur:
            sync_st = self.db.read_pocket_sync_state(rcur, user_addr)

        eff_fee = int(w_bcast["fee_sats"])
        st_fee = int(w_bcast["station_fee_sats"])
        out = {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "withdrawal_id": wid,
            "txid": txid,
            "raw_tx_hex": raw_tx_hex,
            "status": ("BROADCASTED" if res_st == "BROADCASTED" else "BROADCASTING"),
            "already_finalized": False,
            "amount_nah": int(w_bcast["amount_nah"]),
            "effective_fee_sats": eff_fee,
            "station_fee_sats": st_fee,
            **sync_st,
            "fee_summary": compute_fee_summary(
                int(w_bcast["amount_nah"]), 0, eff_fee, st_fee, "POCKET_WITHDRAW"
            ),
        }
        if rec is not None:
            out["transfer_id"] = rec["transfer_id"]
            out["receipt_sig_hex"] = rec["receipt_sig_hex"]
            out["created_at"] = int(rec["created_at"])
        return out

    def cancel_pocket_withdraw(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()
        req_u_addr = parse_optional_user_p2tr(
            body.get("user_address") or body.get("sender_address") or body.get("address"),
            self._forbidden_user_addrs,
            field_name="Wallet address",
        )
        with self.db.read_cursor() as rcur:
            w_ro = rcur.execute(
                "SELECT user_address FROM pending_withdrawals WHERE withdrawal_id = ?",
                (wid,),
            ).fetchone()
        if w_ro is None or (req_u_addr and w_ro["user_address"] != req_u_addr):
            raise ValueError("Prepared withdrawal not found for this wallet")

        user_addr, _, now_ts = verify_user_auth_address(
            req_u_addr or w_ro["user_address"],
            self._forbidden_user_addrs,
            body,
            lambda clean_u, ts: f"nah_withdraw_cancel_{PROTOCOL_TAG_V}|{clean_u}|{wid}|{ts}",
            self.channel_pubkey32,
            field_name="Wallet address",
        )
        check_rate_limit(self._addr_buckets, f"wd_can:{user_addr}", self._wallet_tx_limit_per_min())

        with self.db.write_tx() as cur:
            w_row = cur.execute(
                "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                (wid,),
            ).fetchone()
            if w_row is None or w_row["user_address"] != user_addr:
                raise ValueError("Prepared withdrawal not found for this wallet")
            if w_row["status"] == "CANCELLED":
                return {
                    "station_version": STATION_VERSION,
                    "withdrawal_id": wid,
                    "status": "CANCELLED",
                    "already_cancelled": True,
                }
            if w_row["status"] != "PREPARED":
                raise ValueError("Cannot cancel this withdrawal once it has been sent to the Bitcoin network")

            v_ops = json.loads(w_row["vault_outpoints_json"] or "[]")
            vs_ops = json.loads(w_row["vault_sat_outpoints_json"] or "[]")
            self.db.unlock_vault_outpoints_db(cur, vault_ops=v_ops, sat_ops=vs_ops)
            cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
            self.db.ensure_pocket(cur, user_addr, now_ts, cfg=self.cfg)
            cur.execute(
                "UPDATE pockets SET withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), updated_at = ? "
                "WHERE address = ?",
                (now_ts + CANCEL_WITHDRAW_COOLDOWN_SECONDS, now_ts, user_addr),
            )
            cur.execute(
                "UPDATE pending_withdrawals SET status = 'CANCELLED', raw_tx_hex = '' "
                "WHERE withdrawal_id = ? AND status = 'PREPARED'",
                (wid,),
            )

        return {
            "station_version": STATION_VERSION,
            "withdrawal_id": wid,
            "status": "CANCELLED",
            "already_cancelled": False,
        }

    def execute_sponsored_withdraw(self, body):
        """Executes a 1-round zero-BTC withdrawal while protecting VAULT_EMERGENCY_SATS & MIN_PEER_BOND_SATS."""
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        base_ksat = self._sponsored_base_ksat()
        if base_ksat <= 0:
            raise ValueError(
                "Zero-BTC withdrawals are not enabled on this Station — attach a plain-BTC fee coin instead"
            )

        amount_nah = parse_strict_int(
            body.get("amount_nah"), "Withdrawal amount",
            self.cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS,
        )
        max_fee_nah = parse_strict_int(
            body.get("max_fee_nah"), "Maximum nah withdrawal fee",
            1, MAX_CIRCULATING_NAHS,
        )
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Wallet step number", 1, 1 << 62)

        user_addr, pk_user32, now_ts = verify_user_auth_address(
            body.get("user_address") or body.get("sender_address") or body.get("address"),
            self._forbidden_user_addrs,
            body,
            lambda clean_u, ts: (
                f"nah_sponsored_withdraw_{PROTOCOL_TAG_V}|{clean_u}|"
                f"{amount_nah}|{max_fee_nah}|{auth_nonce}|{ts}"
            ),
            self.channel_pubkey32,
            field_name="Wallet address",
        )
        check_rate_limit(self._withdraw_prep_buckets, f"spons:{user_addr}", WITHDRAW_PREP_LIMIT_PER_MIN)
        self.assert_vault_ready()

        _, half_h, _ = self.node.feerates()
        rate = max(self.cfg.relay_feerate_floor(), float(half_h))
        if rate > float(self.cfg.sponsored_max_feerate):
            raise ValueError(
                f"Bitcoin network fee rate ({rate} sats/vByte) is temporarily above this Station's "
                f"zero-BTC withdrawal cap ({self.cfg.sponsored_max_feerate} sats/vByte)"
            )

        wid = secrets.token_hex(16)
        with self.broadcast_guard(f"wd:{wid}"):
            with self.db.write_tx() as cur:
                p_row = self.db.assert_pocket_ready_for_spend(
                    cur, user_addr, amount_nah + 1, now_ts, auth_nonce=auth_nonce,
                    check_withdraw_cooldown=True, check_inflight_withdrawal=True,
                )
                v_picks = self._require_withdraw_vault_packets_db(
                    cur, amount_nah, now_ts, lock_coins=False
                )
                free_sats = self._query_free_sponsored_sats(cur, now_ts)
                usable_sats = sum(int(s["sats_value"]) for s in free_sats)
                bond_sats = self.db.confirmed_vault_bond_sats(cur) if self.cfg.public_url else None
                min_bond_sats = int(self.cfg.min_peer_bond_sats) if bond_sats is not None else 0
                prot_floor = self._protected_sat_floor()

                sat_picks = select_sponsored_sat_inputs(
                    free_sats, v_picks, rate,
                    min_relay_feerate=self.cfg.relay_feerate_floor(),
                    protected_sat_floor=prot_floor,
                    total_vault_bond_sats=bond_sats,
                    min_peer_bond_sats=min_bond_sats,
                )
                picked_sats = sum(int(s["sats_value"]) for s in sat_picks)
                min_chg = compute_required_vault_sat_change(
                    picked_sats, usable_sats, prot_floor,
                    total_vault_bond_sats=bond_sats,
                    min_peer_bond_sats=min_bond_sats,
                )

                art = build_sponsored_withdraw_tx(
                    v_picks, sat_picks, pk_user32, self.vault_pubkey32,
                    amount_nah, rate, self.vault_priv32,
                    min_vault_sat_change=min_chg,
                    min_relay_feerate=self.cfg.relay_feerate_floor(),
                )
                eff_fee_sats = int(art["effective_fee_sats"])
                p_bal = int(p_row["nah_balance"])
                st_exit_sats = resolve_effective_pocket_exit_sats(
                    self.cfg.l1_exit_fee_sats,
                    int(p_row["locked_exit_fee_sats"]),
                    p_bal,
                    grandfathered_nah=int(p_row["grandfathered_nah"]),
                    withdraw_amount_nah=amount_nah,
                )
                surge_bps = self.db.get_decayed_surge_bps(cur, now_ts)
                quote = compute_sponsored_exit_quote(
                    eff_fee_sats, st_exit_sats, base_ksat,
                    usable_sats, prot_floor, surge_bps=surge_bps,
                    picked_sats=picked_sats,
                    total_vault_bond_sats=bond_sats,
                    min_peer_bond_sats=min_bond_sats,
                )
                if not quote["available"]:
                    raise ValueError(
                        "Not enough spare BTC fee sats for a zero-BTC withdrawal right now — "
                        "attach a plain BTC fee coin or retry shortly"
                    )

                op_fee_nah = int(quote["sponsored_fee_nah"])
                bounds = self.db.compute_pocket_spendable_bounds(
                    cur, user_addr, p_row, self.cfg.send_fee_ppm, self.cfg
                )
                if not bounds["sub_floor_inbound_htlc_hold"]:
                    rem_after = p_bal - (amount_nah + op_fee_nah)
                    sweep_fee = p_bal - amount_nah
                    min_p_fl = int(self.cfg.min_pocket_balance_nah)
                    if 0 < rem_after <= 2 and (sweep_fee <= max_fee_nah or rem_after < min_p_fl):
                        op_fee_nah = sweep_fee
                    elif 0 < rem_after < min_p_fl and sweep_fee <= max_fee_nah:
                        op_fee_nah = sweep_fee

                if op_fee_nah > max_fee_nah:
                    raise ValueError(
                        f"The zero-BTC withdrawal fee rose while you were reviewing this quote "
                        f"(current fee {op_fee_nah:,} nah, your approved maximum {max_fee_nah:,} nah) — "
                        f"refresh your quote and confirm again"
                    )

                tot_debit = amount_nah + op_fee_nah
                self.db.assert_pocket_ready_for_spend(
                    cur, user_addr, tot_debit, now_ts, auth_nonce=auth_nonce,
                    check_withdraw_cooldown=True, check_inflight_withdrawal=True,
                )
                gf_used, gf_ppm, gf_ex = self.db.debit_pocket_balance_db(
                    cur, user_addr, tot_debit, self.cfg, now_ts, bump_nonce=True
                )
                cur.execute(
                    "UPDATE pockets SET withdraw_cooldown_until = ? WHERE address = ?",
                    (now_ts + SPONSORED_WITHDRAW_COOLDOWN_SECONDS, user_addr),
                )
                self.db.ratchet_surge_bps_db(cur, now_ts)

                max_unconf_d = max(
                    (int(v["mempool_depth"]) for v in v_picks if not int(v["confirmed_l1"])),
                    default=0,
                )
                next_depth = max_unconf_d + 1
                nah_chgs = list(art.get("vault_nah_change_outputs") or ())
                v_chg_nah = sum(int(c["nah_amount"]) for c in nah_chgs)
                sat_chg = art.get("vault_sat_change_output")

                self.db.spend_and_recycle_vault_coins_db(
                    cur, art["txid"], now_ts,
                    vault_ops=art["spent_nah_outpoints"],
                    sat_ops=art["spent_sat_outpoints"],
                    user_ops=(),
                    nah_changes=nah_chgs,
                    sat_recycle=sat_chg,
                    next_depth=next_depth,
                    trusted_internal=1,
                    confirmed_l1=0,
                    origin_id=wid,
                )

                v_meta_list = [pack_vault_input_meta(v) for v in v_picks]
                vs_meta_list = [pack_sat_input_meta(s) for s in sat_picks]
                cur.execute(
                    "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, "
                    "operator_fee_nah, vault_change_nah, fee_sats, station_fee_sats, is_sponsored, "
                    "gf_nah_locked, gf_send_ppm, gf_exit_sats, user_sat_outpoints_json, "
                    "vault_sat_outpoints_json, vault_sat_inputs_meta_json, vault_outpoints_json, "
                    "vault_inputs_meta_json, vault_nah_changes_json, vault_sat_recycle_json, "
                    "vault_next_depth, txid, inputs_json, outputs_json, sighashes_vault_json, "
                    "sighashes_user_json, raw_tx_hex, status, expires_at, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, '[]', '[]', '[]', '[]', ?, 'BROADCASTING', 0, ?)",
                    (
                        wid, user_addr, amount_nah, op_fee_nah, v_chg_nah, eff_fee_sats,
                        gf_used, gf_ppm, gf_ex,
                        json.dumps(list(art["spent_sat_outpoints"]), separators=(",", ":")),
                        json.dumps(vs_meta_list, separators=(",", ":")),
                        json.dumps(list(art["spent_nah_outpoints"]), separators=(",", ":")),
                        json.dumps(v_meta_list, separators=(",", ":")),
                        json.dumps(nah_chgs, separators=(",", ":")),
                        (json.dumps(sat_chg, separators=(",", ":")) if sat_chg else ""),
                        next_depth, art["txid"], art["raw_hex"], now_ts,
                    ),
                )
                cur.execute(
                    "UPDATE station_metrics SET "
                    "lifetime_vault_miner_fees_sats = lifetime_vault_miner_fees_sats + ? "
                    "WHERE id = 1",
                    (EXTERNAL_CARRIER_SATS + eff_fee_sats,),
                )
                w_bcast = dict(
                    cur.execute(
                        "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?",
                        (wid,),
                    ).fetchone()
                )

            b_st, b_msg = self.node.broadcast_tx_hex(art["raw_hex"])
            res_st, rec = self.resolve_broadcasting_withdrawal(
                w_bcast, b_st, b_msg, initial_broadcast=True
            )
            if res_st == "EVICTED_REVERTED":
                raise ValueError(
                    f"Zero-BTC withdrawal broadcast was rejected and your Pocket balance was restored: {b_msg}"
                )

        with self.db.read_cursor() as rcur:
            sync_st = self.db.read_pocket_sync_state(rcur, user_addr)

        sats_cov = int(quote["sponsored_sats_total"])
        out = {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "withdrawal_id": wid,
            "txid": art["txid"],
            "raw_tx_hex": art["raw_hex"],
            "vsize": int(art["vsize"]),
            "amount_nah": amount_nah,
            "operator_fee_nah": op_fee_nah,
            "effective_fee_sats": eff_fee_sats,
            "sponsored_sats_covered": sats_cov,
            "status": ("BROADCASTED" if res_st == "BROADCASTED" else "BROADCASTING"),
            **sync_st,
            "fee_summary": compute_fee_summary(
                amount_nah, op_fee_nah, 0, 0,
                "SPONSORED_WITHDRAW", sponsored_sats_covered=sats_cov,
            ),
        }
        if rec is not None:
            out["transfer_id"] = rec["transfer_id"]
            out["receipt_sig_hex"] = rec["receipt_sig_hex"]
            out["created_at"] = int(rec["created_at"])
        return out

    def withdraw_all_to_cold(
        self, feerate_sat_vb=None, keep_emergency_sats=None, ignore_unclaimed_holds=False
    ):
        return self._ensure_worker().withdraw_all_to_cold(
            feerate_sat_vb=feerate_sat_vb,
            keep_emergency_sats=keep_emergency_sats,
            ignore_unclaimed_holds=ignore_unclaimed_holds,
        )

    def announce_l1_beacon(self, feerate_sat_vb=None):
        return self._ensure_worker().announce_l1_beacon(feerate_sat_vb=feerate_sat_vb)

    def run_peer_discovery_and_gossip(self, force=False):
        return self._ensure_worker().run_peer_discovery_and_gossip(force=force)


__all__ = [
    "DEPOSIT_REGISTER_LIMIT_PER_MIN", "SAFETY_GUARD_MAX_STALE_SEC",
    "StationBank", "WITHDRAW_PREP_LIMIT_PER_MIN",
]


if __name__ == "__main__":
    print(f"nah_back_bank.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
