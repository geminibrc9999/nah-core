#!/usr/bin/env python3
"""
nah_back_bank.py (v8.0 — Core StationBank Coordinator, Pockets & Withdrawals)
Top-level financial coordinator (StationBank, inheriting AccountsCoordinatorMixin
and BridgeAndQuoteMixin) for the nah Micro-Bank Station:
unifies /info, /healthz, /state, /coins, /receipt, and 30-day harvest reports
with Vault-bound MVCC 1-for-1 Bitcoin Vault proofs; selects Vault packets while
preserving non-exempt 7-day unattributed inflows; executes instant 1-tap Pocket
transfers, pruned-node-safe 0s/3-conf Pocket deposits, local and cross-Station
Pocket locked payments, carrier-accreting 2-round user-paid Bitcoin withdrawals,
and public-bond-safe 1-round zero-BTC withdrawals; and zero-wipes all signing
keys on close.
Requires Files 1..3, 5, 10, 11, and 13.
"""

import collections
import contextlib
import json
import secrets
import threading
import time

from nah_back_keys import (
    BEACON_ADDRESS, DEFAULT_COLD_ADDRESS,
    DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN,
    DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH, DEFAULT_PREP_LOCK_SECONDS,
    DEFAULT_TARGET_SAT_UTXOS, DEFAULT_WALLET_TX_LIMIT_PER_MIN,
    EXTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS, MAX_L1_EXIT_FEE_SATS,
    MAX_SAFE_FEE_SATS, MAX_USER_SAT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_INPUTS_PER_WITHDRAW, MAX_VAULT_MEMPOOL_DEPTH, MIN_USER_SAT_UTXO,
    MIN_WITHDRAW_FEE_SATS, PROTOCOL_TAG_V, QUORUM_MAX_TIP_DELTA_BLOCKS,
    REORG_DEMOTED_MEMPOOL_DEPTH, RUNE_BLOCK,
    SPONSORED_WITHDRAW_COOLDOWN_SECONDS, STATION_VERSION,
    VAULT_EMERGENCY_SATS, decode_p2tr_address, encode_bech32m_p2tr,
    normalize_p2tr_address, parse_raw_segwit_tx, parse_strict_hex,
    parse_strict_int, validate_distinct_user_p2tr, xonly_pubkey_from_priv,
    zero_wipe_bytes,
)
from nah_back_rules import (
    BoundedLRUBuckets, MuSigSessionPool, ScopedNonceReplayRing,
    check_rate_limit, compute_fee_summary, compute_sponsored_exit_quote,
    enforce_payment_nah_cap, extract_utxo_txid_vout,
    format_station_info_payload, pack_vault_input_meta, parse_sat_hints_query,
    resolve_carrier_peel_threshold_sats, resolve_effective_pocket_exit_sats,
    resolve_live_station_health, resolve_pocket_send_fees,
    unpulled_route_hold_remaining_sec, validate_ceremony_fee_sats,
    validate_stateless_pocket_fee_range, verify_htlc_target_auth,
    verify_user_auth_address,
)
from nah_back_signing import (
    build_sponsored_withdraw_tx, build_vault_withdraw_tx,
    compute_user_ceremony_min_fee_sats, estimate_l1_ceremony_fee_quote,
    select_sponsored_sat_inputs, verify_and_assemble_signed_withdrawal,
    verify_and_extract_l1_deposit_tx,
)
from nah_back_pockets import CANCEL_WITHDRAW_COOLDOWN_SECONDS
from nah_back_accounts import AccountsCoordinatorMixin, min_channel_htlc_floor
from nah_back_peers import BridgeAndQuoteMixin
from nah_back_worker import StationWorker

# ==============================================================================
# IMMUTABLE & CONCURRENCY CONSTANTS
# ==============================================================================
SAFETY_GUARD_MAX_STALE_SEC = 120.0
WITHDRAW_PREP_LIMIT_PER_MIN = 10
DEPOSIT_REGISTER_LIMIT_PER_MIN = 15
BROADCAST_LOCKS_CACHE_MAX = 4_096


def _parse_withdraw_user_sat_inputs(body):
    raw_list = body.get("user_sat_utxos")
    if raw_list is None and body.get("user_inputs") is not None:
        raw_list = body["user_inputs"]
    if raw_list is None and body.get("user_sat_outpoint") is not None:
        raw_list = [body["user_sat_outpoint"]]
    if not isinstance(raw_list, list) or not (1 <= len(raw_list) <= MAX_USER_SAT_INPUTS_PER_WITHDRAW):
        raise ValueError(
            f"Select 1 to {MAX_USER_SAT_INPUTS_PER_WITHDRAW} confirmed plain-BTC fee coins"
        )
    pairs = []
    for item in raw_list:
        tx_low, vo_i = extract_utxo_txid_vout(item)
        if not tx_low or vo_i < 0:
            raise ValueError("Invalid BTC fee coin format (expected transaction_id:output_number)")
        if (tx_low, vo_i) in pairs:
            raise ValueError(f"Duplicate BTC fee coin {tx_low}:{vo_i} selected")
        pairs.append((tx_low, vo_i))
    return pairs


class StationBank(AccountsCoordinatorMixin, BridgeAndQuoteMixin):
    """Master coordinator for Pockets, 2-of-2 Accounts, Vault proofs & Peer mesh."""

    def __init__(self, cfg, db, node, channel_priv32, vault_priv32, rev_seed32):
        self.cfg = cfg
        self.db = db
        self.node = node

        self.channel_priv32 = bytearray(channel_priv32)
        self.vault_priv32 = bytearray(vault_priv32)
        self.rev_seed32 = bytearray(rev_seed32)

        self.channel_pubkey32 = xonly_pubkey_from_priv(self.channel_priv32)
        self.vault_pubkey32 = xonly_pubkey_from_priv(self.vault_priv32)
        if self.channel_pubkey32 == self.vault_pubkey32:
            self.close_keys_only()
            raise ValueError("Station account key and Vault key must be distinct")

        self.channel_station_address = encode_bech32m_p2tr(self.channel_pubkey32)
        self.vault_address = encode_bech32m_p2tr(self.vault_pubkey32)
        self.cold_address = normalize_p2tr_address(cfg.cold_address, "Cold Savings Wallet address")
        if self.cold_address in (BEACON_ADDRESS, self.vault_address, self.channel_station_address):
            self.close_keys_only()
            raise ValueError(
                "Cold Savings Wallet address must be separate from your live Station Vault and account keys"
            )

        self._forbidden_user_addrs = frozenset((
            BEACON_ADDRESS, self.vault_address, self.channel_station_address,
        ))
        self.node.set_station_forbidden_addrs(self._forbidden_user_addrs)
        self.db.init_por_tree(
            self.rev_seed32, self.channel_priv32, self.vault_address,
            vault_priv32=self.vault_priv32,
        )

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

    # === 1. LIFECYCLE, HEALTH GATES, PACKET SELECTORS & LEDGER DELEGATES ===
    def close_keys_only(self):
        zero_wipe_bytes(self.channel_priv32)
        zero_wipe_bytes(self.vault_priv32)
        zero_wipe_bytes(self.rev_seed32)

    def close(self):
        try:
            self.session_pool.clear()
            self.nonce_ring.clear()
        finally:
            self.close_keys_only()
            try:
                self.node.close()
            finally:
                self.db.close()

    def _prep_lock_seconds(self):
        return max(30, int(getattr(self.cfg, "prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS)))

    def _wallet_tx_limit_per_min(self):
        return max(1, int(getattr(self.cfg, "wallet_tx_limit_per_min", DEFAULT_WALLET_TX_LIMIT_PER_MIN)))

    def _micro_tx_threshold_nah(self):
        return max(1, int(getattr(self.cfg, "pocket_micro_tx_threshold_nah", DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH)))

    def _pocket_micro_limit_per_min(self):
        return max(1, int(getattr(self.cfg, "pocket_micro_tx_limit_per_min", DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN)))

    def _protected_sat_floor(self):
        if hasattr(self.cfg, "protected_vault_sat_floor"):
            return self.cfg.protected_vault_sat_floor()
        return max(VAULT_EMERGENCY_SATS, int(getattr(self.cfg, "vault_keep_sats", VAULT_EMERGENCY_SATS)))

    def _sponsored_base_ksat(self):
        return max(0, int(getattr(self.cfg, "sponsored_nah_per_ksat", 0)))

    def set_startup_vault_synced(self, synced):
        self._startup_vault_synced = bool(synced)

    def assert_vault_ready(self):
        if not self._startup_vault_synced:
            raise ValueError("Station startup sync is still finishing — try again in a few seconds")

    def is_indexer_synced(self):
        nah_tip, btc_tip = self.node.live_tips()
        return bool(
            nah_tip >= RUNE_BLOCK
            and btc_tip >= RUNE_BLOCK
            and abs(btc_tip - nah_tip) <= QUORUM_MAX_TIP_DELTA_BLOCKS
        )

    def mark_safety_guard_healthy(self):
        self._guard_last_ok_mono = time.monotonic()

    def is_safety_guard_healthy(self):
        if self.worker is not None and not self.worker.get_loop_health().get("threads_started", False):
            return True
        return (time.monotonic() - self._guard_last_ok_mono) <= SAFETY_GUARD_MAX_STALE_SEC

    def _require_safety_guard_ready(self):
        self.assert_vault_ready()
        if not self.is_indexer_synced():
            raise ValueError("Station is catching up with Bitcoin — try again in a few seconds")
        if not self.is_safety_guard_healthy():
            raise ValueError("Station background Bitcoin safety check is refreshing — try again in a few seconds")

    def _verify_with_tip_refresh(self, verify_fn):
        _, btc_tip = self.node.live_tips()
        try:
            return btc_tip, verify_fn(btc_tip)
        except ValueError as exc:
            low = str(exc).lower()
            if "ahead of current bitcoin block" in low or "block height is unknown" in low:
                _, btc_tip = self.node.live_tips(force=True)
                return btc_tip, verify_fn(btc_tip)
            raise

    def _ensure_worker(self):
        if self.worker is None:
            self.worker = StationWorker(self, safety_guard=self.safety_guard)
        return self.worker

    def _query_free_sponsored_sats(self, cur, now_ts):
        return self.db.query_unlocked_confirmed_sats_ro(cur, now_ts, exclude_nonterminal_channels=True)

    def _carrier_peel_threshold_sats(self, cur, now_ts):
        free_sats = self._query_free_sponsored_sats(cur, now_ts)
        usable_tot = sum(int(s["sats_value"]) for s in free_sats)
        return resolve_carrier_peel_threshold_sats(
            usable_sats=usable_tot,
            protected_sat_floor=self._protected_sat_floor(),
            sat_utxo_count=len(free_sats),
            target_sat_utxos=int(getattr(self.cfg, "target_sat_utxos", DEFAULT_TARGET_SAT_UTXOS)),
        )

    def _select_vault_nah_packets_db(
        self, cur, required_nah, now_ts,
        max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
        max_in_depth=MAX_VAULT_MEMPOOL_DEPTH - 1,
    ):
        """Selects unlocked Vault packets, preferring attributed & hold-exempt packets ahead of 7-day unattributed inflows."""
        req = max(1, int(required_nah))
        ts = int(now_ts)
        cap_ins = max(1, int(max_inputs))
        cap_depth = max(0, int(max_in_depth))
        busy = self.db.collect_busy_vault_outpoints(cur, include_channel_boosts=False)

        rows = cur.execute(
            "SELECT v.*, "
            "EXISTS (SELECT 1 FROM external_vault_inflows e "
            "WHERE e.outpoint = v.outpoint AND e.claimed_deposit_id = '' AND e.hold_exempt = 0) AS is_unclaimed_inflow "
            "FROM vault_utxos v "
            "WHERE v.locked_until <= ? AND v.mempool_depth < ? "
            "AND (v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= ?)) "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
            (ts, REORG_DEMOTED_MEMPOOL_DEPTH, cap_depth),
        ).fetchall()

        avail = [dict(r) for r in rows if r["outpoint"] not in busy]
        if not avail:
            return []

        normal_pool = [u for u in avail if not int(u.get("is_unclaimed_inflow", 0))]
        unclaimed_pool = [u for u in avail if int(u.get("is_unclaimed_inflow", 0))]

        def _pick_from(pool):
            if not pool:
                return []
            singles = [u for u in pool if int(u["nah_amount"]) >= req]
            if singles:
                return [min(
                    singles,
                    key=lambda u: (
                        0 if int(u["confirmed_l1"]) == 1 else 1,
                        int(u["mempool_depth"]),
                        int(u["nah_amount"]),
                    ),
                )]
            ordered = sorted(
                pool,
                key=lambda u: (
                    -int(u["nah_amount"]),
                    0 if int(u["confirmed_l1"]) == 1 else 1,
                    int(u["mempool_depth"]),
                ),
            )
            picked, acc = [], 0
            for u in ordered[:cap_ins]:
                picked.append(u)
                acc += int(u["nah_amount"])
                if acc >= req:
                    return picked
            return []

        hit = _pick_from(normal_pool)
        if hit:
            return hit
        if not unclaimed_pool:
            return []

        singles_uncl = [u for u in unclaimed_pool if int(u["nah_amount"]) >= req]
        if not normal_pool and singles_uncl:
            return [min(singles_uncl, key=lambda u: int(u["nah_amount"]))]

        combined = (
            sorted(normal_pool, key=lambda u: -int(u["nah_amount"]))
            + sorted(unclaimed_pool, key=lambda u: -int(u["nah_amount"]))
        )
        picked, acc = [], 0
        for u in combined[:cap_ins]:
            picked.append(u)
            acc += int(u["nah_amount"])
            if acc >= req:
                return picked
        return []

    def _select_withdraw_vault_packets(self, cur, amount_nah, now_ts):
        return self._select_vault_nah_packets_db(
            cur, amount_nah, now_ts,
            max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
            max_in_depth=MAX_VAULT_MEMPOOL_DEPTH - 1,
        )

    def _select_dual_open_vault_packets(self, cur, grant_nah, now_ts):
        return self._select_vault_nah_packets_db(
            cur, grant_nah, now_ts,
            max_inputs=4,
            max_in_depth=MAX_VAULT_MEMPOOL_DEPTH - 1,
        )

    @contextlib.contextmanager
    def broadcast_guard(self, key_str):
        """Serializes per-coin/txid broadcasts with reference-counted LRU eviction (safe under nested calls)."""
        k = str(key_str or "").strip().lower()
        with self._bcast_locks_guard:
            ent = self._bcast_locks.get(k)
            if ent is None:
                ent = [threading.RLock(), 0]
                self._bcast_locks[k] = ent
            else:
                self._bcast_locks.move_to_end(k)
            ent[1] += 1
            if len(self._bcast_locks) > BROADCAST_LOCKS_CACHE_MAX:
                for old_k in list(self._bcast_locks.keys()):
                    if len(self._bcast_locks) <= BROADCAST_LOCKS_CACHE_MAX:
                        break
                    if old_k != k and self._bcast_locks[old_k][1] == 0:
                        self._bcast_locks.pop(old_k, None)
            lk = ent[0]

        try:
            with lk:
                yield
        finally:
            with self._bcast_locks_guard:
                ent[1] = max(0, ent[1] - 1)

    def _emit_signed_transfer(
        self, cur, sender, recipient, amount_nah, operator_fee_nah,
        rail, now_ts, station_fee_sats=0, transfer_id="",
    ):
        tid = (
            parse_strict_hex(transfer_id, 16, "Transfer receipt ID").hex()
            if transfer_id else secrets.token_hex(16)
        )
        return self.db.record_signed_transfer(
            cur, tid, sender, recipient, amount_nah, operator_fee_nah,
            rail, self.channel_priv32, now_ts, station_fee_sats=station_fee_sats,
        )

    def mark_route_settled_db(
        self, cur, payment_hash_hex, preimage_hex, now_ts,
        btc_tip=0, from_onchain=False, settling_channel_id="",
    ):
        return self.db.mark_route_settled_db(
            cur, payment_hash_hex, preimage_hex, now_ts,
            station_priv32=self.channel_priv32, cfg=self.cfg,
            btc_tip=btc_tip, from_onchain=from_onchain,
            settling_channel_id=settling_channel_id,
        )

    def refund_pocket_route_db(self, cur, rt_row, now_ts, out_terms=None):
        return self.db.refund_pocket_route_db(
            cur, rt_row, now_ts, cfg=self.cfg, out_terms=out_terms
        )

    # === 2. PUBLIC READ ENDPOINTS & UNIFIED HARVEST REPORT ===
    def get_info(self):
        now_ts = int(time.time())
        idx_ok = self.is_indexer_synced()
        guard_ok = self.is_safety_guard_healthy()
        fee_snap = self.node.feerates_snapshot()
        lh = (
            self.worker.get_loop_health()
            if self.worker is not None
            else {"workers_healthy": True, "startup_vault_synced": bool(self._startup_vault_synced)}
        )
        with self.db.read_cursor() as rcur:
            stats = self.db.query_dashboard_stats(rcur, now_ts, cfg=self.cfg)
            por_meta = self.db.get_por_snapshot_for_cursor(
                rcur, self.rev_seed32, self.channel_priv32, self.vault_address,
                expected_total_nah=stats["tot_liab"], now_ts=now_ts,
                vault_priv32=self.vault_priv32,
            )
        return format_station_info_payload(
            self.cfg, now_ts, self.channel_pubkey32, self.vault_address,
            self.cold_address, idx_ok, guard_ok, stats,
            fee_snap=fee_snap, loop_health=lh, por_tree=por_meta,
            vault_bind_sig_hex=por_meta.get("vault_bind_sig_hex", ""),
        )

    def get_healthz(self):
        now_ts = int(time.time())
        idx_ok = self.is_indexer_synced()
        guard_ok = self.is_safety_guard_healthy()
        lh = (
            self.worker.get_loop_health()
            if self.worker is not None
            else {"workers_healthy": True, "startup_vault_synced": bool(self._startup_vault_synced)}
        )
        startup_ok = bool(lh.get("startup_vault_synced", True))
        workers_ok = bool(lh.get("workers_healthy", True))

        with self.db.read_cursor() as rcur:
            lock_sec = self._prep_lock_seconds()
            eff_v = self.db.effective_vault_nah(rcur, now_ts, lock_sec)
            tot_l = self.db.total_pocket_liabilities(rcur)
            ops_st, ops_note = self.db.compute_station_status(rcur, self.cfg, now_ts)

        solvent = bool(eff_v >= tot_l)
        eff_status, eff_note = resolve_live_station_health(
            ops_st, ops_note, solvent, idx_ok, guard_ok,
            startup_ok, workers_ok, deficit_nah=max(0, tot_l - eff_v),
        )
        all_ok = bool(solvent and idx_ok and guard_ok and startup_ok and workers_ok)

        return {
            "ok": all_ok,
            "status": eff_status,
            "status_note": eff_note,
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

    def get_station_report(self):
        now_ts = int(time.time())
        idx_ok = self.is_indexer_synced()
        guard_ok = self.is_safety_guard_healthy()
        lh = (
            self.worker.get_loop_health()
            if self.worker is not None
            else {"workers_healthy": True, "startup_vault_synced": bool(self._startup_vault_synced)}
        )
        startup_ok = bool(lh.get("startup_vault_synced", True))
        workers_ok = bool(lh.get("workers_healthy", True))

        with self.db.read_cursor() as rcur:
            rep = self.db.query_station_report(rcur, self.cfg, now_ts, vault_address=self.vault_address)

        eff_v = int(rep["vault_nahs"])
        tot_l = int(rep["pocket_liabilities_nahs"])
        solvent = bool(eff_v >= tot_l)
        eff_status, eff_note = resolve_live_station_health(
            rep["status"], rep["status_note"], solvent, idx_ok, guard_ok,
            startup_ok, workers_ok, deficit_nah=max(0, tot_l - eff_v),
        )

        checklist = []
        if solvent:
            checklist.append(
                f"[OK] 1-for-1 Bitcoin Vault backing verified ({eff_v:,} nah covering {tot_l:,} nah user Pockets)."
            )
        else:
            checklist.append(
                f"[URGENT] Deposit at least {tot_l - eff_v:,} nah to {self.vault_address} immediately."
            )

        u_sats = int(rep["usable_sats"])
        acc_sats = int(rep.get("accreted_carrier_sats", 0))
        low_sats = self.cfg.effective_low_sats_alert()
        if u_sats >= low_sats:
            piggy_lbl = f" + {acc_sats:,} piggybacked harvest sats" if acc_sats > 0 else ""
            checklist.append(
                f"[OK] BTC emergency fee reserve healthy ({u_sats:,} plain sats{piggy_lbl})."
            )
        else:
            checklist.append(
                f"[ACTION] Send plain BTC sats to Vault address {self.vault_address} (currently {u_sats:,} sats)."
            )

        if self.cold_address == DEFAULT_COLD_ADDRESS:
            checklist.append(
                "[ACTION] Set STATION_COLD_ADDRESS in nah_station.env (or run --setup) so harvested profits sweep automatically."
            )
        else:
            checklist.append(
                f"[OK] Harvested profit sweeps routed hands-off to Cold Wallet {self.cold_address}."
            )

        return {
            "station_version": STATION_VERSION,
            "server_unix_time": now_ts,
            **rep,
            "status": eff_status,
            "status_note": eff_note,
            "channel_station_address": self.channel_station_address,
            "cold_address": self.cold_address,
            "cold_wallet_url": self.cfg.cold_wallet_url,
            "public_url": self.cfg.public_url,
            "proof_of_reserves_solvent": solvent,
            "indexer_synced": idx_ok,
            "safety_guard_healthy": guard_ok,
            "startup_vault_synced": startup_ok,
            "workers_healthy": workers_ok,
            "operator_checklist": checklist,
        }

    def get_address_state(self, raw_address):
        """Returns wallet state + Vault-bound 1-for-1 backing proof from a single atomic read snapshot."""
        clean_addr = validate_distinct_user_p2tr(
            raw_address, self._forbidden_user_addrs, field_name="Wallet address"
        )
        now_ts = int(time.time())
        lock_sec = self._prep_lock_seconds()
        with self.db.read_cursor() as rcur:
            pocket, escrows, pend_w, txs = self.db.query_address_activity(rcur, clean_addr)
            in_htlcs, pend_deps = self.db.query_inbound_pocket_htlcs_and_deposits(rcur, clean_addr)
            channels = self.query_address_channels_view(rcur, clean_addr, now_ts)
            bounds = self.db.compute_pocket_spendable_bounds(
                rcur, clean_addr, pocket if pocket is not None else 0,
                self.cfg.send_fee_ppm, self.cfg,
            )
            eff_v = self.db.effective_vault_nah(rcur, now_ts, lock_sec)
            bond_hints = self.db.query_bond_utxo_hints(rcur)
            por_br = self.db.query_por_account_breakdown(rcur, clean_addr)
            por_proof = self.db.get_por_account_proof(
                clean_addr, self.rev_seed32, self.channel_priv32,
                self.vault_address, now_ts=now_ts, rcur=rcur,
                expected_account_nah=por_br["por_account_liability_nah"],
                vault_priv32=self.vault_priv32,
            )

        p_nah = int(pocket["nah_balance"]) if pocket is not None else 0
        next_nonce = int(pocket["next_nonce"]) if pocket is not None else 1
        cd_rem = max(0, int(pocket["cooldown_until"]) - now_ts) if pocket is not None else 0
        w_cd_rem = max(0, int(pocket["withdraw_cooldown_until"]) - now_ts) if pocket is not None else 0
        tot_por_liab = int(por_proof.get("por_total_liabilities_nah", 0))

        return {
            "station_version": STATION_VERSION,
            "server_unix_time": now_ts,
            "address": clean_addr,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "vault_address": self.vault_address,
            "public_url": self.cfg.public_url,
            "vault_nahs": eff_v,
            "proof_of_reserves_solvent": bool(eff_v >= tot_por_liab),
            "vault_bind_sig_hex": str(por_proof.get("vault_bind_sig_hex") or ""),
            "bond_utxo_hints": bond_hints,
            "pocket_nahs": p_nah,
            "next_auth_nonce": next_nonce,
            "locked_send_fee_ppm": bounds["locked_send_fee_ppm"],
            "locked_exit_fee_sats": bounds["locked_exit_fee_sats"],
            "grandfathered_nah": bounds["grandfathered_nah"],
            "cooldown_remaining_sec": cd_rem,
            "withdraw_cooldown_remaining_sec": w_cd_rem,
            "spendable_bounds": bounds,
            **por_br,
            "por_merkle_proof": por_proof,
            "channels": channels,
            "inbound_htlcs": in_htlcs,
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
            avail_nah = self.db.filter_available_user_utxos_ro(
                rcur, view["nah_utxos"], now_ts, caller_addr=clean_addr
            )
            avail_sats = self.db.filter_available_user_utxos_ro(
                rcur, view["sat_utxos"], now_ts, caller_addr=clean_addr
            )
        return {
            "station_version": STATION_VERSION,
            "address": clean_addr,
            "synced_tip_height": int(view["synced_tip_height"]),
            "nah_utxos": avail_nah,
            "sat_utxos": avail_sats,
        }

    def get_receipt(self, raw_transfer_id):
        with self.db.read_cursor() as rcur:
            return self.db.resolve_or_sign_transfer_receipt_ro(
                rcur, raw_transfer_id, self.channel_pubkey32, station_priv32=self.channel_priv32
            )

    def get_htlc_preimage(self, raw_payment_hash):
        ph = parse_strict_hex(raw_payment_hash, 32, "Payment lock ID").hex()
        with self.db.read_cursor() as rcur:
            rt = rcur.execute(
                "SELECT preimage_hex, route_status, settled_transfer_id "
                "FROM htlc_routes WHERE payment_hash_hex = ?",
                (ph,),
            ).fetchone()
        if rt is None:
            raise ValueError("Locked payment route not found")
        return {
            "payment_hash_hex": ph,
            "settled": bool(rt["preimage_hex"]),
            "preimage_hex": rt["preimage_hex"],
            "route_status": rt["route_status"],
            "settled_transfer_id": rt["settled_transfer_id"],
        }

    # === 3. POCKET INSTANT PAYMENTS, DEPOSITS & LOCKED PAYMENTS ===
    def execute_pocket_pay(self, body):
        """Instant 1-tap Pocket-to-Pocket transfer with a Station-signed receipt."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Payment request must be a JSON object")

        recip_addr = validate_distinct_user_p2tr(
            body.get("recipient_address"), self._forbidden_user_addrs, field_name="Recipient address"
        )
        amount_nah = parse_strict_int(
            body.get("amount_nah"), "Payment amount", self.cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
        )
        enforce_payment_nah_cap(amount_nah, self.cfg.max_payment_nahs, self.cfg.cold_wallet_url, "Payment")
        signed_fee = parse_strict_int(body.get("operator_fee_nah", 0), "Payment fee", 0, MAX_CIRCULATING_NAHS)
        validate_stateless_pocket_fee_range(amount_nah, signed_fee, self.cfg.send_fee_ppm)
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Wallet payment counter", 1)

        sender_addr, _, _ = verify_user_auth_address(
            body.get("sender_address") or body.get("user_address"),
            self._forbidden_user_addrs, body,
            lambda addr, ts: f"nah_pocket_pay_{PROTOCOL_TAG_V}|{addr}|{recip_addr}|{amount_nah}|{signed_fee}|{auth_nonce}|{ts}",
            self.channel_pubkey32,
            field_name="Sender address",
        )
        if sender_addr == recip_addr:
            raise ValueError("Sender and recipient must be different wallet addresses")

        check_rate_limit(self._addr_buckets, sender_addr, self._wallet_tx_limit_per_min())
        if amount_nah < self._micro_tx_threshold_nah():
            check_rate_limit(self._pocket_micro_buckets, sender_addr, self._pocket_micro_limit_per_min())

        lock_sec = self._prep_lock_seconds()
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, sender_addr, amount_nah, now_w, auth_nonce=auth_nonce
            )
            loc_fee, _, tot_fee = resolve_pocket_send_fees(
                amount_nah, signed_fee, p_row["nah_balance"], self.cfg.send_fee_ppm, 0,
                locked_fee_ppm=p_row["locked_send_fee_ppm"],
                grandfathered_nah=p_row["grandfathered_nah"],
            )
            tot_debit = amount_nah + tot_fee
            self.db.reject_vault_2of2_destination(cur, recip_addr)
            if self.db.pocket_total_held_nah(cur, recip_addr) + amount_nah > int(self.cfg.max_pocket_nahs):
                raise ValueError("Recipient Pocket limit reached — ask them to withdraw or open a 2-of-2 account")

            self.db.debit_pocket_balance_db(cur, sender_addr, tot_debit, self.cfg, now_w, bump_nonce=True)
            self.db.credit_pocket_balance_db(cur, recip_addr, amount_nah, self.cfg, now_w, enforce_floor=True)
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                raise ValueError("Station Vault does not have enough free nah right now")

            rcpt = self._emit_signed_transfer(
                cur, sender_addr, recip_addr, amount_nah, loc_fee, "POCKET_PAY", now_w
            )
            p_sync = self.db.read_pocket_sync_state(cur, sender_addr)

        return {
            **rcpt,
            **p_sync,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "fee_summary": compute_fee_summary(amount_nah, loc_fee, 0, 0, "POCKET_PAY"),
        }

    def register_pocket_deposit(self, body):
        """Registers a Bitcoin Vault deposit, fast-pathing replays & recovering late-claimed 3-conf inflows."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Deposit registration must be a JSON object")

        dep_vo = parse_strict_int(body.get("deposit_vout"), "Deposit output number", 0, 65535)
        amount_nah = parse_strict_int(
            body.get("amount_nah"), "Deposit amount", self.cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
        )
        raw_hex = str(body.get("raw_deposit_tx_hex") or body.get("raw_tx_hex") or "").strip()
        if not raw_hex:
            raise ValueError("Signed deposit transaction is required")

        parsed_tx = parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
        dep_tx = parsed_tx["txid"]
        if body.get("deposit_txid") and parse_strict_hex(body["deposit_txid"], 32, "Deposit transaction ID").hex() != dep_tx:
            raise ValueError("Deposit transaction ID does not match the signed deposit transaction")
        dep_op = f"{dep_tx}:{dep_vo}"

        dep_addr, _, now_ts = verify_user_auth_address(
            body.get("depositor_address") or body.get("user_address"),
            self._forbidden_user_addrs, body,
            lambda addr, ts: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{addr}|{dep_op}|{amount_nah}|{ts}",
            self.channel_pubkey32,
            field_name="Depositor address",
        )
        check_rate_limit(self._deposit_buckets, dep_addr, DEPOSIT_REGISTER_LIMIT_PER_MIN)

        btc_tip, dep_info = self._verify_with_tip_refresh(
            lambda tip_h: verify_and_extract_l1_deposit_tx(
                raw_hex, dep_vo, amount_nah, self.vault_pubkey32,
                current_height=tip_h, current_time=now_ts, parsed_tx=parsed_tx,
            )
        )

        with self.broadcast_guard(dep_op):
            # 1. Fast idempotent & unclaimed-inflow check before rejecting spent coins or fetching prevouts
            already_confirming = False
            unclaimed_inflow = False
            with self.db.read_cursor() as rcur:
                self.db.assert_external_inputs_not_station_owned(rcur, dep_info["inputs"])
                ex_ro = rcur.execute("SELECT * FROM l1_deposits WHERE outpoint = ?", (dep_op,)).fetchone()
                if ex_ro is not None and ex_ro["status"] in ("CREDITED", "CONFIRMING_L1"):
                    if ex_ro["depositor_address"] != dep_addr or int(ex_ro["amount_nah"]) != amount_nah:
                        raise ValueError("Deposit coin is already registered with different details")
                    if ex_ro["status"] == "CREDITED":
                        p_sync = self.db.read_pocket_sync_state(rcur, dep_addr)
                        rcpt = self.db.resolve_or_sign_transfer_receipt_ro(
                            rcur, ex_ro["deposit_id"], self.channel_pubkey32, station_priv32=self.channel_priv32
                        )
                        return {
                            **rcpt,
                            **p_sync,
                            "deposit_id": ex_ro["deposit_id"],
                            "outpoint": dep_op,
                            "txid": dep_tx,
                            "vout": dep_vo,
                            "amount_nah": amount_nah,
                            "sats_value": int(dep_info["sats_value"]),
                            "status": "CREDITED",
                            "already_registered": True,
                        }
                    already_confirming = True
                else:
                    unclaimed_inflow = self.db.is_verified_unclaimed_vault_inflow_ro(
                        rcur, dep_op, amount_nah, dep_info["sats_value"]
                    )

            allow_spent_claim = bool(already_confirming or unclaimed_inflow)

            # 2. Verify depositor Bitcoin input ownership on first registration
            if not already_confirming:
                _, owner_tx, owner_vo = self.node.verify_deposit_input_ownership(
                    raw_hex, dep_addr, return_input=True,
                    forbidden_addrs=self._forbidden_user_addrs,
                    parsed_tx=parsed_tx, current_height=btc_tip, current_time=now_ts,
                )
                dep_info["owner_input_txid"] = owner_tx
                dep_info["owner_input_vout"] = owner_vo

            sp_st, _, _ = self.node.check_outspend(dep_tx, dep_vo)
            if not allow_spent_claim and sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                raise ValueError("Deposit coin was already spent on Bitcoin")

            # Skip redundant re-broadcasts on verified 3-conf inflows (including pruned rolled-over coins)
            if not unclaimed_inflow and (not already_confirming or sp_st == "TX_MISSING"):
                b_st, b_msg = self.node.broadcast_tx_hex(raw_hex)
                if b_st == "REJECTED":
                    sp_after, _, _ = self.node.check_outspend(dep_tx, dep_vo)
                    if not allow_spent_claim and sp_after in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                        raise ValueError("Deposit coin was already spent on Bitcoin")
                    if sp_after == "TX_MISSING" and not self.node.fetch_raw_tx_safe(dep_tx):
                        raise ValueError(f"Bitcoin network rejected deposit transaction: {b_msg}")
                    sp_st = sp_after

            st_l1, l1_note = self.node.verify_l1_deposit_utxo(
                dep_tx, dep_vo, self.vault_address,
                dep_info["sats_value"], amount_nah, allow_spent=allow_spent_claim,
            )
            if st_l1 == "INVALID_FUNDING":
                if already_confirming:
                    with self.db.write_tx() as cur:
                        self.db.fail_l1_deposit_db(cur, ex_ro["deposit_id"], int(time.time()))
                raise ValueError(f"Deposit output is invalid: {l1_note}")

            already_spent = sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
            coin_unspent = (sp_st == "UNSPENT")
            dep_id = secrets.token_hex(16)
            lock_sec = self._prep_lock_seconds()

            with self.db.write_tx() as cur:
                now_w = int(time.time())
                live_unclaimed = self.db.is_verified_unclaimed_vault_inflow_ro(
                    cur, dep_op, amount_nah, dep_info["sats_value"]
                )
                if (
                    not already_confirming
                    and not live_unclaimed
                    and (
                        already_spent
                        or cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (dep_op,)).fetchone()
                    )
                ):
                    raise ValueError("Deposit coin was already spent on Bitcoin")

                eff_active = bool(st_l1 == "ACTIVE" or live_unclaimed)
                dep_row, already = self.db.register_l1_deposit_db(
                    cur, dep_id, dep_info, dep_addr, raw_hex, self.cfg, now_w,
                    station_priv32=self.channel_priv32, coin_unspent_on_l1=coin_unspent,
                    confirmed_active=eff_active, dual_lock_sec=lock_sec,
                )
                p_sync = self.db.read_pocket_sync_state(cur, dep_addr)
                rcpt = (
                    self.db.resolve_or_sign_transfer_receipt_ro(
                        cur, dep_row["deposit_id"], self.channel_pubkey32, station_priv32=self.channel_priv32
                    )
                    if dep_row["status"] == "CREDITED" else {}
                )

        return {
            **rcpt,
            **p_sync,
            "deposit_id": dep_row["deposit_id"],
            "outpoint": dep_op,
            "txid": dep_tx,
            "vout": dep_vo,
            "amount_nah": amount_nah,
            "sats_value": int(dep_info["sats_value"]),
            "status": dep_row["status"],
            "already_registered": bool(already),
        }

    def lock_pocket_htlc(self, body):
        """Escrows a Pocket-funded locked payment locally or via a cross-Station connector."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Locked-payment request must be a JSON object")

        s_raw = validate_distinct_user_p2tr(
            body.get("sender_address") or body.get("user_address"),
            self._forbidden_user_addrs, field_name="Sender address",
        )
        t_fields = self._parse_htlc_target_fields(body, require_target=True)
        min_fl = min_channel_htlc_floor(self.cfg) if t_fields["recip_ch_id"] else int(self.cfg.min_transfer_nah)
        amount_nah = parse_strict_int(body.get("amount_nah"), "Payment amount", min_fl, MAX_CIRCULATING_NAHS)
        enforce_payment_nah_cap(amount_nah, self.cfg.max_payment_nahs, self.cfg.cold_wallet_url, "Locked payment")
        signed_fee = parse_strict_int(body.get("operator_fee_nah", 0), "Payment fee", 0, MAX_CIRCULATING_NAHS)
        pay_hash_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        cltv_expiry = parse_strict_int(body.get("cltv_expiry"), "Payment expiry block", RUNE_BLOCK, 10_000_000)
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Wallet payment counter", 1)

        pk_sender32 = decode_p2tr_address(s_raw)
        now_ts = verify_htlc_target_auth(
            pk_sender32, body, t_fields["recip_ch_id"], t_fields["recip_addr"], t_fields["dest_url"],
            lambda t_id, ts: (
                f"nah_pocket_htlc_{PROTOCOL_TAG_V}|{s_raw}|{t_id}|"
                f"{amount_nah}|{signed_fee}|{pay_hash_hex}|{cltv_expiry}|{auth_nonce}|{ts}"
            ),
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, s_raw, self._wallet_tx_limit_per_min())
        if amount_nah < self._micro_tx_threshold_nah():
            check_rate_limit(self._pocket_micro_buckets, s_raw, self._pocket_micro_limit_per_min())

        _, btc_tip = self.node.live_tips()
        plan = self._plan_outbound_htlc_route(
            "POCKET", s_raw, amount_nah, self.cfg.send_fee_ppm,
            pay_hash_hex, cltv_expiry, btc_tip, now_ts, t_fields, body,
        )

        route_id = secrets.token_hex(16)
        lock_sec = self._prep_lock_seconds()
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, s_raw, amount_nah + signed_fee, now_w, auth_nonce=auth_nonce
            )
            loc_fee, _, tot_fee = resolve_pocket_send_fees(
                amount_nah, signed_fee, p_row["nah_balance"],
                self.cfg.send_fee_ppm, plan["bridge_ppm"],
                locked_fee_ppm=p_row["locked_send_fee_ppm"],
                grandfathered_nah=p_row["grandfathered_nah"],
            )
            tot_debit = amount_nah + tot_fee
            gf_used, gf_ppm, gf_ex = self.db.debit_pocket_balance_db(
                cur, s_raw, tot_debit, self.cfg, now_w, bump_nonce=True
            )
            signed_local_ack, init_st = self.db.insert_outbound_htlc_route_db(
                cur, route_id, "POCKET", s_raw, "", pay_hash_hex,
                plan["target_ch_id"], plan["target_addr"], plan["final_recip_addr"],
                plan["dest_url"], amount_nah, plan["route_amt"],
                loc_fee, plan["br_fee"],
                gf_used, gf_ppm, gf_ex,
                cltv_expiry, plan["down_cltv"], plan["fwd_env_json"],
                plan["emit_ack"], self.channel_priv32, self.cfg, now_w,
            )
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                raise ValueError("Station Vault does not have enough free nah right now")
            p_sync = self.db.read_pocket_sync_state(cur, s_raw)

        return self._format_outbound_htlc_response(
            {**p_sync, "sender_address": s_raw},
            route_id, pay_hash_hex, plan, amount_nah,
            tot_fee, tot_debit, cltv_expiry, init_st, signed_local_ack,
        )

    def claim_pocket_htlc(self, body):
        """Claims an incoming Pocket locked payment by revealing its 32-byte unlock code before expiry."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Claim request must be a JSON object")

        pay_hash_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        pre_bytes = parse_strict_hex(body.get("preimage_hex"), 32, "Payment unlock code")
        pre_hex = pre_bytes.hex()

        recip_addr, _, _ = verify_user_auth_address(
            body.get("recipient_address") or body.get("user_address"),
            self._forbidden_user_addrs, body,
            lambda addr, ts: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{addr}|{pay_hash_hex}|{pre_hex}|{ts}",
            self.channel_pubkey32,
            field_name="Recipient address",
        )
        check_rate_limit(self._addr_buckets, recip_addr, self._wallet_tx_limit_per_min())

        _, btc_tip = self.node.live_tips()
        if btc_tip < RUNE_BLOCK:
            raise ValueError("Station is catching up with Bitcoin — try again in a few seconds")

        lock_sec = self._prep_lock_seconds()
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            res = self.db.claim_pocket_htlc_db(
                cur, pay_hash_hex, recip_addr, pre_bytes,
                self.channel_priv32, now_w, cfg=self.cfg, btc_tip=btc_tip,
            )
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                raise ValueError("Station Vault does not have enough free nah right now")
            p_sync = self.db.read_pocket_sync_state(cur, recip_addr)

        return {
            **res,
            **p_sync,
            "sender": res["sender_address"],
            "recipient": recip_addr,
            "recipient_address": recip_addr,
            "payment_hash_hex": pay_hash_hex,
            "preimage_hex": pre_hex,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
        }

    def cancel_pocket_htlc(self, body):
        """Refunds an expired or unpulled Pocket locked payment back to the sender's Pocket."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Cancel request must be a JSON object")

        pay_hash_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        sender_addr, _, now_ts = verify_user_auth_address(
            body.get("sender_address") or body.get("user_address"),
            self._forbidden_user_addrs, body,
            lambda addr, ts: f"nah_pocket_htlc_cancel_{PROTOCOL_TAG_V}|{addr}|{pay_hash_hex}|{ts}",
            self.channel_pubkey32,
            field_name="Sender address",
        )
        check_rate_limit(self._addr_buckets, sender_addr, self._wallet_tx_limit_per_min())

        _, btc_tip = self.node.live_tips()
        terms = {}
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            rt = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (pay_hash_hex,)).fetchone()
            if rt is None or rt["source_type"] != "POCKET" or rt["sender_address"] != sender_addr:
                raise ValueError("No matching outgoing Pocket locked payment found for this wallet address")
            if rt["preimage_hex"] != "" or rt["route_status"] == "SETTLED":
                raise ValueError("Locked payment was already claimed by the recipient and cannot be cancelled")
            if rt["route_status"] == "CANCELLED":
                p_sync = self.db.read_pocket_sync_state(cur, sender_addr)
                return {
                    **p_sync,
                    "payment_hash_hex": pay_hash_hex,
                    "route_status": "CANCELLED",
                    "already_cancelled": True,
                }

            if self.db.has_active_downstream_channel_htlc_ro(cur, pay_hash_hex):
                raise ValueError("Locked payment is still active on the recipient's 2-of-2 account until its expiry block")

            eff_down = int(rt["downstream_cltv"]) if int(rt["downstream_cltv"]) > 0 else int(rt["upstream_cltv"])
            can_cancel = False
            timed_out = False
            if rt["route_status"] == "DOWNSTREAM_TIMED_OUT":
                can_cancel, timed_out = True, True
            elif rt["route_status"] == "UPSTREAM_LOCKED":
                rem_hold = unpulled_route_hold_remaining_sec(rt, btc_tip, now_ts)
                if rem_hold > 0:
                    raise ValueError(f"Recipient pickup window is still active ({rem_hold}s remaining)")
                can_cancel = True
                timed_out = bool(rt["dest_station_url"] and rt["lock_ack_json"])
            elif rt["recipient_channel_id"] == "" and btc_tip >= RUNE_BLOCK and btc_tip >= eff_down:
                can_cancel, timed_out = True, True
            elif btc_tip >= RUNE_BLOCK and btc_tip >= int(rt["upstream_cltv"]):
                can_cancel, timed_out = True, True

            if not can_cancel:
                raise ValueError("Locked payment is still active with the recipient until its expiry block")

            if timed_out and rt["route_status"] != "DOWNSTREAM_TIMED_OUT":
                cur.execute(
                    "UPDATE htlc_routes SET route_status = 'DOWNSTREAM_TIMED_OUT', updated_at = ? "
                    "WHERE payment_hash_hex = ?",
                    (now_w, pay_hash_hex),
                )
                rt = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (pay_hash_hex,)).fetchone()

            self.refund_pocket_route_db(cur, rt, now_w, out_terms=terms)
            p_sync = self.db.read_pocket_sync_state(cur, sender_addr)

        return {
            **p_sync,
            "payment_hash_hex": pay_hash_hex,
            "route_status": "CANCELLED",
            "already_cancelled": False,
            **terms,
        }

    # === 4. CARRIER-ACCRETING & ZERO-BTC BITCOIN WITHDRAWALS ===
    def prepare_pocket_withdraw(self, body):
        """Prepares an unsigned carrier-accreting 2-round user-paid Bitcoin withdrawal."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Withdrawal request must be a JSON object")

        u_pairs = _parse_withdraw_user_sat_inputs(body)
        u_ops_csv = ",".join(f"{t}:{v}" for t, v in u_pairs)
        amount_nah = parse_strict_int(
            body.get("amount_nah"), "Withdrawal amount", self.cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS
        )
        enforce_payment_nah_cap(amount_nah, self.cfg.max_payment_nahs, self.cfg.cold_wallet_url, "Withdrawal")
        fee_sats = parse_strict_int(
            body.get("fee_sats"), "Bitcoin network fee", MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS
        )

        user_addr, pk_user32, now_ts = verify_user_auth_address(
            body.get("user_address") or body.get("sender_address"),
            self._forbidden_user_addrs, body,
            lambda addr, ts: f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{addr}|{u_ops_csv}|{amount_nah}|{fee_sats}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._withdraw_prep_buckets, user_addr, WITHDRAW_PREP_LIMIT_PER_MIN)

        lock_sec = self._prep_lock_seconds()
        self.db.sweep_expired_locks_committed(now_ts, dual_lock_sec=lock_sec, cfg=self.cfg)

        with self.db.read_cursor() as rcur:
            p_ro = self.db.assert_pocket_ready_for_spend(
                rcur, user_addr, amount_nah, now_ts, check_withdraw_cooldown=True
            )
            self.db.enforce_pocket_balance_rules(
                rcur, user_addr, p_ro["nah_balance"], int(p_ro["nah_balance"]) - amount_nah, self.cfg,
                allow_over_cap=True,
            )
            for utx, uvo in u_pairs:
                if not self.db.is_user_outpoint_available_ro(rcur, f"{utx}:{uvo}", now_ts, caller_addr=user_addr):
                    raise ValueError(f"BTC fee coin {utx}:{uvo} is already in use or locked")

        eff_exit_sats = resolve_effective_pocket_exit_sats(
            self.cfg.l1_exit_fee_sats, p_ro["locked_exit_fee_sats"], p_ro["nah_balance"],
            grandfathered_nah=p_ro["grandfathered_nah"], withdraw_amount_nah=amount_nah,
        )
        if body.get("station_fee_sats") is not None:
            req_st_fee = validate_ceremony_fee_sats(
                body["station_fee_sats"], "Bitcoin withdrawal service fee", MAX_L1_EXIT_FEE_SATS
            )
            if req_st_fee != eff_exit_sats:
                raise ValueError(
                    f"Withdrawal service fee ({req_st_fee} sats) does not match expected fee ({eff_exit_sats} sats) — refresh quote"
                )

        min_tot_sats = max(MIN_USER_SAT_UTXO, EXTERNAL_CARRIER_SATS + fee_sats + eff_exit_sats)
        verified_u_sats = self.node.verify_confirmed_user_sat_utxos_batch(
            user_addr, u_pairs, min_each_sats=EXTERNAL_CARRIER_SATS, min_total_sats=min_tot_sats
        )
        _, half_hr_rate, min_mem_rate = self.node.feerates()
        if self.worker is not None:
            self.worker.sync_vault_and_prune(force=False)
        relay_fl = self.cfg.relay_feerate_floor()

        wid = secrets.token_hex(16)
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            p_live = self.db.assert_pocket_ready_for_spend(
                cur, user_addr, amount_nah, now_w, check_withdraw_cooldown=True
            )
            self.db.enforce_pocket_balance_rules(
                cur, user_addr, p_live["nah_balance"], int(p_live["nah_balance"]) - amount_nah, self.cfg,
                allow_over_cap=True,
            )
            self.db.assert_external_inputs_not_station_owned(
                cur, [(u["txid"], u["vout"], 0) for u in verified_u_sats]
            )
            for u in verified_u_sats:
                self.db.assert_user_outpoint_available(cur, u["outpoint"], now_w, caller_addr=user_addr)

            v_list = self._select_withdraw_vault_packets(cur, amount_nah, now_w)
            if not v_list or sum(int(v["nah_amount"]) for v in v_list) < amount_nah:
                raise ValueError("Vault packets busy in current block — try again in a moment")

            peel_min = self._carrier_peel_threshold_sats(cur, now_w)
            plan = build_vault_withdraw_tx(
                v_list, verified_u_sats, pk_user32, self.vault_pubkey32,
                amount_nah, fee_sats, station_fee_sats=eff_exit_sats,
                min_relay_feerate=relay_fl, peel_threshold_sats=peel_min,
            )
            req_fee = compute_user_ceremony_min_fee_sats(
                plan["vsize"], half_hr_rate, min_mempool_rate=min_mem_rate,
                min_relay_feerate=relay_fl, floor_sats=MIN_WITHDRAW_FEE_SATS,
            )
            if plan["user_paid_fee_sats"] < req_fee:
                raise ValueError(
                    f"Withdrawal network fee ({plan['user_paid_fee_sats']} sats) is below the current Bitcoin network fee floor ({req_fee} sats) — refresh quote"
                )

            exp_at = now_w + lock_sec
            v_ops = [r["outpoint"] for r in v_list]
            for vop in v_ops:
                cur.execute("UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?", (exp_at, vop))
            u_ops = [u["outpoint"] for u in verified_u_sats]
            for uop in u_ops:
                cur.execute(
                    "INSERT OR REPLACE INTO user_outpoint_locks "
                    "(outpoint, user_address, channel_id, withdrawal_id, verified_owner, locked_until) "
                    "VALUES (?, ?, '', ?, 1, ?)",
                    (uop, user_addr, wid, exp_at),
                )

            max_in_depth = max(
                (0 if int(r["confirmed_l1"]) == 1 else int(r["mempool_depth"])) for r in v_list
            )
            v_chg_nah = sum(int(c["nah_amount"]) for c in plan["vault_nah_change_outputs"])
            cur.execute(
                "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, "
                "operator_fee_nah, vault_change_nah, fee_sats, station_fee_sats, is_sponsored, "
                "user_sat_outpoints_json, vault_outpoints_json, vault_inputs_meta_json, "
                "vault_nah_changes_json, vault_sat_recycle_json, vault_next_depth, txid, "
                "inputs_json, outputs_json, sighashes_vault_json, sighashes_user_json, "
                "status, expires_at, created_at) "
                "VALUES (?, ?, ?, 0, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PREPARED', ?, ?)",
                (
                    wid, user_addr, amount_nah, v_chg_nah,
                    int(plan["effective_fee_sats"]), int(plan["station_fee_sats"]),
                    json.dumps(u_ops, separators=(",", ":")),
                    json.dumps(v_ops, separators=(",", ":")),
                    json.dumps([pack_vault_input_meta(r) for r in v_list], separators=(",", ":")),
                    json.dumps(plan["vault_nah_change_outputs"], separators=(",", ":")),
                    (json.dumps(plan["vault_sat_recycle_output"], separators=(",", ":")) if plan["vault_sat_recycle_output"] else ""),
                    max_in_depth + 1, plan["txid"],
                    json.dumps([[t, v, val, spk.hex(), sq] for t, v, val, spk, sq in plan["inputs"]], separators=(",", ":")),
                    json.dumps([[val, spk.hex()] for val, spk in plan["outputs"]], separators=(",", ":")),
                    json.dumps(plan["sighashes_vault"], separators=(",", ":")),
                    json.dumps(plan["sighashes_user"], separators=(",", ":")),
                    exp_at, now_w,
                ),
            )

        return {
            "withdrawal_id": wid,
            "txid": plan["txid"],
            "unsigned_tx_hex": plan["unsigned_hex"],
            "user_sat_sighashes_hex": plan["sighashes_user"],
            "amount_nah": amount_nah,
            "effective_fee_sats": plan["effective_fee_sats"],
            "station_fee_sats": plan["station_fee_sats"],
            "vsize": plan["vsize"],
            "expires_at": exp_at,
            "expires_in_seconds": lock_sec,
            "fee_summary": compute_fee_summary(
                amount_nah, 0, plan["effective_fee_sats"], plan["station_fee_sats"], "POCKET_WITHDRAW"
            ),
        }

    def resolve_broadcasting_withdrawal(self, w_row, broadcast_status, broadcast_msg=""):
        """Transitions a BROADCASTING withdrawal to BROADCASTED, BROADCAST_QUEUED, or EVICTED_REVERTED."""
        _ = broadcast_msg
        wid = w_row["withdrawal_id"]
        w_tx = str(w_row["txid"]).lower()
        b_st = str(broadcast_status or "UNKNOWN").strip().upper()

        with self.broadcast_guard(w_tx):
            if b_st == "ACCEPTED":
                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    live = cur.execute("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)).fetchone()
                    if live is None:
                        raise ValueError("Withdrawal record not found")
                    if live["status"] in ("COMPLETED", "CONFIRMED_L1"):
                        rcpt = self.db.resolve_or_sign_transfer_receipt_ro(
                            cur, wid, self.channel_pubkey32, station_priv32=self.channel_priv32
                        )
                        return "BROADCASTED", rcpt
                    if live["status"] != "BROADCASTING":
                        return "EVICTED_REVERTED", None

                    cur.execute(
                        "UPDATE pending_withdrawals SET status = 'COMPLETED' WHERE withdrawal_id = ? AND status = 'BROADCASTING'",
                        (wid,),
                    )
                    is_spons = bool(int(live["is_sponsored"]))
                    rail = "SPONSORED_WITHDRAW" if is_spons else "POCKET_WITHDRAW"
                    st_sats = 0 if is_spons else int(live["station_fee_sats"])
                    rcpt = self._emit_signed_transfer(
                        cur, live["user_address"], live["user_address"],
                        int(live["amount_nah"]), int(live["operator_fee_nah"]),
                        rail, now_w, station_fee_sats=st_sats, transfer_id=wid,
                    )
                    rcpt["station_pubkey_hex"] = self.channel_pubkey32.hex()
                    return "BROADCASTED", rcpt

            if b_st != "REJECTED":
                return "BROADCAST_QUEUED", None

            # REJECTED: verify all parent inputs on Bitcoin before ever refunding (lagging-mirror protection)
            v_meta = json.loads(w_row["vault_inputs_meta_json"] or "[]")
            s_meta = json.loads(w_row["vault_sat_inputs_meta_json"] or "[]")
            u_ops = json.loads(w_row["user_sat_outpoints_json"] or "[]")

            in_specs = [(m["txid"], int(m["vout"])) for m in (*v_meta, *s_meta)]
            for uop in u_ops:
                tl, vi = extract_utxo_txid_vout(uop)
                if tl and vi >= 0:
                    in_specs.append((tl, vi))

            try:
                sp_map = self.node.check_outspends_batch(in_specs, candidate_txids=(w_tx,)) if in_specs else {}
            except Exception:
                return "BROADCAST_QUEUED", None

            if (
                any(st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and stx == w_tx for st, stx, _ in sp_map.values())
                or bool(self.node.fetch_raw_tx_safe(w_tx))
                or self.node.get_tx_confirmations_pruned_safe(w_tx) > 0
            ):
                return self.resolve_broadcasting_withdrawal(w_row, "ACCEPTED")

            for vm in v_meta:
                vst, _, _ = sp_map.get(vm["outpoint"], ("UNKNOWN", "", 0))
                if vst in ("UNKNOWN", "TX_MISSING"):
                    is_rev = (
                        self.safety_guard.is_unconfirmed_vault_input_reverted(vm)
                        if self.safety_guard is not None else False
                    )
                    if not is_rev:
                        return "BROADCAST_QUEUED", None
            for sm in s_meta:
                if sp_map.get(sm["outpoint"], ("UNKNOWN", "", 0))[0] in ("UNKNOWN", "TX_MISSING"):
                    return "BROADCAST_QUEUED", None
            for uop in u_ops:
                if sp_map.get(str(uop).lower(), ("UNKNOWN", "", 0))[0] in ("UNKNOWN", "TX_MISSING"):
                    return "BROADCAST_QUEUED", None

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

            with self.db.write_tx() as cur:
                self.db.revert_evicted_withdrawal_db(
                    cur, w_row, unspent_v, u_conflict, int(time.time()),
                    unspent_vault_sat_meta=unspent_s, cfg=self.cfg,
                    unspent_user_sat_ops=unspent_u,
                )
            return "EVICTED_REVERTED", None

    def finalize_pocket_withdraw(self, body):
        """Co-signs, commits & broadcasts a prepared 2-round user-paid Bitcoin withdrawal."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Withdrawal confirmation must be a JSON object")

        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Wallet payment counter", 1)

        with self.db.read_cursor() as rcur:
            row = rcur.execute("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)).fetchone()
        if row is None:
            raise ValueError("Prepared withdrawal expired or was not found — prepare a new withdrawal")
        w_snap = dict(row)
        user_addr = w_snap["user_address"]
        w_tx = str(w_snap["txid"]).lower()

        verify_user_auth_address(
            user_addr, self._forbidden_user_addrs, body,
            lambda addr, ts: f"nah_withdraw_final_{PROTOCOL_TAG_V}|{addr}|{wid}|{auth_nonce}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, user_addr, self._wallet_tx_limit_per_min())

        with self.broadcast_guard(w_tx):
            with self.db.read_cursor() as rcur:
                live_ro = rcur.execute("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)).fetchone()
                if live_ro is None:
                    raise ValueError("Prepared withdrawal expired or was not found — prepare a new withdrawal")
                w_snap = dict(live_ro)
                if w_snap["status"] in ("COMPLETED", "CONFIRMED_L1"):
                    p_sync = self.db.read_pocket_sync_state(rcur, user_addr)
                    rcpt = self.db.resolve_or_sign_transfer_receipt_ro(
                        rcur, wid, self.channel_pubkey32, station_priv32=self.channel_priv32
                    )
                    return {
                        **rcpt, **p_sync, "withdrawal_id": wid, "txid": w_tx,
                        "status": "BROADCASTED", "already_finalized": True,
                    }
                if w_snap["status"] == "BROADCASTING":
                    p_sync = self.db.read_pocket_sync_state(rcur, user_addr)
                    return {
                        **p_sync, "withdrawal_id": wid, "txid": w_tx,
                        "status": "BROADCAST_QUEUED", "already_finalized": True,
                    }
                if w_snap["status"] != "PREPARED":
                    raise ValueError("This prepared withdrawal was cancelled or replaced — prepare a new withdrawal")

            now_ts = int(time.time())
            lock_sec = self._prep_lock_seconds()
            if now_ts > int(w_snap["expires_at"]):
                self.db.sweep_expired_locks_committed(now_ts, dual_lock_sec=lock_sec, cfg=self.cfg)
                raise ValueError("Withdrawal reservation expired — prepare a new withdrawal")

            txid_chk, raw_tx_hex = verify_and_assemble_signed_withdrawal(
                w_snap, body, self.vault_priv32, self.vault_pubkey32
            )
            if txid_chk != w_tx:
                raise ValueError("Assembled withdrawal transaction ID does not match prepared withdrawal")

            u_ops = json.loads(w_snap["user_sat_outpoints_json"] or "[]")
            u_specs = [extract_utxo_txid_vout(op) for op in u_ops]
            u_specs = [(t, v) for t, v in u_specs if t and v >= 0]
            if u_specs:
                try:
                    sp_pre = self.node.check_outspends_batch(u_specs, candidate_txids=(w_tx,))
                except Exception:
                    raise ValueError("Bitcoin spend check unavailable — try again in a moment")
                for tl, vi in u_specs:
                    ust, utx, _ = sp_pre.get(f"{tl}:{vi}", ("UNKNOWN", "", 0))
                    if ust != "UNSPENT" and utx != w_tx:
                        raise ValueError(f"Your BTC fee coin {tl}:{vi} was already spent on Bitcoin")

            amt = int(w_snap["amount_nah"])
            with self.db.write_tx() as cur:
                now_w = int(time.time())
                live = cur.execute("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)).fetchone()
                if live is None or live["status"] != "PREPARED":
                    raise ValueError("Prepared withdrawal state changed at the same time — prepare a new withdrawal")
                self.db.assert_pocket_ready_for_spend(
                    cur, user_addr, amt, now_w, auth_nonce=auth_nonce,
                    check_withdraw_cooldown=False, check_inflight_withdrawal=False,
                )
                gf_used, gf_ppm, gf_ex = self.db.debit_pocket_balance_db(
                    cur, user_addr, amt, self.cfg, now_w, bump_nonce=True
                )

                sr = json.loads(live["vault_sat_recycle_json"]) if live["vault_sat_recycle_json"] else None
                self.db.spend_and_recycle_vault_coins_db(
                    cur, w_tx, now_w,
                    vault_ops=json.loads(live["vault_outpoints_json"] or "[]"),
                    user_ops=u_ops,
                    nah_changes=json.loads(live["vault_nah_changes_json"] or "[]"),
                    sat_recycle=sr,
                    next_depth=max(1, int(live["vault_next_depth"])),
                    trusted_internal=0,
                    confirmed_l1=0,
                    origin_id=wid,
                )
                cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))

                cur.execute(
                    "UPDATE pending_withdrawals SET status = 'BROADCASTING', raw_tx_hex = ?, "
                    "gf_nah_locked = ?, gf_send_ppm = ?, gf_exit_sats = ? "
                    "WHERE withdrawal_id = ? AND status = 'PREPARED'",
                    (raw_tx_hex, gf_used, gf_ppm, gf_ex, wid),
                )
                if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                    raise ValueError("Station Vault does not have enough free nah right now")
                w_bcast = dict(cur.execute("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)).fetchone())

            b_st, b_msg = self.node.broadcast_tx_hex(raw_tx_hex)
            res_st, rcpt = self.resolve_broadcasting_withdrawal(w_bcast, b_st, b_msg)
            if res_st == "EVICTED_REVERTED":
                raise ValueError(f"Bitcoin network rejected withdrawal transaction: {b_msg}")

            with self.db.read_cursor() as rcur:
                p_sync = self.db.read_pocket_sync_state(rcur, user_addr)

        return {
            **(rcpt or {}),
            **p_sync,
            "withdrawal_id": wid,
            "txid": w_tx,
            "raw_tx_hex": raw_tx_hex,
            "amount_nah": amt,
            "effective_fee_sats": int(w_snap["fee_sats"]),
            "station_fee_sats": int(w_snap["station_fee_sats"]),
            "status": res_st,
            "already_finalized": False,
            "fee_summary": compute_fee_summary(
                amt, 0, int(w_snap["fee_sats"]), int(w_snap["station_fee_sats"]), "POCKET_WITHDRAW"
            ),
        }

    def cancel_pocket_withdraw(self, body):
        """Cancels an unfinalized PREPARED withdrawal & unlocks its Vault packets."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Cancel request must be a JSON object")

        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()
        user_addr, _, _ = verify_user_auth_address(
            body.get("user_address") or body.get("sender_address"),
            self._forbidden_user_addrs, body,
            lambda addr, ts: f"nah_withdraw_cancel_{PROTOCOL_TAG_V}|{addr}|{wid}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, user_addr, 30)

        with self.db.write_tx() as cur:
            now_w = int(time.time())
            w = cur.execute(
                "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ? AND user_address = ?",
                (wid, user_addr),
            ).fetchone()
            if w is None or w["status"] != "PREPARED":
                raise ValueError("No prepared withdrawal was found to cancel")
            self.db.unlock_vault_outpoints_db(
                cur,
                json.loads(w["vault_outpoints_json"] or "[]"),
                json.loads(w["vault_sat_outpoints_json"] or "[]"),
            )
            cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
            cur.execute(
                "UPDATE pockets SET withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), updated_at = ? "
                "WHERE address = ?",
                (now_w + CANCEL_WITHDRAW_COOLDOWN_SECONDS, now_w, user_addr),
            )
            cur.execute("DELETE FROM pending_withdrawals WHERE withdrawal_id = ? AND status = 'PREPARED'", (wid,))

        return {"withdrawal_id": wid, "status": "CANCELLED"}

    def execute_sponsored_withdraw(self, body):
        """1-round public-bond-safe zero-BTC Bitcoin withdrawal with network fees paid entirely in nah."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Withdrawal request must be a JSON object")

        base_ksat = self._sponsored_base_ksat()
        if base_ksat <= 0:
            raise ValueError("Zero-BTC withdrawals (network fee paid in nah) are turned off on this Station")

        amount_nah = parse_strict_int(
            body.get("amount_nah"), "Withdrawal amount", self.cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS
        )
        enforce_payment_nah_cap(amount_nah, self.cfg.max_payment_nahs, self.cfg.cold_wallet_url, "Withdrawal")
        raw_max_f = body.get("max_fee_nah") if body.get("max_fee_nah") is not None else body.get("operator_fee_nah")
        max_fee_nah = parse_strict_int(raw_max_f, "Maximum approved nah fee", 1, MAX_CIRCULATING_NAHS)
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Wallet payment counter", 1)

        user_addr, pk_user32, _ = verify_user_auth_address(
            body.get("user_address") or body.get("sender_address"),
            self._forbidden_user_addrs, body,
            lambda addr, ts: f"nah_sponsored_withdraw_{PROTOCOL_TAG_V}|{addr}|{amount_nah}|{max_fee_nah}|{auth_nonce}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._withdraw_prep_buckets, user_addr, WITHDRAW_PREP_LIMIT_PER_MIN)

        _, half_hr_rate, _ = self.node.feerates()
        if float(half_hr_rate) > float(self.cfg.sponsored_max_feerate):
            raise ValueError(
                "Bitcoin network fees are temporarily above this Station's zero-BTC withdrawal limit — try again later or use a standard BTC withdrawal"
            )
        if self.worker is not None:
            self.worker.sync_vault_and_prune(force=False)

        relay_fl = self.cfg.relay_feerate_floor()
        prot_sats = self._protected_sat_floor()
        lock_sec = self._prep_lock_seconds()
        wid = secrets.token_hex(16)

        with self.db.write_tx() as cur:
            now_w = int(time.time())
            self.db.sweep_expired_locks(cur, now_w, dual_lock_sec=lock_sec, cfg=self.cfg)
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, user_addr, amount_nah + 1, now_w,
                auth_nonce=auth_nonce, check_withdraw_cooldown=True,
            )
            p_bal = int(p_row["nah_balance"])

            v_list = self._select_withdraw_vault_packets(cur, amount_nah, now_w)
            if not v_list or sum(int(v["nah_amount"]) for v in v_list) < amount_nah:
                raise ValueError("Vault packets busy in current block — try again in a moment")

            free_sats = self._query_free_sponsored_sats(cur, now_w)
            tot_bond_sats = self.db.confirmed_vault_bond_sats(cur) if self.cfg.public_url else None
            min_bond_sats = int(self.cfg.min_peer_bond_sats) if self.cfg.public_url else 0

            sat_pick = select_sponsored_sat_inputs(
                free_sats, v_list, half_hr_rate,
                min_relay_feerate=relay_fl, protected_sat_floor=prot_sats,
                total_vault_bond_sats=tot_bond_sats, min_peer_bond_sats=min_bond_sats,
            )
            if not sat_pick:
                raise ValueError(
                    "Not enough surplus Vault BTC fee sats for a zero-BTC withdrawal right now — use a standard BTC withdrawal"
                )

            usable_sats = sum(int(s["sats_value"]) for s in free_sats)
            picked_sats = sum(int(s["sats_value"]) for s in sat_pick)
            eff_exit = resolve_effective_pocket_exit_sats(
                self.cfg.l1_exit_fee_sats, p_row["locked_exit_fee_sats"], p_bal,
                grandfathered_nah=p_row["grandfathered_nah"], withdraw_amount_nah=amount_nah,
            )
            est = estimate_l1_ceremony_fee_quote(
                "SPONSORED_WITHDRAW", half_hr_rate,
                vault_input_count=len(v_list), user_input_count=len(sat_pick),
                min_relay_feerate=relay_fl,
            )
            surge_bps = self.db.get_decayed_surge_bps(cur, now_w)
            sp_q = compute_sponsored_exit_quote(
                est["recommended_fee_sats"], eff_exit, base_ksat,
                usable_sats, prot_sats, surge_bps=surge_bps, picked_sats=picked_sats,
                total_vault_bond_sats=tot_bond_sats, min_peer_bond_sats=min_bond_sats,
            )
            if not sp_q["available"]:
                raise ValueError(
                    "Not enough surplus Vault BTC fee sats for a zero-BTC withdrawal right now — use a standard BTC withdrawal"
                )

            bounds = self.db.compute_pocket_spendable_bounds(
                cur, user_addr, p_row, self.cfg.send_fee_ppm, self.cfg
            )
            req_fee_nah = int(sp_q["sponsored_fee_nah"])
            rem_after = p_bal - (amount_nah + req_fee_nah)
            if (
                0 < rem_after <= 2
                and not bounds["sub_floor_inbound_htlc_hold"]
                and max_fee_nah >= (p_bal - amount_nah)
            ):
                eff_fee_nah = p_bal - amount_nah
            else:
                eff_fee_nah = req_fee_nah

            if eff_fee_nah > max_fee_nah:
                raise ValueError(
                    f"Zero-BTC withdrawal fee ({eff_fee_nah:,} nah) exceeds your maximum approved fee ({max_fee_nah:,} nah) — refresh quote"
                )

            plan = build_sponsored_withdraw_tx(
                v_list, sat_pick, pk_user32, self.vault_pubkey32,
                amount_nah, half_hr_rate, self.vault_priv32,
                min_vault_sat_change=sp_q["required_vault_sat_change"],
                min_relay_feerate=relay_fl,
            )
            tot_debit = amount_nah + eff_fee_nah
            gf_used, gf_ppm, gf_ex = self.db.debit_pocket_balance_db(
                cur, user_addr, tot_debit, self.cfg, now_w, bump_nonce=True
            )
            cur.execute(
                "UPDATE pockets SET withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), updated_at = ? "
                "WHERE address = ?",
                (now_w + SPONSORED_WITHDRAW_COOLDOWN_SECONDS, now_w, user_addr),
            )
            self.db.ratchet_surge_bps_db(cur, now_w)

            w_tx = str(plan["txid"]).lower()
            max_in_depth = max(
                (0 if int(r["confirmed_l1"]) == 1 else int(r["mempool_depth"])) for r in v_list
            )
            next_d = max_in_depth + 1
            self.db.spend_and_recycle_vault_coins_db(
                cur, w_tx, now_w,
                vault_ops=plan["spent_nah_outpoints"],
                sat_ops=plan["spent_sat_outpoints"],
                nah_changes=plan["vault_nah_change_outputs"],
                sat_recycle=plan["vault_sat_change_output"],
                next_depth=next_d,
                trusted_internal=1,
                confirmed_l1=0,
                origin_id=wid,
            )

            v_chg_nah = sum(int(c["nah_amount"]) for c in plan["vault_nah_change_outputs"])
            s_meta = [
                {
                    "outpoint": s["outpoint"], "txid": str(s["txid"]).lower(),
                    "vout": int(s["vout"]), "sats_value": int(s["sats_value"]),
                    "confirmed_l1": int(s["confirmed_l1"]),
                    "origin_id": str(s["origin_id"] or ""),
                }
                for s in sat_pick
            ]
            cur.execute(
                "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, "
                "operator_fee_nah, vault_change_nah, fee_sats, station_fee_sats, is_sponsored, "
                "gf_nah_locked, gf_send_ppm, gf_exit_sats, vault_sat_outpoints_json, "
                "vault_sat_inputs_meta_json, vault_outpoints_json, vault_inputs_meta_json, "
                "vault_nah_changes_json, vault_sat_recycle_json, vault_next_depth, txid, "
                "raw_tx_hex, status, expires_at, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'BROADCASTING', 0, ?)",
                (
                    wid, user_addr, amount_nah, eff_fee_nah, v_chg_nah,
                    int(plan["effective_fee_sats"]), gf_used, gf_ppm, gf_ex,
                    json.dumps(plan["spent_sat_outpoints"], separators=(",", ":")),
                    json.dumps(s_meta, separators=(",", ":")),
                    json.dumps(plan["spent_nah_outpoints"], separators=(",", ":")),
                    json.dumps([pack_vault_input_meta(r) for r in v_list], separators=(",", ":")),
                    json.dumps(plan["vault_nah_change_outputs"], separators=(",", ":")),
                    (json.dumps(plan["vault_sat_change_output"], separators=(",", ":")) if plan["vault_sat_change_output"] else ""),
                    next_d, w_tx, plan["raw_hex"], now_w,
                ),
            )
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                raise ValueError("Station Vault does not have enough free nah right now")
            w_bcast = dict(cur.execute("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)).fetchone())

        with self.broadcast_guard(w_tx):
            b_st, b_msg = self.node.broadcast_tx_hex(plan["raw_hex"])
            res_st, rcpt = self.resolve_broadcasting_withdrawal(w_bcast, b_st, b_msg)
            if res_st == "EVICTED_REVERTED":
                raise ValueError(f"Bitcoin network rejected zero-BTC withdrawal transaction: {b_msg}")
            with self.db.read_cursor() as rcur:
                p_sync = self.db.read_pocket_sync_state(rcur, user_addr)

        cov_sats = int(sp_q["sponsored_sats_total"])
        return {
            **(rcpt or {}),
            **p_sync,
            "withdrawal_id": wid,
            "txid": w_tx,
            "raw_tx_hex": plan["raw_hex"],
            "amount_nah": amount_nah,
            "operator_fee_nah": eff_fee_nah,
            "effective_fee_sats": int(plan["effective_fee_sats"]),
            "sponsored_sats_covered": cov_sats,
            "status": res_st,
            "fee_summary": compute_fee_summary(
                amount_nah, eff_fee_nah, 0, 0, "SPONSORED_WITHDRAW", sponsored_sats_covered=cov_sats
            ),
        }

    # === 5. OFFLINE TREASURY & WORKER DELEGATES ===
    def withdraw_all_to_cold(self, feerate_sat_vb=None, keep_emergency_sats=None, ignore_unclaimed_holds=False):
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
