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
    BEACON_ADDRESS, BEACON_SPK, EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS,
    MAX_CIRCULATING_NAHS, MAX_SAFE_FEE_SATS, MAX_VAULT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_MEMPOOL_DEPTH, MIN_L1_CONFIRMATIONS, MIN_WITHDRAW_FEE_SATS,
    PROTOCOL_TAG_V, REORG_DEMOTED_MEMPOOL_DEPTH, RUNE_BLOCK,
    SPONSORED_WITHDRAW_COOLDOWN_SECONDS, STATION_VERSION, confirmed_depth,
    decode_p2tr_address, encode_bech32m_p2tr, is_hex64, normalize_p2tr_address,
    p2tr_spk, parse_optional_user_p2tr, parse_raw_segwit_tx, parse_strict_hex,
    parse_strict_int, sha256, validate_distinct_user_p2tr,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    BoundedLRUBuckets, MuSigSessionPool, ScopedNonceReplayRing,
    check_rate_limit, compute_fee_summary, compute_required_vault_sat_change,
    compute_sponsored_exit_quote, enforce_payment_nah_cap,
    extract_utxo_txid_vout, format_station_info_payload,
    is_pocket_htlc_refund_ready, pack_sat_input_meta, pack_vault_input_meta,
    parse_sat_hints_query, parse_user_outpoint_list,
    resolve_carrier_peel_threshold_sats, resolve_effective_pocket_exit_sats,
    resolve_live_station_health, resolve_pocket_send_fees, route_has_lock_ack,
    unpulled_route_hold_remaining_sec, validate_stateless_pocket_fee_range,
    verify_htlc_target_auth, verify_user_auth_address,
)
from nah_back_signing import (
    assert_ceremony_fee_meets_network, build_sponsored_withdraw_tx,
    build_vault_withdraw_tx, find_verified_deposit_owner_input,
    select_sponsored_sat_inputs, verify_and_assemble_signed_withdrawal,
    verify_and_extract_l1_deposit_tx,
)
from nah_back_pockets import (
    CANCEL_WITHDRAW_COOLDOWN_SECONDS, NOT_CONFIRMING_V_DEPOSIT_SQL,
)
from nah_back_accounts import AccountsCoordinatorMixin
from nah_back_peers import BridgeAndQuoteMixin
from nah_back_worker import PRUNED_SPENT_FINALITY_SEC, StationWorker

# ==============================================================================
# IMMUTABLE COORDINATOR & CEREMONY RATE-LIMIT CONSTANTS
# ==============================================================================
SAFETY_GUARD_MAX_STALE_SEC = 45.0
WITHDRAW_PREP_LIMIT_PER_MIN = 12
DEPOSIT_REGISTER_LIMIT_PER_MIN = 20
_BCAST_LOCK_RING_MAX = 4_096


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
        self._forbidden_spks = frozenset((
            BEACON_SPK, p2tr_spk(self.vault_pubkey32), p2tr_spk(self.channel_pubkey32),
        ))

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

    # === 2. HEALTH GATES, CONCURRENCY LOCKS, SHARED L1 ADAPTERS & VAULT SELECTORS ===
    def _get_worker_loop_health(self):
        if self.worker is not None:
            return self.worker.get_loop_health()
        return {
            "threads_started": False,
            "workers_healthy": True,
            "startup_vault_synced": bool(self._startup_vault_synced),
            "loop_heartbeat_age_sec": {},
        }

    def _collect_live_health_context(self):
        return (
            int(time.time()),
            self.is_indexer_synced(),
            self.is_safety_guard_healthy(),
            self._get_worker_loop_health(),
        )

    def set_startup_vault_synced(self, synced):
        self._startup_vault_synced = bool(synced)

    def is_indexer_synced(self):
        try:
            return self.node.synced_dual_tip() is not None
        except Exception:
            return False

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
            eff_v = self.db.effective_vault_nah(rcur, now_ts, int(self.cfg.prep_lock_seconds))
            tot_l = self.db.total_pocket_liabilities(rcur)
        if eff_v < tot_l:
            raise ValueError(
                "Station Vault reserves are temporarily paused while 1-for-1 Pocket backing reconciles"
            )

    def _verify_row_owner_auth(
        self, raw_req_addr, row_owner_addr, not_found_msg,
        body, msg_builder, field_name="Wallet address",
    ):
        """Verifies optional caller address against row_owner_addr and validates Schnorr wallet auth."""
        req_addr = parse_optional_user_p2tr(
            raw_req_addr, self._forbidden_user_addrs, field_name=field_name
        )
        owner = str(row_owner_addr or "").strip().lower()
        if not owner or (req_addr and req_addr != owner):
            raise ValueError(not_found_msg)
        return verify_user_auth_address(
            req_addr or owner, self._forbidden_user_addrs, body,
            msg_builder, self.channel_pubkey32, field_name=field_name,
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
        return self.db.record_signed_transfer(
            cur, transfer_id, sender, recipient, amount_nah, operator_fee_nah,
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

    def assert_user_inputs_unspent_for_tx(
        self, outpoint_pairs, expected_txid, coin_label="wallet coin"
    ):
        """Checks user inputs are unspent on Bitcoin before signing any inputs with vault_priv32."""
        specs = []
        for item in (outpoint_pairs or ()):
            tl, vi = extract_utxo_txid_vout(item)
            if tl and vi >= 0:
                specs.append((tl, vi))
        if not specs:
            return
        exp_tx = str(expected_txid or "").strip().lower()
        try:
            sp_pre = self.node.check_outspends_batch(
                specs, candidate_txids=([exp_tx] if is_hex64(exp_tx) else ())
            )
        except Exception:
            raise ValueError("Bitcoin spend check unavailable — try again in a moment")
        for tl, vi in specs:
            op_k = f"{tl}:{vi}"
            ust, utx, _ = sp_pre.get(op_k, ("UNKNOWN", "", 0))
            if ust != "UNSPENT" and utx != exp_tx:
                raise ValueError(f"Your {coin_label} {op_k} was already spent on Bitcoin")

    def _verify_expected_output_l1(
        self, txid, vout, expected_address, expected_sats, expected_nah,
        *, allow_spent=False, trust_inflow_nah=False,
    ):
        """Evaluates an expected 3-conf output on Bitcoin L1 -> ('ACTIVE'|'CONFIRMING_L1'|'INVALID_FUNDING', note)."""
        clean_a = normalize_p2tr_address(expected_address, "Expected output address")
        exp_spk = p2tr_spk(decode_p2tr_address(clean_a))
        res = self.node.verify_funding_output_l1(
            txid, vout, exp_spk, int(expected_sats), int(expected_nah)
        )
        st = res["state"]
        if st == "CONFIRMED_VALID":
            return ("ACTIVE", "Verified at 3+ confirmations")
        if st == "MISMATCH":
            return ("INVALID_FUNDING", "Output address, BTC sats, or nah amount does not match")
        if st in ("SYNCING", "MISSING", "CONFIRMING"):
            return ("CONFIRMING_L1", f"Waiting for {MIN_L1_CONFIRMATIONS} Bitcoin confirmations")

        # st == "SPENT": inspect output details directly
        try:
            det = self.node.get_tx_output_details(txid, vout, check_spend=False)
        except ValueError:
            return ("CONFIRMING_L1", "Waiting for Bitcoin explorer sync")
        if not det["exists"]:
            return ("CONFIRMING_L1", "Waiting for Bitcoin explorer sync")
        if det["spk_bytes"] != exp_spk or int(det["sats_value"]) != int(expected_sats):
            return ("INVALID_FUNDING", "Output address or BTC sats does not match")
        if not allow_spent:
            return ("CONFIRMING_L1", "Output already spent on Bitcoin")

        tips = self.node.synced_dual_tip()
        if tips is None:
            return ("CONFIRMING_L1", "Waiting for Bitcoin explorer sync")
        _, _, dual_tip = tips
        bh = int(det["block_height"])
        eff_confs = (
            min(int(det["confirmations"]), confirmed_depth(bh, dual_tip))
            if bh >= RUNE_BLOCK else int(det["confirmations"])
        )
        if res.get("spend_state") == "SPENT_CONFIRMED":
            sp_bh = int(res.get("spent_block_height", 0))
            sp_tx = str(res.get("spent_by_txid") or "")
            if sp_bh >= RUNE_BLOCK:
                eff_confs = max(eff_confs, confirmed_depth(sp_bh, dual_tip))
            elif is_hex64(sp_tx):
                eff_confs = max(eff_confs, int(self.node.get_tx_confirmations_pruned_safe(sp_tx)))
        if eff_confs < MIN_L1_CONFIRMATIONS:
            return ("CONFIRMING_L1", f"Waiting for {MIN_L1_CONFIRMATIONS} Bitcoin confirmations")

        nah_res = self.node.query_tx_output_nah(
            txid, vout, clean_addr=clean_a, unspent_verified=False
        )
        if nah_res is not None:
            act_nah, idx_tip = int(nah_res[0]), int(nah_res[1])
            if bh >= RUNE_BLOCK and confirmed_depth(bh, idx_tip) < MIN_L1_CONFIRMATIONS:
                return ("CONFIRMING_L1", "Waiting for 3 nah explorer confirmations")
            if act_nah != int(expected_nah):
                return ("INVALID_FUNDING", "Output nah amount does not match")
            return ("ACTIVE", "Verified at 3+ confirmations")

        if trust_inflow_nah:
            return ("ACTIVE", "Verified at 3+ confirmations")
        return ("CONFIRMING_L1", "Waiting for nah explorer confirmation")

    def verify_funding_utxo_l1(
        self, funding_txid, funding_vout, funding_address, expected_sats, expected_nah
    ):
        return self._verify_expected_output_l1(
            funding_txid, funding_vout, funding_address, expected_sats, expected_nah,
            allow_spent=False,
        )

    def inspect_confirmed_utxo_l1(
        self, expected_address, txid, vout, allow_mempool_candidates=()
    ):
        """Inspects a 3-conf 2-of-2 deposit coin for single-deposit refund (supporting RBF fee-bumps)."""
        clean_a = normalize_p2tr_address(expected_address, "2-of-2 deposit address")
        want_spk = p2tr_spk(decode_p2tr_address(clean_a))
        tx_l = parse_strict_hex(txid, 32, "Deposit transaction ID").hex()
        vo_i = parse_strict_int(vout, "Deposit output number", 0, 65535)

        tips = self.node.synced_dual_tip()
        if tips is None:
            raise ValueError("Station is catching up with the latest Bitcoin block — retry in a few seconds")
        _, _, dual_tip = tips

        cand_set = {str(c).strip().lower() for c in (allow_mempool_candidates or ()) if is_hex64(c)}
        det = self.node.get_tx_output_details(
            tx_l, vo_i, check_spend=True, candidate_spenders=tuple(cand_set)
        )
        if not det["exists"] or det["spend_state"] == "TX_MISSING":
            raise ValueError(f"Coin {tx_l}:{vo_i} was not found on Bitcoin")
        if det["spk_bytes"] != want_spk:
            raise ValueError(f"Coin {tx_l}:{vo_i} does not belong to {clean_a}")
        if det["spend_state"] == "SPENT_CONFIRMED":
            raise ValueError(f"Coin {tx_l}:{vo_i} was already confirmed spent on Bitcoin")
        if det["spend_state"] == "SPENT_MEMPOOL":
            sp_tx = str(det["spent_by_txid"] or "").strip().lower()
            if not cand_set or not sp_tx or sp_tx not in cand_set:
                raise ValueError(f"Coin {tx_l}:{vo_i} was already spent on Bitcoin")
        elif det["spend_state"] != "UNSPENT":
            raise ValueError("Bitcoin spend check unavailable — try again in a moment")

        bh = int(det["block_height"])
        eff_confs = (
            min(int(det["confirmations"]), confirmed_depth(bh, dual_tip))
            if bh >= RUNE_BLOCK else int(det["confirmations"])
        )
        if not det["confirmed"] or eff_confs < MIN_L1_CONFIRMATIONS:
            raise ValueError(
                f"Coin {tx_l}:{vo_i} needs at least {MIN_L1_CONFIRMATIONS} Bitcoin confirmations"
            )

        nah_res = self.node.query_tx_output_nah(
            tx_l, vo_i, clean_addr=clean_a, unspent_verified=True
        )
        if nah_res is None:
            raise ValueError("nah balance explorer is catching up — retry in a few seconds")
        act_nah, idx_tip = int(nah_res[0]), int(nah_res[1])
        if bh >= RUNE_BLOCK and confirmed_depth(bh, idx_tip) < MIN_L1_CONFIRMATIONS:
            raise ValueError("nah balance explorer is finishing 3-confirmation verification — retry shortly")
        return int(det["sats_value"]), act_nah

    def verify_pending_deposit_l1(
        self, tx_low, dep_vout, sats_val, amount_nah, raw_hex="",
        has_verified_inflow=False, inflow_discovered_at=0,
        is_rolled_over=False, now_ts=0, broadcast_missing=True,
        allow_unattributed_spent=False,
    ):
        """Verifies L1 deposit finality across unattributed, unrolled-inflow & rolled-over-inflow coins."""
        tl = str(tx_low or "").strip().lower()
        vi = int(dep_vout)
        s_val = int(sats_val)
        n_val = int(amount_nah)
        eff_now = int(time.time()) if int(now_ts or 0) <= 0 else int(now_ts)
        pruned_only = bool(self.node.is_pruned_rpc_only)
        pruned_deep_inflow = bool(
            has_verified_inflow
            and is_rolled_over
            and pruned_only
            and int(inflow_discovered_at or 0) > 0
            and (eff_now - int(inflow_discovered_at)) >= PRUNED_SPENT_FINALITY_SEC
        )

        sp_st, sp_tx, sp_bh = self.node.check_outspend(tl, vi)
        if (
            not has_verified_inflow
            and not allow_unattributed_spent
            and sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
        ):
            raise ValueError("Deposit coin was already spent on Bitcoin")

        if sp_st == "TX_MISSING" and broadcast_missing and raw_hex and not pruned_deep_inflow:
            with self.broadcast_guard(f"dep:{tl}:{vi}"):
                b_st, b_msg = self.node.broadcast_tx_hex(raw_hex)
            if b_st == "REJECTED":
                return ("INVALID_FUNDING", b_msg, False, b_msg)
            sp_st, sp_tx, sp_bh = self.node.check_outspend(tl, vi)

        def _check_l1():
            cur_sp_st, cur_sp_tx, cur_sp_bh = self.node.check_outspend(tl, vi)
            if has_verified_inflow and is_rolled_over:
                if cur_sp_st == "UNSPENT":
                    st_u, msg_u = self._verify_expected_output_l1(
                        tl, vi, self.vault_address, s_val, n_val, allow_spent=False
                    )
                    return (st_u, msg_u, True)
                if cur_sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                    _, btc_tip = self.node.live_tips()
                    confs = int(self.node.get_tx_confirmations_pruned_safe(tl))
                    if cur_sp_st == "SPENT_CONFIRMED":
                        if int(cur_sp_bh or 0) >= RUNE_BLOCK and int(btc_tip or 0) >= RUNE_BLOCK:
                            confs = max(confs, confirmed_depth(cur_sp_bh, btc_tip))
                        elif is_hex64(cur_sp_tx):
                            confs = max(confs, int(self.node.get_tx_confirmations_pruned_safe(cur_sp_tx)))
                    if confs >= MIN_L1_CONFIRMATIONS:
                        return ("ACTIVE", "Verified at 3+ confirmations", False)
                    st_s, msg_s = self._verify_expected_output_l1(
                        tl, vi, self.vault_address, s_val, n_val,
                        allow_spent=True, trust_inflow_nah=True,
                    )
                    if st_s in ("INVALID_FUNDING", "ACTIVE"):
                        return (st_s, msg_s, False)
                    if cur_sp_st == "SPENT_CONFIRMED" and pruned_deep_inflow:
                        return ("ACTIVE", "Verified pruned 3+ confirmation inflow", False)
                    return ("CONFIRMING_L1", f"Waiting for {MIN_L1_CONFIRMATIONS} Bitcoin confirmations", False)
                if cur_sp_st == "TX_MISSING" and pruned_deep_inflow:
                    return ("ACTIVE", "Verified deep pruned 3+ confirmation inflow", False)
                return ("CONFIRMING_L1", "Transaction not yet visible on Bitcoin", False)

            if cur_sp_st == "TX_MISSING":
                return ("CONFIRMING_L1", "Transaction not yet visible on Bitcoin", True)

            coin_unspent = cur_sp_st not in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
            allow_sp = bool(has_verified_inflow or allow_unattributed_spent)
            st_d, msg_d = self._verify_expected_output_l1(
                tl, vi, self.vault_address, s_val, n_val,
                allow_spent=allow_sp, trust_inflow_nah=bool(has_verified_inflow),
            )
            return (st_d, msg_d, coin_unspent)

        v_st, v_msg, coin_unspent = self._verify_with_tip_refresh(_check_l1)
        return (v_st, v_msg, bool(coin_unspent), "")

    def inspect_ceremony_inputs_l1(
        self, target_txid, vault_nah_metas=(), vault_sat_metas=(),
        user_outpoints=(), btc_tip=0,
    ):
        """Inspects ceremony Vault & user inputs on Bitcoin, separating 0-to-2-conf vs 3+-conf conflicts and missing parents."""
        t_tx = str(target_txid or "").strip().lower()
        v_meta = [m for m in (vault_nah_metas or ()) if isinstance(m, dict)]
        vs_meta = [m for m in (vault_sat_metas or ()) if isinstance(m, dict)]
        u_ops = list(user_outpoints or ())

        seen_on_l1 = False
        max_seen_confs = 0
        parent_conflict = False
        confirmed_parent_conflict = False
        parent_reverted = False
        user_conflict = False
        confirmed_user_conflict = False
        unaccounted_vault_input = False

        pruned_only = bool(self.node.is_pruned_rpc_only)
        tip = int(btc_tip or 0)
        if tip < RUNE_BLOCK:
            try:
                _, tip = self.node.live_tips()
            except Exception:
                tip = 0

        def _conflict_is_confirmed(ist, isp_tx, isp_bh):
            if ist != "SPENT_CONFIRMED" or not is_hex64(isp_tx) or isp_tx == t_tx:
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
                    m["txid"], int(m["vout"]), candidate_txids=(t_tx,)
                )
                if ist == "UNSPENT":
                    if (
                        not int(m.get("confirmed_l1", 1))
                        and self.safety_guard is not None
                        and self.safety_guard.is_unconfirmed_vault_input_reverted(m)
                    ):
                        parent_reverted = True
                    else:
                        unspent.append(m)
                elif ist in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and isp_tx == t_tx:
                    seen_on_l1 = True
                    if ist == "SPENT_CONFIRMED" and isp_bh >= RUNE_BLOCK and tip >= RUNE_BLOCK:
                        max_seen_confs = max(max_seen_confs, confirmed_depth(isp_bh, tip))
                elif ist in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and is_hex64(isp_tx) and isp_tx != t_tx:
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
            confs_direct = int(self.node.get_tx_confirmations_pruned_safe(t_tx))
            if confs_direct > 0:
                seen_on_l1 = True
                max_seen_confs = confs_direct
            elif bool(self.node.fetch_raw_tx_safe(t_tx)):
                seen_on_l1 = True

            unspent_v_meta = _scan_vault_metas(v_meta)
            unspent_vs_meta = _scan_vault_metas(vs_meta)

            unspent_u_ops = []
            for uop in u_ops:
                tl, vi = extract_utxo_txid_vout(uop)
                if not tl or vi < 0:
                    continue
                ist, isp_tx, isp_bh = self.node.check_outspend(tl, vi, candidate_txids=(t_tx,))
                if ist == "UNSPENT":
                    unspent_u_ops.append(f"{tl}:{vi}")
                elif ist in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                    if isp_tx == t_tx:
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

    def inspect_withdrawal_inputs_l1(self, w_row, btc_tip=0):
        return self.inspect_ceremony_inputs_l1(
            w_row["txid"],
            vault_nah_metas=json.loads(w_row["vault_inputs_meta_json"] or "[]"),
            vault_sat_metas=json.loads(w_row["vault_sat_inputs_meta_json"] or "[]"),
            user_outpoints=json.loads(w_row["user_sat_outpoints_json"] or "[]"),
            btc_tip=btc_tip,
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
            protected_sat_floor=self.cfg.protected_vault_sat_floor(),
            sat_utxo_count=len(free_s),
            target_sat_utxos=self.cfg.target_sat_utxos,
        )

    def _query_available_vault_nah_packets_ro(
        self, cur, now_ts, max_in_depth=MAX_VAULT_MEMPOOL_DEPTH - 1
    ):
        ts = int(now_ts)
        busy = self.db.collect_busy_vault_outpoints(cur, include_channel_boosts=True)
        rows = cur.execute(
            f"SELECT v.*, "
            f"EXISTS (SELECT 1 FROM external_vault_inflows e WHERE e.outpoint = v.outpoint "
            f"AND e.claimed_deposit_id = '' AND e.hold_exempt = 0) AS has_inflow_hold "
            f"FROM vault_utxos v "
            f"WHERE v.locked_until <= ? AND v.mempool_depth < ? "
            f"AND (v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= ?)) "
            f"AND {NOT_CONFIRMING_V_DEPOSIT_SQL} "
            f"ORDER BY has_inflow_hold ASC, v.confirmed_l1 DESC, v.mempool_depth ASC, v.nah_amount DESC",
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
        if sum(int(r["nah_amount"]) for r in avail) < req:
            return []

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
            lock_until = int(now_ts) + int(self.cfg.prep_lock_seconds)
            for p in picks:
                cur.execute(
                    "UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?",
                    (lock_until, p["outpoint"]),
                )
                p["locked_until"] = lock_until
        return picks

    # === 3. READ-ONLY STATION STATUS, WALLET STATE, RECEIPT & PREIMAGE VIEWS ===
    def get_info(self):
        now_ts, idx_ok, guard_ok, lh = self._collect_live_health_context()
        fee_snap = self.node.feerates_snapshot()
        with self.db.read_cursor() as rcur:
            stats = self.db.query_dashboard_stats(rcur, now_ts, cfg=self.cfg)
            por_meta = self.db.get_por_snapshot_for_cursor(
                rcur, self.rev_seed32, self.channel_priv32, self.vault_address,
                expected_total_nah=int(stats["pocket_liabilities_nahs"]), now_ts=now_ts,
                vault_priv32=self.vault_priv32,
            )
        return format_station_info_payload(
            self.cfg, now_ts, self.channel_pubkey32, self.vault_address,
            self.cold_address, idx_ok, guard_ok, stats,
            fee_snap=fee_snap, loop_health=lh, por_tree=por_meta,
        )

    def get_healthz(self):
        now_ts, idx_ok, guard_ok, lh = self._collect_live_health_context()
        startup_ok = bool(lh.get("startup_vault_synced", self._startup_vault_synced))
        workers_ok = bool(lh.get("workers_healthy", True))

        with self.db.read_cursor() as rcur:
            eff_v = self.db.effective_vault_nah(rcur, now_ts, int(self.cfg.prep_lock_seconds))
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
            "worker_loops": lh,
        }

    def get_address_state(self, raw_address):
        clean_addr = validate_distinct_user_p2tr(
            raw_address, self._forbidden_user_addrs, field_name="Wallet address"
        )
        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            eff_v = self.db.effective_vault_nah(rcur, now_ts, int(self.cfg.prep_lock_seconds))
            tot_l = self.db.total_pocket_liabilities(rcur)
            hints = self.db.query_bond_utxo_hints(rcur)
            br = self.db.query_por_account_breakdown(rcur, clean_addr)
            exp_liab = int(br["por_account_liability_nah"])
            proof = self.db.get_por_account_proof(
                rcur, clean_addr, self.rev_seed32, self.channel_priv32,
                self.vault_address, now_ts=now_ts,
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
        return {
            "station_version": STATION_VERSION,
            "server_unix_time": now_ts,
            "address": clean_addr,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "vault_address": self.vault_address,
            "public_url": self.cfg.public_url,
            "vault_nahs": eff_v,
            "proof_of_reserves_solvent": bool(eff_v >= tot_l),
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
        hints = parse_sat_hints_query(q.get("sat_hints") or "")
        view = self.node.list_address_utxos(clean_addr)
        eff_tip = min(int(view["nah_tip"]), int(view["btc_tip"]))

        raw_nah = list(view["nah_utxos"])
        raw_sat = list(view["sat_utxos"])
        raw_unclass = list(view["unclassified_utxos"])

        if hints:
            want_spk = p2tr_spk(decode_p2tr_address(clean_addr))
            seen_ops = {u["outpoint"] for u in (*raw_nah, *raw_sat, *raw_unclass)}
            for hop in hints:
                if hop in seen_ops:
                    continue
                tl, vi = extract_utxo_txid_vout(hop)
                if not tl or vi < 0:
                    continue
                det = self.node.get_tx_output_details(tl, vi, check_spend=True)
                if not det["exists"] or det["spend_state"] != "UNSPENT" or det["spk_bytes"] != want_spk:
                    continue
                seen_ops.add(hop)
                bh = int(det["block_height"])
                is_c = bool(det["confirmed"])
                confs = (
                    min(int(det["confirmations"]), confirmed_depth(bh, eff_tip))
                    if (is_c and bh >= RUNE_BLOCK) else int(det["confirmations"])
                )
                rec = {
                    "outpoint": hop, "txid": tl, "vout": int(vi),
                    "sats_value": int(det["sats_value"]),
                    "confirmed": bool(is_c and confs >= MIN_L1_CONFIRMATIONS),
                    "confirmations": confs, "block_height": bh,
                }
                q_nah = (
                    self.node.query_tx_output_nah(tl, vi, clean_addr=clean_addr, unspent_verified=True)
                    if is_c else None
                )
                nah_amt = int(q_nah[0]) if (q_nah is not None and (bh == 0 or q_nah[1] >= bh)) else None
                if nah_amt is not None and nah_amt > 0:
                    raw_nah.append({**rec, "nah_amount": nah_amt})
                elif nah_amt == 0 and is_c:
                    raw_sat.append(rec)
                else:
                    raw_unclass.append(rec)

        conf_nah, conf_sat, confirming = [], [], []
        for u in raw_nah:
            if u["confirmed"]:
                conf_nah.append(u)
            else:
                confirming.append({**u, "confirmations_required": MIN_L1_CONFIRMATIONS})
        for u in raw_sat:
            if int(u["sats_value"]) < EXTERNAL_CARRIER_SATS:
                continue
            item = {**u, "nah_amount": 0}
            if u["confirmed"]:
                conf_sat.append(item)
            else:
                confirming.append({**item, "confirmations_required": MIN_L1_CONFIRMATIONS})
        for u in raw_unclass:
            if int(u["sats_value"]) >= INTERNAL_CARRIER_SATS:
                confirming.append({
                    **u,
                    "nah_amount": int(u.get("nah_amount") or 0),
                    "confirmations_required": MIN_L1_CONFIRMATIONS,
                })

        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            nah_avail = self.db.filter_available_user_utxos_ro(
                rcur, conf_nah, now_ts, caller_addr=clean_addr
            )
            sat_avail = self.db.filter_available_user_utxos_ro(
                rcur, conf_sat, now_ts, caller_addr=clean_addr
            )
            confirming_avail = self.db.filter_available_user_utxos_ro(
                rcur, confirming, now_ts, caller_addr=clean_addr
            )
        return {
            "station_version": STATION_VERSION,
            "address": clean_addr,
            "synced_tip_height": eff_tip,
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
            body.get("recipient_address"),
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
            body.get("sender_address"),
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

        check_rate_limit(self._addr_buckets, f"pay:{sender_addr}", int(self.cfg.wallet_tx_limit_per_min))
        if amount_nah < int(self.cfg.pocket_micro_tx_threshold_nah):
            check_rate_limit(
                self._pocket_micro_buckets, sender_addr, int(self.cfg.pocket_micro_tx_limit_per_min)
            )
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
            rec = self._emit_signed_transfer(
                cur, sender_addr, recipient_addr, amount_nah, loc_fee, "POCKET", now_ts
            )
            sync_st = self.db.read_pocket_sync_state(cur, sender_addr)

        return {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            **rec,
            **sync_st,
            "fee_summary": compute_fee_summary(amount_nah, loc_fee, 0, 0, "POCKET"),
        }

    def _format_deposit_response(self, dep_row, sync_st, already_registered, rec=None):
        out = {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "deposit_id": str(dep_row["deposit_id"]),
            "outpoint": str(dep_row["outpoint"]),
            "txid": str(dep_row["txid"]),
            "vout": int(dep_row["vout"]),
            "depositor_address": str(dep_row["depositor_address"]),
            "amount_nah": int(dep_row["amount_nah"]),
            "sats_value": int(dep_row["sats_value"]),
            "status": str(dep_row["status"]),
            "already_registered": bool(already_registered),
            **sync_st,
        }
        if rec is not None:
            out["transfer_id"] = rec["transfer_id"]
            out["receipt_sig_hex"] = rec["receipt_sig_hex"]
            out["created_at"] = int(rec["created_at"])
        return out

    def register_pocket_deposit(self, body):
        """Registers or credits a 3-conf Bitcoin Pocket deposit (re-verifying both unrolled and rolled-over inflows against shallow reorgs)."""
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        raw_hex = str(body.get("raw_deposit_tx_hex") or "").strip()
        if not raw_hex:
            raise ValueError("Signed Bitcoin deposit transaction is required")

        dep_vout = parse_strict_int(body.get("deposit_vout"), "Deposit output number", 0, 65535)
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
        if body.get("deposit_txid"):
            exp_tx = parse_strict_hex(
                body.get("deposit_txid"), 32, "Deposit transaction ID"
            ).hex()
            if exp_tx != tx_low:
                raise ValueError("Deposit transaction ID does not match signed transaction bytes")
        outpoint = f"{tx_low}:{dep_vout}"
        sats_val = int(dep_info["sats_value"])

        depositor_addr, pk_dep32, now_ts = verify_user_auth_address(
            body.get("depositor_address") or body.get("user_address"),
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
                    return self._format_deposit_response(ex_dep, sync_st, True, rec=rec)

            self.db.assert_external_inputs_not_station_owned(rcur, dep_info["inputs"])
            inflow_ro = self.db.get_unclaimed_vault_inflow_ro(rcur, outpoint, amount_nah, sats_val)
            has_verified_inflow = (inflow_ro is not None)
            inflow_discovered_at = int(inflow_ro["discovered_at"]) if has_verified_inflow else 0
            is_rolled_over = bool(
                rcur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (outpoint,)).fetchone()
            )

        prevouts = self.node.resolve_tx_input_prevouts(
            parsed_tx["inputs"], spending_txid=tx_low
        )
        for _, in_spk in prevouts:
            if bytes(in_spk) in self._forbidden_spks:
                raise ValueError("Deposit transaction cannot spend Station Vault or directory coins")
        _, owner_tx, owner_vo = find_verified_deposit_owner_input(
            raw_hex, pk_dep32, prevouts, parsed_tx=parsed_tx
        )
        dep_info = {
            **dep_info,
            "owner_input_txid": owner_tx,
            "owner_input_vout": int(owner_vo),
        }

        v_st, v_msg, coin_unspent, rej_msg = self.verify_pending_deposit_l1(
            tx_low, dep_vout, sats_val, amount_nah,
            raw_hex=raw_hex,
            has_verified_inflow=has_verified_inflow,
            inflow_discovered_at=inflow_discovered_at,
            is_rolled_over=is_rolled_over,
            now_ts=now_ts,
            broadcast_missing=True,
            allow_unattributed_spent=False,
        )
        if rej_msg:
            raise ValueError(f"Bitcoin deposit transaction was rejected: {rej_msg}")
        if v_st == "INVALID_FUNDING":
            raise ValueError(v_msg)

        dep_id = sha256(f"l1_dep|{outpoint}".encode("ascii")).hex()[:32]
        with self.db.write_tx() as cur:
            self.db.assert_external_inputs_not_station_owned(cur, dep_info["inputs"])
            rolled_rw = bool(
                cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (outpoint,)).fetchone()
            )
            if not is_rolled_over and rolled_rw:
                coin_unspent = False
            elif is_rolled_over and coin_unspent and rolled_rw:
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
                dual_lock_sec=int(self.cfg.prep_lock_seconds),
            )
            sync_st = self.db.read_pocket_sync_state(cur, depositor_addr)
            rec = None
            if dep_rec["status"] == "CREDITED":
                rec_tid = str(dep_rec.get("transfer_id") or dep_rec["deposit_id"])
                rec = self.db.resolve_or_sign_transfer_receipt_ro(
                    cur, rec_tid, self.channel_pubkey32, station_priv32=self.channel_priv32
                )

        return self._format_deposit_response(dep_rec, sync_st, already_reg, rec=rec)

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
            body.get("sender_address"),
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

        check_rate_limit(self._addr_buckets, f"htlc:{sender_addr}", int(self.cfg.wallet_tx_limit_per_min))
        if amount_nah < int(self.cfg.pocket_micro_tx_threshold_nah):
            check_rate_limit(
                self._pocket_micro_buckets, sender_addr, int(self.cfg.pocket_micro_tx_limit_per_min)
            )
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

        with self.db.read_cursor() as rcur:
            rt_pre = rcur.execute(
                "SELECT recipient_address FROM htlc_routes WHERE payment_hash_hex = ?",
                (pay_hash_hex,),
            ).fetchone()
        owner_addr = rt_pre["recipient_address"] if rt_pre is not None else ""

        recip_addr, _, now_ts = self._verify_row_owner_auth(
            body.get("recipient_address"),
            owner_addr,
            "No matching incoming Pocket locked payment found for this wallet address",
            body,
            lambda clean_r, ts: (
                f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{clean_r}|{pay_hash_hex}|{pre_hex}|{ts}"
            ),
            field_name="Recipient address",
        )
        check_rate_limit(self._addr_buckets, f"claim:{recip_addr}", int(self.cfg.wallet_tx_limit_per_min))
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
        with self.db.read_cursor() as rcur:
            rt_pre = rcur.execute(
                "SELECT sender_address FROM htlc_routes WHERE payment_hash_hex = ? AND source_type = 'POCKET'",
                (pay_hash_hex,),
            ).fetchone()
        if rt_pre is None:
            raise ValueError("No matching Pocket locked payment found")

        sender_addr, _, now_ts = self._verify_row_owner_auth(
            body.get("sender_address"),
            rt_pre["sender_address"],
            "Locked payment belongs to a different sender address",
            body,
            lambda clean_s, ts: (
                f"nah_pocket_htlc_cancel_{PROTOCOL_TAG_V}|{clean_s}|{pay_hash_hex}|{ts}"
            ),
            field_name="Sender address",
        )
        check_rate_limit(self._addr_buckets, f"cancel_htlc:{sender_addr}", int(self.cfg.wallet_tx_limit_per_min))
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
        pairs = parse_user_outpoint_list(
            body.get("user_sat_utxos"), item_label="plain-BTC fee coin"
        )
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
            body.get("user_address"),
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
            lambda: self.node.verify_user_utxos_l1(
                pairs, user_addr, forbid_nah=True, min_coin_sats=EXTERNAL_CARRIER_SATS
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
            assert_ceremony_fee_meets_network(
                user_paid_fee, art["vsize"], half_hr_rate,
                min_mempool_rate=min_mem_rate, min_relay_feerate=relay_fl,
                floor_sats=MIN_WITHDRAW_FEE_SATS, action_label="withdrawal",
            )

            max_unconf_d = max(
                (int(v["mempool_depth"]) for v in v_picks if not int(v["confirmed_l1"])),
                default=0,
            )
            next_depth = max_unconf_d + 1
            wid = secrets.token_hex(16)
            exp_at = now_ts + int(self.cfg.prep_lock_seconds)

            u_ops_list = [u["outpoint"] for u in verified_u_sats]
            self.db.lock_user_outpoints_db(
                cur, user_addr, u_ops_list, exp_at,
                withdrawal_id=wid, verified_owner=1,
            )

            v_ops_list = [v["outpoint"] for v in v_picks]
            v_meta_list = [pack_vault_input_meta(v) for v in v_picks]
            nah_chgs = list(art.get("vault_nah_change_outputs") or ())
            v_chg_nah = sum(int(c["nah_amount"]) for c in nah_chgs)
            sat_rec = art.get("vault_sat_recycle_output")

            inputs_ser = [
                [str(t).lower(), int(v), int(s), bytes(spk).hex(), int(seq)]
                for t, v, s, spk, seq in art["inputs"]
            ]
            outputs_ser = [[int(val), bytes(spk).hex()] for val, spk in art["outputs"]]
            sh_v_ser = list(art["sighashes_vault"])
            sh_u_ser = list(art["sighashes_user"])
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

    def resolve_broadcasting_withdrawal(
        self, w_row, broadcast_status, initial_broadcast=False
    ):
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
                    rec = self._emit_signed_transfer(
                        cur, cur_w["user_address"], cur_w["user_address"],
                        int(cur_w["amount_nah"]), int(cur_w["operator_fee_nah"]),
                        rail, now_ts, station_fee_sats=st_sats, transfer_id=wid,
                    )
                    return ("BROADCASTED", rec)

        return ("BROADCASTING", None)

    def _format_finalized_withdraw_response(
        self, w_row, ret_status, already_finalized, sync_st, rec=None, raw_tx_hex=""
    ):
        amt = int(w_row["amount_nah"])
        op_fee = int(w_row["operator_fee_nah"])
        eff_fee = int(w_row["fee_sats"])
        st_fee = int(w_row["station_fee_sats"])
        rail = "SPONSORED_WITHDRAW" if int(w_row["is_sponsored"]) else "POCKET_WITHDRAW"
        res = {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "withdrawal_id": str(w_row["withdrawal_id"]),
            "txid": str(w_row["txid"]),
            "status": ret_status,
            "already_finalized": bool(already_finalized),
            "amount_nah": amt,
            "effective_fee_sats": eff_fee,
            "station_fee_sats": st_fee,
            **sync_st,
            "fee_summary": compute_fee_summary(amt, op_fee, eff_fee, st_fee, rail),
        }
        eff_hex = str(raw_tx_hex or w_row["raw_tx_hex"] or "")
        if eff_hex and (not already_finalized or ret_status == "BROADCASTED"):
            res["raw_tx_hex"] = eff_hex
        if rec is not None:
            res["transfer_id"] = rec["transfer_id"]
            res["receipt_sig_hex"] = rec["receipt_sig_hex"]
            res["created_at"] = int(rec["created_at"])
        return res

    def finalize_pocket_withdraw(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Wallet step number", 1, 1 << 62)

        with self.db.read_cursor() as rcur:
            w_pre = rcur.execute(
                "SELECT user_address FROM pending_withdrawals WHERE withdrawal_id = ?",
                (wid,),
            ).fetchone()
        owner_addr = w_pre["user_address"] if w_pre is not None else ""

        user_addr, _, now_ts = self._verify_row_owner_auth(
            body.get("user_address"),
            owner_addr,
            "Prepared withdrawal not found for this wallet",
            body,
            lambda clean_u, ts: (
                f"nah_withdraw_final_{PROTOCOL_TAG_V}|{clean_u}|{wid}|{auth_nonce}|{ts}"
            ),
            field_name="Wallet address",
        )
        check_rate_limit(self._addr_buckets, f"wd_fin:{user_addr}", int(self.cfg.wallet_tx_limit_per_min))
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
                    dict(w_live), b_st, initial_broadcast=False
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
                return self._format_finalized_withdraw_response(
                    w_live, ret_st, True, sync_st, rec=rec
                )

            if w_live is None or w_live["status"] != "PREPARED":
                raise ValueError("This prepared withdrawal is no longer active")
            if int(w_live["expires_at"]) < now_ts:
                raise ValueError("Prepared withdrawal lock expired — prepare a fresh withdrawal")

            # Verify user BTC fee inputs are still unspent on Bitcoin BEFORE signing with vault_priv32
            self.assert_user_inputs_unspent_for_tx(
                json.loads(w_live["user_sat_outpoints_json"] or "[]"),
                w_live["txid"],
                coin_label="BTC fee coin",
            )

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
                w_bcast, b_st, initial_broadcast=True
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

        ret_st = "BROADCASTED" if res_st == "BROADCASTED" else "BROADCASTING"
        return self._format_finalized_withdraw_response(
            w_bcast, ret_st, False, sync_st, rec=rec, raw_tx_hex=raw_tx_hex
        )

    def cancel_pocket_withdraw(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()
        with self.db.read_cursor() as rcur:
            w_ro = rcur.execute(
                "SELECT user_address FROM pending_withdrawals WHERE withdrawal_id = ?",
                (wid,),
            ).fetchone()
        owner_addr = w_ro["user_address"] if w_ro is not None else ""

        user_addr, _, now_ts = self._verify_row_owner_auth(
            body.get("user_address"),
            owner_addr,
            "Prepared withdrawal not found for this wallet",
            body,
            lambda clean_u, ts: f"nah_withdraw_cancel_{PROTOCOL_TAG_V}|{clean_u}|{wid}|{ts}",
            field_name="Wallet address",
        )
        check_rate_limit(self._addr_buckets, f"wd_can:{user_addr}", int(self.cfg.wallet_tx_limit_per_min))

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
            self.db.apply_pocket_cooldown_db(
                cur, user_addr, now_ts + CANCEL_WITHDRAW_COOLDOWN_SECONDS,
                now_ts, full_cooldown=False, cfg=self.cfg,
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
        base_ksat = int(self.cfg.sponsored_nah_per_ksat)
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
            body.get("user_address"),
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
                bond_sats = (
                    self.db.vault_bond_sats_ro(cur, include_trusted_mempool=False)
                    if self.cfg.public_url else None
                )
                min_bond_sats = int(self.cfg.min_peer_bond_sats) if bond_sats is not None else 0
                prot_floor = self.cfg.protected_vault_sat_floor()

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
                self.db.apply_pocket_cooldown_db(
                    cur, user_addr, now_ts + SPONSORED_WITHDRAW_COOLDOWN_SECONDS,
                    now_ts, full_cooldown=False, cfg=self.cfg,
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
                w_bcast, b_st, initial_broadcast=True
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
