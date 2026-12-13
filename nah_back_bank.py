#!/usr/bin/env python3
"""
nah_back_bank.py (v8.0 — Unified Micro-Bank Coordinator, Pockets & Withdrawals)
Top-level coordinator (StationBank, inheriting StationAccountsMixin and
StationPeersMixin) for the nah Micro-Bank Station:
  1. Key management, MVCC PoR Merkle-Sum tree initialization, live hot-reload
     propagation across SQLite/Node/Guard, and clean zero-wiping shutdown.
  2. Public status (/info), daemon liveness (/healthz), single-snapshot light-
     wallet state (/state), lock-filtered wallet coin discovery (/coins),
     cryptographic 1-for-1 backing proofs (/por/proof), and receipts (/receipt).
  3. Sub-second flat-fee Pocket transfers with 2-nah full-sweep dust absorption,
     0s/3-conf input-signature-verified Pocket deposits, and Pocket HTLCs.
  4. Carrier-accreting user-fee-coin Bitcoin withdrawals and 1-round surge-
     priced zero-BTC sponsored withdrawals with atomic broadcast rollback.
Requires Files 1..12.
"""

import json
import secrets
import threading
import time

from nah_back_keys import (
    BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, EXTERNAL_CARRIER_SATS,
    INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS, MAX_SAFE_FEE_SATS,
    MAX_USER_SAT_INPUTS_PER_WITHDRAW, MAX_VAULT_INPUTS_PER_WITHDRAW,
    MIN_L1_CONFIRMATIONS, MIN_WITHDRAW_FEE_SATS, PROTOCOL_TAG_V,
    SPONSORED_WITHDRAW_COOLDOWN_SECONDS, STATION_VERSION, decode_p2tr_address,
    derive_2of2_funding_output, derive_master_subkeys, encode_bech32m_p2tr,
    load_or_init_autonomous_keys, p2tr_spk, parse_raw_segwit_tx,
    parse_strict_hex, parse_strict_int, sha256, validate_distinct_user_p2tr,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    BoundedLRUBuckets, MuSigSessionPool, ScopedNonceReplayRing,
    check_rate_limit, compute_fee_summary, compute_pocket_send_fee_nah,
    compute_sponsored_exit_quote, effective_pocket_exit_fee_sats,
    enforce_payment_nah_cap, evaluate_outbound_htlc_cancel_readiness,
    extract_utxo_txid_vout, format_station_info_payload, pack_sat_input_meta,
    parse_opt_bool_flag, parse_sat_hints_query, parse_user_outpoint_list,
    resolve_pocket_send_fees, validate_stateless_pocket_fee_range,
    verify_htlc_target_auth, verify_schnorr_auth_payload,
    verify_user_auth_address,
)
from nah_back_signing import (
    assert_ceremony_fee_meets_network, build_sponsored_withdraw_tx,
    build_vault_withdraw_tx, estimate_exact_sponsored_withdraw_fee_sats,
    find_verified_deposit_owner_input, select_sponsored_sat_inputs,
    verify_and_assemble_signed_withdrawal, verify_and_extract_l1_deposit_tx,
)
from nah_back_pockets import CANCEL_WITHDRAW_COOLDOWN_SECONDS
from nah_back_storage import StationDB
from nah_back_network import StationNodeClient
from nah_back_accounts import StationAccountsMixin
from nah_back_peers import StationPeersMixin
from nah_back_guard import StationGuard
from nah_back_worker import StationWorker


class StationBank(StationAccountsMixin, StationPeersMixin):
    """Unified runtime coordinator for all Pocket, 2-of-2, Peer, and Bitcoin L1 rails."""

    def __init__(
        self, cfg, db=None, node=None, *, key_path="", master32=None,
        start_daemons=False, env_path="", config_loader=None, quiet=False,
    ):
        self._cfg_lock = threading.RLock()
        self._cfg = cfg
        self._closed = False

        if master32 is not None:
            ch_priv, v_priv, rev_seed = derive_master_subkeys(master32)
        else:
            eff_key_path = str(key_path or getattr(cfg, "station_key_path", "nah_station.key")).strip()
            ch_priv, v_priv, rev_seed = load_or_init_autonomous_keys(eff_key_path)

        self._channel_priv32 = ch_priv
        self._vault_priv32 = v_priv
        self._rev_seed32 = rev_seed

        self.channel_pubkey32 = xonly_pubkey_from_priv(self._channel_priv32)
        self.vault_pubkey32 = xonly_pubkey_from_priv(self._vault_priv32)
        self.channel_station_address = encode_bech32m_p2tr(self.channel_pubkey32)
        self.vault_address = encode_bech32m_p2tr(self.vault_pubkey32)

        cold_a = str(getattr(cfg, "cold_address", "") or "").strip().lower()
        if cold_a and cold_a in (self.vault_address, self.channel_station_address, BEACON_ADDRESS):
            self._wipe_keys()
            raise ValueError(
                "STATION_COLD_ADDRESS must be your separate offline bc1p Cold Wallet, "
                "not this Station's hot Vault or 2-of-2 account address"
            )

        self._owns_db = (db is None)
        self.db = db if db is not None else StationDB(cfg.station_db_path, cfg=cfg)
        try:
            self.db.update_config(cfg)
            self.db.init_por_tree(
                self._rev_seed32, self._channel_priv32,
                self.vault_address, vault_priv32=self._vault_priv32,
            )
            self._owns_node = (node is None)
            self.node = node if node is not None else StationNodeClient(cfg)

            self._addr_buckets = BoundedLRUBuckets()
            self._micro_buckets = BoundedLRUBuckets()
            self._peer_buckets = BoundedLRUBuckets()
            self._nonce_ring = ScopedNonceReplayRing()
            self._session_pool = MuSigSessionPool()

            self.guard = StationGuard(
                self.db, self.node, cfg,
                self._channel_priv32, self._vault_priv32, self._rev_seed32,
            )
            self.worker = StationWorker(
                self,
                env_path=(env_path or getattr(cfg, "env_path", "")),
                config_loader=config_loader,
                quiet=quiet,
            )
            if start_daemons:
                self.start_background_services()
        except BaseException:
            if getattr(self, "_owns_node", False) and getattr(self, "node", None) is not None:
                self.node.close()
            if self._owns_db and self.db is not None:
                self.db.close()
            self._wipe_keys()
            raise

    @property
    def cfg(self):
        with self._cfg_lock:
            return self._cfg

    def update_config(self, new_cfg):
        """Atomically swaps hot-reloaded configuration across Bank, DB, Node & Guard."""
        cold_a = str(getattr(new_cfg, "cold_address", "") or "").strip().lower()
        if cold_a and cold_a in (self.vault_address, self.channel_station_address, BEACON_ADDRESS):
            raise ValueError("STATION_COLD_ADDRESS cannot match this Station's hot Vault or account address")
        with self._cfg_lock:
            self._cfg = new_cfg
        self.db.update_config(new_cfg)
        self.node.update_config(new_cfg)
        self.guard.update_config(new_cfg)

    def forbidden_user_addresses(self):
        return (
            BEACON_ADDRESS,
            DEFAULT_COLD_ADDRESS,
            self.vault_address,
            self.channel_station_address,
        )

    def _validate_user_recipient_address(self, raw_addr, field_name="Recipient address"):
        return validate_distinct_user_p2tr(
            raw_addr, self.forbidden_user_addresses(), field_name=field_name
        )

    def _wipe_keys(self):
        zero_wipe_bytes(self._channel_priv32)
        zero_wipe_bytes(self._vault_priv32)
        zero_wipe_bytes(self._rev_seed32)

    def start_background_services(self):
        self.guard.start()
        self.worker.start()

    def stop_background_services(self, timeout=8.0):
        half = max(1.0, float(timeout) / 2.0)
        self.worker.stop(timeout=half)
        self.guard.stop(timeout=half)

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.worker.close()
        finally:
            try:
                self.guard.close()
            finally:
                self._session_pool.clear()
                self._nonce_ring.clear()
                if self._owns_node:
                    self.node.close()
                if self._owns_db:
                    self.db.close()
                self._wipe_keys()

    # === 1. PUBLIC INFO, HEALTHZ, LIGHT-WALLET STATE, COINS, POR & RECEIPTS ===
    def get_station_info(self):
        cfg = self.cfg
        now_ts = int(time.time())
        sync_st = self.node.get_sync_state()
        fee_snap = self.node.get_fee_estimates()
        guard_ok = self.guard.is_healthy()
        worker_snap = self.worker.health_snapshot()

        with self.db.read_cursor() as rcur:
            stats = self.db.query_dashboard_stats(
                rcur, now_ts, cfg=cfg, vault_address=self.vault_address
            )
            por_meta = self.db.get_por_snapshot_for_cursor(
                rcur, self._rev_seed32, self._channel_priv32, self.vault_address,
                expected_total_nah=stats["pocket_liabilities_nahs"],
                now_ts=now_ts, vault_priv32=self._vault_priv32,
            )

        payload = format_station_info_payload(
            cfg, now_ts, self.channel_pubkey32, self.vault_address,
            cfg.cold_address, bool(sync_st["synced"]), guard_ok, stats,
            fee_snap=fee_snap, loop_health=worker_snap, por_tree=por_meta,
        )
        payload["sync_mode"] = sync_st["sync_mode"]
        payload["synced_tip"] = int(sync_st["effective_tip"])
        return payload

    def get_healthz(self):
        cfg = self.cfg
        now_ts = int(time.time())
        sync_st = self.node.get_sync_state()
        guard_snap = self.guard.health_snapshot()
        worker_snap = self.worker.health_snapshot()

        with self.db.read_cursor() as rcur:
            eff_v = self.db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds)
            tot_l = self.db.total_pocket_liabilities(rcur)
            st_code, st_note = self.db.compute_station_status(
                rcur, cfg, now_ts, eff_v=eff_v, tot_l=tot_l
            )

        solvent = bool(eff_v >= tot_l)
        synced = bool(sync_st["synced"])
        g_ok = bool(guard_snap["safety_guard_healthy"])
        w_ok = bool(worker_snap["workers_healthy"])
        all_ok = bool(solvent and synced and g_ok and w_ok)
        return {
            "ok": all_ok,
            "station_version": STATION_VERSION,
            "server_unix_time": now_ts,
            "status": st_code,
            "status_note": st_note,
            "proof_of_reserves_solvent": solvent,
            "indexer_synced": synced,
            "safety_guard_healthy": g_ok,
            "workers_healthy": w_ok,
            "sync_mode": sync_st["sync_mode"],
            "synced_tip": int(sync_st["effective_tip"]),
            "guard": guard_snap,
            "worker": worker_snap,
        }

    def get_por_proof(self, address):
        clean_a = self._validate_user_recipient_address(address, field_name="Wallet address")
        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            bd = self.db.query_por_account_breakdown(rcur, clean_a)
            proof = self.db.get_por_account_proof(
                rcur, clean_a, self._rev_seed32, self._channel_priv32,
                self.vault_address, now_ts=now_ts,
                expected_account_nah=bd["por_account_liability_nah"],
                vault_priv32=self._vault_priv32,
            )
        return {**proof, "account_breakdown": bd}

    def get_wallet_state(self, address, query_params=None):
        _ = query_params
        cfg = self.cfg
        clean_a = self._validate_user_recipient_address(address, field_name="Wallet address")
        pk_u32 = decode_p2tr_address(clean_a)
        _, _, dep_2of2_addr = derive_2of2_funding_output(pk_u32, self.channel_pubkey32)
        now_ts = int(time.time())

        with self.db.read_cursor() as rcur:
            pocket, escrows, pend_w, txs = self.db.query_address_activity(
                rcur, clean_a, now_ts=now_ts
            )
            in_htlcs, pend_deps = self.db.query_inbound_pocket_htlcs_and_deposits(rcur, clean_a)
            channels = self.db.query_channel_views_for_address(
                rcur, clean_a, now_ts, backup_mode=False, cfg=cfg
            )
            p_sync = self.db.read_pocket_sync_state(rcur, clean_a)
            bounds = self.db.compute_pocket_spendable_bounds(
                rcur, clean_a, pocket, cfg.send_fee_ppm, cfg, bridge_fee_ppm=0
            )
            bd = self.db.query_por_account_breakdown(rcur, clean_a)
            proof = self.db.get_por_account_proof(
                rcur, clean_a, self._rev_seed32, self._channel_priv32,
                self.vault_address, now_ts=now_ts,
                expected_account_nah=bd["por_account_liability_nah"],
                vault_priv32=self._vault_priv32,
            )

        cd_until = int(pocket["cooldown_until"]) if pocket is not None else 0
        w_cd_until = int(pocket["withdraw_cooldown_until"]) if pocket is not None else 0
        return {
            "address": clean_a,
            "server_unix_time": now_ts,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "vault_address": self.vault_address,
            "deposit_2of2_address": dep_2of2_addr,
            "pocket_sync": p_sync,
            "pocket_bounds": bounds,
            "cooldown_remaining_sec": max(0, cd_until - now_ts),
            "withdraw_cooldown_remaining_sec": max(0, max(cd_until, w_cd_until) - now_ts),
            "account_breakdown": bd,
            "por_proof": proof,
            "channels": channels,
            "outbound_htlc_escrows": escrows,
            "inbound_htlcs": in_htlcs,
            "pending_deposits": pend_deps,
            "pending_withdrawals": pend_w,
            "recent_transfers": txs,
        }

    def get_wallet_coins(self, address, query_params=None):
        q = query_params if isinstance(query_params, dict) else {}
        clean_a = self._validate_user_recipient_address(address, field_name="Wallet address")
        sat_hints = parse_sat_hints_query(q.get("sat_hints", ""))
        inc_2of2 = parse_opt_bool_flag(
            q.get("include_2of2_deposit", False), "include_2of2_deposit", allow_str=True
        )
        now_ts = int(time.time())

        raw_coins = self.node.list_verified_wallet_coins(clean_a, sat_hints=sat_hints)
        with self.db.read_cursor() as rcur:
            nah_avail = self.db.filter_available_user_utxos_ro(
                rcur, raw_coins["nah_coins"], now_ts, caller_addr=clean_a
            )
            btc_avail = self.db.filter_available_user_utxos_ro(
                rcur, raw_coins["btc_fee_coins"], now_ts, caller_addr=clean_a
            )

        out = {
            "address": clean_a,
            "synced_tip": int(raw_coins["synced_tip"]),
            "nah_coins": nah_avail,
            "btc_fee_coins": btc_avail,
            "confirming_coins": raw_coins["confirming_coins"],
        }
        if inc_2of2:
            pk_u32 = decode_p2tr_address(clean_a)
            _, _, dep_2of2_addr = derive_2of2_funding_output(pk_u32, self.channel_pubkey32)
            dep_scan = self.node.list_verified_wallet_coins(dep_2of2_addr)
            with self.db.read_cursor() as rcur:
                dep_nah = self.db.filter_available_user_utxos_ro(
                    rcur, dep_scan["nah_coins"], now_ts, caller_addr=clean_a
                )
                dep_btc = self.db.filter_available_user_utxos_ro(
                    rcur, dep_scan["btc_fee_coins"], now_ts, caller_addr=clean_a
                )
            out["deposit_2of2_address"] = dep_2of2_addr
            out["refundable_2of2_coins"] = dep_nah + dep_btc
        return out

    def get_transfer_receipt(self, transfer_id):
        with self.db.read_cursor() as rcur:
            rec = self.db.resolve_or_sign_transfer_receipt_ro(
                rcur, transfer_id, self.channel_pubkey32,
                station_priv32=self._channel_priv32,
            )
        if rec is None:
            raise ValueError("Transfer receipt was not found")
        return rec

    # === 2. INSTANT POCKET TRANSFERS & 0S/3-CONF POCKET DEPOSITS ===
    def send_pocket_payment(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        amt = parse_strict_int(
            body.get("amount_nah"), "Payment amount", cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
        )
        enforce_payment_nah_cap(amt, cfg.max_payment_nahs, cfg.cold_wallet_url, label="Payment")
        recip_addr = self._validate_user_recipient_address(body.get("recipient_address"))
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Pocket step number", 1, 10_000_000_000)

        if body.get("signed_fee_nah") is not None:
            sig_fee = parse_strict_int(body.get("signed_fee_nah"), "Quoted fee", 0, MAX_CIRCULATING_NAHS)
        else:
            sig_fee = compute_pocket_send_fee_nah(amt, cfg.send_fee_ppm, 0)[2]
        validate_stateless_pocket_fee_range(amt, sig_fee, cfg.send_fee_ppm, 0)

        raw_sender = body.get("sender_address") or body.get("user_address")
        clean_s, _, now_ts = verify_user_auth_address(
            raw_sender, self.forbidden_user_addresses(), body,
            lambda addr, ts: (
                f"nah_pocket_send_{PROTOCOL_TAG_V}|{addr}|{recip_addr}|"
                f"{amt}|{sig_fee}|{auth_nonce}|{ts}"
            ),
            self.channel_pubkey32,
            field_name="Sender address",
        )
        if clean_s == recip_addr:
            raise ValueError("Sender and recipient Pocket addresses must be different")

        check_rate_limit(self._addr_buckets, clean_s, cfg.wallet_tx_limit_per_min)
        if amt < int(cfg.pocket_micro_tx_threshold_nah):
            check_rate_limit(self._micro_buckets, clean_s, cfg.pocket_micro_tx_limit_per_min)

        with self.db.write_tx() as cur:
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, clean_s, amt + sig_fee, now_ts, auth_nonce=auth_nonce
            )
            loc_fee, _, tot_fee = resolve_pocket_send_fees(
                amt, sig_fee, int(p_row["nah_balance"]), cfg.send_fee_ppm, 0
            )
            self.db.assert_recipient_pocket_can_receive_ro(cur, recip_addr, amt, cfg)

            new_s_bal = self.db.debit_pocket_balance_db(
                cur, clean_s, amt + tot_fee, cfg, now_ts, bump_nonce=True
            )
            new_r_bal = self.db.credit_pocket_balance_db(
                cur, recip_addr, amt, cfg, now_ts,
                enforce_floor=True, allow_over_cap=False,
            )
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(
                cur, now_ts, cfg.prep_lock_seconds
            ):
                raise ValueError("Station Vault 1-for-1 reserve check failed — transfer aborted")

            rcpt = self.db.record_signed_transfer(
                cur, "", clean_s, recip_addr, amt, loc_fee,
                "POCKET_TO_POCKET", self._channel_priv32, now_ts,
            )
            p_sync = self.db.read_pocket_sync_state(cur, clean_s)

        return {
            "receipt": rcpt,
            "sender_balance_nah": new_s_bal,
            "recipient_balance_nah": new_r_bal,
            "pocket_sync": p_sync,
        }

    def register_pocket_deposit(self, body):
        """Registers a 0-conf or confirmed L1 Vault deposit using input-signature ownership proof."""
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        eff_tip = self.node.require_synced_tip()

        dep_vout = parse_strict_int(body.get("vout", 1), "Deposit output number", 0, 63)
        amt = parse_strict_int(body.get("amount_nah"), "Deposit amount", 1, MAX_CIRCULATING_NAHS)
        raw_hex = str(body.get("raw_tx_hex") or "").strip().lower()
        if not raw_hex and body.get("txid"):
            tx_hint = parse_strict_hex(body.get("txid"), 32, "Deposit transaction ID").hex()
            raw_hex = self.node.get_raw_tx_hex(tx_hint) or ""
        if not raw_hex:
            raise ValueError("Signed deposit raw_tx_hex is required to prove coin ownership")

        parsed_tx = parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
        raw_dep_addr = body.get("depositor_address") or body.get("user_address")
        clean_dep, pk_dep32, now_ts = verify_user_auth_address(
            raw_dep_addr, self.forbidden_user_addresses(), body,
            lambda addr, ts: (
                f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{addr}|"
                f"{parsed_tx['txid']}:{dep_vout}|{amt}|{ts}"
            ),
            self.channel_pubkey32,
            field_name="Depositor address",
        )
        check_rate_limit(self._addr_buckets, clean_dep, cfg.wallet_tx_limit_per_min)

        dep_info = verify_and_extract_l1_deposit_tx(
            raw_hex, dep_vout, amt, self.vault_pubkey32,
            current_height=eff_tip, current_time=now_ts, parsed_tx=parsed_tx,
        )
        prevouts = self.node.resolve_tx_input_prevouts(parsed_tx)
        _, owner_tx, owner_vo = find_verified_deposit_owner_input(
            raw_hex, pk_dep32, prevouts, parsed_tx=parsed_tx
        )
        dep_info["owner_input_txid"] = owner_tx
        dep_info["owner_input_vout"] = owner_vo

        vault_spk = p2tr_spk(self.vault_pubkey32)
        insp = self.node.inspect_funding_outpoint(
            dep_info["txid"], dep_vout, vault_spk, dep_info["sats_value"], amt
        )
        state = insp["state"]
        if state == "UNAVAILABLE":
            raise ValueError("Bitcoin node or explorer is temporarily unreachable — retry in a few seconds")
        if state == "CONFIRMED_MISMATCH":
            raise ValueError("Confirmed on-chain deposit output amount does not match requested nah amount")

        confirmed_active = (state == "CONFIRMED_MATCH")
        coin_unspent = True

        if state == "SPENT":
            tx_st = self.node.get_tx_status(dep_info["txid"])
            bh = int(tx_st.get("block_height") or 0) if isinstance(tx_st, dict) else 0
            confs = int(tx_st.get("confirmations") or 0) if isinstance(tx_st, dict) else 0
            if confs < MIN_L1_CONFIRMATIONS:
                raise ValueError("Deposit output is not yet finalized at 3 Bitcoin confirmations")
            n_amt, n_known, _ = self.node.resolve_confirmed_outpoint_nah(
                dep_info["txid"], dep_vout, block_height=bh, parsed_tx=parsed_tx
            )
            if not n_known or int(n_amt) != amt:
                raise ValueError("Confirmed on-chain deposit nah amount could not be verified")
            confirmed_active = True
            coin_unspent = False
        elif state == "MISSING":
            self.node.broadcast_or_raise(raw_hex, label="Deposit transaction")

        with self.db.write_tx() as cur:
            dep_row, idempotent = self.db.register_l1_deposit_db(
                cur, secrets.token_hex(16), dep_info, clean_dep, raw_hex,
                cfg, now_ts, station_priv32=self._channel_priv32,
                coin_unspent_on_l1=coin_unspent,
                confirmed_active=confirmed_active,
                dual_lock_sec=cfg.prep_lock_seconds,
            )
            p_sync = self.db.read_pocket_sync_state(cur, clean_dep)

        return {
            "deposit": dep_row,
            "already_registered": bool(idempotent),
            "pocket_sync": p_sync,
            "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    # === 3. POCKET LOCKED PAYMENTS (HTLC OFFER, CLAIM & REFUND) ===
    def offer_pocket_htlc(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()

        deliver_nah = parse_strict_int(
            body.get("amount_nah"), "Locked-payment amount", cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
        )
        enforce_payment_nah_cap(deliver_nah, cfg.max_payment_nahs, cfg.cold_wallet_url, label="Locked payment")
        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Pocket step number", 1, 10_000_000_000)
        req_fee_nah = (
            parse_strict_int(body.get("signed_fee_nah"), "Quoted fee", 0, MAX_CIRCULATING_NAHS)
            if body.get("signed_fee_nah") is not None else None
        )

        raw_sender = body.get("sender_address") or body.get("user_address")
        clean_s = validate_distinct_user_p2tr(
            raw_sender, self.forbidden_user_addresses(), field_name="Sender address"
        )
        pk_s32 = decode_p2tr_address(clean_s)

        with self.db.read_cursor() as rcur:
            p_ro = rcur.execute("SELECT nah_balance FROM pockets WHERE address = ?", (clean_s,)).fetchone()
            p_bal_ro = int(p_ro[0]) if p_ro is not None else 0

        plan = self.resolve_outbound_htlc_target(
            body, clean_s, deliver_nah, btc_tip, int(time.time()),
            source_type="POCKET", base_fee_ppm=cfg.send_fee_ppm,
            pocket_balance_nah=p_bal_ro, signed_fee_nah=req_fee_nah,
        )
        tot_debit = int(plan["total_debit_nah"])
        tot_fee = tot_debit - deliver_nah
        up_cltv = int(plan["upstream_cltv"])

        now_ts = verify_htlc_target_auth(
            pk_s32, body,
            plan["final_recipient_channel_id"], plan["final_recipient_address"],
            plan["dest_station_url"],
            lambda tgt, ts: (
                f"nah_pocket_htlc_offer_{PROTOCOL_TAG_V}|{clean_s}|{tgt}|{deliver_nah}|"
                f"{tot_fee}|{ph_hex}|{up_cltv}|{auth_nonce}|{ts}"
            ),
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, clean_s, cfg.wallet_tx_limit_per_min)
        if deliver_nah < int(cfg.pocket_micro_tx_threshold_nah):
            check_rate_limit(self._micro_buckets, clean_s, cfg.pocket_micro_tx_limit_per_min)

        route_id = secrets.token_hex(16)
        with self.db.write_tx() as cur:
            p_live = self.db.assert_pocket_ready_for_spend(
                cur, clean_s, tot_debit, now_ts, auth_nonce=auth_nonce
            )
            loc_fee, br_fee, _ = resolve_pocket_send_fees(
                deliver_nah, tot_fee, int(p_live["nah_balance"]),
                cfg.send_fee_ppm, int(plan["bridge_fee_ppm"]),
            )
            self.db.debit_pocket_balance_db(
                cur, clean_s, deliver_nah + loc_fee + br_fee, cfg, now_ts, bump_nonce=True
            )
            lock_ack, init_st = self.db.insert_outbound_htlc_route_db(
                cur, route_id, "POCKET", clean_s, "",
                ph_hex, plan["target_channel_id"], plan["target_address"],
                plan["final_recipient_address"], plan["dest_station_url"],
                deliver_nah, plan["route_amount_nah"], loc_fee, br_fee,
                up_cltv, plan["downstream_cltv"],
                plan["forward_envelope_json"], plan["emit_lock_ack"],
                self._channel_priv32, cfg, now_ts,
            )
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(
                cur, now_ts, cfg.prep_lock_seconds
            ):
                raise ValueError("Station Vault 1-for-1 reserve check failed — locked payment aborted")
            p_sync = self.db.read_pocket_sync_state(cur, clean_s)

        out = {
            "route_id": route_id,
            "payment_hash_hex": ph_hex,
            "route_status": init_st,
            "deliver_nah": deliver_nah,
            "operator_fee_nah": loc_fee,
            "bridge_fee_nah": br_fee,
            "total_locked_nah": deliver_nah + loc_fee + br_fee,
            "cltv_expiry": up_cltv,
            "pocket_sync": p_sync,
        }
        if lock_ack is not None:
            out["lock_ack"] = lock_ack
        return out

    def claim_pocket_htlc(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()

        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        pre_b = parse_strict_hex(body.get("preimage_hex"), 32, "Payment unlock code")
        if sha256(pre_b).hex() != ph_hex:
            raise ValueError("Payment unlock code does not match payment lock ID")

        raw_recip = body.get("recipient_address") or body.get("user_address")
        clean_r, _, now_ts = verify_user_auth_address(
            raw_recip, self.forbidden_user_addresses(), body,
            lambda addr, ts: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{addr}|{ph_hex}|{pre_b.hex()}|{ts}",
            self.channel_pubkey32,
            field_name="Recipient address",
        )
        check_rate_limit(self._addr_buckets, clean_r, cfg.wallet_tx_limit_per_min)

        with self.db.write_tx() as cur:
            res = self.db.claim_pocket_htlc_db(
                cur, ph_hex, clean_r, pre_b, self._channel_priv32,
                now_ts, cfg=cfg, btc_tip=btc_tip,
            )
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(
                cur, now_ts, cfg.prep_lock_seconds
            ):
                raise ValueError("Station Vault liquidity is temporarily busy — retry in a few seconds")
            p_sync = self.db.read_pocket_sync_state(cur, clean_r)

        already = bool(res.pop("already_claimed", False))
        return {
            "receipt": res,
            "already_claimed": already,
            "pocket_sync": p_sync,
        }

    def refund_pocket_htlc(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()
        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()

        raw_sender = body.get("sender_address") or body.get("user_address")
        clean_s, _, now_ts = verify_user_auth_address(
            raw_sender, self.forbidden_user_addresses(), body,
            lambda addr, ts: f"nah_pocket_htlc_refund_{PROTOCOL_TAG_V}|{addr}|{ph_hex}|{ts}",
            self.channel_pubkey32,
            field_name="Sender address",
        )
        check_rate_limit(self._addr_buckets, clean_s, cfg.wallet_tx_limit_per_min)

        terms = {}
        with self.db.write_tx() as cur:
            rt = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
            if rt is None or rt["source_type"] != "POCKET" or rt["sender_address"] != clean_s:
                raise ValueError("No matching outgoing Pocket locked payment found for this wallet")
            if rt["route_status"] == "CANCELLED":
                p_sync = self.db.read_pocket_sync_state(cur, clean_s)
                return {
                    "payment_hash_hex": ph_hex,
                    "refunded": True,
                    "already_refunded": True,
                    "pocket_sync": p_sync,
                }
            has_down = self.db.has_active_downstream_channel_htlc_ro(cur, ph_hex)
            ready, reason, _ = evaluate_outbound_htlc_cancel_readiness(
                rt, btc_tip, now_ts,
                has_active_downstream_htlc=has_down,
                allow_already_cancelled=False,
            )
            if not ready:
                raise ValueError(reason)

            self.db.refund_pocket_route_db(cur, rt, now_ts, cfg=cfg, out_terms=terms)
            p_sync = self.db.read_pocket_sync_state(cur, clean_s)

        return {
            "payment_hash_hex": ph_hex,
            "refunded": True,
            "already_refunded": False,
            "settlement": terms,
            "pocket_sync": p_sync,
        }

    # === 4. BITCOIN L1 POCKET WITHDRAWALS (STANDARD & ZERO-BTC SPONSORED) ===
    def _revert_rejected_withdrawal(self, wid, b_res, cfg):
        rb_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            w_row = rcur.execute("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)).fetchone()
        if w_row is None:
            return
        v_metas = json.loads(w_row["vault_inputs_meta_json"] or "[]")
        vs_metas = json.loads(w_row["vault_sat_inputs_meta_json"] or "[]")
        u_ops = json.loads(w_row["user_sat_outpoints_json"] or "[]")

        unspent_vn = [
            vm for vm in v_metas
            if (self.node.get_live_outpoint(vm["txid"], vm["vout"], include_mempool=True) or {}).get("unspent")
        ]
        unspent_vs = [
            sm for sm in vs_metas
            if (self.node.get_live_outpoint(sm["txid"], sm["vout"], include_mempool=True) or {}).get("unspent")
        ]
        unspent_uo = []
        user_conflict = bool(b_res.get("conflict"))
        for uop in u_ops:
            tl, vi = extract_utxo_txid_vout(uop)
            if not tl or vi < 0:
                continue
            live = self.node.get_live_outpoint(tl, vi, include_mempool=True)
            if isinstance(live, dict) and live.get("unspent"):
                unspent_uo.append(f"{tl}:{vi}")
            elif isinstance(live, dict) and not live.get("unspent"):
                user_conflict = True

        with self.db.write_tx() as cur:
            self.db.revert_evicted_withdrawal_db(
                cur, w_row, unspent_vn, user_conflict, rb_ts,
                unspent_vault_sat_meta=unspent_vs, cfg=cfg,
                unspent_user_sat_ops=unspent_uo,
            )

    def prepare_pocket_withdrawal(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        self.node.require_synced_tip()

        amt = parse_strict_int(
            body.get("amount_nah"), "Withdrawal amount", cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS
        )
        fee_sats = parse_strict_int(
            body.get("fee_sats"), "Bitcoin network fee", MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS
        )
        u_pairs = parse_user_outpoint_list(
            body.get("user_sat_outpoints"),
            max_inputs=MAX_USER_SAT_INPUTS_PER_WITHDRAW,
            item_label="BTC fee coin",
        )
        ops_csv = ",".join(f"{t}:{v}" for t, v in u_pairs)
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Pocket step number", 1, 10_000_000_000)

        clean_u, pk_user32, now_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(), body,
            lambda addr, ts: (
                f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{addr}|{amt}|"
                f"{fee_sats}|{ops_csv}|{auth_nonce}|{ts}"
            ),
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, clean_u, cfg.wallet_tx_limit_per_min)

        verified_u_sats = self.node.verify_user_pure_btc_inputs(clean_u, body.get("user_sat_outpoints"))
        fees = self.node.get_fee_estimates()
        st_exit_fee = effective_pocket_exit_fee_sats(cfg)

        wid = secrets.token_hex(16)
        lock_exp = now_ts + int(cfg.prep_lock_seconds)

        with self.db.write_tx() as cur:
            self.db.sweep_expired_locks(cur, now_ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, clean_u, amt, now_ts, auth_nonce=auth_nonce,
                check_withdraw_cooldown=True, check_inflight_withdrawal=True,
            )
            cur_bal = int(p_row["nah_balance"])
            self.db.enforce_pocket_balance_rules(
                cur, clean_u, cur_bal, cur_bal - amt, cfg, allow_over_cap=True
            )
            for us in verified_u_sats:
                self.db.assert_user_outpoint_available(cur, us["outpoint"], now_ts, caller_addr=clean_u)

            v_list = self._select_and_lock_vault_packets_db(
                cur, amt, now_ts,
                max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
                confirmed_only=False, lock_until=lock_exp,
            )
            peel_min = self._resolve_carrier_peel_min_ro(cur, now_ts, cfg)
            plan = build_vault_withdraw_tx(
                v_list, verified_u_sats, pk_user32, self.vault_pubkey32,
                amt, fee_sats, station_fee_sats=st_exit_fee,
                min_relay_feerate=cfg.relay_feerate_floor(),
                peel_threshold_sats=peel_min,
            )
            assert_ceremony_fee_meets_network(
                plan["user_paid_fee_sats"], plan["vsize"], fees["half_hour_sat_vb"],
                min_mempool_rate=fees["minimum_sat_vb"],
                min_relay_feerate=cfg.relay_feerate_floor(),
                floor_sats=MIN_WITHDRAW_FEE_SATS,
                action_label="Bitcoin withdrawal",
            )

            u_ops = [u["outpoint"] for u in verified_u_sats]
            v_ops = [v["outpoint"] for v in v_list]
            max_d = max((int(v.get("mempool_depth", 0)) for v in v_list), default=0)
            v_chg_nah = sum(int(c["nah_amount"]) for c in plan["vault_nah_change_outputs"])
            sat_rec_j = (
                json.dumps(plan["vault_sat_recycle_output"], separators=(",", ":"))
                if plan["vault_sat_recycle_output"] is not None else ""
            )

            self.db.lock_user_outpoints_db(
                cur, clean_u, u_ops, lock_exp,
                withdrawal_id=wid, verified_owner=1, now_ts=now_ts,
            )
            cur.execute(
                "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, "
                "operator_fee_nah, vault_change_nah, fee_sats, station_fee_sats, is_sponsored, "
                "user_sat_outpoints_json, vault_sat_outpoints_json, vault_sat_inputs_meta_json, "
                "vault_outpoints_json, vault_inputs_meta_json, vault_nah_changes_json, "
                "vault_sat_recycle_json, vault_next_depth, txid, inputs_json, outputs_json, "
                "sighashes_vault_json, sighashes_user_json, raw_tx_hex, status, expires_at, created_at) "
                "VALUES (?, ?, ?, 0, ?, ?, ?, 0, ?, '[]', '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 'PREPARED', ?, ?)",
                (
                    wid, clean_u, amt, v_chg_nah,
                    int(plan["user_paid_fee_sats"]), int(plan["station_fee_sats"]),
                    json.dumps(u_ops, separators=(",", ":")),
                    json.dumps(v_ops, separators=(",", ":")),
                    json.dumps(v_list, separators=(",", ":")),
                    json.dumps(plan["vault_nah_change_outputs"], separators=(",", ":")),
                    sat_rec_j, max_d + 1, plan["txid"],
                    json.dumps(
                        [[t, int(v), int(val), bytes(spk).hex(), int(sq)] for t, v, val, spk, sq in plan["inputs"]],
                        separators=(",", ":"),
                    ),
                    json.dumps(
                        [[int(val), bytes(spk).hex()] for val, spk in plan["outputs"]],
                        separators=(",", ":"),
                    ),
                    json.dumps(plan["sighashes_vault"], separators=(",", ":")),
                    json.dumps(plan["sighashes_user"], separators=(",", ":")),
                    lock_exp, now_ts,
                ),
            )

        return {
            "withdrawal_id": wid,
            "txid": plan["txid"],
            "unsigned_hex": plan["unsigned_hex"],
            "sighashes_user": plan["sighashes_user"],
            "amount_nah": amt,
            "vsize": int(plan["vsize"]),
            "user_paid_fee_sats": int(plan["user_paid_fee_sats"]),
            "station_fee_sats": int(plan["station_fee_sats"]),
            "expires_at": lock_exp,
            "fee_summary": compute_fee_summary(
                amt, 0, int(plan["user_paid_fee_sats"]),
                int(plan["station_fee_sats"]), "POCKET_WITHDRAW",
            ),
        }

    def confirm_pocket_withdrawal(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        self.node.require_synced_tip()
        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()

        with self.db.read_cursor() as rcur:
            w_ro = rcur.execute(
                "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)
            ).fetchone()
        if w_ro is None:
            raise ValueError("Prepared withdrawal was not found or expired")

        pk_user32 = decode_p2tr_address(w_ro["user_address"])
        now_ts = verify_schnorr_auth_payload(
            pk_user32, body,
            lambda ts: f"nah_withdraw_conf_{PROTOCOL_TAG_V}|{wid}|{w_ro['txid']}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, w_ro["user_address"], cfg.wallet_tx_limit_per_min)

        if w_ro["status"] in ("BROADCASTING", "COMPLETED", "CONFIRMED_L1"):
            with self.db.read_cursor() as rcur:
                p_sync = self.db.read_pocket_sync_state(rcur, w_ro["user_address"])
            return {
                "withdrawal_id": wid,
                "txid": w_ro["txid"],
                "status": w_ro["status"],
                "already_confirmed": True,
                "pocket_sync": p_sync,
            }

        if w_ro["status"] != "PREPARED" or int(w_ro["expires_at"]) <= now_ts:
            self.db.sweep_expired_locks_committed(now_ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)
            raise ValueError("Prepared withdrawal expired — prepare a fresh withdrawal")

        txid, signed_hex = verify_and_assemble_signed_withdrawal(
            w_ro, body, self._vault_priv32, self.vault_pubkey32
        )

        with self.db.write_tx() as cur:
            live = cur.execute(
                "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)
            ).fetchone()
            if live is None or live["status"] != "PREPARED" or int(live["expires_at"]) <= now_ts:
                raise ValueError("Prepared withdrawal expired — prepare a fresh withdrawal")

            amt = int(live["amount_nah"])
            self.db.assert_pocket_ready_for_spend(
                cur, live["user_address"], amt, now_ts,
                check_withdraw_cooldown=True, check_inflight_withdrawal=False,
            )
            self.db.debit_pocket_balance_db(
                cur, live["user_address"], amt, cfg, now_ts, bump_nonce=True
            )
            sat_rec = (
                json.loads(live["vault_sat_recycle_json"])
                if live["vault_sat_recycle_json"] else None
            )
            self.db.spend_and_recycle_vault_coins_db(
                cur, txid, now_ts,
                vault_ops=json.loads(live["vault_outpoints_json"]),
                user_ops=json.loads(live["user_sat_outpoints_json"]),
                nah_changes=json.loads(live["vault_nah_changes_json"] or "[]"),
                sat_recycle=sat_rec,
                next_depth=int(live["vault_next_depth"]),
                trusted_internal=1, confirmed_l1=0, origin_id=wid,
            )
            cur.execute(
                "UPDATE pending_withdrawals SET raw_tx_hex = ?, status = 'BROADCASTING', expires_at = 0 "
                "WHERE withdrawal_id = ? AND status = 'PREPARED'",
                (signed_hex, wid),
            )
            rcpt = self.db.record_signed_transfer(
                cur, wid, live["user_address"], live["user_address"],
                amt, 0, "POCKET_WITHDRAW", self._channel_priv32, now_ts,
                station_fee_sats=(
                    int(live["station_fee_sats"])
                    if int(live["station_fee_sats"]) >= INTERNAL_CARRIER_SATS else 0
                ),
            )
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(
                cur, now_ts, cfg.prep_lock_seconds
            ):
                raise ValueError("Station Vault 1-for-1 reserve check failed")
            p_sync = self.db.read_pocket_sync_state(cur, live["user_address"])

        b_res = self.node.broadcast_raw_tx(signed_hex)
        if b_res["accepted"]:
            with self.db.write_tx() as cur:
                cur.execute(
                    "UPDATE pending_withdrawals SET status = 'COMPLETED' "
                    "WHERE withdrawal_id = ? AND status = 'BROADCASTING'",
                    (wid,),
                )
            final_st = "COMPLETED"
        elif not b_res["transient"]:
            self._revert_rejected_withdrawal(wid, b_res, cfg)
            raise ValueError(
                f"Bitcoin withdrawal broadcast was rejected: {b_res['error'] or 'rejected'}"
            )
        else:
            final_st = "BROADCASTING"

        return {
            "withdrawal_id": wid,
            "txid": txid,
            "raw_tx_hex": signed_hex,
            "status": final_st,
            "receipt": rcpt,
            "pocket_sync": p_sync,
            "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    def cancel_pocket_withdrawal(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()

        with self.db.read_cursor() as rcur:
            w_ro = rcur.execute(
                "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)
            ).fetchone()
        if w_ro is None:
            return {"withdrawal_id": wid, "cancelled": True}

        pk_user32 = decode_p2tr_address(w_ro["user_address"])
        now_ts = verify_schnorr_auth_payload(
            pk_user32, body,
            lambda ts: f"nah_withdraw_cancel_{PROTOCOL_TAG_V}|{wid}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, w_ro["user_address"], cfg.wallet_tx_limit_per_min)

        with self.db.write_tx() as cur:
            live = cur.execute(
                "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (wid,)
            ).fetchone()
            if live is None:
                return {"withdrawal_id": wid, "cancelled": True}
            if live["status"] != "PREPARED":
                raise ValueError(f"Withdrawal is already {live['status']} and cannot be cancelled")

            self.db.unlock_vault_outpoints_db(
                cur,
                json.loads(live["vault_outpoints_json"] or "[]"),
                json.loads(live["vault_sat_outpoints_json"] or "[]"),
            )
            cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
            self.db.apply_pocket_cooldown_db(
                cur, live["user_address"],
                now_ts + CANCEL_WITHDRAW_COOLDOWN_SECONDS, now_ts,
                full_cooldown=False, cfg=cfg,
            )
            cur.execute(
                "DELETE FROM pending_withdrawals WHERE withdrawal_id = ? AND status = 'PREPARED'",
                (wid,),
            )
        return {"withdrawal_id": wid, "cancelled": True}

    def execute_sponsored_withdrawal(self, body):
        """1-round zero-BTC Bitcoin withdrawal paying network & service fees in nah."""
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        self.node.require_synced_tip()

        if int(cfg.sponsored_nah_per_ksat) <= 0:
            raise ValueError(
                "Zero-BTC sponsored withdrawals are disabled on this Station — attach a BTC fee coin instead"
            )

        amt = parse_strict_int(
            body.get("amount_nah"), "Withdrawal amount", cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS
        )
        max_fee_nah = parse_strict_int(
            body.get("max_sponsored_fee_nah"), "Maximum nah fee limit", 1, MAX_CIRCULATING_NAHS
        )
        auth_nonce = parse_strict_int(body.get("auth_nonce"), "Pocket step number", 1, 10_000_000_000)

        clean_u, pk_user32, now_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(), body,
            lambda addr, ts: (
                f"nah_withdraw_spons_{PROTOCOL_TAG_V}|{addr}|{amt}|"
                f"{max_fee_nah}|{auth_nonce}|{ts}"
            ),
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, clean_u, cfg.wallet_tx_limit_per_min)

        fees = self.node.get_fee_estimates()
        half_rate = float(fees["half_hour_sat_vb"])
        if half_rate > float(cfg.sponsored_max_feerate):
            raise ValueError(
                f"Bitcoin network feerate ({half_rate:.2f} sat/vB) is above this Station's "
                f"zero-BTC sponsorship limit ({cfg.sponsored_max_feerate:.2f} sat/vB)"
            )

        wid = secrets.token_hex(16)
        with self.db.write_tx() as cur:
            self.db.sweep_expired_locks(cur, now_ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)
            self.db.assert_pocket_ready_for_spend(
                cur, clean_u, amt + 1, now_ts, auth_nonce=auth_nonce,
                check_withdraw_cooldown=True, check_inflight_withdrawal=True,
            )

            v_list = self._select_and_lock_vault_packets_db(
                cur, amt, now_ts,
                max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
                confirmed_only=False,
            )
            free_sats = self.db.query_unlocked_confirmed_sats_ro(cur, now_ts)
            u_tot_sats = sum(int(s["sats_value"]) for s in free_sats)
            bond_sats = (
                self.db.vault_bond_sats_ro(cur, include_trusted_mempool=False)
                if cfg.public_url else None
            )
            min_bond_s = int(cfg.min_peer_bond_sats) if cfg.public_url else 0

            sat_pick = select_sponsored_sat_inputs(
                free_sats, v_list, half_rate,
                min_relay_feerate=cfg.relay_feerate_floor(),
                protected_sat_floor=cfg.protected_vault_sat_floor(),
                total_vault_bond_sats=bond_sats,
                min_peer_bond_sats=min_bond_s,
            )
            if not sat_pick:
                raise ValueError(
                    "Station spare BTC fee reserve is temporarily low — attach a BTC fee coin or retry shortly"
                )

            exact_est = estimate_exact_sponsored_withdraw_fee_sats(
                v_list, sat_pick, self.vault_pubkey32, amt, half_rate,
                usable_sats=u_tot_sats,
                protected_sat_floor=cfg.protected_vault_sat_floor(),
                total_vault_bond_sats=bond_sats,
                min_peer_bond_sats=min_bond_s,
                min_relay_feerate=cfg.relay_feerate_floor(),
            )
            if exact_est is None:
                raise ValueError("Station spare BTC fee reserve cannot cover this zero-BTC withdrawal right now")

            surge_bps = self.db.get_decayed_surge_bps(cur, now_ts)
            exit_fee = effective_pocket_exit_fee_sats(cfg)
            spons_q = compute_sponsored_exit_quote(
                exact_est["recommended_fee_sats"], exit_fee,
                cfg.sponsored_nah_per_ksat, u_tot_sats,
                cfg.protected_vault_sat_floor(),
                surge_bps=surge_bps,
                picked_sats=sum(int(s["sats_value"]) for s in sat_pick),
                total_vault_bond_sats=bond_sats,
                min_peer_bond_sats=min_bond_s,
            )
            if not spons_q["available"]:
                raise ValueError("Zero-BTC withdrawal is temporarily unavailable to protect Station Vault reserves")

            spons_fee_nah = int(spons_q["sponsored_fee_nah"])
            if spons_fee_nah > max_fee_nah:
                raise ValueError(
                    f"Sponsored withdrawal fee ({spons_fee_nah:,} nah) exceeds your maximum "
                    f"({max_fee_nah:,} nah) — refresh your quote and confirm again"
                )

            self.db.debit_pocket_balance_db(
                cur, clean_u, amt + spons_fee_nah, cfg, now_ts, bump_nonce=True
            )
            tx_plan = build_sponsored_withdraw_tx(
                v_list, sat_pick, pk_user32, self.vault_pubkey32,
                amt, half_rate, self._vault_priv32,
                min_vault_sat_change=int(exact_est["min_vault_sat_change"]),
                min_relay_feerate=cfg.relay_feerate_floor(),
            )

            sat_metas = [pack_sat_input_meta(s) for s in sat_pick]
            max_d = max((int(v.get("mempool_depth", 0)) for v in v_list), default=0)
            v_chg_nah = sum(int(c["nah_amount"]) for c in tx_plan["vault_nah_change_outputs"])
            sat_chg_j = (
                json.dumps(tx_plan["vault_sat_change_output"], separators=(",", ":"))
                if tx_plan["vault_sat_change_output"] is not None else ""
            )

            self.db.spend_and_recycle_vault_coins_db(
                cur, tx_plan["txid"], now_ts,
                vault_ops=tx_plan["spent_nah_outpoints"],
                sat_ops=tx_plan["spent_sat_outpoints"],
                nah_changes=tx_plan["vault_nah_change_outputs"],
                sat_recycle=tx_plan["vault_sat_change_output"],
                next_depth=max_d + 1, trusted_internal=1, confirmed_l1=0, origin_id=wid,
            )
            cur.execute(
                "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, "
                "operator_fee_nah, vault_change_nah, fee_sats, station_fee_sats, is_sponsored, "
                "user_sat_outpoints_json, vault_sat_outpoints_json, vault_sat_inputs_meta_json, "
                "vault_outpoints_json, vault_inputs_meta_json, vault_nah_changes_json, "
                "vault_sat_recycle_json, vault_next_depth, txid, inputs_json, outputs_json, "
                "sighashes_vault_json, sighashes_user_json, raw_tx_hex, status, expires_at, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 0, 1, '[]', ?, ?, ?, ?, ?, ?, ?, ?, '[]', '[]', '[]', '[]', ?, 'BROADCASTING', 0, ?)",
                (
                    wid, clean_u, amt, spons_fee_nah, v_chg_nah,
                    int(tx_plan["effective_fee_sats"]),
                    json.dumps(tx_plan["spent_sat_outpoints"], separators=(",", ":")),
                    json.dumps(sat_metas, separators=(",", ":")),
                    json.dumps(tx_plan["spent_nah_outpoints"], separators=(",", ":")),
                    json.dumps(v_list, separators=(",", ":")),
                    json.dumps(tx_plan["vault_nah_change_outputs"], separators=(",", ":")),
                    sat_chg_j, max_d + 1, tx_plan["txid"], tx_plan["raw_hex"], now_ts,
                ),
            )
            cur.execute(
                "UPDATE station_metrics SET "
                "lifetime_vault_miner_fees_sats = lifetime_vault_miner_fees_sats + ? WHERE id = 1",
                (EXTERNAL_CARRIER_SATS + int(tx_plan["effective_fee_sats"]),),
            )
            self.db.ratchet_surge_bps_db(cur, now_ts)
            self.db.apply_pocket_cooldown_db(
                cur, clean_u, now_ts + SPONSORED_WITHDRAW_COOLDOWN_SECONDS,
                now_ts, full_cooldown=False, cfg=cfg,
            )
            rcpt = self.db.record_signed_transfer(
                cur, wid, clean_u, clean_u, amt, spons_fee_nah,
                "SPONSORED_WITHDRAW", self._channel_priv32, now_ts,
            )
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(
                cur, now_ts, cfg.prep_lock_seconds
            ):
                raise ValueError("Station Vault 1-for-1 reserve check failed")
            p_sync = self.db.read_pocket_sync_state(cur, clean_u)

        b_res = self.node.broadcast_raw_tx(tx_plan["raw_hex"])
        if b_res["accepted"]:
            with self.db.write_tx() as cur:
                cur.execute(
                    "UPDATE pending_withdrawals SET status = 'COMPLETED' "
                    "WHERE withdrawal_id = ? AND status = 'BROADCASTING'",
                    (wid,),
                )
            final_st = "COMPLETED"
        elif not b_res["transient"]:
            self._revert_rejected_withdrawal(wid, b_res, cfg)
            raise ValueError(
                f"Sponsored Bitcoin withdrawal broadcast was rejected: {b_res['error'] or 'rejected'}"
            )
        else:
            final_st = "BROADCASTING"

        return {
            "withdrawal_id": wid,
            "txid": tx_plan["txid"],
            "raw_tx_hex": tx_plan["raw_hex"],
            "status": final_st,
            "sponsored_fee_nah": spons_fee_nah,
            "fee_sats": int(tx_plan["effective_fee_sats"]),
            "receipt": rcpt,
            "pocket_sync": p_sync,
            "confirmations_required": MIN_L1_CONFIRMATIONS,
        }


__all__ = ["StationBank"]


if __name__ == "__main__":
    print(f"nah_back_bank.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
