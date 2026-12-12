#!/usr/bin/env python3
"""
nah_back_accounts.py (v8.0 — 2-of-2 Self-Custody Accounts, Steps, HTLCs & Closes)
2-of-2 self-custody account coordinator mixin (AccountsCoordinatorMixin)
inherited by StationBank: handles zero-secret-nonce-on-disk single-funded and
crash-safe carrier-accreting shared-funding (receiving-room) account opens,
3-confirmation conflict guards against 0-conf eviction-revival double-spends,
stale-backup proof holds, free-Vault-verified instant 2-of-2-to-Pocket
payments, Pocket-to-2-of-2 refills, anti-jamming and lock-receipt-symmetric
locked-payment transitions, race-guarded fee-bumpable mutual closes with exact
service-fee accounting, address-scoped squatter-proof RBF-capable unactivated
deposit refunds, and Station-signed recovery backup exports.
Requires Files 1..3 and 6 (keys, rules, signing, recovery).
"""

import json
import secrets
import time

from nah_back_keys import (
    BIP125_MIN_RBF_DELTA, BRIDGE_MIN_CLTV_GAP, CHANNEL_BACKUP_DOMAIN_TAG,
    DEFAULT_MIN_CHANNEL_HTLC_NAH, DEFAULT_MIN_TRANSFER_NAH,
    HTLC_CHANNEL_MIN_CLTV_GAP, HTLC_POCKET_MIN_CLTV_GAP,
    MAX_CHANNEL_FUNDING_SATS, MAX_CIRCULATING_NAHS, MAX_DUAL_OPEN_FEE_SATS,
    MAX_SAFE_FEE_SATS, MAX_USER_SAT_INPUTS_PER_WITHDRAW, MIN_CHANNEL_SATS,
    MIN_CLOSE_FEE_SATS, MIN_L1_CONFIRMATIONS, PROTOCOL_TAG_V, RUNE_BLOCK,
    STATION_VERSION, TERMINAL_CHANNEL_STATUSES, TERMINAL_CHANNEL_STATUSES_SQL,
    confirmed_depth, decode_p2tr_address, derive_station_rev_pair,
    encode_bech32m_p2tr, export_station_revocation_history, is_hex64, lift_x,
    musig2_key_agg, parse_optional_user_p2tr, parse_strict_hex,
    parse_strict_int, schnorr_sign, sha256, tagged_hash,
    validate_distinct_pubnonces, validate_distinct_user_p2tr,
    verify_raw_funding_tx_bytes,
)
from nah_back_rules import (
    append_change_candidate_json, check_rate_limit, compute_fee_summary,
    compute_operator_fee_nah, compute_por_lease_headroom_nah,
    compute_refund_vtx_id, effective_channel_close_fee_sats,
    effective_channel_fee_ppm, enforce_channel_nah_cap,
    enforce_payment_nah_cap, extract_utxo_txid_vout, pack_vault_input_meta,
    parse_refund_candidates_json, route_has_lock_ack,
    validate_ceremony_fee_sats, validate_inbound_htlc_cltv,
    verify_htlc_target_auth, verify_schnorr_auth_payload,
    verify_user_auth_address,
)
from nah_back_signing import (
    StaleBackupStateError, build_channel_sovereign_exit_kit,
    build_cooperative_close_tx, build_dual_funding_open_tx,
    build_mirrored_commitments, compute_user_ceremony_min_fee_sats,
    create_single_sig_musig_session, create_state_step_musig_session,
    plan_channel_pocket_refill, plan_htlc_collapse_transition,
    pop_and_parse_step_session, rebuild_channel_commitments,
    sign_open_state0_commitments, validate_channel_htlc_cancel_state,
    verify_and_assemble_signed_dual_open, verify_and_sign_commitment_step,
    verify_and_sign_coop_or_refund_tx, verify_and_sign_state0_confirm,
    verify_stale_proof_session_request,
)
from nah_back_recovery import (
    CANCEL_DUAL_OPEN_COOLDOWN_SECONDS, EVICTION_PENALTY_SECONDS,
    PRESIGNED_TTL_SECONDS,
)

# ==============================================================================
# IMMUTABLE & TIMING CONSTANTS
# ==============================================================================
FUNDING_UNSPENT_CACHE_TTL_SEC = 4.0
FUNDING_UNSPENT_CACHE_MAX = 4_096
DUAL_OPEN_PREP_LIMIT_PER_MIN = 8


def min_channel_htlc_floor(cfg):
    if cfg is None:
        return max(DEFAULT_MIN_TRANSFER_NAH, DEFAULT_MIN_CHANNEL_HTLC_NAH)
    return max(int(cfg.min_transfer_nah), int(cfg.min_channel_htlc_nah))


def _parse_dual_open_user_inputs(body):
    raw_list = body.get("user_inputs")
    if not isinstance(raw_list, list) or not (1 <= len(raw_list) <= MAX_USER_SAT_INPUTS_PER_WITHDRAW):
        raise ValueError(
            f"Select 1 to {MAX_USER_SAT_INPUTS_PER_WITHDRAW} confirmed wallet coins to fund this account"
        )
    pairs = []
    for item in raw_list:
        tx_low, vo_i = extract_utxo_txid_vout(item)
        if not tx_low or vo_i < 0:
            raise ValueError("Invalid wallet coin format (expected transaction_id:output_number)")
        if (tx_low, vo_i) in pairs:
            raise ValueError(f"Duplicate wallet coin {tx_low}:{vo_i} selected")
        pairs.append((tx_low, vo_i))
    return pairs


def _channel_backup_digest(ch_dict):
    msg = (
        f"nah_backup_{PROTOCOL_TAG_V}|{ch_dict['channel_id']}|{ch_dict['user_address']}|"
        f"{ch_dict['funding_txid']}:{int(ch_dict['funding_vout'])}|{int(ch_dict['state_num'])}|"
        f"{int(ch_dict['user_nah'])}|{int(ch_dict['station_nah'])}|"
        f"{int(ch_dict['htlc_amount_nah'])}|{ch_dict['latest_user_txid']}"
    )
    return tagged_hash(CHANNEL_BACKUP_DOMAIN_TAG, msg.encode("ascii"))


class AccountsCoordinatorMixin:
    """2-of-2 self-custody account lifecycle, off-chain payments, HTLCs & closes."""

    # === 1. FUNDING SPEND CACHE, COMMITMENT REBUILD & BACKUP EXPORTS ===
    def _invalidate_funding_unspent_cache(self, txid, vout):
        key = f"{str(txid or '').strip().lower()}:{int(vout)}"
        with self._funding_unspent_lock:
            self._funding_unspent_cache.pop(key, None)

    def _assert_channel_funding_unspent(self, ch_row):
        f_tx = str(ch_row["funding_txid"]).strip().lower()
        f_vo = int(ch_row["funding_vout"])
        key = f"{f_tx}:{f_vo}"
        now_m = time.monotonic()
        with self._funding_unspent_lock:
            exp_m = self._funding_unspent_cache.get(key, 0.0)
            if exp_m > now_m:
                self._funding_unspent_cache.move_to_end(key)
                return

        cands = [ch_row["latest_user_txid"], ch_row["latest_station_txid"], ch_row["closing_txid"]]
        sp_st, _, _ = self.node.check_outspend(f_tx, f_vo, candidate_txids=cands)
        if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
            self._invalidate_funding_unspent_cache(f_tx, f_vo)
            raise ValueError("This 2-of-2 account is already closing on Bitcoin — refresh your wallet")
        if sp_st != "UNSPENT":
            raise ValueError("Bitcoin spend check unavailable — try again in a moment")

        with self._funding_unspent_lock:
            self._funding_unspent_cache[key] = time.monotonic() + FUNDING_UNSPENT_CACHE_TTL_SEC
            self._funding_unspent_cache.move_to_end(key)
            while len(self._funding_unspent_cache) > FUNDING_UNSPENT_CACHE_MAX:
                self._funding_unspent_cache.popitem(last=False)

    def _assert_free_vault_for_channel_to_pocket_ro(self, cur, required_nah, now_ts, lock_sec):
        """Verifies unallocated Station Vault nah before converting 2-of-2 account balance into Pocket backing."""
        req = max(0, int(required_nah))
        if req <= 0:
            return
        free_v = max(0, self.db.effective_vault_nah(cur, now_ts, lock_sec) - self.db.total_pocket_liabilities(cur))
        if free_v < req:
            raise ValueError(
                f"Moving {req:,} nah from a 2-of-2 account into a Pocket requires {req:,} nah of "
                f"unallocated Station Vault liquidity to back the Pocket 1-for-1 on Bitcoin "
                f"({free_v:,} nah currently free) — try a smaller amount or close directly to Bitcoin"
            )

    def _parse_and_verify_open_ceremony_auth(
        self, body, rate_buckets, limit_per_min, msg_builder
    ):
        """Validates initial safety-lock key, distinct co-signing nonces, wallet auth, rate limits & lock sweeps."""
        u_rev0 = parse_strict_hex(
            body.get("user_revocation_pubkey_0"), 32, "Initial safety-lock public key"
        )
        if lift_x(u_rev0) is None:
            raise ValueError("Invalid initial safety-lock public key")
        r_u_txu = parse_strict_hex(
            body.get("user_pubnonce_tx_user_hex"), 66, "One-time co-signing code for your transaction"
        )
        r_u_txs = parse_strict_hex(
            body.get("user_pubnonce_tx_station_hex"), 66, "One-time co-signing code for Station transaction"
        )
        validate_distinct_pubnonces(r_u_txu, r_u_txs)

        user_addr, pk_user32, now_ts = verify_user_auth_address(
            body.get("user_address"), self._forbidden_user_addrs, body,
            lambda addr, ts: msg_builder(addr, ts, u_rev0, r_u_txu, r_u_txs),
            self.channel_pubkey32,
        )
        check_rate_limit(rate_buckets, user_addr, limit_per_min)
        self.nonce_ring.register(pk_user32, r_u_txu, r_u_txs)

        lock_sec = self._prep_lock_seconds()
        self.db.sweep_expired_locks_committed(now_ts, dual_lock_sec=lock_sec, cfg=self.cfg)
        return user_addr, pk_user32, now_ts, lock_sec, u_rev0, r_u_txu, r_u_txs

    def rebuild_channel_pair(self, ch_row):
        return rebuild_channel_commitments(
            ch_row, self.channel_pubkey32, self.vault_pubkey32, self.rev_seed32
        )

    @staticmethod
    def _assert_channel_open_for_step(ch_row):
        if ch_row is None:
            raise ValueError("2-of-2 account not found")
        st = ch_row["status"]
        if st == "STALE_BACKUP_HOLD":
            raise ValueError(
                "This 2-of-2 account is paused after a Station backup restore — "
                "withdraw directly on Bitcoin using your saved recovery file"
            )
        if st == "CONFIRMING_L1":
            raise ValueError("This 2-of-2 account is still waiting for 3 Bitcoin confirmations")
        if st != "ACTIVE":
            raise ValueError("This 2-of-2 account is already closing or closed — refresh your wallet")

    def query_address_channels_view(self, rcur, addr, now_ts):
        views = self.db.query_channel_views_for_address(
            rcur, addr, now_ts, backup_mode=False, cfg=self.cfg
        )
        for v in views:
            v["effective_fee_ppm"] = effective_channel_fee_ppm(v, self.cfg)
            v["effective_close_fee_sats"] = effective_channel_close_fee_sats(v, self.cfg)
            if v["status"] not in TERMINAL_CHANNEL_STATUSES and v["status"] not in ("PRESIGNED", "PRESIGNED_DUAL"):
                res_n = self.db.inbound_reserved_nah(rcur, v["channel_id"])
                v["inbound_reserved_nah"] = res_n
                v["available_inbound_nah"] = max(0, int(v["station_nah"]) - res_n)
            else:
                v["inbound_reserved_nah"] = 0
                v["available_inbound_nah"] = 0
        return views

    def get_channel_next_revpub(self, raw_channel_id):
        cid = parse_strict_hex(raw_channel_id, 16, "2-of-2 account ID").hex()
        with self.db.read_cursor() as rcur:
            ch = rcur.execute(
                "SELECT channel_id, state_num, status FROM channels WHERE channel_id = ?", (cid,)
            ).fetchone()
        if ch is None:
            raise ValueError("2-of-2 account not found")
        cur_st = int(ch["state_num"])
        _, cur_pub = derive_station_rev_pair(self.rev_seed32, cid, cur_st)
        _, next_pub = derive_station_rev_pair(self.rev_seed32, cid, cur_st + 1)
        return {
            "channel_id": cid,
            "state_num": cur_st,
            "next_state_num": cur_st + 1,
            "current_station_revocation_pubkey_hex": cur_pub.hex(),
            "next_station_revocation_pubkey_hex": next_pub.hex(),
            "status": ch["status"],
        }

    def export_signed_channel_backups(self, body):
        if not isinstance(body, dict):
            raise ValueError("Recovery backup request must be a JSON object")
        raw_cid = str(body.get("channel_id") or "").strip()
        filter_cid = parse_strict_hex(raw_cid, 16, "2-of-2 account ID").hex() if raw_cid else ""

        raw_addr = body.get("user_address") or body.get("address")
        ch_owner_addr = ""
        if filter_cid:
            with self.db.read_cursor() as rcur:
                ch_pre = rcur.execute(
                    "SELECT user_address FROM channels WHERE channel_id = ?", (filter_cid,)
                ).fetchone()
            if ch_pre is None:
                raise ValueError("2-of-2 account not found")
            ch_owner_addr = ch_pre["user_address"]
            if raw_addr is None or (isinstance(raw_addr, str) and not raw_addr.strip()):
                raw_addr = ch_owner_addr

        user_addr, _, now_ts = verify_user_auth_address(
            raw_addr, self._forbidden_user_addrs, body,
            lambda addr, ts: (
                f"nah_channel_backups_{PROTOCOL_TAG_V}|{addr}|{filter_cid}|{ts}"
                if filter_cid else f"nah_channel_backups_{PROTOCOL_TAG_V}|{addr}|{ts}"
            ),
            self.channel_pubkey32,
        )
        if filter_cid and ch_owner_addr != user_addr:
            raise ValueError("2-of-2 account not found")
        check_rate_limit(self._addr_buckets, user_addr, self._wallet_tx_limit_per_min())

        with self.db.read_cursor() as rcur:
            rows = self.db.query_channel_views_for_address(
                rcur, user_addr, now_ts, backup_mode=True, cfg=self.cfg
            )

        backups = []
        for ch_v in rows:
            if filter_cid and ch_v["channel_id"] != filter_cid:
                continue
            cid = ch_v["channel_id"]
            st_num = int(ch_v["state_num"])
            kit = build_channel_sovereign_exit_kit(
                ch_v, self.channel_pubkey32, self.vault_pubkey32, self.rev_seed32
            )
            rev_hist = export_station_revocation_history(self.rev_seed32, cid, st_num)
            sig_hex = schnorr_sign(_channel_backup_digest(ch_v), self.channel_priv32).hex()
            backups.append({
                **ch_v,
                "sovereign_exit_kit": kit,
                "station_revocation_history": rev_hist,
                "station_pubkey_hex": self.channel_pubkey32.hex(),
                "backup_sig_hex": sig_hex,
            })

        if filter_cid and not backups:
            raise ValueError("This 2-of-2 account is closed or has no active recovery file to export")

        return {
            "station_version": STATION_VERSION,
            "exported_at": now_ts,
            "user_address": user_addr,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "channel_count": len(backups),
            "channels": backups,
        }

    # === 2. SINGLE-FUNDED & CARRIER-ACCRETING RECEIVING-ROOM ACCOUNT OPENS ===
    def presign_channel_open(self, body):
        """Presigns State #0 recovery transactions before the user broadcasts a single-funded open."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Account open request must be a JSON object")
        f_tx = parse_strict_hex(body.get("funding_txid"), 32, "Account funding transaction ID").hex()
        f_vo = parse_strict_int(body.get("funding_vout"), "Account funding output number", 0, 65535)
        f_sats = parse_strict_int(
            body.get("funding_sats"), "Account BTC deposit", MIN_CHANNEL_SATS, MAX_CHANNEL_FUNDING_SATS
        )
        tot_nah = parse_strict_int(
            body.get("total_nah"), "Account nah deposit", self.cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
        )
        enforce_channel_nah_cap(tot_nah, self.cfg.max_channel_nahs, self.cfg.cold_wallet_url)

        user_addr, pk_user32, _, lock_sec, u_rev0, r_u_txu, r_u_txs = (
            self._parse_and_verify_open_ceremony_auth(
                body,
                self._addr_buckets,
                self._wallet_tx_limit_per_min(),
                lambda addr, ts, rev0, pnu, pns: (
                    f"nah_presign_open_{PROTOCOL_TAG_V}|{addr}|{f_tx}:{f_vo}|"
                    f"{f_sats}|{tot_nah}|{rev0.hex()}|{pnu.hex()}|{pns.hex()}|{ts}"
                ),
            )
        )

        cid = secrets.token_hex(16)
        _, st_rev0 = derive_station_rev_pair(self.rev_seed32, cid, 0)
        pair = build_mirrored_commitments(
            f_tx, f_vo, f_sats, pk_user32, self.channel_pubkey32,
            self.vault_pubkey32, u_rev0, st_rev0, tot_nah, 0,
        )
        txs_open, bundle = sign_open_state0_commitments(
            pair, self.channel_priv32, self.channel_pubkey32, pk_user32, r_u_txu, r_u_txs
        )
        draft_json = json.dumps({"tx_station_open": txs_open}, separators=(",", ":"))

        with self.db.write_tx() as cur:
            now_w = int(time.time())
            old_pres = cur.execute(
                "SELECT channel_id FROM channels WHERE funding_txid = ? AND funding_vout = ? "
                "AND user_address = ? AND status = 'PRESIGNED'",
                (f_tx, f_vo, user_addr),
            ).fetchall()
            for r_old in old_pres:
                cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (r_old[0],))
                cur.execute("DELETE FROM channels WHERE channel_id = ? AND status = 'PRESIGNED'", (r_old[0],))

            self.db.assert_user_outpoint_available(cur, f"{f_tx}:{f_vo}", now_w, caller_addr=user_addr)
            ch_cnt, ch_nah_sum = self.db.address_channel_usage(cur, user_addr, now_w, dual_lock_sec=lock_sec)
            if ch_cnt >= int(self.cfg.max_active_user_channels):
                raise ValueError(
                    f"Maximum active 2-of-2 accounts ({self.cfg.max_active_user_channels}) reached for this wallet"
                )
            enforce_channel_nah_cap(ch_nah_sum + tot_nah, self.cfg.max_channel_nahs, self.cfg.cold_wallet_url)

            self.db.lock_channel_user_inputs_db(
                cur, cid, user_addr, [(f_tx, f_vo)], now_w + PRESIGNED_TTL_SECONDS, verified_owner=0
            )
            cur.execute(
                "INSERT INTO channels (channel_id, user_address, user_pubkey, funding_address, "
                "funding_txid, funding_vout, funding_sats, total_nah, inbound_grant_nah, "
                "fee_ppm, close_fee_sats, state_num, user_nah, station_nah, current_user_rev_pub, "
                "latest_user_txid, latest_station_txid, open_draft_json, status, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 0, ?, 0, ?, ?, ?, ?, 'PRESIGNED', ?, ?)",
                (
                    cid, user_addr, pk_user32.hex(), pair["funding_address"],
                    f_tx, f_vo, f_sats, tot_nah,
                    int(self.cfg.send_fee_ppm), int(self.cfg.l1_exit_fee_sats),
                    tot_nah, u_rev0.hex(),
                    pair["tx_user"]["txid"], pair["tx_station"]["txid"],
                    draft_json, now_w, now_w,
                ),
            )

        return {
            "channel_id": cid,
            "funding_address": pair["funding_address"],
            "funding_txid": f_tx,
            "funding_vout": f_vo,
            "funding_sats": f_sats,
            "total_nah": tot_nah,
            "station_revocation_pubkey_0": st_rev0.hex(),
            "expires_in_seconds": PRESIGNED_TTL_SECONDS,
            **bundle,
        }

    def prepare_inbound_channel_open(self, body):
        """Prepares a carrier-accreting 2-of-2 account open with upfront Station receiving room."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Account open request must be a JSON object")
        u_pairs = _parse_dual_open_user_inputs(body)
        u_ops_csv = ",".join(f"{t}:{v}" for t, v in u_pairs)

        u_nah = parse_strict_int(body.get("user_nah", 0), "Your nah deposit", 0, MAX_CIRCULATING_NAHS)
        g_nah = parse_strict_int(
            body.get("station_inbound_nah"), "Requested receiving room",
            self.cfg.min_inbound_grant_nahs, self.cfg.max_inbound_grant_nahs,
        )
        tot_nah = u_nah + g_nah
        enforce_channel_nah_cap(tot_nah, self.cfg.max_channel_nahs, self.cfg.cold_wallet_url)

        ch_sats = parse_strict_int(
            body.get("channel_sats"), "Account BTC deposit", MIN_CHANNEL_SATS, MAX_CHANNEL_FUNDING_SATS
        )
        fee_sats = parse_strict_int(
            body.get("fee_sats"), "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS
        )
        raw_st_fee = body.get("station_fee_sats")
        st_fee = (
            int(self.cfg.dual_open_fee_sats) if raw_st_fee is None
            else validate_ceremony_fee_sats(raw_st_fee, "Account opening service fee", MAX_DUAL_OPEN_FEE_SATS)
        )
        if st_fee != int(self.cfg.dual_open_fee_sats):
            raise ValueError(
                f"The account opening service fee changed while you were reviewing this quote "
                f"(quoted {st_fee} sats, current fee {self.cfg.dual_open_fee_sats} sats) — refresh your quote and confirm again"
            )

        user_addr, pk_user32, now_ts, lock_sec, u_rev0, r_u_txu, r_u_txs = (
            self._parse_and_verify_open_ceremony_auth(
                body,
                self._dual_open_buckets,
                DUAL_OPEN_PREP_LIMIT_PER_MIN,
                lambda addr, ts, rev0, pnu, pns: (
                    f"nah_dual_open_{PROTOCOL_TAG_V}|{addr}|{u_ops_csv}|{u_nah}|{g_nah}|"
                    f"{ch_sats}|{fee_sats}|{st_fee}|{rev0.hex()}|{pnu.hex()}|{pns.hex()}|{ts}"
                ),
            )
        )

        with self.db.read_cursor() as rcur:
            if self.db.is_restore_hold_active(rcur, now_ts):
                raise ValueError(
                    "Opening accounts with upfront receiving room is temporarily paused during the 24-hour post-restore safety check"
                )
            p_ro = rcur.execute("SELECT cooldown_until, withdraw_cooldown_until FROM pockets WHERE address = ?", (user_addr,)).fetchone()
            if p_ro is not None:
                cd = max(int(p_ro["cooldown_until"]), int(p_ro["withdraw_cooldown_until"]))
                if cd > now_ts:
                    raise ValueError(f"Account cooldown active ({cd - now_ts}s remaining) — please wait and try again")
            ch_cnt, ch_nah_sum = self.db.address_channel_usage(rcur, user_addr, now_ts, dual_lock_sec=lock_sec)
            if ch_cnt >= int(self.cfg.max_active_user_channels):
                raise ValueError(f"Maximum active 2-of-2 accounts ({self.cfg.max_active_user_channels}) reached for this wallet")
            enforce_channel_nah_cap(ch_nah_sum + tot_nah, self.cfg.max_channel_nahs, self.cfg.cold_wallet_url)
            for utx, uvo in u_pairs:
                if not self.db.is_user_outpoint_available_ro(rcur, f"{utx}:{uvo}", now_ts, caller_addr=user_addr):
                    raise ValueError(f"Wallet coin {utx}:{uvo} is already in use or locked")

        verified_u_ins = self._verify_with_tip_refresh(
            lambda: self.node.verify_confirmed_user_inputs_batch(user_addr, u_pairs)
        )
        _, half_hr_rate, min_mem_rate = self.node.feerates()
        if self.worker is not None and not bool(self.worker.get_loop_health().get("threads_started", False)):
            self.worker.sync_vault_and_prune(force=False)
        relay_fl = self.cfg.relay_feerate_floor()

        cid = secrets.token_hex(16)
        _, st_rev0 = derive_station_rev_pair(self.rev_seed32, cid, 0)

        with self.db.write_tx() as cur:
            now_w = int(time.time())
            if self.db.is_restore_hold_active(cur, now_w):
                raise ValueError(
                    "Opening accounts with upfront receiving room is temporarily paused during the 24-hour post-restore safety check"
                )
            self.db.assert_external_inputs_not_station_owned(
                cur, [(u["txid"], u["vout"], 0) for u in verified_u_ins]
            )
            for u in verified_u_ins:
                self.db.assert_user_outpoint_available(cur, u["outpoint"], now_w, caller_addr=user_addr)

            ch_cnt_w, ch_sum_w = self.db.address_channel_usage(cur, user_addr, now_w, dual_lock_sec=lock_sec)
            if ch_cnt_w >= int(self.cfg.max_active_user_channels):
                raise ValueError(f"Maximum active 2-of-2 accounts ({self.cfg.max_active_user_channels}) reached for this wallet")
            enforce_channel_nah_cap(ch_sum_w + tot_nah, self.cfg.max_channel_nahs, self.cfg.cold_wallet_url)

            eff_v = self.db.effective_vault_nah(cur, now_w, lock_sec)
            inflow_hold = self.db.unclaimed_inflow_hold_nah(cur, now_w)
            tot_l = self.db.total_pocket_liabilities(cur)
            v_cnt = max(1, self.db.count_effective_vault_packets_ro(cur))
            hr = compute_por_lease_headroom_nah(
                max(0, eff_v - inflow_hold), tot_l, self.cfg.min_por_reserve_bps, v_cnt
            )
            if g_nah > int(hr["max_single_grant_nahs"]):
                raise ValueError(
                    f"Requested receiving room ({g_nah:,} nah) exceeds current available pool ({int(hr['max_single_grant_nahs']):,} nah)"
                )
            if self.cfg.public_url and (eff_v - g_nah) < int(self.cfg.min_peer_bond_nahs):
                raise ValueError(
                    "Requested receiving room would dip this public Station below its minimum directory Vault bond"
                )

            v_list = self._select_dual_open_vault_packets(cur, g_nah, now_w)
            if not v_list or sum(int(v["nah_amount"]) for v in v_list) < g_nah:
                raise ValueError("Station Vault coins are busy in the current Bitcoin block — try again in a moment")

            peel_min = self._carrier_peel_threshold_sats(cur, now_w)
            f_plan = build_dual_funding_open_tx(
                verified_u_ins, v_list, pk_user32, self.channel_pubkey32,
                self.vault_pubkey32, u_nah, g_nah, ch_sats, fee_sats,
                station_fee_sats=st_fee, min_relay_feerate=relay_fl,
                peel_threshold_sats=peel_min,
            )
            req_fee = compute_user_ceremony_min_fee_sats(
                f_plan["vsize"], half_hr_rate, min_mempool_rate=min_mem_rate,
                min_relay_feerate=relay_fl, floor_sats=MIN_CLOSE_FEE_SATS,
            )
            if f_plan["user_paid_fee_sats"] < req_fee:
                raise ValueError(
                    f"Bitcoin network fees rose while you were reviewing this account open "
                    f"(quoted {f_plan['user_paid_fee_sats']} sats, current minimum {req_fee} sats) — refresh your quote and confirm again"
                )

            pair = build_mirrored_commitments(
                f_plan["txid"], 1, ch_sats, pk_user32, self.channel_pubkey32,
                self.vault_pubkey32, u_rev0, st_rev0, u_nah, g_nah,
            )
            txs_open, bundle = sign_open_state0_commitments(
                pair, self.channel_priv32, self.channel_pubkey32, pk_user32, r_u_txu, r_u_txs
            )

            exp_at = now_w + lock_sec
            v_ops = [r["outpoint"] for r in v_list]
            for vop in v_ops:
                cur.execute("UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?", (exp_at, vop))
            self.db.lock_channel_user_inputs_db(
                cur, cid, user_addr, [(u["txid"], u["vout"]) for u in verified_u_ins], exp_at, verified_owner=1
            )

            max_in_depth = max(
                (0 if int(r["confirmed_l1"]) == 1 else int(r["mempool_depth"])) for r in v_list
            )
            draft_obj = {
                "tx_station_open": txs_open,
                "vault_outpoints": v_ops,
                "vault_inputs_meta": [pack_vault_input_meta(r) for r in v_list],
                "user_inputs_meta": verified_u_ins,
                "inputs": [[t, v, val, spk.hex(), sq] for t, v, val, spk, sq in f_plan["inputs"]],
                "outputs": [[val, spk.hex()] for val, spk in f_plan["outputs"]],
                "sighashes_station": f_plan["sighashes_station"],
                "sighashes_user": f_plan["sighashes_user"],
                "vault_nah_change_output": f_plan["vault_nah_change_output"],
                "vault_sat_recycle_output": f_plan["vault_sat_recycle_output"],
                "vault_next_depth": max_in_depth + 1,
                "station_fee_sats": int(f_plan["station_fee_sats"]),
            }
            cur.execute(
                "INSERT INTO channels (channel_id, user_address, user_pubkey, funding_address, "
                "funding_txid, funding_vout, funding_sats, total_nah, inbound_grant_nah, "
                "fee_ppm, close_fee_sats, state_num, user_nah, station_nah, current_user_rev_pub, "
                "latest_user_txid, latest_station_txid, open_draft_json, status, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 'PRESIGNED_DUAL', ?, ?)",
                (
                    cid, user_addr, pk_user32.hex(), pair["funding_address"],
                    f_plan["txid"], ch_sats, tot_nah, g_nah,
                    int(self.cfg.send_fee_ppm), int(self.cfg.l1_exit_fee_sats),
                    u_nah, g_nah, u_rev0.hex(),
                    pair["tx_user"]["txid"], pair["tx_station"]["txid"],
                    json.dumps(draft_obj, separators=(",", ":")), now_w, now_w,
                ),
            )
            if (self.db.total_pocket_liabilities(cur) + inflow_hold) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                raise ValueError("Station Vault does not have enough free nah right now")

        return {
            "channel_id": cid,
            "funding_address": pair["funding_address"],
            "funding_txid": f_plan["txid"],
            "funding_vout": 1,
            "funding_sats": ch_sats,
            "total_nah": tot_nah,
            "user_nah": u_nah,
            "station_inbound_nah": g_nah,
            "unsigned_funding_tx_hex": f_plan["unsigned_hex"],
            "user_funding_sighashes_hex": f_plan["sighashes_user"],
            "effective_fee_sats": f_plan["effective_fee_sats"],
            "station_fee_sats": f_plan["station_fee_sats"],
            "vsize": f_plan["vsize"],
            "station_revocation_pubkey_0": st_rev0.hex(),
            "expires_at": exp_at,
            "expires_in_seconds": lock_sec,
            "fee_summary": compute_fee_summary(
                tot_nah, 0, f_plan["effective_fee_sats"], f_plan["station_fee_sats"], "DUAL_OPEN"
            ),
            **bundle,
        }

    def cancel_inbound_channel_open(self, body):
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Cancel request must be a JSON object")
        cid = parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()
        req_addr = parse_optional_user_p2tr(
            body.get("user_address") or body.get("address"),
            self._forbidden_user_addrs,
            field_name="Wallet address",
        )
        with self.db.read_cursor() as rcur:
            ch_ro = rcur.execute(
                "SELECT user_address, user_pubkey, status FROM channels WHERE channel_id = ?",
                (cid,),
            ).fetchone()
        if ch_ro is None or ch_ro["status"] != "PRESIGNED_DUAL" or (req_addr and ch_ro["user_address"] != req_addr):
            raise ValueError("No prepared receiving-room account open was found for this account ID")

        user_addr = ch_ro["user_address"]
        pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
        verify_schnorr_auth_payload(
            pk_user32, body,
            lambda ts: f"nah_dual_cancel_{PROTOCOL_TAG_V}|{user_addr}|{cid}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, user_addr, 30)

        with self.db.write_tx() as cur:
            now_w = int(time.time())
            ch = cur.execute(
                "SELECT * FROM channels WHERE channel_id = ? AND user_address = ?", (cid, user_addr)
            ).fetchone()
            if ch is None or ch["status"] != "PRESIGNED_DUAL":
                raise ValueError("No prepared receiving-room account open was found for this account ID")
            draft = json.loads(ch["open_draft_json"] or "{}") if ch["open_draft_json"] else {}
            self.db.abort_presigned_dual_open_db(
                cur, cid, ch, draft, now_w + CANCEL_DUAL_OPEN_COOLDOWN_SECONDS,
                now_w, apply_eviction_cooldown=False, cfg=self.cfg,
            )
        return {"channel_id": cid, "status": "CANCELLED"}

    def confirm_channel_open(self, body):
        """Verifies State #0 signatures before rate limiting, persists crash-safely & activates 2-of-2 accounts."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Account confirmation request must be a JSON object")
        cid = parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()

        with self.db.read_cursor() as rcur:
            row = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            if row is None:
                raise ValueError("Prepared 2-of-2 account expired or was not found — prepare a new account open")
            ch_snap = dict(row)

        f_tx = str(ch_snap["funding_txid"]).lower()
        f_vo = int(ch_snap["funding_vout"])

        with self.broadcast_guard(f_tx):
            with self.db.read_cursor() as rcur:
                live_ro = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if live_ro is None:
                    raise ValueError("Prepared 2-of-2 account expired or was not found")
                ch_snap = dict(live_ro)

            if ch_snap["status"] in ("CONFIRMING_L1", "ACTIVE"):
                res_existing = {
                    "channel_id": cid,
                    "funding_txid": f_tx,
                    "funding_vout": f_vo,
                    "funding_address": ch_snap["funding_address"],
                    "status": ch_snap["status"],
                    "already_confirmed": True,
                }
                if ch_snap["pending_funding_hex"]:
                    res_existing["raw_funding_tx_hex"] = ch_snap["pending_funding_hex"]
                return res_existing
            if ch_snap["status"] not in ("PRESIGNED", "PRESIGNED_DUAL"):
                raise ValueError("This 2-of-2 account open is no longer eligible for confirmation")

            now_ts = int(time.time())
            lock_sec = self._prep_lock_seconds()
            ttl = lock_sec if ch_snap["status"] == "PRESIGNED_DUAL" else PRESIGNED_TTL_SECONDS
            if (now_ts - int(ch_snap["created_at"])) > ttl:
                self.db.sweep_expired_locks_committed(now_ts, dual_lock_sec=lock_sec, cfg=self.cfg)
                raise ValueError("Account open reservation expired — prepare a new account open")

            sig_tx_u64 = parse_strict_hex(
                body.get("combined_sig_tx_user_hex"), 64, "Combined signature on your initial recovery transaction"
            )
            s_u_txs = int.from_bytes(
                parse_strict_hex(
                    body.get("user_partial_sig_tx_station_hex"), 32, "Your partial signature on initial Station transaction"
                ),
                "big",
            )
            pk_user32 = bytes.fromhex(ch_snap["user_pubkey"])
            draft = json.loads(ch_snap["open_draft_json"] or "{}") if ch_snap["open_draft_json"] else {}
            pair = self.rebuild_channel_pair(ch_snap)
            signed_u_hex, signed_s_hex = verify_and_sign_state0_confirm(
                pair, draft, sig_tx_u64, s_u_txs, pk_user32, self.channel_pubkey32
            )
            check_rate_limit(self._addr_buckets, ch_snap["user_address"], self._wallet_tx_limit_per_min())

            # Receiving-room DUAL_OPEN branch
            if ch_snap["status"] == "PRESIGNED_DUAL":
                u_meta = draft.get("user_inputs_meta") or []
                v_meta = draft.get("vault_inputs_meta") or []
                u_specs = [(um["txid"], int(um["vout"])) for um in u_meta]
                # Check user inputs BEFORE signing with vault_priv32 so pre-spent coins never touch Vault signatures
                if u_specs:
                    try:
                        sp_pre = self.node.check_outspends_batch(u_specs, candidate_txids=(f_tx,))
                    except Exception:
                        raise ValueError("Bitcoin spend check unavailable — try again in a moment")
                    for um in u_meta:
                        ust, utx, _ = sp_pre.get(um["outpoint"], ("UNKNOWN", "", 0))
                        if ust != "UNSPENT" and utx != f_tx:
                            raise ValueError(f"Your wallet coin {um['outpoint']} was already spent on Bitcoin")

                raw_funding_hex = verify_and_assemble_signed_dual_open(
                    ch_snap, draft, body.get("user_funding_sigs_hex"), pk_user32, self.vault_priv32
                )

                # Persist State #0 recovery signatures BEFORE broadcasting so mid-broadcast crashes never lose Tx_Station
                with self.db.write_tx() as cur:
                    live_pre = cur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                    if live_pre is None or live_pre["status"] != "PRESIGNED_DUAL":
                        raise ValueError("Account open reservation expired — prepare a new account open")
                    cur.execute(
                        "UPDATE channels SET latest_user_tx_hex = ?, latest_station_tx_hex = ?, "
                        "pending_funding_hex = ? WHERE channel_id = ? AND status = 'PRESIGNED_DUAL'",
                        (signed_u_hex, signed_s_hex, raw_funding_hex, cid),
                    )

                slim_draft = json.dumps({
                    "user_inputs_meta": u_meta,
                    "vault_inputs_meta": v_meta,
                    "station_fee_sats": int(draft.get("station_fee_sats", 0)),
                }, separators=(",", ":"))
                u_ops = [um["outpoint"] for um in u_meta if isinstance(um, dict) and um.get("outpoint")]

                def _commit_confirming_dual_open_db():
                    with self.db.write_tx() as cur:
                        now_w = int(time.time())
                        live = cur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                        if live is None or live["status"] != "PRESIGNED_DUAL":
                            raise ValueError("Account open reservation expired — prepare a new account open")
                        self.db.spend_and_recycle_vault_coins_db(
                            cur, f_tx, now_w,
                            vault_ops=(draft.get("vault_outpoints") or ()),
                            user_ops=u_ops,
                            nah_changes=draft.get("vault_nah_change_output"),
                            sat_recycle=draft.get("vault_sat_recycle_output"),
                            next_depth=max(1, int(draft.get("vault_next_depth", 1))),
                            trusted_internal=0,
                            confirmed_l1=0,
                            origin_id=cid,
                        )
                        cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))
                        cur.execute(
                            "UPDATE channels SET status = 'CONFIRMING_L1', latest_user_tx_hex = ?, "
                            "latest_station_tx_hex = ?, open_draft_json = ?, pending_funding_hex = ?, "
                            "updated_at = ? WHERE channel_id = ? AND status = 'PRESIGNED_DUAL'",
                            (signed_u_hex, signed_s_hex, slim_draft, raw_funding_hex, now_w, cid),
                        )
                        if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                            raise ValueError("Station Vault does not have enough free nah right now")

                b_st, b_msg = self.node.broadcast_tx_hex(raw_funding_hex)
                if b_st == "REJECTED":
                    all_specs = [(vm["txid"], int(vm["vout"])) for vm in v_meta] + u_specs
                    try:
                        sp_rej = self.node.check_outspends_batch(all_specs, candidate_txids=(f_tx,))
                        _, btc_tip = self.node.live_tips()
                    except Exception:
                        raise ValueError("Bitcoin spend check unavailable after funding broadcast rejection — try again in a moment")

                    hit_on_l1 = (
                        any(st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") and stx == f_tx for st, stx, _ in sp_rej.values())
                        or bool(self.node.fetch_raw_tx_safe(f_tx))
                        or (self.node.get_tx_confirmations_pruned_safe(f_tx) > 0)
                    )
                    if not hit_on_l1:
                        def _is_3conf_conflict(op_k):
                            st_c, tx_c, bh_c = sp_rej.get(op_k, ("UNKNOWN", "", 0))
                            if st_c != "SPENT_CONFIRMED" or tx_c in ("", f_tx):
                                return False
                            if bh_c >= RUNE_BLOCK and btc_tip >= RUNE_BLOCK:
                                return confirmed_depth(bh_c, btc_tip) >= MIN_L1_CONFIRMATIONS
                            if is_hex64(tx_c):
                                return self.node.get_tx_confirmations_pruned_safe(tx_c) >= MIN_L1_CONFIRMATIONS
                            return False

                        all_v_unspent = all(
                            sp_rej.get(vm["outpoint"], ("UNKNOWN", "", 0))[0] == "UNSPENT"
                            and not (
                                self.safety_guard.is_unconfirmed_vault_input_reverted(vm)
                                if self.safety_guard is not None else False
                            )
                            for vm in v_meta
                        )
                        all_u_unspent = all(
                            sp_rej.get(um["outpoint"], ("UNKNOWN", "", 0))[0] == "UNSPENT"
                            for um in u_meta
                        )
                        u_confirmed_conflict = any(_is_3conf_conflict(um["outpoint"]) for um in u_meta)
                        any_unconf_conflict = any(
                            sp_rej.get(m["outpoint"], ("UNKNOWN", "", 0))[0] in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
                            and sp_rej.get(m["outpoint"], ("UNKNOWN", "", 0))[1] not in ("", f_tx)
                            and not _is_3conf_conflict(m["outpoint"])
                            for m in (*v_meta, *u_meta)
                        )

                        # Never unlock Vault inputs on a 0-to-2-conf conflict after broadcasting raw_funding_hex
                        if any_unconf_conflict and not u_confirmed_conflict:
                            _commit_confirming_dual_open_db()
                            raise ValueError(
                                "Your wallet coin has an unconfirmed conflicting transaction on Bitcoin — "
                                "reservation held until 3 Bitcoin confirmations resolve the conflict"
                            )
                        if all_v_unspent and (all_u_unspent or u_confirmed_conflict):
                            pause_sec = EVICTION_PENALTY_SECONDS if u_confirmed_conflict else CANCEL_DUAL_OPEN_COOLDOWN_SECONDS
                            with self.db.write_tx() as cur:
                                now_r = int(time.time())
                                live_r = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                                if live_r is not None and live_r["status"] == "PRESIGNED_DUAL":
                                    self.db.abort_presigned_dual_open_db(
                                        cur, cid, live_r, draft, now_r + pause_sec, now_r,
                                        apply_eviction_cooldown=u_confirmed_conflict, cfg=self.cfg,
                                    )
                            raise ValueError(f"Bitcoin network rejected account funding transaction: {b_msg}")
                        raise ValueError("Bitcoin spend check unavailable after funding broadcast rejection — try again in a moment")

                _commit_confirming_dual_open_db()
                return {
                    "channel_id": cid,
                    "funding_txid": f_tx,
                    "funding_vout": f_vo,
                    "funding_address": ch_snap["funding_address"],
                    "raw_funding_tx_hex": raw_funding_hex,
                    "status": "CONFIRMING_L1",
                    "already_confirmed": False,
                }

            # Single-funded PRESIGNED branch
            raw_f_hex = str(body.get("raw_funding_tx_hex") or "").strip()
            parsed_f = None
            if raw_f_hex:
                parsed_f = self._verify_with_tip_refresh(
                    lambda tip_h: verify_raw_funding_tx_bytes(
                        raw_f_hex, f_tx, f_vo, int(ch_snap["funding_sats"]),
                        pair["funding_spk"], expected_nah=int(ch_snap["total_nah"]),
                        current_height=tip_h, current_time=now_ts,
                    )
                )
                with self.db.read_cursor() as rcur:
                    self.db.assert_external_inputs_not_station_owned(cur=rcur, inputs=parsed_f["inputs"])

            sp_st, _, _ = self.node.check_outspend(f_tx, f_vo)
            if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                raise ValueError(f"Account funding coin {f_tx}:{f_vo} was already spent on Bitcoin")

            # Only broadcast raw_f_hex if the funding output is not already visible as UNSPENT on Bitcoin
            if raw_f_hex and sp_st != "UNSPENT":
                b_st, b_msg = self.node.broadcast_tx_hex(raw_f_hex)
                if b_st == "REJECTED":
                    sp_after, _, _ = self.node.check_outspend(f_tx, f_vo)
                    if sp_after in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                        raise ValueError(f"Account funding coin {f_tx}:{f_vo} was already spent on Bitcoin")
                    if sp_after == "TX_MISSING" and not self.node.fetch_raw_tx_safe(f_tx):
                        raise ValueError(f"Bitcoin network rejected account funding transaction: {b_msg}")
            elif not raw_f_hex and sp_st == "TX_MISSING" and not self.node.fetch_raw_tx_safe(f_tx):
                raise ValueError(
                    "Account funding transaction is not visible on Bitcoin yet — broadcast it first or include the signed funding transaction"
                )

            st_l1, l1_note = self._verify_with_tip_refresh(
                lambda: self.node.verify_funding_utxo(
                    f_tx, f_vo, ch_snap["funding_address"],
                    int(ch_snap["funding_sats"]), int(ch_snap["total_nah"]),
                )
            )
            if st_l1 == "INVALID_FUNDING":
                raise ValueError(f"Account funding output is invalid: {l1_note}")

            next_status = "ACTIVE" if st_l1 == "ACTIVE" else "CONFIRMING_L1"
            pend_hex = "" if next_status == "ACTIVE" else raw_f_hex

            with self.db.write_tx() as cur:
                now_w = int(time.time())
                live = cur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if live is None or live["status"] != "PRESIGNED":
                    raise ValueError("Prepared 2-of-2 account is no longer eligible for confirmation")
                if parsed_f is not None:
                    self.db.assert_external_inputs_not_station_owned(cur, parsed_f["inputs"])
                self.db.assert_user_outpoint_available(
                    cur, f"{f_tx}:{f_vo}", now_w,
                    caller_addr=ch_snap["user_address"], exclude_cid=cid,
                )

                # Purge any unverified squatter PRESIGNED rows targeting the same coin
                other_pres = cur.execute(
                    "SELECT channel_id FROM channels WHERE funding_txid = ? AND funding_vout = ? "
                    "AND channel_id != ? AND status = 'PRESIGNED'",
                    (f_tx, f_vo, cid),
                ).fetchall()
                for op_r in other_pres:
                    cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (op_r[0],))
                    cur.execute("DELETE FROM channels WHERE channel_id = ? AND status = 'PRESIGNED'", (op_r[0],))

                if next_status == "ACTIVE":
                    cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (cid,))
                else:
                    self.db.lock_channel_user_inputs_db(
                        cur, cid, ch_snap["user_address"], [(f_tx, f_vo)],
                        now_w + PRESIGNED_TTL_SECONDS, verified_owner=1,
                    )
                cur.execute(
                    "UPDATE channels SET status = ?, latest_user_tx_hex = ?, latest_station_tx_hex = ?, "
                    "open_draft_json = '', pending_funding_hex = ?, updated_at = ? "
                    "WHERE channel_id = ? AND status = 'PRESIGNED'",
                    (next_status, signed_u_hex, signed_s_hex, pend_hex, now_w, cid),
                )

            return {
                "channel_id": cid,
                "funding_txid": f_tx,
                "funding_vout": f_vo,
                "funding_address": ch_snap["funding_address"],
                "status": next_status,
                "already_confirmed": False,
            }

    # === 3. 2-OF-2 SESSIONS, OFF-CHAIN PAYMENTS, REFILLS & LOCKED PAYMENTS ===
    def request_channel_session(self, body):
        """Creates a single-use 2-of-2 signing session or processes a stale-backup check."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Signing session request must be a JSON object")
        purpose = str(body.get("purpose") or "STATE_STEP").strip().upper()
        if purpose not in ("STATE_STEP", "COOP_CLOSE", "REFUND", "STALE_PROOF"):
            raise ValueError("Unsupported signing session purpose")

        raw_cid = str(body.get("channel_id") or "").strip()
        cid = parse_strict_hex(raw_cid, 16, "2-of-2 account ID").hex() if raw_cid else ""

        if purpose == "REFUND" and not cid:
            u_addr = validate_distinct_user_p2tr(
                body.get("user_address"), self._forbidden_user_addrs, field_name="Wallet address"
            )
            pk_user32 = decode_p2tr_address(u_addr)
            raw_tid = str(body.get("target_id") or "").strip()
            if ":" in raw_tid:
                f_tx, f_vo = extract_utxo_txid_vout(raw_tid)
                if not f_tx or f_vo < 0:
                    raise ValueError("Invalid wallet coin reference (expected transaction_id:output_number)")
                target_id = f"{f_tx}:{f_vo}"
            else:
                f_tx = parse_strict_hex(body.get("funding_txid"), 32, "Deposit transaction ID").hex()
                f_vo = parse_strict_int(body.get("funding_vout"), "Deposit output number", 0, 65535)
                target_id = f"{f_tx}:{f_vo}"
            return create_single_sig_musig_session(
                "REFUND", target_id, u_addr, pk_user32, body,
                self._addr_buckets, self._wallet_tx_limit_per_min(),
                self.nonce_ring, self.session_pool, self.channel_priv32, "",
                self.channel_pubkey32,
            )

        if not cid:
            raise ValueError("2-of-2 account ID is required")
        with self.db.read_cursor() as rcur:
            ch = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        if ch is None:
            raise ValueError("2-of-2 account not found")

        u_addr = ch["user_address"]
        pk_user32 = bytes.fromhex(ch["user_pubkey"])

        try:
            if purpose == "STALE_PROOF":
                return verify_stale_proof_session_request(
                    cid, int(ch["state_num"]), u_addr, pk_user32, body,
                    self._addr_buckets, self._wallet_tx_limit_per_min(),
                    self.rev_seed32, self.channel_pubkey32,
                )

            if purpose == "STATE_STEP":
                self._assert_channel_open_for_step(ch)
                return create_state_step_musig_session(
                    cid, int(ch["state_num"]) + 1, u_addr, pk_user32, body,
                    self._addr_buckets, self._wallet_tx_limit_per_min(),
                    self.nonce_ring, self.session_pool, self.channel_priv32,
                    self.rev_seed32, self.channel_pubkey32,
                )

            if purpose == "COOP_CLOSE":
                if ch["status"] == "STALE_BACKUP_HOLD":
                    raise ValueError(
                        "This 2-of-2 account is paused after a Station backup restore — "
                        "withdraw directly on Bitcoin using your saved recovery file"
                    )
                if not (
                    ch["status"] == "ACTIVE"
                    or (ch["status"] in ("CLOSING_MEMPOOL", "CLOSING") and ch["closing_holder"] == "COOP")
                ):
                    raise ValueError("Mutual close is only available on open 2-of-2 accounts")
                return create_single_sig_musig_session(
                    "COOP_CLOSE", cid, u_addr, pk_user32, body,
                    self._addr_buckets, self._wallet_tx_limit_per_min(),
                    self.nonce_ring, self.session_pool, self.channel_priv32, cid,
                    self.channel_pubkey32,
                )

            if int(ch["inbound_grant_nah"]) > 0 or ch["status"] not in ("PRESIGNED", "CONFIRMING_L1", "INVALID_FUNDING"):
                raise ValueError("This 2-of-2 account is not eligible for an unactivated deposit refund")
            raw_tid = str(body.get("target_id") or cid).strip().lower()
            target_id = raw_tid if raw_tid in (cid, f"{ch['funding_txid']}:{int(ch['funding_vout'])}") else cid
            return create_single_sig_musig_session(
                "REFUND", target_id, u_addr, pk_user32, body,
                self._addr_buckets, self._wallet_tx_limit_per_min(),
                self.nonce_ring, self.session_pool, self.channel_priv32, cid,
                self.channel_pubkey32,
            )
        except StaleBackupStateError as exc:
            with self.db.write_tx() as cur:
                self.db.freeze_channel_stale_backup_db(cur, cid, int(time.time()), cfg=self.cfg)
            raise ValueError(str(exc))

    def execute_channel_to_pocket(self, body):
        """Instant 2-of-2 Account-to-Pocket transfer backed 1-for-1 by unallocated Station Vault nah."""
        self.assert_vault_ready()
        sess, cid, s_u_txu, s_u_txs, prev_u_rev, next_u_rev = pop_and_parse_step_session(
            self.session_pool, body
        )
        lock_sec = self._prep_lock_seconds()
        try:
            with self.db.read_cursor() as rcur:
                row = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            self._assert_channel_open_for_step(row)
            ch_snap = dict(row)
            if int(ch_snap["htlc_amount_nah"]) > 0:
                raise ValueError("Finish or cancel the pending locked payment on this account before sending")

            sender_addr = ch_snap["user_address"]
            pk_user32 = bytes.fromhex(ch_snap["user_pubkey"])
            recip_addr = validate_distinct_user_p2tr(
                body.get("recipient_address"), self._forbidden_user_addrs, field_name="Recipient address"
            )
            amount_nah = parse_strict_int(
                body.get("amount_nah"), "Payment amount", self.cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
            )
            enforce_payment_nah_cap(amount_nah, self.cfg.max_payment_nahs, self.cfg.cold_wallet_url, "Account payment")

            next_st = int(ch_snap["state_num"]) + 1
            now_ts = verify_schnorr_auth_payload(
                pk_user32, body,
                lambda ts: f"nah_channel_pay_{PROTOCOL_TAG_V}|{cid}|{next_st}|{recip_addr}|{amount_nah}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, sender_addr, self._wallet_tx_limit_per_min())
            if amount_nah < self._micro_tx_threshold_nah():
                check_rate_limit(self._pocket_micro_buckets, sender_addr, self._pocket_micro_limit_per_min())
            self._assert_channel_funding_unspent(ch_snap)

            eff_ppm = effective_channel_fee_ppm(ch_snap, self.cfg)
            op_fee = compute_operator_fee_nah(amount_nah, eff_ppm)
            if body.get("operator_fee_nah") is not None:
                req_fee = parse_strict_int(body.get("operator_fee_nah"), "Payment fee", 0, MAX_CIRCULATING_NAHS)
                if req_fee != op_fee:
                    raise ValueError(
                        f"The payment fee changed while you were reviewing this transfer "
                        f"(quoted {req_fee:,} nah, current fee {op_fee:,} nah) — refresh your quote and confirm again"
                    )

            tot_debit = amount_nah + op_fee
            if int(ch_snap["user_nah"]) < tot_debit:
                raise ValueError("Not enough nah in your 2-of-2 account to cover payment amount plus fee")

            # Pre-verify recipient Pocket cap and unallocated Station Vault backing before co-signing State #(n+1)
            with self.db.read_cursor() as rcur:
                self.db.assert_recipient_pocket_can_receive_ro(rcur, recip_addr, amount_nah, self.cfg)
                self._assert_free_vault_for_channel_to_pocket_ro(rcur, amount_nah, now_ts, lock_sec)

            new_u = int(ch_snap["user_nah"]) - tot_debit
            new_st = int(ch_snap["station_nah"]) + tot_debit
            art = verify_and_sign_commitment_step(
                ch_snap, sess, self.channel_priv32, self.channel_pubkey32,
                self.vault_pubkey32, self.rev_seed32, prev_u_rev, next_u_rev,
                s_u_txu, s_u_txs, new_u, new_st, None,
            )
        finally:
            self.session_pool.wipe_entry(sess)

        with self.db.write_tx() as cur:
            now_w = int(time.time())
            self.db.assert_recipient_pocket_can_receive_ro(cur, recip_addr, amount_nah, self.cfg)
            self._assert_free_vault_for_channel_to_pocket_ro(cur, amount_nah, now_w, lock_sec)
            self.db.credit_pocket_balance_db(cur, recip_addr, amount_nah, self.cfg, now_w, enforce_floor=True)
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                raise ValueError("Station Vault does not have enough free nah right now")
            self.db.commit_step_db(cur, ch_snap, art, now_w, volume_delta_nah=amount_nah)
            rcpt = self._emit_signed_transfer(
                cur, sender_addr, recip_addr, amount_nah, op_fee, "CHANNEL_TO_POCKET", now_w
            )

        return {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            **art["response"],
            **rcpt,
            "fee_summary": compute_fee_summary(amount_nah, op_fee, 0, 0, "CHANNEL_TO_POCKET"),
        }

    def refill_channel_from_pocket(self, body):
        """Moves nah instantly from the user's Pocket into their 2-of-2 Account balance at 0 fee."""
        self.assert_vault_ready()
        sess, cid, s_u_txu, s_u_txs, prev_u_rev, next_u_rev = pop_and_parse_step_session(
            self.session_pool, body
        )
        try:
            with self.db.read_cursor() as rcur:
                row = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                self._assert_channel_open_for_step(row)
                ch_snap = dict(row)
                reserved = self.db.inbound_reserved_nah(rcur, cid)

            u_addr = ch_snap["user_address"]
            pk_user32 = bytes.fromhex(ch_snap["user_pubkey"])
            amount_nah = parse_strict_int(
                body.get("amount_nah"), "Refill amount", self.cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
            )
            enforce_payment_nah_cap(amount_nah, self.cfg.max_payment_nahs, self.cfg.cold_wallet_url, "Account refill")
            auth_nonce = parse_strict_int(body.get("auth_nonce"), "Wallet step number", 1, 1 << 62)
            next_st = int(ch_snap["state_num"]) + 1

            verify_schnorr_auth_payload(
                pk_user32, body,
                lambda ts: f"nah_channel_refill_{PROTOCOL_TAG_V}|{cid}|{next_st}|{amount_nah}|{auth_nonce}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, u_addr, self._wallet_tx_limit_per_min())
            self._assert_channel_funding_unspent(ch_snap)

            new_u, new_st = plan_channel_pocket_refill(ch_snap, amount_nah, reserved)
            art = verify_and_sign_commitment_step(
                ch_snap, sess, self.channel_priv32, self.channel_pubkey32,
                self.vault_pubkey32, self.rev_seed32, prev_u_rev, next_u_rev,
                s_u_txu, s_u_txs, new_u, new_st, None,
            )
        finally:
            self.session_pool.wipe_entry(sess)

        lock_sec = self._prep_lock_seconds()
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            self.db.assert_pocket_ready_for_spend(cur, u_addr, amount_nah, now_w, auth_nonce=auth_nonce)
            live_res = self.db.inbound_reserved_nah(cur, cid)
            live_ch = cur.execute("SELECT station_nah, htlc_amount_nah FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            if live_ch is None or int(live_ch["htlc_amount_nah"]) > 0 or (int(live_ch["station_nah"]) - live_res) < amount_nah:
                raise ValueError("Account receiving room changed at the same time — refresh and retry")
            self.db.debit_pocket_balance_db(cur, u_addr, amount_nah, self.cfg, now_w, bump_nonce=True)
            self.db.commit_step_db(cur, ch_snap, art, now_w, volume_delta_nah=amount_nah)
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                raise ValueError("Station Vault does not have enough free nah right now")
            rcpt = self._emit_signed_transfer(
                cur, u_addr, u_addr, amount_nah, 0, "POCKET_TO_CHANNEL", now_w
            )
            p_sync = self.db.read_pocket_sync_state(cur, u_addr)

        return {
            "station_version": STATION_VERSION,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            **p_sync,
            **art["response"],
            **rcpt,
            "fee_summary": compute_fee_summary(amount_nah, 0, 0, 0, "POCKET_TO_CHANNEL"),
        }

    def channel_add_htlc(self, body):
        """Locks an outgoing or incoming locked payment on a 2-of-2 account (local or cross-Station)."""
        self.assert_vault_ready()
        sess, cid, s_u_txu, s_u_txs, prev_u_rev, next_u_rev = pop_and_parse_step_session(
            self.session_pool, body
        )
        lock_sec = self._prep_lock_seconds()
        try:
            with self.db.read_cursor() as rcur:
                row = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            self._assert_channel_open_for_step(row)
            ch_snap = dict(row)
            if int(ch_snap["htlc_amount_nah"]) > 0:
                raise ValueError("Only one active locked payment is allowed per 2-of-2 account at a time")

            u_addr = ch_snap["user_address"]
            pk_user32 = bytes.fromhex(ch_snap["user_pubkey"])
            direction = str(body.get("direction") or "USER_TO_STATION").strip().upper()
            if direction not in ("USER_TO_STATION", "STATION_TO_USER"):
                raise ValueError("Locked-payment direction must be outgoing or incoming")

            pay_hash_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
            cltv_expiry = parse_strict_int(body.get("cltv_expiry"), "Locked-payment timeout block", RUNE_BLOCK, 10_000_000)
            next_st = int(ch_snap["state_num"]) + 1
            min_ch_htlc = min_channel_htlc_floor(self.cfg)
            _, btc_tip = self.node.live_tips()

            if direction == "STATION_TO_USER":
                verify_schnorr_auth_payload(
                    pk_user32, body,
                    lambda ts: f"nah_htlc_pull_{PROTOCOL_TAG_V}|{cid}|{next_st}|{pay_hash_hex}|{cltv_expiry}|{ts}",
                    self.channel_pubkey32,
                )
                check_rate_limit(self._addr_buckets, u_addr, self._wallet_tx_limit_per_min())
                self._assert_channel_funding_unspent(ch_snap)
                validate_inbound_htlc_cltv(cltv_expiry, btc_tip, is_route_pull=True)

                with self.db.read_cursor() as rcur:
                    rt = rcur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (pay_hash_hex,)).fetchone()
                if rt is None or rt["recipient_channel_id"] != cid or rt["route_status"] != "UPSTREAM_LOCKED" or rt["preimage_hex"] != "":
                    raise ValueError("No pending incoming locked payment was found for this 2-of-2 account")

                pull_amt = int(rt["amount_nah"])
                if pull_amt < min_ch_htlc:
                    raise ValueError(f"Incoming locked payment ({pull_amt:,} nah) is below required floor ({min_ch_htlc:,} nah)")
                up_gap = HTLC_CHANNEL_MIN_CLTV_GAP if rt["source_type"] == "CHANNEL" else HTLC_POCKET_MIN_CLTV_GAP
                max_pull_cltv = int(rt["upstream_cltv"]) - up_gap
                if cltv_expiry > max_pull_cltv:
                    raise ValueError(f"Incoming locked-payment timeout block ({cltv_expiry}) cannot exceed block {max_pull_cltv}")

                if rt["dest_station_url"] and rt["lock_ack_json"]:
                    ack_obj = json.loads(rt["lock_ack_json"])
                    min_ack_pull = int(ack_obj["cltv_expiry"]) + BRIDGE_MIN_CLTV_GAP
                    if cltv_expiry < min_ack_pull:
                        raise ValueError(
                            f"Connector account timeout block ({cltv_expiry}) must be at least block {min_ack_pull} "
                            f"({BRIDGE_MIN_CLTV_GAP} blocks after destination lock receipt timeout)"
                        )
                if int(rt["downstream_cltv"]) > 0 and cltv_expiry > int(rt["downstream_cltv"]):
                    raise ValueError(
                        f"Incoming locked-payment timeout block ({cltv_expiry}) cannot exceed block {int(rt['downstream_cltv'])}"
                    )

                if int(ch_snap["station_nah"]) < pull_amt:
                    raise ValueError("Not enough receiving room on this 2-of-2 account")

                new_u = int(ch_snap["user_nah"])
                new_st = int(ch_snap["station_nah"]) - pull_amt
                h_spec = {
                    "direction": "STATION_TO_USER",
                    "amount_nah": pull_amt,
                    "payment_hash32": bytes.fromhex(pay_hash_hex),
                    "cltv_expiry": cltv_expiry,
                }
                art = verify_and_sign_commitment_step(
                    ch_snap, sess, self.channel_priv32, self.channel_pubkey32,
                    self.vault_pubkey32, self.rev_seed32, prev_u_rev, next_u_rev,
                    s_u_txu, s_u_txs, new_u, new_st, h_spec,
                )
                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    rt_live = cur.execute(
                        "SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (pay_hash_hex,)
                    ).fetchone()
                    if (
                        rt_live is None
                        or rt_live["recipient_channel_id"] != cid
                        or rt_live["route_status"] != "UPSTREAM_LOCKED"
                        or rt_live["preimage_hex"] != ""
                    ):
                        raise ValueError("Incoming locked payment expired or was already pulled")
                    if rt_live["dest_station_url"] and rt_live["lock_ack_json"]:
                        live_ack = json.loads(rt_live["lock_ack_json"])
                        live_min_pull = int(live_ack["cltv_expiry"]) + BRIDGE_MIN_CLTV_GAP
                        if cltv_expiry < live_min_pull:
                            raise ValueError(
                                f"Connector account timeout block ({cltv_expiry}) must be at least block {live_min_pull}"
                            )
                    if int(rt_live["downstream_cltv"]) > 0 and cltv_expiry > int(rt_live["downstream_cltv"]):
                        raise ValueError(
                            f"Incoming locked-payment timeout block ({cltv_expiry}) cannot exceed block {int(rt_live['downstream_cltv'])}"
                        )
                    cur.execute(
                        "UPDATE htlc_routes SET route_status = 'DOWNSTREAM_LOCKED', downstream_cltv = ?, updated_at = ? "
                        "WHERE payment_hash_hex = ? AND recipient_channel_id = ? "
                        "AND route_status = 'UPSTREAM_LOCKED' AND preimage_hex = ''",
                        (cltv_expiry, now_w, pay_hash_hex, cid),
                    )
                    if cur.rowcount != 1:
                        raise ValueError("Incoming locked payment expired or was already pulled")
                    self.db.commit_step_db(cur, ch_snap, art, now_w, volume_delta_nah=0)

                out_pull = {
                    **art["response"],
                    "payment_hash_hex": pay_hash_hex,
                    "direction": "STATION_TO_USER",
                    "amount_nah": pull_amt,
                    "cltv_expiry": cltv_expiry,
                    "route_status": "DOWNSTREAM_LOCKED",
                }
                if rt["forward_envelope_json"]:
                    out_pull["forward_envelope"] = json.loads(rt["forward_envelope_json"])
                return out_pull

            # Outgoing USER_TO_STATION branch
            t_fields = self._parse_htlc_target_fields(body, require_target=True)
            amount_nah = parse_strict_int(
                body.get("amount_nah"), "Payment amount", min_ch_htlc, MAX_CIRCULATING_NAHS
            )
            enforce_payment_nah_cap(amount_nah, self.cfg.max_payment_nahs, self.cfg.cold_wallet_url, "Locked payment")

            now_ts = verify_htlc_target_auth(
                pk_user32, body, t_fields["recip_ch_id"], t_fields["recip_addr"], t_fields["dest_url"],
                lambda t_id, ts: (
                    f"nah_htlc_add_{PROTOCOL_TAG_V}|{cid}|{next_st}|{t_id}|"
                    f"{amount_nah}|{pay_hash_hex}|{cltv_expiry}|{ts}"
                ),
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, u_addr, self._wallet_tx_limit_per_min())
            self._assert_channel_funding_unspent(ch_snap)

            eff_ppm = effective_channel_fee_ppm(ch_snap, self.cfg)
            plan = self._plan_outbound_htlc_route(
                "CHANNEL", u_addr, amount_nah, eff_ppm,
                pay_hash_hex, cltv_expiry, btc_tip, now_ts, t_fields, body,
                upstream_cid=cid,
            )
            tot_fee = plan["loc_fee"] + plan["br_fee"]
            htlc_lock_nah = amount_nah + tot_fee
            if int(ch_snap["user_nah"]) < htlc_lock_nah:
                raise ValueError("Not enough nah in your 2-of-2 account to cover payment amount plus fee")

            if not plan["target_ch_id"]:
                with self.db.read_cursor() as rcur:
                    self._assert_free_vault_for_channel_to_pocket_ro(
                        rcur, int(plan["route_amt"]), now_ts, lock_sec
                    )

            new_u = int(ch_snap["user_nah"]) - htlc_lock_nah
            new_st = int(ch_snap["station_nah"])
            h_spec = {
                "direction": "USER_TO_STATION",
                "amount_nah": htlc_lock_nah,
                "payment_hash32": bytes.fromhex(pay_hash_hex),
                "cltv_expiry": cltv_expiry,
            }
            art = verify_and_sign_commitment_step(
                ch_snap, sess, self.channel_priv32, self.channel_pubkey32,
                self.vault_pubkey32, self.rev_seed32, prev_u_rev, next_u_rev,
                s_u_txu, s_u_txs, new_u, new_st, h_spec,
            )
        finally:
            self.session_pool.wipe_entry(sess)

        route_id = secrets.token_hex(16)
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            if not plan["target_ch_id"]:
                self._assert_free_vault_for_channel_to_pocket_ro(
                    cur, int(plan["route_amt"]), now_w, lock_sec
                )
            signed_local_ack, init_st = self.db.insert_outbound_htlc_route_db(
                cur, route_id, "CHANNEL", u_addr, cid, pay_hash_hex,
                plan["target_ch_id"], plan["target_addr"], plan["final_recip_addr"],
                plan["dest_url"], amount_nah, plan["route_amt"],
                plan["loc_fee"], plan["br_fee"],
                0, eff_ppm, int(self.cfg.l1_exit_fee_sats),
                cltv_expiry, plan["down_cltv"], plan["fwd_env_json"],
                plan["emit_ack"], self.channel_priv32, self.cfg, now_w,
            )
            self.db.commit_step_db(cur, ch_snap, art, now_w, volume_delta_nah=0)
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                raise ValueError("Station Vault does not have enough free nah right now")

        return self._format_outbound_htlc_response(
            {**art["response"], "direction": "USER_TO_STATION"},
            route_id, pay_hash_hex, plan, amount_nah,
            tot_fee, htlc_lock_nah, cltv_expiry, init_st, signed_local_ack,
        )

    def channel_settle_or_timeout_htlc(self, body):
        """Settles a locked payment with its 32-byte unlock code or releases/refunds it safely."""
        self.assert_vault_ready()
        sess, cid, s_u_txu, s_u_txs, prev_u_rev, next_u_rev = pop_and_parse_step_session(
            self.session_pool, body
        )
        try:
            with self.db.read_cursor() as rcur:
                row = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                self._assert_channel_open_for_step(row)
                ch_snap = dict(row)
                if int(ch_snap["htlc_amount_nah"]) <= 0:
                    raise ValueError("No active locked payment is present on this 2-of-2 account")
                ph_hex = str(ch_snap["htlc_hash_hex"]).lower()
                rt_ro = rcur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
                if rt_ro is None:
                    raise ValueError("Locked payment record was not found")

                now_ro = int(time.time())
                active_down_ro = (
                    self.db.has_active_downstream_channel_htlc_ro(rcur, ph_hex)
                    if ch_snap["htlc_direction"] == "USER_TO_STATION" else False
                )
                raw_jam, can_jam_ro = (
                    self.db.resolve_route_jam_credit_eligibility_ro(
                        rcur, rt_ro, int(ch_snap["htlc_amount_nah"]), self.cfg, now_ro
                    )
                    if ch_snap["htlc_direction"] == "USER_TO_STATION" else (0, False)
                )

            u_addr = ch_snap["user_address"]
            pk_user32 = bytes.fromhex(ch_snap["user_pubkey"])
            res_mode = str(body.get("resolution") or "SETTLE").strip().upper()
            if res_mode not in ("SETTLE", "TIMEOUT", "CANCEL_UNROUTED"):
                raise ValueError("Locked-payment resolution must be claim or refund")

            raw_pre = str(body.get("preimage_hex") or "").strip()
            pre_b = parse_strict_hex(raw_pre, 32, "Payment unlock code") if raw_pre else None
            auth_pre_str = pre_b.hex() if pre_b is not None else ""
            next_st = int(ch_snap["state_num"]) + 1

            now_ts = verify_schnorr_auth_payload(
                pk_user32, body,
                lambda ts: f"nah_htlc_resolve_{PROTOCOL_TAG_V}|{cid}|{next_st}|{res_mode}|{auth_pre_str}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, u_addr, self._wallet_tx_limit_per_min())
            self._assert_channel_funding_unspent(ch_snap)

            _, btc_tip = self.node.live_tips()
            new_u, new_st, eff_pre_hex = plan_htlc_collapse_transition(
                ch_snap, rt_ro, res_mode, pre_b, btc_tip,
                hold_fee_nah=self.cfg.htlc_hold_fee_nah,
                max_jam_fee_nah=self.cfg.max_bridge_jam_fee_nah,
                can_credit_jam_pocket=can_jam_ro,
                now_ts=now_ts,
                has_active_downstream_htlc=active_down_ro,
            )
            art = verify_and_sign_commitment_step(
                ch_snap, sess, self.channel_priv32, self.channel_pubkey32,
                self.vault_pubkey32, self.rev_seed32, prev_u_rev, next_u_rev,
                s_u_txu, s_u_txs, new_u, new_st, None,
            )
        finally:
            self.session_pool.wipe_entry(sess)

        lock_sec = self._prep_lock_seconds()
        settled_tid = ""
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            rt_live = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
            if rt_live is None:
                raise ValueError("Locked payment record was not found")

            if res_mode == "SETTLE":
                settled_tid = self.mark_route_settled_db(
                    cur, ph_hex, eff_pre_hex, now_w, btc_tip=btc_tip, settling_channel_id=cid
                )
                vol_delta = int(rt_live["amount_nah"])
            else:
                vol_delta = 0
                active_down_live = (
                    self.db.has_active_downstream_channel_htlc_ro(cur, ph_hex)
                    if ch_snap["htlc_direction"] == "USER_TO_STATION" else False
                )
                eff_res_mode = validate_channel_htlc_cancel_state(
                    ch_snap, rt_live, res_mode, btc_tip,
                    now_ts=now_w, has_active_downstream_htlc=active_down_live,
                )

                if ch_snap["htlc_direction"] == "USER_TO_STATION":
                    if eff_res_mode == "TIMEOUT" or rt_live["route_status"] == "DOWNSTREAM_TIMED_OUT":
                        raw_jam_live, can_jam_live = self.db.resolve_route_jam_credit_eligibility_ro(
                            cur, rt_live, int(ch_snap["htlc_amount_nah"]), self.cfg, now_w
                        )
                        if bool(raw_jam_live > 0 and can_jam_live) != bool(raw_jam > 0 and can_jam_ro):
                            raise ValueError("Connector Pocket state changed at the same time — refresh and retry")

                    self.db.apply_channel_htlc_hold_fees_db(
                        cur, ch_snap, rt_live, eff_res_mode, self.cfg, now_w,
                        can_credit_jam_pocket=can_jam_ro,
                    )
                    cur.execute(
                        "UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
                        "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                        (now_w, ph_hex),
                    )
                else:
                    up_open = bool(
                        rt_live["upstream_channel_id"]
                        and cur.execute(
                            f"SELECT 1 FROM channels WHERE channel_id = ? "
                            f"AND status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} LIMIT 1",
                            (rt_live["upstream_channel_id"],),
                        ).fetchone()
                    )
                    next_rt_st = (
                        "CANCELLED"
                        if (rt_live["source_type"] == "CHANNEL" and not up_open)
                        else "DOWNSTREAM_TIMED_OUT"
                    )
                    cur.execute(
                        "UPDATE htlc_routes SET route_status = ?, updated_at = ? "
                        "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                        (next_rt_st, now_w, ph_hex),
                    )
                    rt_after = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
                    if rt_after is not None and rt_after["source_type"] == "POCKET":
                        if not route_has_lock_ack(rt_after) or (btc_tip >= RUNE_BLOCK and btc_tip >= int(rt_after["upstream_cltv"])):
                            self.refund_pocket_route_db(cur, rt_after, now_w)

            self.db.commit_step_db(cur, ch_snap, art, now_w, volume_delta_nah=vol_delta)
            if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(cur, now_w, lock_sec):
                raise ValueError("Station Vault does not have enough free nah right now")

        return {
            **art["response"],
            "payment_hash_hex": ph_hex,
            "resolution": res_mode,
            "preimage_hex": eff_pre_hex,
            "settled_transfer_id": settled_tid,
        }

    # === 4. RACE-GUARDED FEE-BUMPABLE MUTUAL CLOSE & UNACTIVATED DEPOSIT REFUND ===
    def cooperative_close_channel(self, body):
        """Co-signs & broadcasts a 0-delay carrier-accreting mutual Bitcoin close (with fee bumps)."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Mutual account close request must be a JSON object")
        sid = parse_strict_hex(body.get("session_id"), 16, "Signing session ID").hex()
        sess = self.session_pool.pop(sid, "COOP_CLOSE")
        try:
            cid = parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()
            if sess.get("channel_id") != cid:
                raise ValueError("Signing session does not match this 2-of-2 account")
            fee_sats = parse_strict_int(
                body.get("fee_sats"), "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS
            )
            s_user = int.from_bytes(
                parse_strict_hex(body.get("user_partial_sig_hex"), 32, "Your partial close signature"),
                "big",
            )

            now_ro = int(time.time())
            with self.db.read_cursor() as rcur:
                row = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                peel_min = self._carrier_peel_threshold_sats(rcur, now_ro)
            if row is None:
                raise ValueError("2-of-2 account not found")
            ch_snap = dict(row)
            if ch_snap["status"] == "STALE_BACKUP_HOLD":
                raise ValueError(
                    "This 2-of-2 account is paused after a Station backup restore — "
                    "withdraw directly on Bitcoin using your saved recovery file"
                )

            is_rbf = bool(
                ch_snap["status"] in ("CLOSING_MEMPOOL", "CLOSING")
                and ch_snap["closing_holder"] == "COOP"
            )
            if ch_snap["status"] != "ACTIVE" and not is_rbf:
                raise ValueError("Mutual close is only available on open 2-of-2 accounts")
            if int(ch_snap["htlc_amount_nah"]) > 0:
                raise ValueError("Finish or cancel the pending locked payment on this account before closing")
            if is_rbf and int(ch_snap["closing_last_fee_sats"]) > 0:
                min_rbf = int(ch_snap["closing_last_fee_sats"]) + BIP125_MIN_RBF_DELTA
                if fee_sats < min_rbf:
                    raise ValueError(f"Close fee bump ({fee_sats} sats) must be at least {min_rbf} sats")

            u_addr = ch_snap["user_address"]
            pk_user32 = bytes.fromhex(ch_snap["user_pubkey"])
            verify_schnorr_auth_payload(
                pk_user32, body,
                lambda ts: f"nah_coop_close_{PROTOCOL_TAG_V}|{cid}|{fee_sats}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, u_addr, self._wallet_tx_limit_per_min())

            _, half_hr_rate, min_mem_rate = self.node.feerates()
            relay_fl = self.cfg.relay_feerate_floor()
            st_close_fee = effective_channel_close_fee_sats(ch_snap, self.cfg)

            plan = build_cooperative_close_tx(
                ch_snap["funding_txid"], int(ch_snap["funding_vout"]), int(ch_snap["funding_sats"]),
                pk_user32, self.channel_pubkey32, self.vault_pubkey32,
                int(ch_snap["user_nah"]), int(ch_snap["station_nah"]),
                fee_sats, station_fee_sats=st_close_fee, min_relay_feerate=relay_fl,
                peel_threshold_sats=peel_min,
            )
            req_fee = compute_user_ceremony_min_fee_sats(
                plan["vsize"], half_hr_rate, min_mempool_rate=min_mem_rate,
                min_relay_feerate=relay_fl, floor_sats=MIN_CLOSE_FEE_SATS,
            )
            if plan["effective_fee_sats"] < req_fee:
                raise ValueError(
                    f"Bitcoin network fees rose while you were reviewing this close "
                    f"(quoted {plan['effective_fee_sats']} sats, current minimum {req_fee} sats) — refresh your quote and confirm again"
                )

            f_tx = str(ch_snap["funding_txid"]).lower()
            f_vo = int(ch_snap["funding_vout"])
            with self.broadcast_guard(f_tx):
                sp_st, sp_tx, _ = self.node.check_outspend(
                    f_tx, f_vo, candidate_txids=(ch_snap["closing_txid"], ch_snap["latest_user_txid"], ch_snap["latest_station_txid"])
                )
                if sp_st == "SPENT_CONFIRMED":
                    raise ValueError("This 2-of-2 account funding coin is already confirmed spent on Bitcoin")
                if sp_st == "SPENT_MEMPOOL" and not is_rbf and sp_tx and sp_tx != plan["txid"]:
                    raise ValueError("This 2-of-2 account already has a pending close on the Bitcoin network")

                close_txid, raw_close_hex = verify_and_sign_coop_or_refund_tx(
                    sess, plan, s_user, pk_user32, self.channel_priv32,
                    self.channel_pubkey32, label="Close",
                )
                b_st, b_msg = self.node.broadcast_tx_hex(raw_close_hex)
                if b_st == "REJECTED":
                    raise ValueError(f"Bitcoin network rejected mutual close transaction: {b_msg}")

                self._invalidate_funding_unspent_cache(f_tx, f_vo)
                cand_entry = {
                    "txid": close_txid,
                    "vault_nah_out": plan["vault_nah_recycle_output"],
                    "vault_sat_out": plan["vault_sat_fee_output"],
                    "station_fee_sats": int(plan["station_fee_sats"]),
                }
                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    live = cur.execute(
                        "SELECT status, closing_holder, closing_sat_change_json FROM channels WHERE channel_id = ?",
                        (cid,),
                    ).fetchone()
                    if live is None:
                        raise ValueError("2-of-2 account not found")
                    if not (
                        live["status"] == "ACTIVE"
                        or (live["status"] in ("CLOSING_MEMPOOL", "CLOSING") and live["closing_holder"] == "COOP")
                    ):
                        raise ValueError("2-of-2 account status changed at the same time — refresh your wallet")
                    self.db.release_unpulled_channel_routes(cur, cid, now_w, cfg=self.cfg)
                    next_cands = append_change_candidate_json(live["closing_sat_change_json"], cand_entry)
                    cur.execute(
                        "UPDATE channels SET status = 'CLOSING_MEMPOOL', closing_holder = 'COOP', "
                        "closing_txid = ?, closing_tx_hex = ?, closing_sat_change_json = ?, "
                        "closing_last_fee_sats = ?, "
                        "closing_started_at = CASE WHEN closing_started_at = 0 THEN ? ELSE closing_started_at END, "
                        "updated_at = ? WHERE channel_id = ? "
                        "AND (status = 'ACTIVE' OR (status IN ('CLOSING_MEMPOOL', 'CLOSING') AND closing_holder = 'COOP'))",
                        (close_txid, raw_close_hex, next_cands, int(plan["effective_fee_sats"]), now_w, now_w, cid),
                    )
                    if cur.rowcount != 1:
                        raise ValueError("2-of-2 account status changed at the same time — refresh your wallet")
        finally:
            self.session_pool.wipe_entry(sess)

        return {
            "channel_id": cid,
            "close_txid": close_txid,
            "txid": close_txid,
            "raw_tx_hex": raw_close_hex,
            "user_nah": int(ch_snap["user_nah"]),
            "station_nah": int(ch_snap["station_nah"]),
            "effective_fee_sats": plan["effective_fee_sats"],
            "station_fee_sats": plan["station_fee_sats"],
            "status": "CLOSING_MEMPOOL",
            "fee_summary": compute_fee_summary(
                int(ch_snap["user_nah"]), 0, plan["effective_fee_sats"], plan["station_fee_sats"], "COOP_CLOSE"
            ),
        }

    def refund_unactivated_deposit(self, body):
        """Co-signs an address-scoped squatter-proof 2-of-2 refund (with +150-sat RBF fee-bump support)."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Deposit refund request must be a JSON object")
        sid = parse_strict_hex(body.get("session_id"), 16, "Signing session ID").hex()
        sess = self.session_pool.pop(sid, "REFUND")
        try:
            raw_cid = str(body.get("channel_id") or sess.get("channel_id") or "").strip()
            cid = parse_strict_hex(raw_cid, 16, "2-of-2 account ID").hex() if raw_cid else ""

            if cid:
                with self.db.read_cursor() as rcur:
                    ch_ro = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if ch_ro is None:
                    raise ValueError("2-of-2 account not found")
                user_addr = ch_ro["user_address"]
                pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
                f_tx = str(ch_ro["funding_txid"]).lower()
                f_vo = int(ch_ro["funding_vout"])
            else:
                user_addr = validate_distinct_user_p2tr(
                    body.get("user_address"), self._forbidden_user_addrs, field_name="Wallet address"
                )
                pk_user32 = decode_p2tr_address(user_addr)
                f_tx = parse_strict_hex(body.get("funding_txid"), 32, "Deposit transaction ID").hex()
                f_vo = parse_strict_int(body.get("funding_vout"), "Deposit output number", 0, 65535)

            f_op = f"{f_tx}:{f_vo}"
            if sess.get("target_id") not in (cid, f_op):
                raise ValueError("Signing session does not match this deposit refund")

            fee_sats = parse_strict_int(
                body.get("fee_sats"), "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS
            )
            s_user = int.from_bytes(
                parse_strict_hex(body.get("user_partial_sig_hex"), 32, "Your partial refund signature"),
                "big",
            )
            auth_target = cid if cid else f_op
            verify_schnorr_auth_payload(
                pk_user32, body,
                lambda ts: f"nah_refund_{PROTOCOL_TAG_V}|{auth_target}|{fee_sats}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, user_addr, self._wallet_tx_limit_per_min())

            agg_x32, _, _, _ = musig2_key_agg(pk_user32, self.channel_pubkey32)
            f_addr = encode_bech32m_p2tr(agg_x32)
            scoped_vtx_id = compute_refund_vtx_id(f_addr, f_op)
            legacy_vtx_id = sha256(f"refund|{f_op}".encode("ascii")).hex()[:32]

            with self.broadcast_guard(f_tx):
                with self.db.read_cursor() as rcur:
                    matching = rcur.execute(
                        "SELECT * FROM channels WHERE funding_txid = ? AND funding_vout = ?",
                        (f_tx, f_vo),
                    ).fetchall()
                    ex_ref = rcur.execute(
                        "SELECT vtx_id, txid, parent_meta_json, fee_sats, status FROM vault_txs "
                        "WHERE vtx_id = ? AND tx_kind = 'REFUND'",
                        (scoped_vtx_id,),
                    ).fetchone()
                    if ex_ref is None:
                        ex_leg = rcur.execute(
                            "SELECT vtx_id, txid, parent_meta_json, fee_sats, status FROM vault_txs "
                            "WHERE vtx_id = ? AND tx_kind = 'REFUND'",
                            (legacy_vtx_id,),
                        ).fetchone()
                        if ex_leg is not None:
                            try:
                                leg_meta = json.loads(ex_leg["parent_meta_json"] or "{}")
                            except ValueError:
                                leg_meta = {}
                            leg_addr = (
                                str(leg_meta.get("funding_address") or "").strip().lower()
                                if isinstance(leg_meta, dict) else ""
                            )
                            if not leg_addr or leg_addr == f_addr:
                                ex_ref = ex_leg

                eff_vtx_id = str(ex_ref["vtx_id"]) if ex_ref is not None else scoped_vtx_id

                for mr in matching:
                    if mr["funding_address"] != f_addr:
                        if mr["status"] in ("PRESIGNED", "INVALID_FUNDING"):
                            continue
                        raise ValueError("This 2-of-2 deposit belongs to a different wallet address")
                    if mr["user_address"] != user_addr:
                        raise ValueError("This 2-of-2 deposit belongs to a different wallet address")
                    if int(mr["inbound_grant_nah"]) > 0:
                        raise ValueError("Accounts opened with Station receiving room cannot use single-deposit refunds")
                    if mr["status"] not in ("PRESIGNED", "CONFIRMING_L1", "INVALID_FUNDING"):
                        raise ValueError("This 2-of-2 account is already open or closing — use mutual account close instead")

                ref_cand_fees = {}
                if ex_ref is not None:
                    if ex_ref["status"] == "CONFIRMED_L1":
                        raise ValueError("This 2-of-2 deposit refund is already confirmed on Bitcoin")
                    if ex_ref["status"] != "REVERTED":
                        for c in parse_refund_candidates_json(ex_ref["parent_meta_json"]):
                            ref_cand_fees[c["txid"]] = int(c["fee_sats"])
                        if is_hex64(ex_ref["txid"]) and ex_ref["txid"].lower() not in ref_cand_fees:
                            ref_cand_fees[ex_ref["txid"].lower()] = int(ex_ref["fee_sats"])

                ref_cands = tuple(ref_cand_fees.keys())
                if ref_cands:
                    sp_st, sp_tx, _ = self.node.check_outspend(f_tx, f_vo, candidate_txids=ref_cands)
                    if sp_st == "SPENT_CONFIRMED":
                        raise ValueError("This 2-of-2 deposit was already confirmed spent on Bitcoin")
                    if sp_st == "SPENT_MEMPOOL":
                        if not sp_tx or sp_tx not in ref_cand_fees:
                            raise ValueError("This 2-of-2 deposit coin was already spent on Bitcoin")
                        prev_fee = ref_cand_fees[sp_tx]
                        if prev_fee > 0:
                            min_rbf = prev_fee + BIP125_MIN_RBF_DELTA
                            if fee_sats < min_rbf:
                                raise ValueError(
                                    f"Refund fee bump ({fee_sats} sats) must be at least {min_rbf} sats"
                                )

                actual_sats, actual_nah = self._verify_with_tip_refresh(
                    lambda: self.node.inspect_confirmed_utxo(
                        f_addr, f_tx, f_vo, allow_mempool_candidates=ref_cands
                    )
                )
                _, half_hr_rate, min_mem_rate = self.node.feerates()
                relay_fl = self.cfg.relay_feerate_floor()

                plan = build_cooperative_close_tx(
                    f_tx, f_vo, actual_sats, pk_user32, self.channel_pubkey32,
                    self.vault_pubkey32, actual_nah, 0, fee_sats,
                    station_fee_sats=0, allow_mismatched_refund=True,
                    min_relay_feerate=relay_fl,
                )
                req_fee = compute_user_ceremony_min_fee_sats(
                    plan["vsize"], half_hr_rate, min_mempool_rate=min_mem_rate,
                    min_relay_feerate=relay_fl, floor_sats=MIN_CLOSE_FEE_SATS,
                )
                if plan["effective_fee_sats"] < req_fee:
                    raise ValueError(
                        f"Bitcoin network fees rose while you were reviewing this refund "
                        f"(quoted {plan['effective_fee_sats']} sats, current minimum {req_fee} sats) — refresh your quote and confirm again"
                    )

                ref_txid, raw_ref_hex = verify_and_sign_coop_or_refund_tx(
                    sess, plan, s_user, pk_user32, self.channel_priv32,
                    self.channel_pubkey32, label="Refund",
                )
                b_st, b_msg = self.node.broadcast_tx_hex(raw_ref_hex)
                if b_st == "REJECTED":
                    sp_chk, sp_tx, _ = self.node.check_outspend(f_tx, f_vo, candidate_txids=(ref_txid,))
                    if sp_chk not in ("SPENT_MEMPOOL", "SPENT_CONFIRMED") or sp_tx != ref_txid:
                        raise ValueError(f"Bitcoin network rejected deposit refund transaction: {b_msg}")

                with self.db.write_tx() as cur:
                    now_w = int(time.time())
                    live_rows = cur.execute(
                        "SELECT * FROM channels WHERE funding_txid = ? AND funding_vout = ?",
                        (f_tx, f_vo),
                    ).fetchall()
                    for lr in live_rows:
                        if lr["funding_address"] != f_addr:
                            if lr["status"] == "PRESIGNED":
                                cur.execute("DELETE FROM user_outpoint_locks WHERE channel_id = ?", (lr["channel_id"],))
                                cur.execute("DELETE FROM channels WHERE channel_id = ? AND status = 'PRESIGNED'", (lr["channel_id"],))
                            elif lr["status"] != "INVALID_FUNDING":
                                raise ValueError("2-of-2 account state changed at the same time during refund")
                            continue
                        if int(lr["inbound_grant_nah"]) > 0 or lr["status"] not in ("PRESIGNED", "CONFIRMING_L1", "INVALID_FUNDING"):
                            raise ValueError("2-of-2 account state changed at the same time during refund")
                        if lr["status"] != "INVALID_FUNDING":
                            self.db.rollback_single_open_db(cur, lr["channel_id"], now_w, cfg=self.cfg)
                    self.db.record_refund_broadcast_db(
                        cur, eff_vtx_id, f_op, ref_txid, raw_ref_hex,
                        plan["effective_fee_sats"], (b_st == "ACCEPTED"), now_w,
                        funding_address=f_addr,
                    )
        finally:
            self.session_pool.wipe_entry(sess)

        return {
            "channel_id": cid,
            "funding_outpoint": f_op,
            "refund_txid": ref_txid,
            "txid": ref_txid,
            "raw_tx_hex": raw_ref_hex,
            "refunded_nah": actual_nah,
            "refunded_sats": actual_sats - plan["effective_fee_sats"],
            "effective_fee_sats": plan["effective_fee_sats"],
            "status": "REFUND_BROADCASTED",
            "fee_summary": compute_fee_summary(actual_nah, 0, plan["effective_fee_sats"], 0, "REFUND"),
        }


__all__ = [
    "AccountsCoordinatorMixin", "DUAL_OPEN_PREP_LIMIT_PER_MIN",
    "FUNDING_UNSPENT_CACHE_TTL_SEC", "min_channel_htlc_floor",
]


if __name__ == "__main__":
    print(f"nah_back_accounts.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
