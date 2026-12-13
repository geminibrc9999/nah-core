#!/usr/bin/env python3
"""
nah_back_accounts.py (v8.0 — 2-of-2 Self-Custody Accounts, Payments, Closes & Backups)
2-of-2 account lifecycle mixin (StationAccountsMixin) inherited by StationBank:
  1. Single-funded and shared-liquidity (dual-funded) 2-of-2 account opens with
     zero-secret-nonce-on-disk State #0 presigning and race-safe L1 broadcast.
  2. Scoped BIP-327 MuSig2 signing sessions for state steps, mutual closes, and
     mismatched/unregistered 2-of-2 deposit refunds.
  3. Instant 1-round 2-of-2-to-Pocket payments (enforcing 1-for-1 Vault PoR
     backing), 0-fee Pocket-to-2-of-2 refills, and step sighash previews.
  4. Outbound, inbound-pulled, and settled/timed-out 2-of-2 locked payments
     (HTLCs) across local Pockets, local 2-of-2 accounts, and cross-Station
     connectors.
  5. Carrier-accreting BIP-125 RBF mutual closes, 0-fee RBF deposit refunds,
     and Station-signed Sovereign Exit Kit + Shachain revocation backups.
Requires Files 1..6 (keys, rules, signing, vault, pockets, storage).
"""

import json
import secrets
import time

from nah_back_keys import (
    BIP125_MIN_RBF_DELTA, BRIDGE_MIN_CLTV_GAP, CHANNEL_BACKUP_DOMAIN_TAG,
    HTLC_CHANNEL_MIN_CLTV_GAP, HTLC_POCKET_MIN_CLTV_GAP, INTERNAL_CARRIER_SATS,
    MAX_CHANNEL_FUNDING_SATS, MAX_CIRCULATING_NAHS, MAX_SAFE_FEE_SATS,
    MAX_VAULT_INPUTS_PER_WITHDRAW, MAX_VAULT_MEMPOOL_DEPTH, MIN_CHANNEL_SATS,
    MIN_CLOSE_FEE_SATS, MIN_L1_CONFIRMATIONS, PROTOCOL_TAG_V,
    REORG_DEMOTED_MEMPOOL_DEPTH, RUNE_BLOCK, STATION_VERSION,
    TERMINAL_CHANNEL_STATUSES, confirmed_depth, decode_p2tr_address,
    derive_2of2_funding_output, derive_station_rev_pair,
    export_station_revocation_history, lift_x, parse_strict_hex,
    parse_strict_int, schnorr_sign, tagged_hash, validate_distinct_pubnonces,
    verify_raw_funding_tx_bytes,
)
from nah_back_rules import (
    append_change_candidate_json, check_rate_limit, compute_fee_summary,
    compute_operator_fee_nah, compute_por_lease_headroom_nah,
    compute_refund_vtx_id, effective_channel_close_fee_sats,
    effective_channel_fee_ppm, effective_pocket_exit_fee_sats,
    enforce_channel_nah_cap, enforce_payment_nah_cap, extract_utxo_txid_vout,
    pack_vault_input_meta, parse_opt_bool_flag, parse_refund_candidates_json,
    parse_user_outpoint_list, project_channel_fields,
    resolve_carrier_peel_threshold_sats, route_has_lock_ack,
    validate_inbound_htlc_cltv, verify_htlc_target_auth,
    verify_schnorr_auth_payload, verify_user_auth_address,
)
from nah_back_signing import (
    assert_ceremony_fee_meets_network, build_channel_sovereign_exit_kit,
    build_cooperative_close_tx, build_dual_funding_open_tx,
    build_mirrored_commitments, create_single_sig_musig_session,
    create_state_step_musig_session, plan_channel_pocket_refill,
    plan_htlc_collapse_transition, pop_and_parse_step_session,
    preview_commitment_sighashes, rebuild_channel_commitments,
    sign_open_state0_commitments, verify_and_assemble_signed_dual_open,
    verify_and_sign_commitment_step, verify_and_sign_coop_or_refund_tx,
    verify_and_sign_state0_confirm,
)
from nah_back_pockets import (
    CANCEL_DUAL_OPEN_COOLDOWN_SECONDS, NOT_CONFIRMING_V_DEPOSIT_SQL,
    PRESIGNED_TTL_SECONDS,
)

MAX_DUAL_OPEN_VAULT_INPUTS = 4
MAX_USER_DUAL_OPEN_INPUTS = 12


class StationAccountsMixin:
    """2-of-2 self-custody account endpoints and ceremony coordinators."""

    # === 1. SHARED VAULT PACKET SELECTION & CARRIER PEEL HELPERS ===
    def _select_and_lock_vault_packets_db(
        self, cur, required_nah, now_ts,
        max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
        confirmed_only=False, lock_until=0,
    ):
        req = parse_strict_int(required_nah, "Required Vault nah", 1, MAX_CIRCULATING_NAHS)
        ts = int(now_ts)
        cap = max(1, int(max_inputs))
        busy = self.db.collect_busy_vault_outpoints(cur, include_channel_boosts=True)

        if confirmed_only:
            cond_sql = (
                f"v.confirmed_l1 = 1 AND v.mempool_depth < {REORG_DEMOTED_MEMPOOL_DEPTH} "
                f"AND {NOT_CONFIRMING_V_DEPOSIT_SQL}"
            )
        else:
            cond_sql = (
                f"(v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= {MAX_VAULT_MEMPOOL_DEPTH})) "
                f"AND v.mempool_depth < {REORG_DEMOTED_MEMPOOL_DEPTH} AND {NOT_CONFIRMING_V_DEPOSIT_SQL}"
            )

        rows = [
            dict(r) for r in cur.execute(
                f"SELECT v.* FROM vault_utxos v WHERE v.locked_until <= ? AND {cond_sql}",
                (ts,),
            ).fetchall()
            if r["outpoint"] not in busy
        ]
        if not rows:
            raise ValueError("Station Vault liquidity is temporarily busy — retry in a few seconds")

        singles = [r for r in rows if int(r["nah_amount"]) >= req]
        if singles:
            # Prefer confirmed packets and smallest sufficient nah packet so parallel packets stay free
            singles.sort(key=lambda r: (-int(r["confirmed_l1"]), int(r["nah_amount"]), -int(r["sats_value"])))
            picked = [singles[0]]
        else:
            rows.sort(key=lambda r: (int(r["confirmed_l1"]), int(r["nah_amount"]), int(r["sats_value"])), reverse=True)
            picked, acc = [], 0
            for r in rows:
                picked.append(r)
                acc += int(r["nah_amount"])
                if acc >= req or len(picked) >= cap:
                    break
            if acc < req:
                raise ValueError(
                    "Station Vault packets are fragmented or busy — try a smaller amount or wait for automatic Vault consolidation"
                )

        if int(lock_until) > ts:
            for p in picked:
                cur.execute(
                    "UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?",
                    (int(lock_until), p["outpoint"]),
                )
        return [pack_vault_input_meta(p) for p in picked]

    def _resolve_carrier_peel_min_ro(self, cur, now_ts, cfg):
        u_sats = self.db.usable_vault_sats(cur, now_ts)
        sat_cnt = int(cur.execute(
            "SELECT COUNT(*) FROM sat_utxos WHERE confirmed_l1 = 1 AND origin_id NOT LIKE 'reorg_%'"
        ).fetchone()[0])
        return resolve_carrier_peel_threshold_sats(
            usable_sats=u_sats,
            protected_sat_floor=cfg.protected_vault_sat_floor(),
            sat_utxo_count=sat_cnt,
            target_sat_utxos=cfg.target_sat_utxos,
        )

    # === 2. 2-OF-2 ACCOUNT OPEN (SINGLE-FUNDED & SHARED LIQUIDITY) ===
    def prepare_channel_open(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        self.node.require_synced_tip()

        u_nah = parse_strict_int(body.get("user_nah", 0), "Your nah deposit", 0, MAX_CIRCULATING_NAHS)
        g_nah = parse_strict_int(body.get("inbound_grant_nah", 0), "Requested receiving room", 0, MAX_CIRCULATING_NAHS)
        f_sats = parse_strict_int(
            body.get("funding_sats"), "Account BTC deposit", MIN_CHANNEL_SATS, MAX_CHANNEL_FUNDING_SATS
        )
        init_u_rev = parse_strict_hex(
            body.get("initial_user_revocation_pubkey_hex"), 32, "Initial safety-lock public key"
        )
        if lift_x(init_u_rev) is None:
            raise ValueError("Invalid initial safety-lock public key")

        r_u_txu = parse_strict_hex(
            body.get("user_pubnonce_tx_user_hex"), 66, "One-time co-signing code for your transaction"
        )
        r_u_txs = parse_strict_hex(
            body.get("user_pubnonce_tx_station_hex"), 66, "One-time co-signing code for Station transaction"
        )
        validate_distinct_pubnonces(r_u_txu, r_u_txs)

        is_dual = (g_nah > 0)
        tot_nah = u_nah + g_nah
        if not is_dual and u_nah < max(1, int(cfg.min_transfer_nah)):
            raise ValueError(f"Single-funded 2-of-2 account deposit must be at least {int(cfg.min_transfer_nah):,} nah")
        if is_dual and not (int(cfg.min_inbound_grant_nahs) <= g_nah <= int(cfg.max_inbound_grant_nahs)):
            raise ValueError(
                f"Requested receiving room must be between {int(cfg.min_inbound_grant_nahs):,} "
                f"and {int(cfg.max_inbound_grant_nahs):,} nah"
            )
        enforce_channel_nah_cap(tot_nah, cfg.max_channel_nahs, cfg.cold_wallet_url)

        if is_dual:
            u_pairs = parse_user_outpoint_list(
                body.get("user_funding_outpoints"),
                max_inputs=MAX_USER_DUAL_OPEN_INPUTS,
                item_label="funding coin",
            )
            fee_sats = parse_strict_int(
                body.get("fee_sats"), "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS
            )
            ops_csv = ",".join(f"{t}:{v}" for t, v in u_pairs)
            clean_u, pk_user32, now_ts = verify_user_auth_address(
                body.get("user_address"), self.forbidden_user_addresses(), body,
                lambda addr, ts: (
                    f"nah_open_prep_{PROTOCOL_TAG_V}|{addr}|{u_nah}|{g_nah}|{f_sats}|"
                    f"{fee_sats}|{ops_csv}|{init_u_rev.hex()}|{r_u_txu.hex()}|{r_u_txs.hex()}|{ts}"
                ),
                self.channel_pubkey32,
            )
        else:
            f_tx = parse_strict_hex(body.get("funding_txid"), 32, "Account funding transaction ID").hex()
            f_vo = parse_strict_int(body.get("funding_vout"), "Account funding output number", 0, 65535)
            clean_u, pk_user32, now_ts = verify_user_auth_address(
                body.get("user_address"), self.forbidden_user_addresses(), body,
                lambda addr, ts: (
                    f"nah_open_prep_{PROTOCOL_TAG_V}|{addr}|{u_nah}|0|{f_sats}|"
                    f"{f_tx}:{f_vo}|{init_u_rev.hex()}|{r_u_txu.hex()}|{r_u_txs.hex()}|{ts}"
                ),
                self.channel_pubkey32,
            )

        check_rate_limit(self._addr_buckets, clean_u, cfg.wallet_tx_limit_per_min)

        verified_u_ins = []
        fees = None
        if is_dual:
            verified_u_ins = self.node.verify_user_funding_inputs(
                clean_u, body.get("user_funding_outpoints"), allow_plain_btc=True
            )
            fees = self.node.get_fee_estimates()

        self._nonce_ring.register(pk_user32, r_u_txu, r_u_txs)

        cid = secrets.token_hex(16)
        _, st_rev0_pub = derive_station_rev_pair(self._rev_seed32, cid, 0)
        _, _, funding_addr = derive_2of2_funding_output(pk_user32, self.channel_pubkey32)
        st_open_fee = cfg.effective_dual_open_fee_sats() if is_dual else 0
        lock_close_fee = effective_pocket_exit_fee_sats(cfg)

        with self.db.write_tx() as cur:
            self.db.sweep_expired_locks(cur, now_ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)
            self.db.reject_vault_2of2_destination(cur, clean_u)

            p_row = cur.execute("SELECT cooldown_until FROM pockets WHERE address = ?", (clean_u,)).fetchone()
            if p_row is not None and int(p_row[0]) > now_ts:
                rem = int(p_row[0]) - now_ts
                raise ValueError(f"Account cooldown active ({rem}s remaining) — wait a moment and retry")

            ch_cnt, ch_used_nah = self.db.address_channel_usage(
                cur, clean_u, now_ts, dual_lock_sec=cfg.prep_lock_seconds
            )
            if ch_cnt >= int(cfg.max_active_user_channels):
                raise ValueError(
                    f"Maximum active 2-of-2 accounts ({int(cfg.max_active_user_channels)}) reached for this wallet"
                )
            enforce_channel_nah_cap(ch_used_nah + tot_nah, cfg.max_channel_nahs, cfg.cold_wallet_url)

            dual_resp = None
            if is_dual:
                eff_v = self.db.effective_vault_nah(cur, now_ts, cfg.prep_lock_seconds)
                tot_l = self.db.total_pocket_liabilities(cur)
                pkt_cnt = self.db.count_effective_vault_packets_ro(cur)
                hr = compute_por_lease_headroom_nah(eff_v, tot_l, cfg.min_por_reserve_bps, max(1, pkt_cnt))
                if g_nah > int(hr["max_single_grant_nahs"]):
                    raise ValueError(
                        f"Requested receiving room ({g_nah:,} nah) exceeds currently leasable Station liquidity "
                        f"({int(hr['max_single_grant_nahs']):,} nah)"
                    )

                for u_in in verified_u_ins:
                    self.db.assert_user_outpoint_available(cur, u_in["outpoint"], now_ts, caller_addr=clean_u)

                lock_exp = now_ts + int(cfg.prep_lock_seconds)
                v_list = self._select_and_lock_vault_packets_db(
                    cur, g_nah, now_ts,
                    max_inputs=MAX_DUAL_OPEN_VAULT_INPUTS,
                    confirmed_only=True, lock_until=lock_exp,
                )
                peel_min = self._resolve_carrier_peel_min_ro(cur, now_ts, cfg)
                dual_tx = build_dual_funding_open_tx(
                    verified_u_ins, v_list, pk_user32, self.channel_pubkey32,
                    self.vault_pubkey32, u_nah, g_nah, f_sats, fee_sats,
                    station_fee_sats=st_open_fee,
                    min_relay_feerate=cfg.relay_feerate_floor(),
                    peel_threshold_sats=peel_min,
                )
                assert_ceremony_fee_meets_network(
                    dual_tx["user_paid_fee_sats"], dual_tx["vsize"],
                    fees["half_hour_sat_vb"],
                    min_mempool_rate=fees["minimum_sat_vb"],
                    min_relay_feerate=cfg.relay_feerate_floor(),
                    floor_sats=MIN_CLOSE_FEE_SATS,
                    action_label="shared account open",
                )
                f_tx, f_vo = dual_tx["txid"], 1
                pair = build_mirrored_commitments(
                    f_tx, f_vo, f_sats, pk_user32, self.channel_pubkey32,
                    self.vault_pubkey32, init_u_rev, st_rev0_pub, u_nah, g_nah,
                )
                txs_open, bundle = sign_open_state0_commitments(
                    pair, self._channel_priv32, self.channel_pubkey32,
                    pk_user32, r_u_txu, r_u_txs,
                )
                draft_obj = {
                    "mode": "DUAL",
                    "tx_station_open": txs_open,
                    "vault_outpoints": [v["outpoint"] for v in v_list],
                    "vault_inputs_meta": v_list,
                    "user_outpoints": [u["outpoint"] for u in verified_u_ins],
                    "inputs": [
                        [t, int(v), int(val), bytes(spk).hex(), int(sq)]
                        for t, v, val, spk, sq in dual_tx["inputs"]
                    ],
                    "outputs": [
                        [int(val), bytes(spk).hex()]
                        for val, spk in dual_tx["outputs"]
                    ],
                    "sighashes_station": dual_tx["sighashes_station"],
                    "sighashes_user": dual_tx["sighashes_user"],
                    "vault_nah_change_output": dual_tx["vault_nah_change_output"],
                    "vault_sat_recycle_output": dual_tx["vault_sat_recycle_output"],
                    "station_fee_sats": int(dual_tx["station_fee_sats"]),
                    "user_paid_fee_sats": int(dual_tx["user_paid_fee_sats"]),
                    "vsize": int(dual_tx["vsize"]),
                }
                init_status = "PRESIGNED_DUAL"
                self.db.lock_user_outpoints_db(
                    cur, clean_u, [u["outpoint"] for u in verified_u_ins],
                    lock_exp, channel_id=cid, verified_owner=1, now_ts=now_ts,
                )
                dual_resp = {
                    "funding_txid": f_tx,
                    "funding_vout": f_vo,
                    "unsigned_hex": dual_tx["unsigned_hex"],
                    "sighashes_user": dual_tx["sighashes_user"],
                    "vsize": int(dual_tx["vsize"]),
                    "user_paid_fee_sats": int(dual_tx["user_paid_fee_sats"]),
                    "station_fee_sats": int(dual_tx["station_fee_sats"]),
                    "fee_summary": compute_fee_summary(
                        u_nah, 0, int(dual_tx["user_paid_fee_sats"]),
                        int(dual_tx["station_fee_sats"]), "DUAL_OPEN",
                    ),
                }
            else:
                self.db.assert_user_outpoint_available(cur, f"{f_tx}:{f_vo}", now_ts, caller_addr=clean_u)
                pair = build_mirrored_commitments(
                    f_tx, f_vo, f_sats, pk_user32, self.channel_pubkey32,
                    self.vault_pubkey32, init_u_rev, st_rev0_pub, u_nah, 0,
                )
                txs_open, bundle = sign_open_state0_commitments(
                    pair, self._channel_priv32, self.channel_pubkey32,
                    pk_user32, r_u_txu, r_u_txs,
                )
                draft_obj = {"mode": "SINGLE", "tx_station_open": txs_open}
                init_status = "PRESIGNED"
                self.db.lock_user_outpoints_db(
                    cur, clean_u, [f"{f_tx}:{f_vo}"],
                    now_ts + PRESIGNED_TTL_SECONDS,
                    channel_id=cid, verified_owner=0, now_ts=now_ts,
                )

            cur.execute(
                "INSERT INTO channels (channel_id, user_address, user_pubkey, funding_address, "
                "funding_txid, funding_vout, funding_sats, total_nah, inbound_grant_nah, "
                "cumulative_volume_nah, fee_ppm, close_fee_sats, state_num, user_nah, station_nah, "
                "current_user_rev_pub, latest_user_txid, latest_station_txid, open_draft_json, "
                "status, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    cid, clean_u, pk_user32.hex(), funding_addr,
                    f_tx, int(f_vo), int(f_sats), int(tot_nah), int(g_nah),
                    int(cfg.send_fee_ppm), int(lock_close_fee),
                    int(u_nah), int(g_nah), init_u_rev.hex(),
                    pair["tx_user"]["txid"], pair["tx_station"]["txid"],
                    json.dumps(draft_obj, separators=(",", ":")),
                    init_status, now_ts, now_ts,
                ),
            )

        out = {
            "channel_id": cid,
            "status": init_status,
            "funding_address": funding_addr,
            "funding_txid": f_tx,
            "funding_vout": int(f_vo),
            "funding_sats": int(f_sats),
            "total_nah": int(tot_nah),
            "user_nah": int(u_nah),
            "station_nah": int(g_nah),
            "inbound_grant_nah": int(g_nah),
            "fee_ppm": int(cfg.send_fee_ppm),
            "close_fee_sats": int(lock_close_fee),
            "station_revocation_pubkey_0_hex": st_rev0_pub.hex(),
            "state0": bundle,
        }
        if dual_resp is not None:
            out["dual_funding_tx"] = dual_resp
            out["expires_at"] = now_ts + int(cfg.prep_lock_seconds)
        else:
            out["expires_at"] = now_ts + PRESIGNED_TTL_SECONDS
        return out

    def confirm_channel_open(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()

        cid = parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()
        sig_tx_u64 = parse_strict_hex(
            body.get("signed_tx_user_sig64_hex"), 64, "Combined signature on your initial recovery transaction"
        )
        s_u_txs_b = parse_strict_hex(
            body.get("user_partial_sig_tx_station_hex"), 32, "Your partial signature on initial Station transaction"
        )
        s_u_txs = int.from_bytes(s_u_txs_b, "big")

        with self.db.read_cursor() as rcur:
            ch_ro = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        if ch_ro is None:
            raise ValueError("2-of-2 account open draft was not found or expired")

        pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
        now_ts = verify_schnorr_auth_payload(
            pk_user32, body,
            lambda ts: f"nah_open_conf_{PROTOCOL_TAG_V}|{cid}|{sig_tx_u64.hex()}|{s_u_txs_b.hex()}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, ch_ro["user_address"], cfg.wallet_tx_limit_per_min)

        if ch_ro["status"] == "CONFIRMING_L1" or ch_ro["status"] == "ACTIVE":
            return {
                "channel_id": cid,
                "status": ch_ro["status"],
                "funding_txid": ch_ro["funding_txid"],
                "funding_vout": int(ch_ro["funding_vout"]),
                "already_confirmed": True,
            }
        if ch_ro["status"] not in ("PRESIGNED", "PRESIGNED_DUAL"):
            raise ValueError(f"2-of-2 account open draft is no longer pending ({ch_ro['status']})")

        is_dual = (ch_ro["status"] == "PRESIGNED_DUAL")
        ttl_sec = int(cfg.prep_lock_seconds) if is_dual else PRESIGNED_TTL_SECONDS
        if int(ch_ro["created_at"]) < (now_ts - ttl_sec):
            self.db.sweep_expired_locks_committed(now_ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)
            raise ValueError("2-of-2 account open draft expired — prepare a fresh account open")

        draft = json.loads(ch_ro["open_draft_json"] or "{}")
        pair = rebuild_channel_commitments(
            ch_ro, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
        )
        signed_u_hex, signed_s_hex = verify_and_sign_state0_confirm(
            pair, draft, sig_tx_u64, s_u_txs, pk_user32, self.channel_pubkey32
        )

        if is_dual:
            signed_funding_hex = verify_and_assemble_signed_dual_open(
                ch_ro, draft, body.get("user_funding_sigs_hex"),
                pk_user32, self._vault_priv32,
            )
            parsed_f = None
        else:
            raw_f_hex = str(body.get("raw_funding_tx_hex") or "").strip().lower()
            parsed_f = verify_raw_funding_tx_bytes(
                raw_f_hex, ch_ro["funding_txid"], int(ch_ro["funding_vout"]),
                int(ch_ro["funding_sats"]), pair["funding_spk"],
                expected_nah=int(ch_ro["user_nah"]),
                current_height=btc_tip, current_time=now_ts,
            )
            signed_funding_hex = raw_f_hex

        with self.db.write_tx() as cur:
            live = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            if live is None or live["status"] != ch_ro["status"]:
                raise ValueError("2-of-2 account open state changed concurrently — refresh your wallet")
            if int(live["created_at"]) < (now_ts - ttl_sec):
                raise ValueError("2-of-2 account open draft expired — prepare a fresh account open")

            if is_dual:
                v_metas = draft.get("vault_inputs_meta") or []
                max_prev_d = max((int(m.get("mempool_depth", 0)) for m in v_metas), default=0)
                self.db.spend_and_recycle_vault_coins_db(
                    cur, live["funding_txid"], now_ts,
                    vault_ops=(draft.get("vault_outpoints") or ()),
                    user_ops=(draft.get("user_outpoints") or ()),
                    nah_changes=draft.get("vault_nah_change_output"),
                    sat_recycle=draft.get("vault_sat_recycle_output"),
                    next_depth=max_prev_d + 1,
                    trusted_internal=0, confirmed_l1=0, origin_id=cid,
                )
            else:
                self.db.assert_external_inputs_not_station_owned(cur, parsed_f["inputs"])

            # Strip single-use partial sig state while preserving dual rollback metadata until 3-conf
            clean_draft = ""
            if is_dual:
                keep_draft = {k: v for k, v in draft.items() if k != "tx_station_open"}
                clean_draft = json.dumps(keep_draft, separators=(",", ":"))

            cur.execute(
                "UPDATE channels SET latest_user_txid = ?, latest_user_tx_hex = ?, "
                "latest_station_txid = ?, latest_station_tx_hex = ?, open_draft_json = ?, "
                "pending_funding_hex = ?, status = 'CONFIRMING_L1', updated_at = ? "
                "WHERE channel_id = ? AND status = ?",
                (
                    pair["tx_user"]["txid"], signed_u_hex,
                    pair["tx_station"]["txid"], signed_s_hex,
                    clean_draft, signed_funding_hex, now_ts, cid, ch_ro["status"],
                ),
            )

        b_res = self.node.broadcast_raw_tx(signed_funding_hex)
        if not b_res["accepted"] and not b_res["transient"]:
            rb_ts = int(time.time())
            if is_dual:
                unspent_v = []
                for vm in (draft.get("vault_inputs_meta") or ()):
                    utx = self.node.get_live_outpoint(vm["txid"], vm["vout"], include_mempool=True)
                    if isinstance(utx, dict) and utx.get("unspent"):
                        unspent_v.append(vm)
                with self.db.write_tx() as cur:
                    live_rb = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                    if live_rb is not None:
                        self.db.rollback_dual_open_db(
                            cur, live_rb, bool(b_res["conflict"]), rb_ts,
                            unspent_vault_meta=unspent_v, cfg=cfg,
                        )
            else:
                with self.db.write_tx() as cur:
                    self.db.rollback_single_open_db(cur, cid, rb_ts, cfg=cfg)
            raise ValueError(
                f"Account funding transaction was rejected by the Bitcoin network: {b_res['error'] or 'rejected'}"
            )

        return {
            "channel_id": cid,
            "status": "CONFIRMING_L1",
            "funding_address": ch_ro["funding_address"],
            "funding_txid": ch_ro["funding_txid"],
            "funding_vout": int(ch_ro["funding_vout"]),
            "funding_sats": int(ch_ro["funding_sats"]),
            "user_nah": int(ch_ro["user_nah"]),
            "station_nah": int(ch_ro["station_nah"]),
            "broadcast_accepted": bool(b_res["accepted"]),
            "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    def cancel_channel_open(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        cid = parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()

        with self.db.read_cursor() as rcur:
            ch_ro = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        if ch_ro is None:
            return {"channel_id": cid, "cancelled": True}

        pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
        now_ts = verify_schnorr_auth_payload(
            pk_user32, body,
            lambda ts: f"nah_open_cancel_{PROTOCOL_TAG_V}|{cid}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, ch_ro["user_address"], cfg.wallet_tx_limit_per_min)

        with self.db.write_tx() as cur:
            live = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            if live is None:
                return {"channel_id": cid, "cancelled": True}
            if live["status"] == "PRESIGNED":
                self.db.delete_presigned_channel_db(cur, cid)
                return {"channel_id": cid, "cancelled": True}
            if live["status"] == "PRESIGNED_DUAL":
                draft = json.loads(live["open_draft_json"] or "{}")
                self.db.abort_presigned_dual_open_db(
                    cur, cid, live, draft,
                    now_ts + CANCEL_DUAL_OPEN_COOLDOWN_SECONDS, now_ts,
                    apply_eviction_cooldown=False, cfg=cfg,
                )
                return {"channel_id": cid, "cancelled": True}
            raise ValueError(f"2-of-2 account is already {live['status']} and cannot be cancelled as a draft")

    # === 3. MUSIG2 SIGNING SESSIONS, STEP PREVIEWS, PAYS & REFILLS ===
    def create_channel_session(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        purp = str(body.get("purpose") or "STATE_STEP").strip().upper()

        if purp == "REFUND":
            clean_u = verify_user_auth_address(
                body.get("user_address"), self.forbidden_user_addresses(), body,
                lambda addr, ts: (
                    f"nah_session_{PROTOCOL_TAG_V}|REFUND|"
                    f"{compute_refund_vtx_id(body.get('funding_address'), body.get('funding_outpoint'))}|"
                    f"{parse_strict_hex(body.get('target_sighash_hex'), 32, 'Transaction summary to co-sign').hex()}|"
                    f"{parse_strict_hex(body.get('user_pubnonce66_hex'), 66, 'Your one-time co-signing code').hex()}|{ts}"
                ),
                self.channel_pubkey32,
            )[0]
            pk_user32 = decode_p2tr_address(clean_u)
            _, _, exp_faddr = derive_2of2_funding_output(pk_user32, self.channel_pubkey32)
            req_faddr = str(body.get("funding_address") or "").strip().lower()
            if req_faddr != exp_faddr:
                raise ValueError("2-of-2 deposit address does not match your wallet public key")
            tx_l, vo_i = extract_utxo_txid_vout(body.get("funding_outpoint"))
            vtx_id = compute_refund_vtx_id(exp_faddr, f"{tx_l}:{vo_i}")
            with self.db.read_cursor() as rcur:
                active_ch = rcur.execute(
                    "SELECT status FROM channels WHERE funding_txid = ? AND funding_vout = ? "
                    "AND status NOT IN ('PRESIGNED', 'INVALID_FUNDING') LIMIT 1",
                    (tx_l, vo_i),
                ).fetchone()
                if active_ch is not None and active_ch["status"] != "CONFIRMING_L1":
                    raise ValueError("This coin belongs to an active 2-of-2 account — use mutual close instead")
            return create_single_sig_musig_session(
                "REFUND", vtx_id, clean_u, pk_user32, body,
                self._addr_buckets, cfg.wallet_tx_limit_per_min,
                self._nonce_ring, self._session_pool,
                self._channel_priv32, "", self.channel_pubkey32,
            )

        cid = parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()
        with self.db.read_cursor() as rcur:
            ch = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        if ch is None:
            raise ValueError("2-of-2 account not found")
        pk_user32 = bytes.fromhex(ch["user_pubkey"])

        if purp == "STATE_STEP":
            if ch["status"] != "ACTIVE":
                raise ValueError(f"2-of-2 account is currently {ch['status']} (must be ACTIVE)")
            return create_state_step_musig_session(
                cid, int(ch["state_num"]) + 1, ch["user_address"], pk_user32, body,
                self._addr_buckets, cfg.wallet_tx_limit_per_min,
                self._nonce_ring, self._session_pool,
                self._channel_priv32, self._rev_seed32, self.channel_pubkey32,
            )

        if purp == "COOP_CLOSE":
            if ch["status"] not in ("ACTIVE", "COOP_CLOSING"):
                raise ValueError(f"2-of-2 account is currently {ch['status']} and cannot start a mutual close")
            if int(ch["htlc_amount_nah"]) > 0:
                raise ValueError("Settle or cancel the pending locked payment on this account before closing")
            return create_single_sig_musig_session(
                "COOP_CLOSE", cid, ch["user_address"], pk_user32, body,
                self._addr_buckets, cfg.wallet_tx_limit_per_min,
                self._nonce_ring, self._session_pool,
                self._channel_priv32, cid, self.channel_pubkey32,
            )

        raise ValueError("Signing session purpose must be STATE_STEP, COOP_CLOSE, or REFUND")

    def preview_channel_step(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cid = parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()
        next_u_rev = parse_strict_hex(
            body.get("next_user_revocation_pubkey_hex"), 32, "Next safety-lock public key"
        )
        if lift_x(next_u_rev) is None:
            raise ValueError("Invalid next safety-lock public key")
        new_u_nah = parse_strict_int(body.get("user_nah"), "Updated user nah", 0, MAX_CIRCULATING_NAHS)
        new_st_nah = parse_strict_int(body.get("station_nah"), "Updated Station nah", 0, MAX_CIRCULATING_NAHS)

        h_spec = None
        if body.get("htlc") and isinstance(body["htlc"], dict):
            hb = body["htlc"]
            h_spec = {
                "direction": str(hb.get("direction") or ""),
                "amount_nah": hb.get("amount_nah"),
                "payment_hash32": parse_strict_hex(hb.get("payment_hash_hex"), 32, "Payment lock ID"),
                "cltv_expiry": hb.get("cltv_expiry"),
            }

        with self.db.read_cursor() as rcur:
            ch = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        if ch is None or ch["status"] != "ACTIVE":
            raise ValueError("Active 2-of-2 account not found")

        h_amt = parse_strict_int(h_spec["amount_nah"], "Locked-payment amount", 1, MAX_CIRCULATING_NAHS) if h_spec else 0
        if (new_u_nah + new_st_nah + h_amt) != int(ch["total_nah"]):
            raise ValueError("Previewed 2-of-2 account balances do not conserve total account nah")

        sh_u, sh_s = preview_commitment_sighashes(
            ch, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32,
            next_u_rev, new_u_nah, new_st_nah, htlc_spec=h_spec,
        )
        next_st = int(ch["state_num"]) + 1
        _, next_st_rev = derive_station_rev_pair(self._rev_seed32, cid, next_st)
        return {
            "channel_id": cid,
            "next_state_num": next_st,
            "next_station_revocation_pubkey_hex": next_st_rev.hex(),
            "sighash_tx_user_hex": sh_u.hex(),
            "sighash_tx_station_hex": sh_s.hex(),
        }

    def pay_from_channel_to_pocket(self, body):
        """Executes an instant 1-step 2-of-2 -> Pocket transfer while enforcing 1-for-1 Vault PoR solvency."""
        cfg = self.cfg
        sess, cid, s_u_txu, s_u_txs, prev_u_rev, next_u_rev = pop_and_parse_step_session(
            self._session_pool, body
        )
        try:
            amt = parse_strict_int(
                body.get("amount_nah"), "Payment amount", cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
            )
            enforce_payment_nah_cap(amt, cfg.max_payment_nahs, cfg.cold_wallet_url, label="Payment")
            recip_addr = self._validate_user_recipient_address(body.get("recipient_address"))

            with self.db.read_cursor() as rcur:
                ch_ro = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            if ch_ro is None or ch_ro["status"] != "ACTIVE":
                raise ValueError("Active 2-of-2 account not found")
            if int(ch_ro["htlc_amount_nah"]) > 0:
                raise ValueError("Settle or cancel the pending locked payment on this account first")

            pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
            eff_ppm = effective_channel_fee_ppm(ch_ro, cfg)
            op_fee = compute_operator_fee_nah(amt, eff_ppm)
            if body.get("signed_fee_nah") is not None:
                req_fee = parse_strict_int(body.get("signed_fee_nah"), "Quoted fee", 0, MAX_CIRCULATING_NAHS)
                if req_fee != op_fee:
                    raise ValueError(
                        f"Account fee changed ({op_fee:,} nah vs {req_fee:,} nah) — refresh your quote and retry"
                    )

            now_ts = verify_schnorr_auth_payload(
                pk_user32, body,
                lambda ts: f"nah_ch_pay_{PROTOCOL_TAG_V}|{cid}|{recip_addr}|{amt}|{op_fee}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, ch_ro["user_address"], cfg.wallet_tx_limit_per_min)
            if amt < int(cfg.pocket_micro_tx_threshold_nah):
                check_rate_limit(self._micro_buckets, ch_ro["user_address"], cfg.pocket_micro_tx_limit_per_min)

            tot_debit = amt + op_fee
            if int(ch_ro["user_nah"]) < tot_debit:
                raise ValueError("Not enough nah on your 2-of-2 account to cover amount plus fee")

            art = verify_and_sign_commitment_step(
                ch_ro, sess, self._channel_priv32, self.channel_pubkey32,
                self.vault_pubkey32, self._rev_seed32,
                prev_u_rev, next_u_rev, s_u_txu, s_u_txs,
                int(ch_ro["user_nah"]) - tot_debit,
                int(ch_ro["station_nah"]) + tot_debit,
                None,
            )

            with self.db.write_tx() as cur:
                live = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if live is None or live["status"] != "ACTIVE" or int(live["state_num"]) != int(ch_ro["state_num"]):
                    raise ValueError("2-of-2 account state changed concurrently — refresh your wallet")
                if int(live["htlc_amount_nah"]) > 0:
                    raise ValueError("A locked payment became active on this account — finish it first")

                self.db.assert_recipient_pocket_can_receive_ro(cur, recip_addr, amt, cfg)
                self.db.commit_step_db(cur, live, art, now_ts, volume_delta_nah=amt)
                self.db.credit_pocket_balance_db(
                    cur, recip_addr, amt, cfg, now_ts, enforce_floor=True, allow_over_cap=False
                )
                if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(
                    cur, now_ts, cfg.prep_lock_seconds
                ):
                    raise ValueError(
                        "Station Vault does not have enough free liquid nah to credit a Pocket right now — "
                        "pay directly to the recipient's 2-of-2 account instead"
                    )
                rcpt = self.db.record_signed_transfer(
                    cur, "", live["user_address"], recip_addr, amt, op_fee,
                    "CHANNEL_TO_POCKET", self._channel_priv32, now_ts,
                )

            return {**art["response"], "receipt": rcpt}
        finally:
            self._session_pool.wipe_entry(sess)

    def refill_channel_from_pocket(self, body):
        """Moves nah from the user's own Pocket onto their 2-of-2 account at 0 fee."""
        cfg = self.cfg
        sess, cid, s_u_txu, s_u_txs, prev_u_rev, next_u_rev = pop_and_parse_step_session(
            self._session_pool, body
        )
        try:
            amt = parse_strict_int(
                body.get("amount_nah"), "Refill amount", cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
            )
            auth_nonce = parse_strict_int(body.get("auth_nonce"), "Pocket step number", 1, 10_000_000_000)

            with self.db.read_cursor() as rcur:
                ch_ro = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if ch_ro is None or ch_ro["status"] != "ACTIVE":
                    raise ValueError("Active 2-of-2 account not found")
                in_res = self.db.inbound_reserved_nah(rcur, cid)

            pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
            now_ts = verify_schnorr_auth_payload(
                pk_user32, body,
                lambda ts: f"nah_ch_refill_{PROTOCOL_TAG_V}|{cid}|{amt}|{auth_nonce}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, ch_ro["user_address"], cfg.wallet_tx_limit_per_min)

            new_u_nah, new_st_nah = plan_channel_pocket_refill(ch_ro, amt, in_res)
            art = verify_and_sign_commitment_step(
                ch_ro, sess, self._channel_priv32, self.channel_pubkey32,
                self.vault_pubkey32, self._rev_seed32,
                prev_u_rev, next_u_rev, s_u_txu, s_u_txs,
                new_u_nah, new_st_nah, None,
            )

            with self.db.write_tx() as cur:
                live = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if live is None or live["status"] != "ACTIVE" or int(live["state_num"]) != int(ch_ro["state_num"]):
                    raise ValueError("2-of-2 account state changed concurrently — refresh your wallet")
                live_res = self.db.inbound_reserved_nah(cur, cid)
                plan_channel_pocket_refill(live, amt, live_res)

                self.db.assert_pocket_ready_for_spend(
                    cur, live["user_address"], amt, now_ts, auth_nonce=auth_nonce
                )
                self.db.debit_pocket_balance_db(
                    cur, live["user_address"], amt, cfg, now_ts, bump_nonce=True
                )
                self.db.commit_step_db(cur, live, art, now_ts, volume_delta_nah=amt)
                rcpt = self.db.record_signed_transfer(
                    cur, "", live["user_address"], live["user_address"], amt, 0,
                    "POCKET_TO_CHANNEL", self._channel_priv32, now_ts,
                )
                p_sync = self.db.read_pocket_sync_state(cur, live["user_address"])

            return {**art["response"], "receipt": rcpt, "pocket_sync": p_sync}
        finally:
            self._session_pool.wipe_entry(sess)

    # === 4. 2-OF-2 LOCKED PAYMENTS (HTLC OFFER, INBOUND PULL & COLLAPSE) ===
    def offer_channel_htlc(self, body):
        """Locks an outbound USER_TO_STATION HTLC toward a local 2-of-2 account, Pocket, or peer Station."""
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()
        sess, cid, s_u_txu, s_u_txs, prev_u_rev, next_u_rev = pop_and_parse_step_session(
            self._session_pool, body
        )
        try:
            min_htlc = max(int(cfg.min_transfer_nah), int(cfg.min_channel_htlc_nah))
            deliver_nah = parse_strict_int(
                body.get("amount_nah"), "Locked-payment amount", min_htlc, MAX_CIRCULATING_NAHS
            )
            enforce_payment_nah_cap(deliver_nah, cfg.max_payment_nahs, cfg.cold_wallet_url, label="Locked payment")
            ph32 = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID")
            ph_hex = ph32.hex()

            with self.db.read_cursor() as rcur:
                ch_ro = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            if ch_ro is None or ch_ro["status"] != "ACTIVE":
                raise ValueError("Active 2-of-2 account not found")
            if int(ch_ro["htlc_amount_nah"]) > 0:
                raise ValueError("Only one active locked payment per 2-of-2 account is permitted at a time")

            pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
            eff_ppm = effective_channel_fee_ppm(ch_ro, cfg)
            now_probe = int(time.time())

            plan = self.resolve_outbound_htlc_target(
                body, ch_ro["user_address"], deliver_nah, btc_tip, now_probe,
                source_type="CHANNEL", base_fee_ppm=eff_ppm, exclude_cid=cid,
            )
            tot_locked = int(plan["total_debit_nah"])
            up_cltv = int(plan["upstream_cltv"])

            now_ts = verify_htlc_target_auth(
                pk_user32, body,
                plan["final_recipient_channel_id"], plan["final_recipient_address"],
                plan["dest_station_url"],
                lambda tgt, ts: (
                    f"nah_ch_htlc_offer_{PROTOCOL_TAG_V}|{cid}|{tgt}|{deliver_nah}|"
                    f"{tot_locked - deliver_nah}|{ph_hex}|{up_cltv}|{ts}"
                ),
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, ch_ro["user_address"], cfg.wallet_tx_limit_per_min)

            if body.get("signed_fee_nah") is not None:
                req_fee = parse_strict_int(body.get("signed_fee_nah"), "Quoted fee", 0, MAX_CIRCULATING_NAHS)
                if req_fee != (tot_locked - deliver_nah):
                    raise ValueError("Payment fee changed while you were confirming — refresh your quote and retry")

            if int(ch_ro["user_nah"]) < tot_locked:
                raise ValueError("Not enough nah on your 2-of-2 account to cover locked payment plus fee")

            h_spec = {
                "direction": "USER_TO_STATION",
                "amount_nah": tot_locked,
                "payment_hash32": ph32,
                "cltv_expiry": up_cltv,
            }
            art = verify_and_sign_commitment_step(
                ch_ro, sess, self._channel_priv32, self.channel_pubkey32,
                self.vault_pubkey32, self._rev_seed32,
                prev_u_rev, next_u_rev, s_u_txu, s_u_txs,
                int(ch_ro["user_nah"]) - tot_locked,
                int(ch_ro["station_nah"]),
                h_spec,
            )

            route_id = secrets.token_hex(16)
            with self.db.write_tx() as cur:
                live = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if live is None or live["status"] != "ACTIVE" or int(live["state_num"]) != int(ch_ro["state_num"]):
                    raise ValueError("2-of-2 account state changed concurrently — refresh your wallet")
                if int(live["htlc_amount_nah"]) > 0:
                    raise ValueError("Another locked payment is already active on this 2-of-2 account")

                self.db.commit_step_db(cur, live, art, now_ts, volume_delta_nah=0)
                lock_ack, init_st = self.db.insert_outbound_htlc_route_db(
                    cur, route_id, "CHANNEL", live["user_address"], cid,
                    ph_hex, plan["target_channel_id"], plan["target_address"],
                    plan["final_recipient_address"], plan["dest_station_url"],
                    deliver_nah, plan["route_amount_nah"], plan["local_fee_nah"],
                    plan["bridge_fee_nah"], up_cltv, plan["downstream_cltv"],
                    plan["forward_envelope_json"], plan["emit_lock_ack"],
                    self._channel_priv32, cfg, now_ts,
                )
                if not plan["target_channel_id"] and self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(
                    cur, now_ts, cfg.prep_lock_seconds
                ):
                    raise ValueError(
                        "Station Vault does not have enough free liquid nah to lock a Pocket payout right now"
                    )

            out = {
                **art["response"],
                "route_id": route_id,
                "payment_hash_hex": ph_hex,
                "route_status": init_st,
                "deliver_nah": deliver_nah,
                "total_locked_nah": tot_locked,
                "cltv_expiry": up_cltv,
            }
            if lock_ack is not None:
                out["lock_ack"] = lock_ack
            return out
        finally:
            self._session_pool.wipe_entry(sess)

    def pull_inbound_channel_htlc(self, body):
        """Commits an awaiting inbound HTLC route onto the recipient's (or connector's) 2-of-2 account."""
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()
        sess, cid, s_u_txu, s_u_txs, prev_u_rev, next_u_rev = pop_and_parse_step_session(
            self._session_pool, body
        )
        try:
            ph32 = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID")
            ph_hex = ph32.hex()
            down_cltv = parse_strict_int(body.get("cltv_expiry"), "Locked-payment timeout block", RUNE_BLOCK, 10_000_000)
            validate_inbound_htlc_cltv(down_cltv, btc_tip, is_route_pull=True)

            with self.db.read_cursor() as rcur:
                ch_ro = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                rt_ro = rcur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()

            if ch_ro is None or ch_ro["status"] != "ACTIVE":
                raise ValueError("Active 2-of-2 account not found")
            if int(ch_ro["htlc_amount_nah"]) > 0:
                raise ValueError("Only one active locked payment per 2-of-2 account is permitted at a time")
            if rt_ro is None or rt_ro["preimage_hex"] != "":
                raise ValueError("Incoming locked payment was not found or was already claimed")

            pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
            now_ts = verify_schnorr_auth_payload(
                pk_user32, body,
                lambda ts: f"nah_ch_htlc_pull_{PROTOCOL_TAG_V}|{cid}|{ph_hex}|{down_cltv}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, ch_ro["user_address"], cfg.wallet_tx_limit_per_min)

            self._validate_inbound_route_pull_target(ch_ro, rt_ro, down_cltv)
            route_amt = int(rt_ro["amount_nah"])
            if int(ch_ro["station_nah"]) < route_amt:
                raise ValueError("Not enough receiving room on this 2-of-2 account for this locked payment")

            h_spec = {
                "direction": "STATION_TO_USER",
                "amount_nah": route_amt,
                "payment_hash32": ph32,
                "cltv_expiry": down_cltv,
            }
            art = verify_and_sign_commitment_step(
                ch_ro, sess, self._channel_priv32, self.channel_pubkey32,
                self.vault_pubkey32, self._rev_seed32,
                prev_u_rev, next_u_rev, s_u_txu, s_u_txs,
                int(ch_ro["user_nah"]),
                int(ch_ro["station_nah"]) - route_amt,
                h_spec,
            )

            with self.db.write_tx() as cur:
                live_ch = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                live_rt = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
                if (
                    live_ch is None or live_ch["status"] != "ACTIVE"
                    or int(live_ch["state_num"]) != int(ch_ro["state_num"])
                    or int(live_ch["htlc_amount_nah"]) > 0
                ):
                    raise ValueError("2-of-2 account state changed concurrently — refresh your wallet")
                if live_rt is None or live_rt["preimage_hex"] != "":
                    raise ValueError("Incoming locked payment state changed concurrently")

                self._validate_inbound_route_pull_target(live_ch, live_rt, down_cltv)
                other_res = int(cur.execute(
                    "SELECT COALESCE(SUM(amount_nah), 0) FROM htlc_routes "
                    "WHERE recipient_channel_id = ? AND payment_hash_hex != ? "
                    "AND route_status = 'UPSTREAM_LOCKED' AND preimage_hex = ''",
                    (cid, ph_hex),
                ).fetchone()[0])
                if (int(live_ch["station_nah"]) - other_res) < route_amt:
                    raise ValueError("Receiving room on this 2-of-2 account is reserved by another incoming payment")

                self.db.commit_step_db(cur, live_ch, art, now_ts, volume_delta_nah=0)
                cur.execute(
                    "UPDATE htlc_routes SET recipient_channel_id = ?, downstream_cltv = ?, "
                    "route_status = 'DOWNSTREAM_LOCKED', updated_at = ? "
                    "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                    (cid, down_cltv, now_ts, ph_hex),
                )
                if cur.rowcount != 1:
                    raise ValueError("Incoming locked payment could not be locked — refresh and retry")

            out = {
                **art["response"],
                "route_id": rt_ro["route_id"],
                "payment_hash_hex": ph_hex,
                "amount_nah": route_amt,
                "cltv_expiry": down_cltv,
                "route_status": "DOWNSTREAM_LOCKED",
            }
            if rt_ro["forward_envelope_json"]:
                out["forward_envelope"] = json.loads(rt_ro["forward_envelope_json"])
            return out
        finally:
            self._session_pool.wipe_entry(sess)

    @staticmethod
    def _validate_inbound_route_pull_target(ch_row, rt_row, down_cltv):
        cid = ch_row["channel_id"]
        if rt_row["recipient_address"] != ch_row["user_address"]:
            raise ValueError("Incoming locked payment belongs to a different recipient wallet")
        rcid = str(rt_row["recipient_channel_id"] or "")
        if rcid == cid:
            if rt_row["route_status"] != "UPSTREAM_LOCKED":
                raise ValueError(f"Incoming locked payment is already {rt_row['route_status']}")
        elif rcid == "" and rt_row["dest_station_url"] != "":
            if rt_row["route_status"] not in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED"):
                raise ValueError(f"Cross-Station locked payment is {rt_row['route_status']}")
        else:
            raise ValueError("Incoming locked payment is assigned to a different account or Pocket")

        req_gap = HTLC_CHANNEL_MIN_CLTV_GAP if rt_row["source_type"] == "CHANNEL" else HTLC_POCKET_MIN_CLTV_GAP
        max_cltv = int(rt_row["upstream_cltv"]) - req_gap
        if int(rt_row["downstream_cltv"]) > 0 and not route_has_lock_ack(rt_row):
            max_cltv = min(max_cltv, int(rt_row["downstream_cltv"]))
        if int(down_cltv) > max_cltv:
            raise ValueError(
                f"Incoming locked-payment timeout block ({int(down_cltv)}) cannot exceed block {max_cltv}"
            )
        if rt_row["lock_ack_json"]:
            ack = json.loads(rt_row["lock_ack_json"])
            if rt_row["dest_station_url"]:
                min_ack_cltv = int(ack["cltv_expiry"]) + BRIDGE_MIN_CLTV_GAP
            else:
                min_ack_cltv = int(ack["cltv_expiry"])
            if int(down_cltv) < min_ack_cltv:
                raise ValueError(
                    f"Incoming locked-payment timeout block ({int(down_cltv)}) must be at least block {min_ack_cltv}"
                )

    def collapse_channel_htlc(self, body):
        """Settles (with 32-byte preimage) or cancels/refunds an active 2-of-2 locked payment."""
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()
        sess, cid, s_u_txu, s_u_txs, prev_u_rev, next_u_rev = pop_and_parse_step_session(
            self._session_pool, body
        )
        try:
            raw_res = str(body.get("resolution") or "").strip().upper()
            if raw_res not in ("SETTLE", "TIMEOUT", "CANCEL"):
                raise ValueError("Locked-payment resolution must be SETTLE, TIMEOUT, or CANCEL")
            eff_res = "SETTLE" if raw_res == "SETTLE" else "TIMEOUT"
            pre_b = (
                parse_strict_hex(body.get("preimage_hex"), 32, "Payment unlock code")
                if body.get("preimage_hex") else None
            )

            with self.db.read_cursor() as rcur:
                ch_ro = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if ch_ro is None or ch_ro["status"] != "ACTIVE":
                    raise ValueError("Active 2-of-2 account not found")
                if int(ch_ro["htlc_amount_nah"]) <= 0:
                    raise ValueError("No active locked payment is present on this 2-of-2 account")
                ph_hex = str(ch_ro["htlc_hash_hex"]).lower()
                rt_ro = rcur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
                if rt_ro is None:
                    raise ValueError("Locked payment route record not found")
                now_probe = int(time.time())
                _, can_jam_ro = self.db.resolve_route_jam_credit_eligibility_ro(
                    rcur, rt_ro, int(ch_ro["htlc_amount_nah"]), cfg, now_probe
                )
                has_down_ro = (
                    self.db.has_active_downstream_channel_htlc_ro(rcur, ph_hex)
                    if ch_ro["htlc_direction"] == "USER_TO_STATION" else False
                )

            pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
            pre_tok = pre_b.hex() if pre_b is not None else ""
            now_ts = verify_schnorr_auth_payload(
                pk_user32, body,
                lambda ts: f"nah_ch_htlc_collapse_{PROTOCOL_TAG_V}|{cid}|{raw_res}|{ph_hex}|{pre_tok}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, ch_ro["user_address"], cfg.wallet_tx_limit_per_min)

            new_u_nah, new_st_nah, settled_pre_hex = plan_htlc_collapse_transition(
                ch_ro, rt_ro, eff_res, pre_b, btc_tip,
                hold_fee_nah=cfg.htlc_hold_fee_nah,
                max_jam_fee_nah=cfg.max_bridge_jam_fee_nah,
                can_credit_jam_pocket=can_jam_ro,
                now_ts=now_ts,
                has_active_downstream_htlc=has_down_ro,
            )
            art = verify_and_sign_commitment_step(
                ch_ro, sess, self._channel_priv32, self.channel_pubkey32,
                self.vault_pubkey32, self._rev_seed32,
                prev_u_rev, next_u_rev, s_u_txu, s_u_txs,
                new_u_nah, new_st_nah, None,
            )

            settled_tid = ""
            cancel_terms = None
            with self.db.write_tx() as cur:
                live_ch = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                live_rt = cur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone()
                if (
                    live_ch is None or live_ch["status"] != "ACTIVE"
                    or int(live_ch["state_num"]) != int(ch_ro["state_num"])
                    or int(live_ch["htlc_amount_nah"]) <= 0
                ):
                    raise ValueError("2-of-2 account state changed concurrently — refresh your wallet")
                if live_rt is None:
                    raise ValueError("Locked payment route record not found")

                _, can_jam_live = self.db.resolve_route_jam_credit_eligibility_ro(
                    cur, live_rt, int(live_ch["htlc_amount_nah"]), cfg, now_ts
                )
                has_down_live = (
                    self.db.has_active_downstream_channel_htlc_ro(cur, ph_hex)
                    if live_ch["htlc_direction"] == "USER_TO_STATION" else False
                )
                chk_u, chk_st, chk_pre = plan_htlc_collapse_transition(
                    live_ch, live_rt, eff_res, pre_b, btc_tip,
                    hold_fee_nah=cfg.htlc_hold_fee_nah,
                    max_jam_fee_nah=cfg.max_bridge_jam_fee_nah,
                    can_credit_jam_pocket=can_jam_live,
                    now_ts=now_ts,
                    has_active_downstream_htlc=has_down_live,
                )
                if chk_u != new_u_nah or chk_st != new_st_nah:
                    raise ValueError("Locked-payment settlement terms changed concurrently — refresh and retry")

                vol_d = (
                    int(live_rt["amount_nah"])
                    if (eff_res == "SETTLE" and live_ch["htlc_direction"] == "STATION_TO_USER")
                    else 0
                )
                self.db.commit_step_db(cur, live_ch, art, now_ts, volume_delta_nah=vol_d)

                if eff_res == "SETTLE":
                    settled_tid = self.db.mark_route_settled_db(
                        cur, ph_hex, chk_pre, now_ts, self._channel_priv32,
                        cfg=cfg, btc_tip=btc_tip,
                        settling_channel_id=(cid if live_ch["htlc_direction"] == "STATION_TO_USER" else ""),
                    )
                    if self.db.total_pocket_liabilities(cur) > self.db.effective_vault_nah(
                        cur, now_ts, cfg.prep_lock_seconds
                    ):
                        raise ValueError("Station Vault liquidity changed concurrently — retry in a moment")
                else:
                    if live_ch["htlc_direction"] == "USER_TO_STATION":
                        cancel_terms = self.db.apply_channel_htlc_hold_fees_db(
                            cur, live_ch, live_rt, eff_res, cfg, now_ts,
                            can_credit_jam_pocket=can_jam_live,
                        )
                        cur.execute(
                            "UPDATE htlc_routes SET route_status = 'CANCELLED', updated_at = ? "
                            "WHERE payment_hash_hex = ? AND preimage_hex = ''",
                            (now_ts, ph_hex),
                        )
                    else:
                        self.db.timeout_downstream_htlc_route_db(
                            cur, ph_hex, btc_tip, now_ts, cfg=cfg
                        )

            out = {
                **art["response"],
                "payment_hash_hex": ph_hex,
                "resolution": eff_res,
            }
            if settled_tid:
                out["transfer_id"] = settled_tid
            if cancel_terms is not None:
                out["cancel_settlement"] = cancel_terms
            return out
        finally:
            self._session_pool.wipe_entry(sess)

    # === 5. RBF MUTUAL CLOSES, RBF DEPOSIT REFUNDS & SOVEREIGN EXIT BACKUPS ===
    def _plan_channel_coop_close_ro(self, rcur, ch_row, fee_sats, now_ts, cfg, fees):
        if ch_row["status"] not in ("ACTIVE", "COOP_CLOSING"):
            raise ValueError(f"2-of-2 account is currently {ch_row['status']} and cannot mutual-close")
        if int(ch_row["htlc_amount_nah"]) > 0:
            raise ValueError("Settle or cancel the pending locked payment on this account before closing")

        if ch_row["status"] == "COOP_CLOSING" and int(ch_row["closing_last_fee_sats"]) > 0:
            min_rbf = int(ch_row["closing_last_fee_sats"]) + BIP125_MIN_RBF_DELTA
            if int(fee_sats) < min_rbf:
                raise ValueError(
                    f"Replacement mutual-close fee ({int(fee_sats)} sats) must be at least {min_rbf} sats for Bitcoin RBF"
                )

        st_fee = effective_channel_close_fee_sats(ch_row, cfg)
        peel_min = self._resolve_carrier_peel_min_ro(rcur, now_ts, cfg)
        pk_user32 = bytes.fromhex(ch_row["user_pubkey"])
        plan = build_cooperative_close_tx(
            ch_row["funding_txid"], int(ch_row["funding_vout"]), int(ch_row["funding_sats"]),
            pk_user32, self.channel_pubkey32, self.vault_pubkey32,
            int(ch_row["user_nah"]), int(ch_row["station_nah"]),
            int(fee_sats), station_fee_sats=st_fee,
            min_relay_feerate=cfg.relay_feerate_floor(),
            peel_threshold_sats=peel_min,
        )
        assert_ceremony_fee_meets_network(
            plan["effective_fee_sats"], plan["vsize"], fees["half_hour_sat_vb"],
            min_mempool_rate=fees["minimum_sat_vb"],
            min_relay_feerate=cfg.relay_feerate_floor(),
            floor_sats=MIN_CLOSE_FEE_SATS,
            action_label="mutual close",
        )
        return plan

    def prepare_cooperative_close(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        self.node.require_synced_tip()
        cid = parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()
        fee_sats = parse_strict_int(
            body.get("fee_sats"), "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS
        )

        with self.db.read_cursor() as rcur:
            ch = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            if ch is None:
                raise ValueError("2-of-2 account not found")
            pk_user32 = bytes.fromhex(ch["user_pubkey"])
            now_ts = verify_schnorr_auth_payload(
                pk_user32, body,
                lambda ts: f"nah_close_prep_{PROTOCOL_TAG_V}|{cid}|{fee_sats}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, ch["user_address"], cfg.wallet_tx_limit_per_min)
            fees = self.node.get_fee_estimates()
            plan = self._plan_channel_coop_close_ro(rcur, ch, fee_sats, now_ts, cfg, fees)

        return {
            "channel_id": cid,
            "close_txid": plan["txid"],
            "unsigned_hex": plan["unsigned_hex"],
            "sighash_hex": plan["sighash32"].hex(),
            "vsize": int(plan["vsize"]),
            "fee_sats": int(plan["effective_fee_sats"]),
            "station_fee_sats": int(plan["station_fee_sats"]),
            "user_nah": int(ch["user_nah"]),
            "station_nah": int(ch["station_nah"]),
            "fee_summary": compute_fee_summary(
                int(ch["user_nah"]), 0, int(plan["effective_fee_sats"]),
                int(plan["station_fee_sats"]), "COOP_CLOSE",
            ),
        }

    def confirm_cooperative_close(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        self.node.require_synced_tip()

        sid = parse_strict_hex(body.get("session_id"), 16, "Signing session ID").hex()
        sess = self._session_pool.pop(sid, "COOP_CLOSE")
        try:
            cid = parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()
            if sess.get("channel_id") != cid:
                raise ValueError("Signing session does not match this 2-of-2 account")
            fee_sats = parse_strict_int(
                body.get("fee_sats"), "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS
            )
            s_u_b = parse_strict_hex(body.get("user_partial_sig_hex"), 32, "Your partial close signature")
            s_user = int.from_bytes(s_u_b, "big")

            fees = self.node.get_fee_estimates()
            with self.db.read_cursor() as rcur:
                ch_ro = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if ch_ro is None:
                    raise ValueError("2-of-2 account not found")
                pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
                now_ts = verify_schnorr_auth_payload(
                    pk_user32, body,
                    lambda ts: f"nah_close_conf_{PROTOCOL_TAG_V}|{cid}|{fee_sats}|{s_u_b.hex()}|{ts}",
                    self.channel_pubkey32,
                )
                check_rate_limit(self._addr_buckets, ch_ro["user_address"], cfg.wallet_tx_limit_per_min)
                plan = self._plan_channel_coop_close_ro(rcur, ch_ro, fee_sats, now_ts, cfg, fees)

            close_txid, raw_close_hex = verify_and_sign_coop_or_refund_tx(
                sess, plan, s_user, pk_user32, self._channel_priv32,
                self.channel_pubkey32, label="Close",
            )
            was_already_closing = (ch_ro["status"] == "COOP_CLOSING")

            with self.db.write_tx() as cur:
                live = cur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                if (
                    live is None
                    or live["status"] not in ("ACTIVE", "COOP_CLOSING")
                    or int(live["state_num"]) != int(ch_ro["state_num"])
                    or int(live["htlc_amount_nah"]) > 0
                ):
                    raise ValueError("2-of-2 account state changed concurrently — refresh your wallet")
                if live["status"] == "COOP_CLOSING" and int(live["closing_last_fee_sats"]) > 0:
                    if int(plan["effective_fee_sats"]) < (int(live["closing_last_fee_sats"]) + BIP125_MIN_RBF_DELTA):
                        raise ValueError("Another close fee bump was just submitted — refresh and retry")

                next_cands = append_change_candidate_json(
                    live["closing_sat_change_json"],
                    {
                        "txid": close_txid,
                        "vault_nah_out": plan["vault_nah_recycle_output"],
                        "vault_sat_out": plan["vault_sat_fee_output"],
                        "station_fee_sats": int(plan["station_fee_sats"]),
                    },
                )
                self.db.register_recycled_close_outputs_db(
                    cur, cid, close_txid,
                    plan["vault_nah_recycle_output"], plan["vault_sat_fee_output"],
                    confirmed_l1=0, now_ts=now_ts, purge_siblings=True,
                )
                started_at = int(live["closing_started_at"]) if int(live["closing_started_at"]) > 0 else now_ts
                cur.execute(
                    "UPDATE channels SET closing_holder = 'COOP', closing_txid = ?, "
                    "closing_tx_hex = ?, closing_sat_change_json = ?, "
                    "closing_last_fee_sats = ?, closing_started_at = ?, "
                    "status = 'COOP_CLOSING', updated_at = ? WHERE channel_id = ?",
                    (
                        close_txid, raw_close_hex, next_cands,
                        int(plan["effective_fee_sats"]), started_at, now_ts, cid,
                    ),
                )

            b_res = self.node.broadcast_raw_tx(raw_close_hex)
            if not b_res["accepted"] and not b_res["transient"]:
                if not was_already_closing:
                    with self.db.write_tx() as cur:
                        self.db.purge_unconfirmed_origin_coins_db(cur, cid, close_txid)
                        cur.execute(
                            "UPDATE channels SET closing_holder = '', closing_txid = '', "
                            "closing_tx_hex = '', closing_sat_change_json = '', "
                            "closing_last_fee_sats = 0, closing_started_at = 0, "
                            "status = 'ACTIVE', updated_at = ? "
                            "WHERE channel_id = ? AND status = 'COOP_CLOSING' AND closing_txid = ?",
                            (int(time.time()), cid, close_txid),
                        )
                raise ValueError(
                    f"Mutual close broadcast was rejected by the Bitcoin network: {b_res['error'] or 'rejected'}"
                )

            with self.db.write_tx() as cur:
                self.db.release_unpulled_channel_routes(cur, cid, now_ts, cfg=cfg, include_downstream_locked=False)

            return {
                "channel_id": cid,
                "status": "COOP_CLOSING",
                "closing_txid": close_txid,
                "raw_tx_hex": raw_close_hex,
                "fee_sats": int(plan["effective_fee_sats"]),
                "station_fee_sats": int(plan["station_fee_sats"]),
                "confirmations_required": MIN_L1_CONFIRMATIONS,
            }
        finally:
            self._session_pool.wipe_entry(sess)

    def _inspect_refundable_2of2_coin(self, clean_u, pk_user32, raw_faddr, raw_op, fee_sats, now_ts):
        cfg = self.cfg
        eff_tip = self.node.require_synced_tip()
        _, f_spk, exp_faddr = derive_2of2_funding_output(pk_user32, self.channel_pubkey32)
        if str(raw_faddr or "").strip().lower() != exp_faddr:
            raise ValueError("2-of-2 deposit address does not match your wallet public key")

        tx_l, vo_i = extract_utxo_txid_vout(raw_op)
        if not tx_l or vo_i < 0:
            raise ValueError("Invalid deposit coin reference (expected transaction_id:output_number)")
        op = f"{tx_l}:{vo_i}"
        vtx_id = compute_refund_vtx_id(exp_faddr, op)

        live_utx = self.node.get_live_outpoint(tx_l, vo_i, include_mempool=True)
        if live_utx is None:
            raise ValueError("Bitcoin node or explorer is temporarily unreachable — retry in a few seconds")
        if not live_utx.get("unspent"):
            raise ValueError(f"Deposit coin {op} is already spent or missing on Bitcoin")
        if str(live_utx.get("spk_hex") or "").lower() != f_spk.hex():
            raise ValueError(f"Deposit coin {op} does not pay your 2-of-2 deposit address")

        bh = int(live_utx.get("block_height") or 0)
        confs = (
            confirmed_depth(bh, eff_tip)
            if (live_utx.get("confirmed") and bh > 0)
            else int(live_utx.get("confirmations") or 0)
        )
        if not live_utx.get("confirmed") or confs < MIN_L1_CONFIRMATIONS:
            raise ValueError(
                f"Deposit coin {op} needs {MIN_L1_CONFIRMATIONS} Bitcoin confirmations before refunding "
                f"(currently {confs}/{MIN_L1_CONFIRMATIONS})"
            )

        coin_nah, n_known, _ = self.node.resolve_confirmed_outpoint_nah(tx_l, vo_i, block_height=bh)
        if not n_known:
            raise ValueError("Station is still verifying nah token state for this deposit coin — retry shortly")
        coin_sats = int(live_utx["sats_value"])

        with self.db.read_cursor() as rcur:
            ch_rows = rcur.execute(
                "SELECT * FROM channels WHERE funding_txid = ? AND funding_vout = ?",
                (tx_l, vo_i),
            ).fetchall()
            mismatch_cid = ""
            for ch in ch_rows:
                st = ch["status"]
                if st in ("PRESIGNED", "INVALID_FUNDING"):
                    continue
                if int(ch["inbound_grant_nah"]) > 0:
                    raise ValueError("Shared-funding 2-of-2 account coins cannot use unregistered deposit refund")
                if st == "CONFIRMING_L1" and (
                    coin_sats != int(ch["funding_sats"]) or coin_nah != int(ch["total_nah"])
                ):
                    mismatch_cid = ch["channel_id"]
                    continue
                raise ValueError("This coin backs an active 2-of-2 account — use mutual close instead")

            vtx_row = rcur.execute(
                "SELECT * FROM vault_txs WHERE vtx_id = ? AND tx_kind = 'REFUND'",
                (vtx_id,),
            ).fetchone()
            if vtx_row is not None and vtx_row["status"] == "MEMPOOL":
                cands = parse_refund_candidates_json(vtx_row["parent_meta_json"])
                max_prev = max([int(vtx_row["fee_sats"])] + [int(c["fee_sats"]) for c in cands])
                if int(fee_sats) < (max_prev + BIP125_MIN_RBF_DELTA):
                    raise ValueError(
                        f"Replacement refund fee ({int(fee_sats)} sats) must be at least "
                        f"{max_prev + BIP125_MIN_RBF_DELTA} sats for Bitcoin RBF"
                    )

        fees = self.node.get_fee_estimates()
        plan = build_cooperative_close_tx(
            tx_l, vo_i, coin_sats, pk_user32, self.channel_pubkey32, self.vault_pubkey32,
            coin_nah, 0, int(fee_sats), station_fee_sats=0,
            allow_mismatched_refund=True, internal_station_payout=False,
            min_relay_feerate=cfg.relay_feerate_floor(),
        )
        assert_ceremony_fee_meets_network(
            plan["effective_fee_sats"], plan["vsize"], fees["half_hour_sat_vb"],
            min_mempool_rate=fees["minimum_sat_vb"],
            min_relay_feerate=cfg.relay_feerate_floor(),
            floor_sats=MIN_CLOSE_FEE_SATS,
            action_label="deposit refund",
        )
        return {
            "vtx_id": vtx_id,
            "funding_address": exp_faddr,
            "outpoint": op,
            "coin_sats": coin_sats,
            "coin_nah": coin_nah,
            "mismatch_cid": mismatch_cid,
            "plan": plan,
        }

    def prepare_channel_refund(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        f_addr = str(body.get("funding_address") or "").strip().lower()
        tx_l, vo_i = extract_utxo_txid_vout(body.get("funding_outpoint"))
        op = f"{tx_l}:{vo_i}"
        fee_sats = parse_strict_int(
            body.get("fee_sats"), "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS
        )
        clean_u, pk_user32, now_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(), body,
            lambda addr, ts: f"nah_refund_prep_{PROTOCOL_TAG_V}|{addr}|{f_addr}|{op}|{fee_sats}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, clean_u, cfg.wallet_tx_limit_per_min)

        info = self._inspect_refundable_2of2_coin(clean_u, pk_user32, f_addr, op, fee_sats, now_ts)
        plan = info["plan"]
        return {
            "refund_id": info["vtx_id"],
            "funding_address": info["funding_address"],
            "funding_outpoint": info["outpoint"],
            "refund_txid": plan["txid"],
            "unsigned_hex": plan["unsigned_hex"],
            "sighash_hex": plan["sighash32"].hex(),
            "vsize": int(plan["vsize"]),
            "fee_sats": int(plan["effective_fee_sats"]),
            "refund_nah": int(info["coin_nah"]),
            "refund_sats": int(info["coin_sats"]) - int(plan["effective_fee_sats"]),
        }

    def confirm_channel_refund(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        sid = parse_strict_hex(body.get("session_id"), 16, "Signing session ID").hex()
        sess = self._session_pool.pop(sid, "REFUND")
        try:
            f_addr = str(body.get("funding_address") or "").strip().lower()
            tx_l, vo_i = extract_utxo_txid_vout(body.get("funding_outpoint"))
            op = f"{tx_l}:{vo_i}"
            fee_sats = parse_strict_int(
                body.get("fee_sats"), "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS
            )
            s_u_b = parse_strict_hex(body.get("user_partial_sig_hex"), 32, "Your partial refund signature")
            s_user = int.from_bytes(s_u_b, "big")

            clean_u, pk_user32, now_ts = verify_user_auth_address(
                body.get("user_address"), self.forbidden_user_addresses(), body,
                lambda addr, ts: f"nah_refund_conf_{PROTOCOL_TAG_V}|{addr}|{f_addr}|{op}|{fee_sats}|{s_u_b.hex()}|{ts}",
                self.channel_pubkey32,
            )
            check_rate_limit(self._addr_buckets, clean_u, cfg.wallet_tx_limit_per_min)

            info = self._inspect_refundable_2of2_coin(clean_u, pk_user32, f_addr, op, fee_sats, now_ts)
            if sess.get("target_id") != info["vtx_id"]:
                raise ValueError("Signing session does not match this deposit coin")
            plan = info["plan"]
            ref_txid, raw_ref_hex = verify_and_sign_coop_or_refund_tx(
                sess, plan, s_user, pk_user32, self._channel_priv32,
                self.channel_pubkey32, label="Refund",
            )

            b_res = self.node.broadcast_raw_tx(raw_ref_hex)
            if not b_res["accepted"] and not b_res["transient"]:
                raise ValueError(
                    f"Deposit refund broadcast was rejected by the Bitcoin network: {b_res['error'] or 'rejected'}"
                )

            with self.db.write_tx() as cur:
                if info["mismatch_cid"]:
                    self.db.rollback_single_open_db(cur, info["mismatch_cid"], now_ts, cfg=cfg)
                for r_pres in cur.execute(
                    "SELECT channel_id FROM channels WHERE funding_txid = ? AND funding_vout = ? AND status = 'PRESIGNED'",
                    (tx_l, vo_i),
                ).fetchall():
                    self.db.delete_presigned_channel_db(cur, r_pres[0])

                self.db.record_refund_broadcast_db(
                    cur, info["vtx_id"], op, ref_txid, raw_ref_hex,
                    int(plan["effective_fee_sats"]), bool(b_res["accepted"]),
                    now_ts, funding_address=info["funding_address"],
                )

            return {
                "refund_id": info["vtx_id"],
                "refund_txid": ref_txid,
                "raw_tx_hex": raw_ref_hex,
                "fee_sats": int(plan["effective_fee_sats"]),
                "refund_nah": int(info["coin_nah"]),
                "broadcast_accepted": bool(b_res["accepted"]),
            }
        finally:
            self._session_pool.wipe_entry(sess)

    def export_channel_backups(self, body):
        """Exports Station-signed Sovereign Exit Kits & Shachain histories for all active user 2-of-2 accounts."""
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        include_raw = parse_opt_bool_flag(body.get("include_raw_tx", True), "include_raw_tx")
        clean_u, _, now_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(), body,
            lambda addr, ts: f"nah_backups_{PROTOCOL_TAG_V}|{addr}|{ts}",
            self.channel_pubkey32,
        )
        check_rate_limit(self._addr_buckets, clean_u, cfg.wallet_tx_limit_per_min)

        with self.db.read_cursor() as rcur:
            views = self.db.query_channel_views_for_address(
                rcur, clean_u, now_ts, backup_mode=True, cfg=cfg
            )

        backups = []
        for ch_v in views:
            cid = ch_v["channel_id"]
            st_num = int(ch_v["state_num"])
            kit = build_channel_sovereign_exit_kit(
                ch_v, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
            )
            rev_hist = export_station_revocation_history(self._rev_seed32, cid, st_num)
            pub_view = project_channel_fields(ch_v)
            entry = {
                **pub_view,
                "sovereign_exit_kit": kit,
                "station_revocation_history": rev_hist,
            }
            if include_raw:
                entry["latest_user_tx_hex"] = ch_v["latest_user_tx_hex"]
            backups.append(entry)

        canonical_b = json.dumps(backups, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = tagged_hash(
            CHANNEL_BACKUP_DOMAIN_TAG,
            f"nah_backup_{PROTOCOL_TAG_V}|{clean_u}|{now_ts}|".encode("ascii"),
            canonical_b,
        )
        sig_hex = schnorr_sign(digest, self._channel_priv32).hex()
        return {
            "user_address": clean_u,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "exported_at": now_ts,
            "channel_count": len(backups),
            "channels": backups,
            "backup_sig_hex": sig_hex,
        }


__all__ = [
    "MAX_DUAL_OPEN_VAULT_INPUTS", "MAX_USER_DUAL_OPEN_INPUTS",
    "StationAccountsMixin",
]


if __name__ == "__main__":
    print(f"nah_back_accounts.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
