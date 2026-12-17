#!/usr/bin/env python3
"""nah_back_pocket.py (v8.0 — User Pockets, 2-of-2 Accounts, Wallet Views, Bridges, HTLCs & Quotes)
StationPocketMixin: wallet/receipt views, 1-for-1 Pockets, L1 exits, 2-of-2 MuSig2 accounts & /quote."""

import contextlib
import secrets

from nah_back_keys import (
    BACKUP_CHANNEL_FIELDS, BIP125_MIN_RBF_DELTA,
    BRIDGE_DEST_MIN_FORWARD_BLOCKS, BRIDGE_MIN_CLTV_GAP,
    BRIDGE_OUTBOUND_HTLC_CLTV_DELTA, EXTERNAL_CARRIER_SATS,
    INBOUND_HTLC_CLTV_DELTA, LOCK_ACK_MIN_CLTV_LEAD_BLOCKS,
    MAX_CHANNEL_FUNDING_SATS, MAX_CIRCULATING_NAHS,
    MAX_DUAL_OPEN_VAULT_INPUTS, MAX_OUTBOUND_CLTV_DELTA, MAX_SAFE_FEE_SATS,
    MAX_USER_DUAL_OPEN_INPUTS, MAX_USER_SAT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_INPUTS_PER_WITHDRAW, MIN_CHANNEL_SATS, MIN_CLOSE_FEE_SATS,
    MIN_L1_CONFIRMATIONS, MIN_WITHDRAW_FEE_SATS, OUTBOUND_HTLC_CLTV_DELTA,
    PUBLIC_CHANNEL_FIELDS, SHACHAIN_MAX_INDEX,
    SPONSORED_WITHDRAW_COOLDOWN_SECONDS, STATION_VERSION,
    VAULT_EMERGENCY_SATS, assert_channel_total_conserved,
    build_channel_row_commitments, build_mirrored_commitments,
    build_signed_channel_backups, clean_hex64, compact_json,
    cosign_2of2_keypath_tx, cosign_channel_step_transition,
    decode_p2tr_address, derive_2of2_funding_output, derive_station_rev_pair,
    extract_utxo_txid_vout, format_station_auth_msg, format_transfer_record,
    gen_agg_musig_nonce, gen_dual_musig_nonces, json_loads_or,
    musig_nonce_resp, musig_sig_ctx, normalize_htlc_spec,
    normalize_optional_peer_url, p2tr_spk, parse_dual_user_pubnonces,
    parse_opt_hex, parse_opt_p2tr, parse_partial_sig, parse_raw_segwit_tx,
    parse_safety_lock_pubkey, parse_strict_hex, parse_strict_int,
    parse_user_outpoint_list, project_channel_fields, project_row,
    rebuild_channel_commitments, require_json_dict, role_auth_msg_fn,
    safe_nonneg_int, sign_ephemeral_receipt, sign_open_state0_commitments,
    spk_bytes_to_p2tr_address, station_auth_msg_fn, unix_ts,
    unsigned_plan_fields, validate_distinct_user_p2tr,
    verify_and_sign_state0_confirm, verify_htlc_lock_ack,
    verify_htlc_preimage, verify_htlc_target_auth,
    verify_raw_funding_tx_bytes, verify_recipient_htlc_invoice_payload,
    verify_schnorr_auth_payload, verify_user_auth_address,
)
from nah_back_rules import (
    CANCEL_DUAL_OPEN_COOLDOWN_SECONDS, CANCEL_WITHDRAW_COOLDOWN_SECONDS,
    MAX_SPENT_DEPOSIT_REGISTER_CONFS, PRESIGNED_TTL_SECONDS,
    append_change_candidate_json, bridge_pickup_deadlines, cfg_or_default,
    change_candidates_by_txid, check_rate_limit, clamp_carrier_fee_sats,
    compute_fee_summary, compute_operator_fee_nah,
    compute_outbound_channel_htlc_min_delta, compute_pocket_send_fee_nah,
    compute_pocket_spendable_bounds, compute_refund_vtx_id,
    decode_nah_payment_uri, effective_channel_close_fee_sats,
    effective_channel_fee_ppm, effective_min_channel_htlc_nah,
    enforce_channel_nah_cap, enforce_payment_nah_cap,
    evaluate_bridge_quote_window, evaluate_outbound_htlc_cancel_readiness,
    format_wallet_htlc_route, lock_expiry_cutoffs, pack_sat_input_meta,
    pack_vault_input_meta, parse_opt_bool_flag, parse_opt_quoted_fee_nah,
    parse_peers_filter_amount_nah, parse_peers_page_params,
    parse_pocket_auth_nonce, parse_refund_candidates_json,
    parse_sat_hints_query, plan_channel_pocket_refill,
    plan_htlc_collapse_transition, resolve_carrier_peel_threshold_sats,
    resolve_pocket_send_fees, route_upstream_cltv_gap,
    validate_inbound_htlc_cltv, validate_inbound_route_pull_target,
    validate_lock_ack_cltv_lead, validate_outbound_htlc_cltv,
    validate_stateless_pocket_fee_range, verify_bridge_quote,
)
from nah_back_vault import (
    assemble_vault_and_user_signed_tx, assert_ceremony_fee_meets_network,
    build_cooperative_close_tx, build_dual_funding_open_tx,
    build_sponsored_withdraw_tx, build_vault_withdraw_tx,
    find_verified_deposit_owner_input, pack_ceremony_io,
    price_sponsored_vault_exit, quote_peeled_ceremony, select_vault_packets,
    verify_and_assemble_signed_withdrawal, verify_and_extract_l1_deposit_tx,
)
from nah_back_data import (
    ACTIVE_OR_LIVE_DRAFT_SQL, OPEN_CHANNELS_WHERE_SQL,
    POR_OUTBOUND_POCKET_HTLC_WHERE,
)

# ==============================================================================
# WALLET SQL VIEWS, STATELESS ACCOUNT, ROUTING & QUOTE HELPERS
# ==============================================================================
_DUAL_DRAFT_PASSTHROUGH_KEYS = (
    "sighashes_station", "sighashes_user",
    "vault_nah_change_output", "vault_sat_recycle_output",
    "station_fee_sats", "user_paid_fee_sats", "vsize",
)
_DUAL_RESP_PASSTHROUGH_KEYS = (
    "unsigned_hex", "sighashes_user", "vsize",
    "user_paid_fee_sats", "station_fee_sats",
)
_URI_QUOTE_FIELD_MAP = (
    *(
        (k, k) for k in (
            "recipient_address", "recipient_channel_id", "payment_hash_hex",
            "invoice_sig_hex", "amount_nah", "invoice_expiry",
        )
    ),
    ("station_url", "dest_station_url"),
    ("preferred_rail", "rail"),
)


@contextlib.contextmanager
def _opt_read_cursor(db, rcur=None):
    if rcur is not None:
        yield rcur
    else:
        with db.read_cursor() as cur:
            yield cur


def _is_vault_meta_parent_reverted_ro(db, cur, meta):
    return (
        isinstance(meta, dict)
        and int(meta.get("confirmed_l1", 1)) != 1
        and db.get_vault_origin_status_ro(cur, meta.get("origin_id")) in ("REVERTED", "EVICTED_REVERTED")
    )


def _body_role_addr(body, role_key):
    return body.get(role_key) if body.get(role_key) else body.get("user_address")


def _json_seq(items):
    return compact_json(list(items or ()))


def _parse_channel_id(body):
    return parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()


def _parse_ceremony_fee_sats(body, min_sats=MIN_CLOSE_FEE_SATS):
    return parse_strict_int(
        body.get("fee_sats"), "Bitcoin network fee", int(min_sats), MAX_SAFE_FEE_SATS
    )


def _parse_outpoints_csv(raw_list, max_inputs, item_label):
    pairs = parse_user_outpoint_list(raw_list, max_inputs=max_inputs, item_label=item_label)
    return ",".join(f"{t}:{v}" for t, v in pairs)


def _assert_quoted_channel_fee(body, expected_fee_nah):
    req_fee = parse_opt_quoted_fee_nah(body)
    if req_fee is not None and req_fee != int(expected_fee_nah):
        raise ValueError(
            f"Account fee changed ({int(expected_fee_nah):,} nah vs {req_fee:,} nah) — "
            f"refresh your quote and retry"
        )


def _assert_channel_coop_closable(ch_row):
    if ch_row["status"] not in ("ACTIVE", "COOP_CLOSING"):
        raise ValueError(f"2-of-2 account is currently {ch_row['status']} and cannot mutual-close")
    if int(ch_row["htlc_amount_nah"]) > 0:
        raise ValueError("Settle or cancel the pending locked payment on this account before closing")


def _assert_rbf_fee_bump(fee_sats, prev_fee_sats, label):
    min_rbf = int(prev_fee_sats) + BIP125_MIN_RBF_DELTA
    if int(fee_sats) < min_rbf:
        raise ValueError(
            f"Replacement {label} fee ({int(fee_sats)} sats) must be at least {min_rbf} sats for Bitcoin RBF"
        )


def _open_funding_summary(cid, status, f_addr, f_tx, f_vo, f_sats, u_nah, st_nah, **extra):
    return {
        "channel_id": cid,
        "status": status,
        "funding_address": f_addr,
        "funding_txid": f_tx,
        "funding_vout": int(f_vo),
        "funding_sats": int(f_sats),
        "user_nah": int(u_nah),
        "station_nah": int(st_nah),
        **extra,
    }


def _resolve_remote_dest_url(params, cfg):
    dest_url = normalize_optional_peer_url(
        params.get("dest_station_url") or params.get("station_url"),
        allow_loopback_http=cfg.allow_loopback_peers,
    )
    return "" if (cfg.public_url and dest_url == cfg.public_url) else dest_url


def _query_ready_user_channels_ro(
    rcur, user_addr, *, order_col="user_nah", exclude_cid="",
    require_no_queued_inbound=False, limit=0,
):
    slot_sql = (
        " AND NOT EXISTS (SELECT 1 FROM htlc_routes hr "
        "WHERE hr.recipient_channel_id = channels.channel_id "
        "AND hr.route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED') "
        "AND hr.preimage_hex = '')"
        if require_no_queued_inbound else ""
    )
    lim_sql = f" LIMIT {int(limit)}" if limit else ""
    return rcur.execute(
        f"SELECT * FROM channels WHERE user_address = ? AND channel_id != ? "
        f"AND status = 'ACTIVE' AND htlc_amount_nah = 0{slot_sql} "
        f"ORDER BY {order_col} DESC{lim_sql}",
        (user_addr, str(exclude_cid or "")),
    ).fetchall()


def _is_channel_ready_no_htlc(ch_row):
    return ch_row is not None and ch_row["status"] == "ACTIVE" and int(ch_row["htlc_amount_nah"]) == 0


def _query_wallet_htlc_routes_ro(cur, where_sql, clean_addr, *, inbound):
    return [
        format_wallet_htlc_route(r, inbound=inbound)
        for r in cur.execute(
            f"SELECT * FROM htlc_routes WHERE {where_sql} ORDER BY created_at DESC LIMIT 50",
            (clean_addr,),
        ).fetchall()
    ]


def _query_wallet_overview_ro(db, cur, clean_addr, now_ts):
    p_row = db.get_pocket_ro(cur, clean_addr)
    pocket = dict(p_row) if p_row is not None else None

    escrows = _query_wallet_htlc_routes_ro(
        cur, f"sender_address = ? AND {POR_OUTBOUND_POCKET_HTLC_WHERE}", clean_addr, inbound=False
    )
    in_htlcs = _query_wallet_htlc_routes_ro(
        cur, "recipient_address = ? AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')",
        clean_addr, inbound=True,
    )
    pend_deps = [
        project_row(
            r, ("deposit_id", "outpoint", "txid", "status"),
            ("vout", "amount_nah", "sats_value", "created_at"),
        )
        for r in cur.execute(
            "SELECT * FROM l1_deposits WHERE depositor_address = ? AND status = 'CONFIRMING_L1' "
            "ORDER BY created_at DESC LIMIT 20",
            (clean_addr,),
        ).fetchall()
    ]
    pend_w = [
        project_row(
            r, ("withdrawal_id", "txid", "status"),
            ("amount_nah", "operator_fee_nah", "fee_sats", "station_fee_sats", "created_at"),
            is_sponsored=bool(int(r["is_sponsored"])),
            expires_at=(exp_at := int(r["expires_at"])),
            expires_in_seconds=(max(0, exp_at - now_ts) if exp_at > 0 else 0),
        )
        for r in cur.execute(
            "SELECT * FROM pending_withdrawals WHERE user_address = ? "
            "AND status IN ('PREPARED', 'BROADCASTING', 'COMPLETED') "
            "ORDER BY created_at DESC LIMIT 20",
            (clean_addr,),
        ).fetchall()
    ]
    txs = [
        format_transfer_record(r)
        for r in cur.execute(
            "SELECT * FROM ("
            "SELECT * FROM (SELECT * FROM transfers WHERE sender = ? ORDER BY seq DESC LIMIT 50) "
            "UNION ALL "
            "SELECT * FROM (SELECT * FROM transfers WHERE recipient = ? AND sender != ? ORDER BY seq DESC LIMIT 50)"
            ") ORDER BY seq DESC LIMIT 50",
            (clean_addr, clean_addr, clean_addr),
        ).fetchall()
    ]
    return pocket, escrows, in_htlcs, pend_deps, pend_w, txs


def _query_channel_views_ro(cur, clean_addr, now_ts, cfg, *, backup_mode=False):
    c = cfg_or_default(cfg)
    _, dual_cut, pres_cut = lock_expiry_cutoffs(now_ts, c.prep_lock_seconds)
    fields = BACKUP_CHANNEL_FIELDS if backup_mode else PUBLIC_CHANNEL_FIELDS
    if backup_mode:
        where_sql, tail_sql, args = f"{OPEN_CHANNELS_WHERE_SQL} AND latest_user_tx_hex != ''", "", (clean_addr,)
    else:
        where_sql, tail_sql, args = ACTIVE_OR_LIVE_DRAFT_SQL, " LIMIT 50", (clean_addr, pres_cut, dual_cut)
    rows = cur.execute(
        f"SELECT * FROM channels WHERE user_address = ? AND {where_sql} ORDER BY created_at DESC{tail_sql}",
        args,
    ).fetchall()
    return [project_channel_fields(r, fields=fields) for r in rows]


def _compute_pocket_spendable_bounds_ro(
    db, cur, clean_addr, pocket_row_or_bal, cfg, bridge_fee_ppm=0
):
    min_in = db.min_inbound_pocket_htlc_nah_ro(cur, clean_addr) if clean_addr else 0
    return compute_pocket_spendable_bounds(
        pocket_row_or_bal, min_in, cfg, bridge_fee_ppm=bridge_fee_ppm
    )


def _resolve_or_sign_receipt_ro(db, cur, raw_transfer_id, station_pubkey32, station_priv32):
    tid = parse_strict_hex(raw_transfer_id, 16, "Transfer receipt ID").hex()
    st_pk_hex = bytes(station_pubkey32).hex()
    ex = db.get_transfer_ro(cur, tid, station_pubkey_hex=st_pk_hex)
    if ex is not None:
        return ex

    dep = db.get_l1_deposit_ro(cur, tid)
    if dep is not None and dep["status"] == "CREDITED":
        addr = dep["depositor_address"]
        return sign_ephemeral_receipt(
            tid, addr, addr, int(dep["amount_nah"]), 0, 0,
            "POCKET_DEPOSIT", int(dep["updated_at"] or dep["created_at"]),
            station_priv32, station_pubkey_hex=st_pk_hex,
        )

    wd = db.get_pending_withdrawal_ro(cur, tid)
    if wd is not None and wd["status"] in ("COMPLETED", "CONFIRMED_L1"):
        addr, is_spons = wd["user_address"], bool(int(wd["is_sponsored"]))
        return sign_ephemeral_receipt(
            tid, addr, addr, int(wd["amount_nah"]), int(wd["operator_fee_nah"]),
            (0 if is_spons else int(wd["station_fee_sats"])),
            ("SPONSORED_WITHDRAW" if is_spons else "POCKET_WITHDRAW"),
            int(wd["created_at"]), station_priv32, station_pubkey_hex=st_pk_hex,
        )
    return None


def _insert_pending_withdrawal_db(
    cur, wid, user_addr, amount_nah, fee_sats,
    vault_ops, vault_metas, vault_nah_changes, sat_recycle_obj,
    vault_next_depth, txid, *, status, now_ts, operator_fee_nah=0,
    station_fee_sats=0, is_sponsored=0, user_sat_ops=(), vault_sat_ops=(),
    vault_sat_metas=(), inputs=(), outputs=(), sh_vault=(), sh_user=(),
    raw_tx_hex="", expires_at=0,
):
    cur.execute(
        "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, "
        "operator_fee_nah, fee_sats, station_fee_sats, is_sponsored, "
        "user_sat_outpoints_json, vault_sat_outpoints_json, vault_sat_inputs_meta_json, "
        "vault_outpoints_json, vault_inputs_meta_json, vault_nah_changes_json, "
        "vault_sat_recycle_json, vault_next_depth, txid, inputs_json, outputs_json, "
        "sighashes_vault_json, sighashes_user_json, raw_tx_hex, status, expires_at, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            wid, user_addr, int(amount_nah), int(operator_fee_nah),
            int(fee_sats), int(station_fee_sats), (1 if is_sponsored else 0),
            _json_seq(user_sat_ops), _json_seq(vault_sat_ops), _json_seq(vault_sat_metas),
            _json_seq(vault_ops), _json_seq(vault_metas), _json_seq(vault_nah_changes),
            (compact_json(sat_recycle_obj) if sat_recycle_obj is not None else ""),
            int(vault_next_depth), txid,
            _json_seq(inputs), _json_seq(outputs), _json_seq(sh_vault), _json_seq(sh_user),
            str(raw_tx_hex or ""), status, int(expires_at), int(now_ts),
        ),
    )


def _apply_full_sweep_quote_fee(amt, tot_fee, p_row, bounds):
    if p_row is not None and int(amt) == int(bounds["full_sweep_send_nah"]):
        return int(bounds["full_sweep_fee_nah"])
    return int(tot_fee)


def _pack_htlc_route_plan(
    *, dest_url="", target_ch_id="", target_addr, final_recip_addr,
    final_recip_cid="", deliver_nah, loc_fee, br_fee=0, br_ppm=0,
    bridge_id="", up_cltv, up_gap, btc_tip, min_delta,
    fwd_env=None, emit_ack=False, max_dest_cltv=None,
):
    route_amt = int(deliver_nah) + int(br_fee)
    plan = {
        "dest_station_url": str(dest_url or ""),
        "target_channel_id": str(target_ch_id or ""),
        "target_address": target_addr,
        "final_recipient_address": final_recip_addr,
        "final_recipient_channel_id": str(final_recip_cid or ""),
        "route_amount_nah": route_amt,
        "local_fee_nah": int(loc_fee),
        "bridge_fee_nah": int(br_fee),
        "bridge_fee_ppm": int(br_ppm),
        "bridge_id": str(bridge_id or ""),
        "total_debit_nah": route_amt + int(loc_fee),
        "upstream_cltv": int(up_cltv),
        "downstream_cltv": int(up_cltv) - int(up_gap),
        "recommended_min_cltv": int(btc_tip) + int(min_delta),
        "forward_envelope_json": (compact_json(fwd_env) if fwd_env is not None else ""),
        "emit_lock_ack": bool(emit_ack),
    }
    if max_dest_cltv is not None:
        plan["max_downstream_cltv"] = int(max_dest_cltv)
    return plan


def _format_offchain_quote(rail_label, amt, op_fee=0, br_fee=0, *, include_total_fee=False, **extra):
    tot_f = int(op_fee) + int(br_fee)
    out = {
        "recommended_rail": rail_label,
        **extra,
        "amount_nah": int(amt),
        "operator_fee_nah": int(op_fee),
        "bridge_fee_nah": int(br_fee),
        "total_debit_nah": int(amt) + tot_f,
        "fee_summary": compute_fee_summary(amt, tot_f, 0, 0, rail_label),
    }
    if include_total_fee:
        out["total_fee_nah"] = tot_f
    return out


def _format_htlc_quote_response(src_mode, dest_url, bridge_id, amt, op_fee, br_fee, **extra):
    r_label = f"BRIDGE_{src_mode}_HTLC" if dest_url else f"{src_mode}_HTLC"
    return _format_offchain_quote(
        r_label, amt, op_fee, br_fee,
        include_total_fee=True,
        dest_station_url=dest_url,
        bridge_id=bridge_id,
        **extra,
    )


# ==============================================================================
# UNIFIED USER POCKET, 2-OF-2 ACCOUNT & CONNECTOR BRIDGE MIXIN
# ==============================================================================
class StationPocketMixin:
    """Wallet state, custodial 1-for-1 Pockets, 2-of-2 MuSig2 accounts, bridges, HTLCs & /quote."""

    # --- A. Shared Auth, Rate Limits, Coin Locks & Rollback Helpers ---
    def _require_req_cfg(self, body):
        require_json_dict(body)
        return self.cfg

    def require_verified_dest_peer_ro(self, cur, dest_url, cfg, now_ts):
        peer = self.db.get_verified_peer_ro(cur, dest_url, cfg, now_ts)
        if peer is None:
            raise ValueError(
                "Destination Station is not a verified healthy peer in this Station's directory"
            )
        return peer

    @staticmethod
    def _parse_capped_payment_nah(
        body, cfg, *, min_nah=None, field_label="Payment amount", cap_label="Payment"
    ):
        floor_nah = int(cfg.min_transfer_nah) if min_nah is None else int(min_nah)
        amt = parse_strict_int(body.get("amount_nah"), field_label, floor_nah, MAX_CIRCULATING_NAHS)
        enforce_payment_nah_cap(amt, cfg.max_payment_nahs, cfg.cold_wallet_url, label=cap_label)
        return amt

    @staticmethod
    def _assert_ceremony_network_fee(
        paid_fee_sats, vsize, fees, cfg, action_label, floor_sats=MIN_CLOSE_FEE_SATS
    ):
        return assert_ceremony_fee_meets_network(
            paid_fee_sats, vsize, fees["half_hour_sat_vb"],
            min_mempool_rate=fees["minimum_sat_vb"],
            min_relay_feerate=cfg.min_relay_feerate,
            floor_sats=floor_sats,
            action_label=action_label,
        )

    @staticmethod
    def _next_vault_mempool_depth(v_list):
        return max((int(v.get("mempool_depth", 0)) for v in (v_list or ())), default=0) + 1

    def _sweep_and_raise_expired_draft(self, now_ts, cfg, err_msg):
        self.db.sweep_expired_locks_committed(now_ts, cfg=cfg)
        raise ValueError(err_msg)

    def _check_wallet_rate_limits(self, clean_addr, cfg, amount_nah=None):
        check_rate_limit(self._addr_buckets, clean_addr, cfg.wallet_tx_limit_per_min)
        if amount_nah is not None and int(amount_nah) < int(cfg.pocket_micro_tx_threshold_nah):
            check_rate_limit(self._micro_buckets, clean_addr, cfg.pocket_micro_tx_limit_per_min)

    def _validate_user_addr(self, raw_addr, field_name="Wallet address"):
        return validate_distinct_user_p2tr(
            raw_addr, self.forbidden_user_addresses(), field_name=field_name
        )

    def _derive_user_2of2_address(self, clean_addr):
        return derive_2of2_funding_output(
            decode_p2tr_address(clean_addr), self.channel_pubkey32
        )[2]

    def _auth_user_pk(self, pk_user32, user_address, body, msg_fn, cfg, amount_nah=None):
        now_ts = verify_schnorr_auth_payload(pk_user32, body, msg_fn, self.channel_pubkey32)
        self._check_wallet_rate_limits(user_address, cfg, amount_nah=amount_nah)
        return pk_user32, now_ts

    def _auth_channel_user(self, ch_row, body, msg_fn, cfg, amount_nah=None):
        return self._auth_user_pk(
            bytes.fromhex(ch_row["user_pubkey"]), ch_row["user_address"],
            body, msg_fn, cfg, amount_nah=amount_nah,
        )

    def _verify_role_auth(
        self, body, msg_builder, *,
        role_key="user_address", field_name="Wallet address",
        rate_cfg=None, amount_nah=None,
    ):
        clean, pk32, now_ts = verify_user_auth_address(
            _body_role_addr(body, role_key),
            self.forbidden_user_addresses(),
            body,
            msg_builder,
            self.channel_pubkey32,
            field_name=field_name,
        )
        if rate_cfg is not None:
            self._check_wallet_rate_limits(clean, rate_cfg, amount_nah=amount_nah)
        return clean, pk32, now_ts

    def _assert_solvent_and_read_pocket_sync_db(
        self, cur, addr, now_ts, cfg, err_msg="Station Vault 1-for-1 reserve check failed"
    ):
        self.db.assert_vault_por_solvent_ro(cur, now_ts, err_msg, cfg=cfg)
        return self.db.read_pocket_sync_state(cur, addr)

    def _assert_user_coins_available_db(self, cur, coins, now_ts, caller_addr):
        ops = []
        for c in (coins or ()):
            op = c["outpoint"]
            self.db.assert_user_outpoint_available(cur, op, now_ts, caller_addr=caller_addr)
            ops.append(op)
        return ops

    def _select_and_lock_vault_packets_db(
        self, cur, required_nah, now_ts,
        max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
        confirmed_only=False, lock_until=0, raise_on_shortfall=True,
        keep_spare_packet=False,
    ):
        ts = int(now_ts)
        rows = self.db.query_unlocked_vault_nah_ro(cur, ts, confirmed_only=confirmed_only)
        eff_cap = int(max_inputs)
        if keep_spare_packet and self.db.count_effective_vault_packets_ro(cur) >= 2:
            unlocked_eff = (
                len(rows) if not confirmed_only
                else len(self.db.query_unlocked_vault_nah_ro(cur, ts, confirmed_only=False))
            )
            spare_cap = unlocked_eff - 1
            if spare_cap <= 0:
                if not raise_on_shortfall:
                    return []
                raise ValueError("Station Vault liquidity is temporarily busy — retry in a few seconds")
            eff_cap = min(eff_cap, spare_cap)
        picked = select_vault_packets(
            rows, required_nah, max_inputs=eff_cap, raise_on_shortfall=raise_on_shortfall
        )
        if int(lock_until) > ts:
            for p in picked:
                cur.execute(
                    "UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?",
                    (int(lock_until), p["outpoint"]),
                )
        return [pack_vault_input_meta(p) for p in picked]

    def _resolve_carrier_peel_min_ro(self, cur, now_ts, cfg):
        return resolve_carrier_peel_threshold_sats(
            usable_sats=self.db.usable_vault_sats(cur, now_ts),
            protected_sat_floor=VAULT_EMERGENCY_SATS,
            sat_utxo_count=self.db.count_confirmed_sat_utxos_ro(cur),
            target_sat_utxos=cfg.target_sat_utxos,
        )

    def _price_sponsored_exit_ro(
        self, cur, v_list, amt, half_rate, now_ts, cfg, *, strict_errors=False
    ):
        bond_sats = (
            self.db.vault_bond_sats_ro(cur, include_trusted_mempool=False)
            if cfg.public_url else None
        )
        return price_sponsored_vault_exit(
            self.db.query_unlocked_confirmed_sats_ro(cur, now_ts),
            v_list, self.vault_pubkey32, amt, half_rate, cfg,
            surge_bps=self.db.get_decayed_surge_bps(cur, now_ts),
            total_vault_bond_sats=bond_sats,
            strict_errors=strict_errors,
        )

    def _broadcast_ceremony_or_rollback(self, raw_tx_hex, label, on_reject=None):
        b_res = self.node.broadcast_raw_tx(raw_tx_hex)
        if not b_res["accepted"] and not b_res["transient"]:
            if on_reject is not None:
                on_reject(b_res)
            raise ValueError(
                f"{label} was rejected by the Bitcoin network: {b_res['error'] or 'rejected'}"
            )
        return bool(b_res["accepted"])

    def _assert_channel_funding_unspent(self, ch_row, *, allow_unconfirmed_coop_rbf=False):
        """Rejects off-chain steps or closes once a 2-of-2 funding coin is spent on Bitcoin (except COOP_CLOSING RBF)."""
        f_tx, f_vo = str(ch_row["funding_txid"]).lower(), int(ch_row["funding_vout"])
        live_f = self.node.get_live_outpoint(f_tx, f_vo, include_mempool=True)
        if live_f is None:
            raise ValueError("Bitcoin node or explorer is temporarily unreachable — retry in a few seconds")
        if live_f.get("unspent"):
            return
        if allow_unconfirmed_coop_rbf and ch_row["status"] == "COOP_CLOSING":
            sp = self.node.get_outpoint_spend(f_tx, f_vo)
            if sp is None:
                raise ValueError("Bitcoin node or explorer is temporarily unreachable — retry in a few seconds")
            own_coop = set(change_candidates_by_txid(ch_row["closing_sat_change_json"]))
            if close_tx := clean_hex64(ch_row["closing_txid"]):
                own_coop.add(close_tx)
            sp_tx = clean_hex64(sp.get("spending_txid"))
            if not sp.get("confirmed") and (not sp_tx or sp_tx in own_coop):
                return
        raise ValueError("2-of-2 account funding coin is already spent or closing on Bitcoin")

    def rollback_failed_channel_open(self, ch, user_rbf_evicted, now_ts, cfg=None):
        eff_cfg = self.cfg if cfg is None else cfg
        if int(ch["inbound_grant_nah"]) > 0:
            draft = json_loads_or(ch["open_draft_json"], {})
            v_metas = [m for m in (draft.get("vault_inputs_meta") or ()) if isinstance(m, dict)]
            if not v_metas:
                return False
            f_tx = str(ch["funding_txid"] or "").lower()
            unspent_v, _ = self.node.inspect_evicted_inputs(
                v_metas, target_txid=f_tx, keep_raw_items=True, allow_unknown_spender=False
            )
            if unspent_v is None or len(unspent_v) != len(v_metas):
                return False
            u_ops = list(draft.get("user_outpoints") or ())
            unspent_u, u_spent = (
                self.node.inspect_evicted_inputs(
                    u_ops, target_txid=f_tx, keep_raw_items=False, allow_unknown_spender=True
                )
                if u_ops else ([], False)
            )
            if unspent_u is None:
                return False
            with self.db.write_tx() as cur:
                return self.db.rollback_dual_open_db(
                    cur, ch, bool(user_rbf_evicted or u_spent), now_ts,
                    unspent_vault_meta=unspent_v, cfg=eff_cfg,
                    unspent_user_ops=unspent_u,
                )
        with self.db.write_tx() as cur:
            return self.db.rollback_single_open_db(cur, ch["channel_id"], now_ts, cfg=eff_cfg)

    def inspect_and_revert_withdrawal(
        self, w_or_wid, *, b_conflict=False, now_ts=None,
        cfg=None, check_target_txid=True,
    ):
        if isinstance(w_or_wid, str):
            with self.db.read_cursor() as rcur:
                w_row = self.db.get_pending_withdrawal_ro(rcur, w_or_wid)
            if w_row is None:
                return False
        else:
            w_row = w_or_wid

        eff_cfg = self.cfg if cfg is None else cfg
        ts = unix_ts(now_ts)
        tgt_tx = str(w_row["txid"]).lower() if check_target_txid else ""

        v_metas = [m for m in json_loads_or(w_row["vault_inputs_meta_json"], ()) if isinstance(m, dict)]
        vs_metas = [m for m in json_loads_or(w_row["vault_sat_inputs_meta_json"], ()) if isinstance(m, dict)]
        u_ops = json_loads_or(w_row["user_sat_outpoints_json"], ())
        if not v_metas:
            return False

        inspected = []
        for items, keep_raw, allow_unk in (
            (v_metas, True, False),
            (vs_metas, True, False),
            (u_ops, False, True),
        ):
            unspent, spent_else = self.node.inspect_evicted_inputs(
                items, target_txid=tgt_tx,
                keep_raw_items=keep_raw, allow_unknown_spender=allow_unk,
            )
            if unspent is None:
                return False
            inspected.append((unspent, spent_else))
        (unspent_vn, _), (unspent_vs, _), (unspent_uo, u_spent) = inspected

        seen_vn = {str(m.get("outpoint") or "").lower() for m in unspent_vn if isinstance(m, dict)}
        seen_vs = {str(m.get("outpoint") or "").lower() for m in unspent_vs if isinstance(m, dict)}

        with self.db.write_tx() as cur:
            for m, seen_set in (*((vm, seen_vn) for vm in v_metas), *((sm, seen_vs) for sm in vs_metas)):
                op_l = str(m.get("outpoint") or "").lower()
                if not op_l or (op_l not in seen_set and not _is_vault_meta_parent_reverted_ro(self.db, cur, m)):
                    return False
            return bool(self.db.revert_evicted_withdrawal_db(
                cur, w_row, unspent_vn, bool(b_conflict or u_spent), ts,
                unspent_vault_sat_meta=unspent_vs, cfg=eff_cfg,
                unspent_user_sat_ops=unspent_uo,
            ))

    # --- B. Wallet Views, PoR Account Proofs, Coins & Transfer Receipts ---
    def _query_por_account_and_proof_ro(self, rcur, clean_addr, now_ts):
        bd = self.db.query_por_account_breakdown(rcur, clean_addr)
        proof = self.db.get_por_snapshot_for_cursor(
            rcur, self._rev_seed32, self._channel_priv32, self.vault_address,
            expected_total_nah=bd["por_account_liability_nah"],
            now_ts=now_ts, vault_priv32=self._vault_priv32, address=clean_addr,
        )
        return bd, proof

    def _list_available_coins(self, target_addr, caller_addr, now_ts, sat_hints=()):
        raw_coins = self.node.list_verified_wallet_coins(target_addr, sat_hints=sat_hints)
        with self.db.read_cursor() as rcur:
            nah_avail = self.db.filter_available_user_utxos_ro(
                rcur, raw_coins["nah_coins"], now_ts, caller_addr=caller_addr
            )
            btc_avail = self.db.filter_available_user_utxos_ro(
                rcur, raw_coins["btc_fee_coins"], now_ts, caller_addr=caller_addr
            )
        return raw_coins, nah_avail, btc_avail

    def get_por_proof(self, address):
        clean_a, now_ts = self._validate_user_addr(address), unix_ts()
        with self.db.read_cursor() as rcur:
            bd, proof = self._query_por_account_and_proof_ro(rcur, clean_a, now_ts)
        return {**proof, "account_breakdown": bd}

    def get_wallet_state(self, address):
        cfg, now_ts = self.cfg, unix_ts()
        clean_a = self._validate_user_addr(address)
        dep_2of2_addr = self._derive_user_2of2_address(clean_a)

        with self.db.read_cursor() as rcur:
            pocket, escrows, in_htlcs, pend_deps, pend_w, txs = _query_wallet_overview_ro(
                self.db, rcur, clean_a, now_ts
            )
            channels = _query_channel_views_ro(rcur, clean_a, now_ts, cfg, backup_mode=False)
            p_sync = self.db.read_pocket_sync_state(rcur, clean_a)
            bounds = _compute_pocket_spendable_bounds_ro(self.db, rcur, clean_a, pocket, cfg)
            bd, proof = self._query_por_account_and_proof_ro(rcur, clean_a, now_ts)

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
        clean_a, now_ts = self._validate_user_addr(address), unix_ts()
        sat_hints = parse_sat_hints_query(q.get("sat_hints", ""))
        inc_2of2 = parse_opt_bool_flag(
            q.get("include_2of2_deposit", False), "include_2of2_deposit", allow_str=True
        )

        raw_coins, nah_avail, btc_avail = self._list_available_coins(
            clean_a, clean_a, now_ts, sat_hints=sat_hints
        )
        out = {
            "address": clean_a,
            "synced_tip": int(raw_coins["synced_tip"]),
            "nah_coins": nah_avail,
            "btc_fee_coins": btc_avail,
            "confirming_coins": raw_coins["confirming_coins"],
        }
        if inc_2of2:
            dep_2of2_addr = self._derive_user_2of2_address(clean_a)
            _, dep_nah, dep_btc = self._list_available_coins(dep_2of2_addr, clean_a, now_ts)
            out["deposit_2of2_address"] = dep_2of2_addr
            out["refundable_2of2_coins"] = dep_nah + dep_btc
        return out

    def get_transfer_receipt(self, transfer_id):
        with self.db.read_cursor() as rcur:
            rec = _resolve_or_sign_receipt_ro(
                self.db, rcur, transfer_id, self.channel_pubkey32, self._channel_priv32
            )
        if rec is None:
            raise ValueError("Transfer receipt was not found")
        return rec

    # --- C. Custodial 1-for-1 Pocket Deposits, Transfers, HTLCs & Withdrawals ---
    def register_pocket_deposit(self, body):
        cfg = self._require_req_cfg(body)
        eff_tip = self.node.require_synced_tip()

        dep_vout = parse_strict_int(body.get("vout", 1), "Deposit output number", 0, 63)
        amt = parse_strict_int(body.get("amount_nah"), "Deposit amount", 1, MAX_CIRCULATING_NAHS)
        raw_hex = str(body.get("raw_tx_hex") or "").strip().lower()
        if not raw_hex and body.get("txid"):
            tx_hint = parse_strict_hex(body.get("txid"), 32, "Deposit transaction ID").hex()
            raw_hex = self.node.get_raw_tx_hex(tx_hint) or ""
        if not raw_hex:
            raise ValueError("Signed deposit raw_tx_hex is required to prove coin ownership")

        parsed_dep = parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
        clean_dep, pk_dep32, now_ts = self._verify_role_auth(
            body,
            role_auth_msg_fn("pocket_deposit", f"{parsed_dep['txid']}:{dep_vout}", amt),
            role_key="depositor_address", field_name="Depositor address", rate_cfg=cfg,
        )
        vault_spk = p2tr_spk(self.vault_pubkey32)
        channel_spk = p2tr_spk(self.channel_pubkey32)

        dep_info = verify_and_extract_l1_deposit_tx(
            raw_hex, dep_vout, amt, self.vault_pubkey32,
            current_height=eff_tip, current_time=now_ts, parsed_tx=parsed_dep,
        )
        prevouts = self.node.resolve_tx_input_prevouts(parsed_dep)
        input_nahs = (
            self.node.resolve_tx_input_confirmed_nahs(parsed_dep, eff_tip)
            if len({bytes(spk_b) for _, spk_b in prevouts}) > 1 else None
        )
        _, owner_tx, owner_vo = find_verified_deposit_owner_input(
            raw_hex, pk_dep32, prevouts, parsed_tx=parsed_dep,
            forbidden_input_spks=(vault_spk, channel_spk),
            input_nahs=input_nahs, expected_nah=amt,
        )
        dep_info["owner_input_txid"] = owner_tx
        dep_info["owner_input_vout"] = owner_vo
        dep_info["prevout_addrs"] = [
            addr for _, spk_b in prevouts if (addr := spk_bytes_to_p2tr_address(spk_b))
        ]

        insp = self.node.inspect_funding_outpoint(
            dep_info["txid"], dep_vout, vault_spk, dep_info["sats_value"], amt
        )
        state = insp["state"]
        if state == "UNAVAILABLE":
            raise ValueError("Bitcoin node or explorer is temporarily unreachable — retry in a few seconds")
        if state == "CONFIRMED_MISMATCH":
            raise ValueError("Confirmed on-chain deposit output amount does not match requested nah amount")

        confirmed_active, coin_unspent, needs_bcast = (
            (state == "CONFIRMED_MATCH"), True, (state == "MISSING")
        )
        if state == "SPENT":
            dep_op = f"{dep_info['txid']}:{dep_vout}"
            with self.db.read_cursor() as rcur:
                ex_dep = rcur.execute(
                    "SELECT depositor_address, amount_nah, status FROM l1_deposits WHERE outpoint = ?",
                    (dep_op,),
                ).fetchone()
            already_tracked = bool(
                ex_dep is not None
                and ex_dep["status"] in ("CREDITED", "CONFIRMING_L1")
                and ex_dep["depositor_address"] == clean_dep
                and int(ex_dep["amount_nah"]) == amt
            )
            sp_ver = self.node.verify_spent_deposit_confirmed(
                dep_info["txid"], dep_vout, amt, eff_tip,
                expected_sats=dep_info["sats_value"],
                max_confirmations=(0 if already_tracked else MAX_SPENT_DEPOSIT_REGISTER_CONFS),
            )
            if sp_ver in ("UNAVAILABLE", "UNCONFIRMED"):
                raise ValueError("Deposit output is not yet finalized at 3 Bitcoin confirmations")
            if sp_ver == "TOO_OLD":
                raise ValueError(
                    f"Spent deposit output exceeds the {MAX_SPENT_DEPOSIT_REGISTER_CONFS:,}-block recovery window"
                )
            if sp_ver != "VERIFIED":
                raise ValueError("Confirmed on-chain deposit nah amount could not be verified")
            confirmed_active, coin_unspent = True, False

        with self.db.write_tx() as cur:
            dep_row, idempotent = self.db.register_l1_deposit_db(
                cur, secrets.token_hex(16), dep_info, clean_dep, raw_hex,
                cfg, now_ts, station_priv32=self._channel_priv32,
                coin_unspent_on_l1=coin_unspent,
                confirmed_active=confirmed_active,
            )
            p_sync = self.db.read_pocket_sync_state(cur, clean_dep)

        if needs_bcast and dep_row["status"] != "CREDITED":
            def _fail_rejected_dep(_b_res):
                with self.db.write_tx() as cur:
                    self.db.fail_l1_deposit_db(cur, dep_row["deposit_id"], unix_ts())

            self._broadcast_ceremony_or_rollback(
                raw_hex, "Deposit transaction broadcast", _fail_rejected_dep
            )

        return {
            "deposit": dep_row,
            "already_registered": bool(idempotent),
            "pocket_sync": p_sync,
            "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    def send_pocket_payment(self, body):
        cfg = self._require_req_cfg(body)
        amt = self._parse_capped_payment_nah(body, cfg)
        recip_addr = self._validate_user_addr(body.get("recipient_address"), "Recipient address")
        auth_nonce = parse_pocket_auth_nonce(body)

        opt_fee = parse_opt_quoted_fee_nah(body)
        sig_fee = opt_fee if opt_fee is not None else compute_pocket_send_fee_nah(amt, cfg.send_fee_ppm, 0)[2]
        validate_stateless_pocket_fee_range(amt, sig_fee, cfg.send_fee_ppm, 0)

        clean_s, _, now_ts = self._verify_role_auth(
            body,
            role_auth_msg_fn("pocket_send", recip_addr, amt, sig_fee, auth_nonce),
            role_key="sender_address", field_name="Sender address",
            rate_cfg=cfg, amount_nah=amt,
        )
        if clean_s == recip_addr:
            raise ValueError("Sender and recipient Pocket addresses must be different")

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
                cur, recip_addr, amt, cfg, now_ts, enforce_floor=True, allow_over_cap=False
            )
            p_sync = self._assert_solvent_and_read_pocket_sync_db(
                cur, clean_s, now_ts, cfg,
                "Station Vault 1-for-1 reserve check failed — transfer aborted",
            )
            rcpt = self.db.record_signed_transfer(
                cur, "", clean_s, recip_addr, amt, loc_fee,
                "POCKET_TO_POCKET", self._channel_priv32, now_ts,
            )

        return {
            "receipt": rcpt,
            "sender_balance_nah": new_s_bal,
            "recipient_balance_nah": new_r_bal,
            "pocket_sync": p_sync,
        }

    def offer_pocket_htlc(self, body):
        cfg = self._require_req_cfg(body)
        btc_tip = self.node.require_synced_tip()
        auth_nonce = parse_pocket_auth_nonce(body)
        req_fee_nah = parse_opt_quoted_fee_nah(body)

        clean_s = self._validate_user_addr(_body_role_addr(body, "sender_address"), "Sender address")
        with self.db.read_cursor() as rcur:
            p_bal_ro = self.db.pocket_balance_ro(rcur, clean_s)

        deliver_nah, _, ph_hex, plan, tot_debit, tot_fee, _, now_ts = self._prepare_outbound_htlc_offer(
            body, clean_s, decode_p2tr_address(clean_s), btc_tip, cfg,
            source_type="POCKET",
            base_fee_ppm=cfg.send_fee_ppm,
            pocket_balance_nah=p_bal_ro,
            signed_fee_nah=req_fee_nah,
            check_micro_rate=True,
            msg_fn=lambda tgt, amt, fee, ph, cltv, ts: format_station_auth_msg(
                "pocket_htlc_offer", clean_s, tgt, amt, fee, ph, cltv, auth_nonce, ts=ts
            ),
        )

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
            route_out = self._commit_outbound_htlc_route_db(
                cur, secrets.token_hex(16), "POCKET", clean_s, "",
                ph_hex, deliver_nah, plan, now_ts, cfg,
                loc_fee=loc_fee, br_fee=br_fee,
            )
            p_sync = self._assert_solvent_and_read_pocket_sync_db(
                cur, clean_s, now_ts, cfg,
                "Station Vault 1-for-1 reserve check failed — locked payment aborted",
            )

        return {**route_out, "pocket_sync": p_sync}

    def claim_pocket_htlc(self, body):
        cfg = self._require_req_cfg(body)
        btc_tip = self.node.require_synced_tip()
        ph_hex, pre_b = verify_htlc_preimage(body.get("payment_hash_hex"), body.get("preimage_hex"))

        clean_r, _, now_ts = self._verify_role_auth(
            body,
            role_auth_msg_fn("pocket_htlc_claim", ph_hex, pre_b),
            role_key="recipient_address", field_name="Recipient address", rate_cfg=cfg,
        )

        with self.db.write_tx() as cur:
            res = self.db.claim_pocket_htlc_db(
                cur, ph_hex, clean_r, pre_b, self._channel_priv32,
                now_ts, cfg=cfg, btc_tip=btc_tip, preimage_verified=True,
            )
            p_sync = self._assert_solvent_and_read_pocket_sync_db(
                cur, clean_r, now_ts, cfg,
                "Station Vault liquidity is temporarily busy — retry in a few seconds",
            )

        already = bool(res.pop("already_claimed", False))
        return {"receipt": res, "already_claimed": already, "pocket_sync": p_sync}

    def refund_pocket_htlc(self, body):
        cfg = self._require_req_cfg(body)
        btc_tip = self.node.require_synced_tip()
        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()

        clean_s, _, now_ts = self._verify_role_auth(
            body,
            role_auth_msg_fn("pocket_htlc_refund", ph_hex),
            role_key="sender_address", field_name="Sender address", rate_cfg=cfg,
        )

        terms = {}
        with self.db.write_tx() as cur:
            rt = self.db.get_htlc_route_ro(cur, ph_hex)
            if rt is None or rt["source_type"] != "POCKET" or rt["sender_address"] != clean_s:
                raise ValueError("No matching outgoing Pocket locked payment found for this wallet")
            if rt["route_status"] == "CANCELLED":
                return {
                    "payment_hash_hex": ph_hex,
                    "refunded": True,
                    "already_refunded": True,
                    "pocket_sync": self.db.read_pocket_sync_state(cur, clean_s),
                }
            ready, reason, _ = evaluate_outbound_htlc_cancel_readiness(
                rt, btc_tip, now_ts,
                has_active_downstream_htlc=self.db.has_active_downstream_channel_htlc_ro(cur, ph_hex),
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

    def _begin_pocket_withdrawal_db(self, cur, clean_u, min_req_nah, auth_nonce, now_ts, cfg):
        self.db.sweep_expired_locks(cur, now_ts, cfg=cfg)
        return self.db.assert_pocket_ready_for_spend(
            cur, clean_u, min_req_nah, now_ts, auth_nonce=auth_nonce,
            check_withdraw_cooldown=True, check_inflight_withdrawal=True,
        )

    def _parse_withdraw_amount_and_nonce(self, body, cfg):
        self.node.require_synced_tip()
        amt = parse_strict_int(
            body.get("amount_nah"), "Withdrawal amount", cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS
        )
        return amt, parse_pocket_auth_nonce(body)

    def _load_and_auth_pending_withdrawal_ro(self, body, cfg, msg_fn):
        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()
        with self.db.read_cursor() as rcur:
            w_ro = self.db.get_pending_withdrawal_ro(rcur, wid)
        if w_ro is None:
            return wid, None, 0
        _, now_ts = self._auth_user_pk(
            decode_p2tr_address(w_ro["user_address"]), w_ro["user_address"],
            body, lambda ts: msg_fn(wid, w_ro, ts), cfg,
        )
        return wid, w_ro, now_ts

    def _record_withdrawal_settlement_db(
        self, cur, wid, user_addr, amount_nah, operator_fee_nah, rail,
        now_ts, cfg, *, station_fee_sats=0,
    ):
        rcpt = self.db.record_signed_transfer(
            cur, wid, user_addr, user_addr, amount_nah, operator_fee_nah,
            rail, self._channel_priv32, now_ts,
            station_fee_sats=clamp_carrier_fee_sats(station_fee_sats),
        )
        p_sync = self._assert_solvent_and_read_pocket_sync_db(cur, user_addr, now_ts, cfg)
        return rcpt, p_sync

    def _broadcast_and_format_withdrawal(
        self, wid, txid, raw_tx_hex, rcpt, p_sync, cfg, reject_msg, **extra
    ):
        b_res = self.node.broadcast_raw_tx(raw_tx_hex)
        if b_res["accepted"]:
            with self.db.write_tx() as cur:
                self.db.promote_withdrawal_completed_db(cur, wid)
            final_st = "COMPLETED"
        elif not b_res["transient"]:
            self.inspect_and_revert_withdrawal(
                wid, b_conflict=bool(b_res.get("conflict")),
                cfg=cfg, check_target_txid=False,
            )
            raise ValueError(f"{reject_msg}: {b_res['error'] or 'rejected'}")
        else:
            final_st = "BROADCASTING"

        return {
            "withdrawal_id": wid,
            "txid": txid,
            "raw_tx_hex": raw_tx_hex,
            "status": final_st,
            **extra,
            "receipt": rcpt,
            "pocket_sync": p_sync,
            "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    def prepare_pocket_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        amt, auth_nonce = self._parse_withdraw_amount_and_nonce(body, cfg)
        fee_sats = _parse_ceremony_fee_sats(body, MIN_WITHDRAW_FEE_SATS)
        ops_csv = _parse_outpoints_csv(
            body.get("user_sat_outpoints"), MAX_USER_SAT_INPUTS_PER_WITHDRAW, "BTC fee coin"
        )

        clean_u, pk_user32, now_ts = self._verify_role_auth(
            body,
            role_auth_msg_fn("withdraw_prep", amt, fee_sats, ops_csv, auth_nonce),
            rate_cfg=cfg,
        )

        verified_u_sats = self.node.verify_user_pure_btc_inputs(clean_u, body.get("user_sat_outpoints"))
        fees = self.node.get_fee_estimates()
        st_exit_fee = int(cfg.l1_exit_fee_sats)
        wid, lock_exp = secrets.token_hex(16), now_ts + int(cfg.prep_lock_seconds)

        with self.db.write_tx() as cur:
            p_row = self._begin_pocket_withdrawal_db(cur, clean_u, amt, auth_nonce, now_ts, cfg)
            cur_bal = int(p_row["nah_balance"])
            self.db.enforce_pocket_balance_rules(
                cur, clean_u, cur_bal, cur_bal - amt, cfg, allow_over_cap=True
            )
            u_ops = self._assert_user_coins_available_db(cur, verified_u_sats, now_ts, clean_u)
            v_list = self._select_and_lock_vault_packets_db(
                cur, amt, now_ts,
                max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
                confirmed_only=False, lock_until=lock_exp,
            )
            plan = build_vault_withdraw_tx(
                v_list, verified_u_sats, pk_user32, self.vault_pubkey32,
                amt, fee_sats, station_fee_sats=st_exit_fee,
                min_relay_feerate=cfg.min_relay_feerate,
                peel_threshold_sats=self._resolve_carrier_peel_min_ro(cur, now_ts, cfg),
            )
            u_paid_fee, st_f_sats = int(plan["user_paid_fee_sats"]), int(plan["station_fee_sats"])
            self._assert_ceremony_network_fee(
                u_paid_fee, plan["vsize"], fees, cfg,
                "Bitcoin withdrawal", floor_sats=MIN_WITHDRAW_FEE_SATS,
            )

            v_ops = [v["outpoint"] for v in v_list]
            next_d = self._next_vault_mempool_depth(v_list)
            ins_raw, outs_raw = pack_ceremony_io(plan)

            self.db.lock_user_outpoints_db(
                cur, clean_u, u_ops, lock_exp,
                withdrawal_id=wid, verified_owner=1, now_ts=now_ts,
            )
            _insert_pending_withdrawal_db(
                cur, wid, clean_u, amt, u_paid_fee,
                v_ops, v_list, plan["vault_nah_change_outputs"],
                plan["vault_sat_recycle_output"], next_d, plan["txid"],
                status="PREPARED", now_ts=now_ts, station_fee_sats=st_f_sats,
                user_sat_ops=u_ops, inputs=ins_raw, outputs=outs_raw,
                sh_vault=plan["sighashes_vault"], sh_user=plan["sighashes_user"],
                expires_at=lock_exp,
            )

        return {
            "withdrawal_id": wid,
            "txid": plan["txid"],
            "unsigned_hex": plan["unsigned_hex"],
            "sighashes_user": plan["sighashes_user"],
            "amount_nah": amt,
            "vsize": int(plan["vsize"]),
            "user_paid_fee_sats": u_paid_fee,
            "station_fee_sats": st_f_sats,
            "expires_at": lock_exp,
            "fee_summary": compute_fee_summary(amt, 0, u_paid_fee, st_f_sats, "POCKET_WITHDRAW"),
        }

    def confirm_pocket_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        self.node.require_synced_tip()
        wid, w_ro, now_ts = self._load_and_auth_pending_withdrawal_ro(
            body, cfg,
            lambda w_id, row, ts: format_station_auth_msg("withdraw_conf", w_id, row["txid"], ts=ts),
        )
        if w_ro is None:
            raise ValueError("Prepared withdrawal was not found or expired")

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

        exp_err = "Prepared withdrawal expired — prepare a fresh withdrawal"
        if w_ro["status"] != "PREPARED" or int(w_ro["expires_at"]) <= now_ts:
            self._sweep_and_raise_expired_draft(now_ts, cfg, exp_err)

        txid, signed_hex = verify_and_assemble_signed_withdrawal(
            w_ro, body, self._vault_priv32, self.vault_pubkey32
        )

        with self.db.write_tx() as cur:
            live = self.db.get_pending_withdrawal_ro(cur, wid)
            if live is None or live["status"] != "PREPARED" or int(live["expires_at"]) <= now_ts:
                raise ValueError(exp_err)

            amt, u_addr = int(live["amount_nah"]), live["user_address"]
            self.db.assert_pocket_ready_for_spend(
                cur, u_addr, amt, now_ts,
                check_withdraw_cooldown=True, check_inflight_withdrawal=False,
            )
            self.db.debit_pocket_balance_db(cur, u_addr, amt, cfg, now_ts, bump_nonce=True)
            self.db.spend_and_recycle_vault_coins_db(
                cur, txid, now_ts,
                vault_ops=json_loads_or(live["vault_outpoints_json"], ()),
                user_ops=json_loads_or(live["user_sat_outpoints_json"], ()),
                nah_changes=json_loads_or(live["vault_nah_changes_json"], ()),
                sat_recycle=json_loads_or(live["vault_sat_recycle_json"], None),
                next_depth=int(live["vault_next_depth"]),
                trusted_internal=0, confirmed_l1=0, origin_id=wid,
            )
            cur.execute(
                "UPDATE pending_withdrawals SET raw_tx_hex = ?, status = 'BROADCASTING', expires_at = 0 "
                "WHERE withdrawal_id = ? AND status = 'PREPARED'",
                (signed_hex, wid),
            )
            rcpt, p_sync = self._record_withdrawal_settlement_db(
                cur, wid, u_addr, amt, 0, "POCKET_WITHDRAW", now_ts, cfg,
                station_fee_sats=live["station_fee_sats"],
            )

        return self._broadcast_and_format_withdrawal(
            wid, txid, signed_hex, rcpt, p_sync, cfg,
            "Bitcoin withdrawal broadcast was rejected",
        )

    def cancel_pocket_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        wid, w_ro, now_ts = self._load_and_auth_pending_withdrawal_ro(
            body, cfg,
            lambda w_id, _row, ts: format_station_auth_msg("withdraw_cancel", w_id, ts=ts),
        )
        if w_ro is None:
            return {"withdrawal_id": wid, "cancelled": True}

        with self.db.write_tx() as cur:
            live = self.db.get_pending_withdrawal_ro(cur, wid)
            if live is None:
                return {"withdrawal_id": wid, "cancelled": True}
            if live["status"] != "PREPARED":
                raise ValueError(f"Withdrawal is already {live['status']} and cannot be cancelled")

            self.db.apply_pocket_cooldown_db(
                cur, live["user_address"],
                now_ts + CANCEL_WITHDRAW_COOLDOWN_SECONDS, now_ts,
                full_cooldown=False,
            )
            self.db.abort_prepared_withdrawal_db(cur, live)
        return {"withdrawal_id": wid, "cancelled": True}

    def execute_sponsored_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        if int(cfg.sponsored_nah_per_ksat) <= 0:
            self.node.require_synced_tip()
            raise ValueError(
                "Zero-BTC sponsored withdrawals are disabled on this Station — attach a BTC fee coin instead"
            )

        amt, auth_nonce = self._parse_withdraw_amount_and_nonce(body, cfg)
        max_fee_nah = parse_strict_int(
            body.get("max_sponsored_fee_nah"), "Maximum nah fee limit", 1, MAX_CIRCULATING_NAHS
        )

        clean_u, pk_user32, now_ts = self._verify_role_auth(
            body,
            role_auth_msg_fn("withdraw_spons", amt, max_fee_nah, auth_nonce),
            rate_cfg=cfg,
        )

        half_rate = float(self.node.get_fee_estimates()["half_hour_sat_vb"])
        if half_rate > float(cfg.sponsored_max_feerate):
            raise ValueError(
                f"Bitcoin network feerate ({half_rate:.2f} sat/vB) is above this Station's "
                f"zero-BTC sponsorship limit ({cfg.sponsored_max_feerate:.2f} sat/vB)"
            )

        wid = secrets.token_hex(16)
        with self.db.write_tx() as cur:
            self._begin_pocket_withdrawal_db(cur, clean_u, amt + 1, auth_nonce, now_ts, cfg)
            v_list = self._select_and_lock_vault_packets_db(
                cur, amt, now_ts,
                max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
                confirmed_only=False,
            )
            sat_pick, exact_est, _, spons_q = self._price_sponsored_exit_ro(
                cur, v_list, amt, half_rate, now_ts, cfg, strict_errors=True
            )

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
                min_relay_feerate=cfg.min_relay_feerate,
            )

            sat_metas = [pack_sat_input_meta(s) for s in sat_pick]
            next_d = self._next_vault_mempool_depth(v_list)
            eff_fee_sats = int(tx_plan["effective_fee_sats"])

            self.db.spend_and_recycle_vault_coins_db(
                cur, tx_plan["txid"], now_ts,
                vault_ops=tx_plan["spent_nah_outpoints"],
                sat_ops=tx_plan["spent_sat_outpoints"],
                nah_changes=tx_plan["vault_nah_change_outputs"],
                sat_recycle=tx_plan["vault_sat_change_output"],
                next_depth=next_d, trusted_internal=1, confirmed_l1=0, origin_id=wid,
            )
            _insert_pending_withdrawal_db(
                cur, wid, clean_u, amt, eff_fee_sats,
                tx_plan["spent_nah_outpoints"], v_list,
                tx_plan["vault_nah_change_outputs"], tx_plan["vault_sat_change_output"],
                next_d, tx_plan["txid"],
                status="BROADCASTING", now_ts=now_ts,
                operator_fee_nah=spons_fee_nah, is_sponsored=1,
                vault_sat_ops=tx_plan["spent_sat_outpoints"],
                vault_sat_metas=sat_metas, raw_tx_hex=tx_plan["raw_hex"],
            )
            self.db.adjust_vault_miner_fees_sats_db(cur, EXTERNAL_CARRIER_SATS + eff_fee_sats)
            self.db.ratchet_surge_bps_db(cur, now_ts)
            self.db.apply_pocket_cooldown_db(
                cur, clean_u, now_ts + SPONSORED_WITHDRAW_COOLDOWN_SECONDS,
                now_ts, full_cooldown=False,
            )
            rcpt, p_sync = self._record_withdrawal_settlement_db(
                cur, wid, clean_u, amt, spons_fee_nah, "SPONSORED_WITHDRAW", now_ts, cfg
            )

        return self._broadcast_and_format_withdrawal(
            wid, tx_plan["txid"], tx_plan["raw_hex"], rcpt, p_sync, cfg,
            "Sponsored Bitcoin withdrawal broadcast was rejected",
            sponsored_fee_nah=spons_fee_nah,
            fee_sats=eff_fee_sats,
        )

    # --- D. 2-of-2 MuSig2 Account Lifecycle (Opens, Sessions, Steps, Closes, Refunds & Backups) ---
    def _put_musig_session(self, purpose, payload_dict):
        sid = secrets.token_hex(16)
        self._session_pool.put(sid, purpose, payload_dict)
        return sid

    def _create_single_sig_session(
        self, purpose, target_id, user_addr, pk_user32, body, cfg, channel_id=""
    ):
        purp = str(purpose).strip().upper()
        sh32 = parse_strict_hex(body.get("target_sighash_hex"), 32, "Transaction summary to co-sign")
        r_u66 = parse_strict_hex(body.get("user_pubnonce66_hex"), 66, "Your one-time co-signing code")

        self._auth_user_pk(
            pk_user32, user_addr, body,
            station_auth_msg_fn("session", purp, target_id, sh32, r_u66),
            cfg,
        )
        self._nonce_ring.register(pk_user32, r_u66)
        sec_buf, pub_st66, agg66 = gen_agg_musig_nonce(
            self._channel_priv32, pk_user32, sh32, r_u66
        )
        sid = self._put_musig_session(
            purp,
            musig_sig_ctx(
                sh32, r_u66, agg66, sec_buf,
                target_id=str(target_id),
                channel_id=str(channel_id),
                user_pubkey32=bytes(pk_user32),
            ),
        )
        return musig_nonce_resp(
            pub_st66, agg66, session_id=sid, purpose=purp, target_id=str(target_id)
        )

    def _create_state_step_session(self, cid, expected_next_state, user_addr, pk_user32, body, cfg):
        req_next = parse_strict_int(body.get("next_state_num"), "Next account step number", 1, SHACHAIN_MAX_INDEX)
        sh_u = parse_strict_hex(body.get("sighash_tx_user_hex"), 32, "Your transaction summary to co-sign")
        sh_s = parse_strict_hex(body.get("sighash_tx_station_hex"), 32, "Station transaction summary to co-sign")
        r_u_txu, r_u_txs = parse_dual_user_pubnonces(body)

        self._auth_user_pk(
            pk_user32, user_addr, body,
            station_auth_msg_fn("session", "STATE_STEP", cid, req_next, sh_u, sh_s, r_u_txu, r_u_txs),
            cfg,
        )
        exp_next = int(expected_next_state)
        if req_next != exp_next:
            raise ValueError(
                f"Another update just changed this 2-of-2 account, so its step number moved "
                f"(expected step #{exp_next}, got #{req_next}) — refresh your wallet and confirm again"
            )
        if sh_u == sh_s:
            raise ValueError("Your recovery transaction and the Station recovery transaction must have distinct summaries to co-sign")
        self._nonce_ring.register(pk_user32, r_u_txu, r_u_txs)

        sec_u, pub_st_u, agg_u, sec_s, pub_st_s, agg_s = gen_dual_musig_nonces(
            self._channel_priv32, pk_user32, sh_u, sh_s, r_u_txu, r_u_txs
        )
        _, next_st_rev_pub = derive_station_rev_pair(self._rev_seed32, cid, exp_next)
        sid = self._put_musig_session(
            "STATE_STEP",
            {
                "channel_id": cid,
                "next_state_num": exp_next,
                "tx_user": musig_sig_ctx(sh_u, r_u_txu, agg_u, sec_u),
                "tx_station": musig_sig_ctx(sh_s, r_u_txs, agg_s, sec_s),
            },
        )
        return {
            "session_id": sid,
            "channel_id": cid,
            "next_state_num": exp_next,
            "next_station_revocation_pubkey_hex": next_st_rev_pub.hex(),
            "tx_user": musig_nonce_resp(pub_st_u, agg_u),
            "tx_station": musig_nonce_resp(pub_st_s, agg_s),
        }

    @contextlib.contextmanager
    def _single_sig_session_ctx(self, body, purpose):
        cfg = self._require_req_cfg(body)
        sid = parse_strict_hex(body.get("session_id"), 16, "Signing session ID").hex()
        sess = self._session_pool.pop(sid, purpose)
        try:
            yield cfg, sess
        finally:
            self._session_pool.wipe_entry(sess)

    @contextlib.contextmanager
    def _step_session_ctx(self, body):
        with self._single_sig_session_ctx(body, "STATE_STEP") as (cfg, sess):
            cid = _parse_channel_id(body)
            if sess.get("channel_id") != cid:
                raise ValueError("Signing session does not match this 2-of-2 account")
            _, s_u_txu = parse_partial_sig(
                body.get("user_partial_sig_tx_user_hex"),
                "Your partial signature on your transaction",
            )
            _, s_u_txs = parse_partial_sig(
                body.get("user_partial_sig_tx_station_hex"),
                "Your partial signature on Station transaction",
            )
            prev_u_rev = parse_strict_hex(
                body.get("prev_user_revocation_secret_hex"), 32, "Previous safety-lock secret"
            )
            next_u_rev = parse_safety_lock_pubkey(
                body.get("next_user_revocation_pubkey_hex"), "Next safety-lock public key"
            )
            yield cfg, cid, (sess, prev_u_rev, next_u_rev, s_u_txu, s_u_txs)

    def _cosign_step(self, ch_snap, step_ctx, new_u_nah, new_st_nah, htlc_spec=None):
        return cosign_channel_step_transition(
            ch_snap, step_ctx, new_u_nah, new_st_nah,
            self._channel_priv32, self.channel_pubkey32,
            self.vault_pubkey32, self._rev_seed32, htlc_spec=htlc_spec,
        )

    def _cosign_2of2_tx(self, sess, plan, s_user, pk_user32, label):
        return cosign_2of2_keypath_tx(
            sess, plan, s_user, pk_user32,
            self._channel_priv32, self.channel_pubkey32, label,
        )

    def _verify_user_2of2_deposit_address(self, pk_user32, raw_faddr):
        _, f_spk, exp_faddr = derive_2of2_funding_output(pk_user32, self.channel_pubkey32)
        if str(raw_faddr or "").strip().lower() != exp_faddr:
            raise ValueError("2-of-2 deposit address does not match your wallet public key")
        return f_spk, exp_faddr

    def _parse_user_refund_target(self, body):
        clean_u = self._validate_user_addr(_body_role_addr(body, "user_address"))
        pk_user32 = decode_p2tr_address(clean_u)
        f_spk, exp_faddr = self._verify_user_2of2_deposit_address(
            pk_user32, body.get("funding_address")
        )
        vtx_id = compute_refund_vtx_id(exp_faddr, body.get("funding_outpoint"))
        tx_l, vo_i = extract_utxo_txid_vout(body.get("funding_outpoint"))
        return clean_u, pk_user32, vtx_id, f_spk, exp_faddr, tx_l, vo_i

    def _get_channel_ro(self, cid, err_msg=""):
        with self.db.read_cursor() as rcur:
            ch = self.db.get_channel_ro(rcur, cid)
        if ch is None and err_msg:
            raise ValueError(err_msg)
        return ch

    def _load_active_channel_ro(
        self, cid, err_msg="Active 2-of-2 account not found", *,
        no_htlc_msg="", require_htlc_msg="",
    ):
        ch_ro = self._get_channel_ro(cid, err_msg)
        if ch_ro["status"] != "ACTIVE":
            raise ValueError(err_msg)
        if no_htlc_msg and int(ch_ro["htlc_amount_nah"]) > 0:
            raise ValueError(no_htlc_msg)
        if require_htlc_msg and int(ch_ro["htlc_amount_nah"]) <= 0:
            raise ValueError(require_htlc_msg)
        return ch_ro

    @contextlib.contextmanager
    def _live_channel_step_tx(
        self, cid, ch_ro, *, no_htlc_msg="", require_active_htlc=False
    ):
        err_msg = "2-of-2 account state changed concurrently — refresh your wallet"
        with self.db.write_tx() as cur:
            live = self.db.get_channel_ro(cur, cid)
            if (
                live is None
                or live["status"] != "ACTIVE"
                or int(live["state_num"]) != int(ch_ro["state_num"])
            ):
                raise ValueError(err_msg)
            if no_htlc_msg and int(live["htlc_amount_nah"]) > 0:
                raise ValueError(no_htlc_msg)
            if require_active_htlc and int(live["htlc_amount_nah"]) <= 0:
                raise ValueError(err_msg)
            yield cur, live

    def prepare_channel_open(self, body):
        cfg = self._require_req_cfg(body)
        self.node.require_synced_tip()

        u_nah = parse_strict_int(body.get("user_nah", 0), "Your nah deposit", 0, MAX_CIRCULATING_NAHS)
        g_nah = parse_strict_int(body.get("inbound_grant_nah", 0), "Requested receiving room", 0, MAX_CIRCULATING_NAHS)
        f_sats = parse_strict_int(
            body.get("funding_sats"), "Account BTC deposit", MIN_CHANNEL_SATS, MAX_CHANNEL_FUNDING_SATS
        )
        init_u_rev = parse_safety_lock_pubkey(
            body.get("initial_user_revocation_pubkey_hex"), "Initial safety-lock public key"
        )
        r_u_txu, r_u_txs = parse_dual_user_pubnonces(body)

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
            ops_csv = _parse_outpoints_csv(
                body.get("user_funding_outpoints"), MAX_USER_DUAL_OPEN_INPUTS, "funding coin"
            )
            fee_sats = _parse_ceremony_fee_sats(body)
            funding_tok = f"{fee_sats}|{ops_csv}"
        else:
            f_tx = parse_strict_hex(body.get("funding_txid"), 32, "Account funding transaction ID").hex()
            f_vo = parse_strict_int(body.get("funding_vout"), "Account funding output number", 0, 65535)
            funding_tok = f"{f_tx}:{f_vo}"

        clean_u, pk_user32, now_ts = self._verify_role_auth(
            body,
            role_auth_msg_fn("open_prep", u_nah, g_nah, f_sats, funding_tok, init_u_rev, r_u_txu, r_u_txs),
            rate_cfg=cfg,
        )

        verified_u_ins, fees = (
            (
                self.node.verify_user_funding_inputs(
                    clean_u, body.get("user_funding_outpoints"), allow_plain_btc=True
                ),
                self.node.get_fee_estimates(),
            )
            if is_dual else ([], None)
        )
        self._nonce_ring.register(pk_user32, r_u_txu, r_u_txs)

        cid = secrets.token_hex(16)
        _, st_rev0_pub = derive_station_rev_pair(self._rev_seed32, cid, 0)
        _, _, funding_addr = derive_2of2_funding_output(pk_user32, self.channel_pubkey32)
        st_open_fee = int(cfg.dual_open_fee_sats) if is_dual else 0
        lock_close_fee = int(cfg.l1_exit_fee_sats)

        with self.db.write_tx() as cur:
            self.db.sweep_expired_locks(cur, now_ts, cfg=cfg)
            self.db.reject_vault_2of2_destination(cur, clean_u)
            self.db.assert_no_pocket_cooldown_ro(
                cur, clean_u, now_ts, check_withdraw_cooldown=is_dual
            )
            ch_cnt, ch_used_nah, has_draft = self.db.address_channel_usage(
                cur, clean_u, now_ts, dual_lock_sec=cfg.prep_lock_seconds
            )
            if has_draft:
                raise ValueError(
                    "An account open draft is already pending for this wallet — confirm or cancel it before preparing another"
                )
            if ch_cnt >= int(cfg.max_active_user_channels):
                raise ValueError(
                    f"Maximum active 2-of-2 accounts ({int(cfg.max_active_user_channels)}) reached for this wallet"
                )
            enforce_channel_nah_cap(ch_used_nah + tot_nah, cfg.max_channel_nahs, cfg.cold_wallet_url)

            dual_resp = None
            if is_dual:
                hr = self.db.query_por_lease_headroom_ro(cur, now_ts, cfg)
                if g_nah > int(hr["max_single_grant_nahs"]):
                    raise ValueError(
                        f"Requested receiving room ({g_nah:,} nah) exceeds currently leasable Station liquidity "
                        f"({int(hr['max_single_grant_nahs']):,} nah)"
                    )

                lock_ops = self._assert_user_coins_available_db(cur, verified_u_ins, now_ts, clean_u)
                exp_at = now_ts + int(cfg.prep_lock_seconds)
                v_list = self._select_and_lock_vault_packets_db(
                    cur, g_nah, now_ts,
                    max_inputs=MAX_DUAL_OPEN_VAULT_INPUTS,
                    confirmed_only=True, lock_until=exp_at,
                    keep_spare_packet=True,
                )
                dual_tx = build_dual_funding_open_tx(
                    verified_u_ins, v_list, pk_user32, self.channel_pubkey32,
                    self.vault_pubkey32, u_nah, g_nah, f_sats, fee_sats,
                    station_fee_sats=st_open_fee,
                    min_relay_feerate=cfg.min_relay_feerate,
                    peel_threshold_sats=self._resolve_carrier_peel_min_ro(cur, now_ts, cfg),
                )
                self._assert_ceremony_network_fee(
                    dual_tx["user_paid_fee_sats"], dual_tx["vsize"],
                    fees, cfg, "shared account open",
                )
                f_tx, f_vo, init_status = dual_tx["txid"], 1, "PRESIGNED_DUAL"
            else:
                lock_ops = [f"{f_tx}:{f_vo}"]
                self.db.assert_user_outpoint_available(cur, lock_ops[0], now_ts, caller_addr=clean_u)
                exp_at, init_status = now_ts + PRESIGNED_TTL_SECONDS, "PRESIGNED"

            pair = build_mirrored_commitments(
                f_tx, f_vo, f_sats, pk_user32, self.channel_pubkey32,
                self.vault_pubkey32, init_u_rev, st_rev0_pub, u_nah, g_nah,
            )
            txs_open, bundle = sign_open_state0_commitments(
                pair, self._channel_priv32, self.channel_pubkey32,
                pk_user32, r_u_txu, r_u_txs,
            )

            if is_dual:
                ins_raw, outs_raw = pack_ceremony_io(dual_tx)
                draft_obj = {
                    "mode": "DUAL",
                    "tx_station_open": txs_open,
                    "vault_outpoints": [v["outpoint"] for v in v_list],
                    "vault_inputs_meta": v_list,
                    "user_outpoints": lock_ops,
                    "inputs": ins_raw,
                    "outputs": outs_raw,
                    **{k: dual_tx[k] for k in _DUAL_DRAFT_PASSTHROUGH_KEYS},
                }
                dual_resp = {
                    "funding_txid": f_tx,
                    "funding_vout": f_vo,
                    **{k: dual_tx[k] for k in _DUAL_RESP_PASSTHROUGH_KEYS},
                    "fee_summary": compute_fee_summary(
                        u_nah, 0, dual_tx["user_paid_fee_sats"],
                        dual_tx["station_fee_sats"], "DUAL_OPEN",
                    ),
                }
            else:
                draft_obj = {"mode": "SINGLE", "tx_station_open": txs_open}

            self.db.lock_user_outpoints_db(
                cur, clean_u, lock_ops, exp_at,
                channel_id=cid, verified_owner=(1 if is_dual else 0), now_ts=now_ts,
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
                    compact_json(draft_obj), init_status, now_ts, now_ts,
                ),
            )

        out = _open_funding_summary(
            cid, init_status, funding_addr, f_tx, f_vo, f_sats, u_nah, g_nah,
            total_nah=int(tot_nah),
            inbound_grant_nah=int(g_nah),
            fee_ppm=int(cfg.send_fee_ppm),
            close_fee_sats=int(lock_close_fee),
            station_revocation_pubkey_0_hex=st_rev0_pub.hex(),
            state0=bundle,
            expires_at=exp_at,
        )
        if dual_resp is not None:
            out["dual_funding_tx"] = dual_resp
        return out

    def confirm_channel_open(self, body):
        cfg = self._require_req_cfg(body)
        btc_tip = self.node.require_synced_tip()

        cid = _parse_channel_id(body)
        sig_tx_u64 = parse_strict_hex(
            body.get("signed_tx_user_sig64_hex"), 64, "Combined signature on your initial recovery transaction"
        )
        s_u_txs_hex, s_u_txs = parse_partial_sig(
            body.get("user_partial_sig_tx_station_hex"),
            "Your partial signature on initial Station transaction",
        )

        ch_ro = self._get_channel_ro(cid, "2-of-2 account open draft was not found or expired")
        pk_user32, now_ts = self._auth_channel_user(
            ch_ro, body,
            station_auth_msg_fn("open_conf", cid, sig_tx_u64, s_u_txs_hex),
            cfg,
        )

        if ch_ro["status"] in ("CONFIRMING_L1", "ACTIVE"):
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
        exp_err = "2-of-2 account open draft expired — prepare a fresh account open"
        if int(ch_ro["created_at"]) < (now_ts - ttl_sec):
            self._sweep_and_raise_expired_draft(now_ts, cfg, exp_err)

        draft = json_loads_or(ch_ro["open_draft_json"], {})
        pair = rebuild_channel_commitments(
            ch_ro, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
        )
        signed_u_hex, signed_s_hex = verify_and_sign_state0_confirm(
            pair, draft, sig_tx_u64, s_u_txs, pk_user32, self.channel_pubkey32
        )

        if is_dual:
            _, signed_funding_hex = assemble_vault_and_user_signed_tx(
                draft["inputs"], draft["outputs"],
                (draft.get("sighashes_station") or []),
                (draft.get("sighashes_user") or []),
                body.get("user_funding_sigs_hex"),
                self._vault_priv32, ch_ro["funding_txid"],
                sig_label="Wallet funding signature",
                mismatch_err="Assembled funding transaction ID does not match prepared account",
                pk_user32=pk_user32,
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
            live = self.db.get_channel_ro(cur, cid)
            if live is None or live["status"] != ch_ro["status"]:
                raise ValueError("2-of-2 account open state changed concurrently — refresh your wallet")
            if int(live["created_at"]) < (now_ts - ttl_sec):
                raise ValueError(exp_err)

            if is_dual:
                self.db.spend_and_recycle_vault_coins_db(
                    cur, live["funding_txid"], now_ts,
                    vault_ops=(draft.get("vault_outpoints") or ()),
                    user_ops=(draft.get("user_outpoints") or ()),
                    nah_changes=draft.get("vault_nah_change_output"),
                    sat_recycle=draft.get("vault_sat_recycle_output"),
                    next_depth=self._next_vault_mempool_depth(draft.get("vault_inputs_meta")),
                    trusted_internal=0, confirmed_l1=0, origin_id=cid,
                )
            else:
                self.db.assert_user_outpoint_available(
                    cur, f"{live['funding_txid']}:{int(live['funding_vout'])}",
                    now_ts, caller_addr=live["user_address"], exclude_cid=cid,
                )
                self.db.assert_external_inputs_not_station_owned(cur, parsed_f["inputs"])

            clean_draft = (
                compact_json({k: v for k, v in draft.items() if k != "tx_station_open"})
                if is_dual else ""
            )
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
            ch_committed = dict(self.db.get_channel_ro(cur, cid))

        accepted = self._broadcast_ceremony_or_rollback(
            signed_funding_hex, "Account funding transaction",
            lambda br: self.rollback_failed_channel_open(ch_committed, br["conflict"], unix_ts(), cfg),
        )
        return _open_funding_summary(
            cid, "CONFIRMING_L1", ch_ro["funding_address"],
            ch_ro["funding_txid"], ch_ro["funding_vout"],
            ch_ro["funding_sats"], ch_ro["user_nah"], ch_ro["station_nah"],
            broadcast_accepted=accepted,
            confirmations_required=MIN_L1_CONFIRMATIONS,
        )

    def cancel_channel_open(self, body):
        cfg = self._require_req_cfg(body)
        cid = _parse_channel_id(body)
        ch_ro = self._get_channel_ro(cid)
        if ch_ro is None:
            return {"channel_id": cid, "cancelled": True}

        _, now_ts = self._auth_channel_user(
            ch_ro, body, station_auth_msg_fn("open_cancel", cid), cfg
        )
        with self.db.write_tx() as cur:
            live = self.db.get_channel_ro(cur, cid)
            if live is None:
                return {"channel_id": cid, "cancelled": True}
            if live["status"] == "PRESIGNED":
                self.db.delete_presigned_channel_db(cur, cid)
                return {"channel_id": cid, "cancelled": True}
            if live["status"] == "PRESIGNED_DUAL":
                self.db.abort_presigned_dual_open_db(
                    cur, cid, live, json_loads_or(live["open_draft_json"], {}),
                    now_ts + CANCEL_DUAL_OPEN_COOLDOWN_SECONDS, now_ts,
                    apply_eviction_cooldown=False,
                )
                return {"channel_id": cid, "cancelled": True}
            raise ValueError(f"2-of-2 account is already {live['status']} and cannot be cancelled as a draft")

    def create_channel_session(self, body):
        cfg = self._require_req_cfg(body)
        purp = str(body.get("purpose") or "STATE_STEP").strip().upper()

        if purp == "REFUND":
            clean_u, pk_user32, vtx_id, _, _, tx_l, vo_i = self._parse_user_refund_target(body)
            with self.db.read_cursor() as rcur:
                self.db.check_refund_outpoint_conflict_ro(rcur, tx_l, vo_i)
            return self._create_single_sig_session("REFUND", vtx_id, clean_u, pk_user32, body, cfg)

        cid = _parse_channel_id(body)
        ch = self._get_channel_ro(cid, "2-of-2 account not found")
        pk_user32 = bytes.fromhex(ch["user_pubkey"])

        if purp == "STATE_STEP":
            if ch["status"] != "ACTIVE":
                raise ValueError(f"2-of-2 account is currently {ch['status']} (must be ACTIVE)")
            return self._create_state_step_session(
                cid, int(ch["state_num"]) + 1, ch["user_address"], pk_user32, body, cfg
            )
        if purp == "COOP_CLOSE":
            _assert_channel_coop_closable(ch)
            return self._create_single_sig_session(
                "COOP_CLOSE", cid, ch["user_address"], pk_user32, body, cfg, channel_id=cid
            )
        raise ValueError("Signing session purpose must be STATE_STEP, COOP_CLOSE, or REFUND")

    def preview_channel_step(self, body):
        self._require_req_cfg(body)
        cid = _parse_channel_id(body)
        next_u_rev = parse_safety_lock_pubkey(
            body.get("next_user_revocation_pubkey_hex"), "Next safety-lock public key"
        )
        new_u_nah = parse_strict_int(body.get("user_nah"), "Updated user nah", 0, MAX_CIRCULATING_NAHS)
        new_st_nah = parse_strict_int(body.get("station_nah"), "Updated Station nah", 0, MAX_CIRCULATING_NAHS)
        raw_h = body.get("htlc")
        h_spec = normalize_htlc_spec(raw_h) if (raw_h and isinstance(raw_h, dict)) else None

        ch = self._load_active_channel_ro(cid)
        assert_channel_total_conserved(new_u_nah, new_st_nah, h_spec, ch["total_nah"], prefix="Previewed")

        next_st = int(ch["state_num"]) + 1
        pair, next_st_rev = build_channel_row_commitments(
            ch, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32,
            next_st, next_u_rev, new_u_nah, new_st_nah, htlc_spec=h_spec,
        )
        return {
            "channel_id": cid,
            "next_state_num": next_st,
            "next_station_revocation_pubkey_hex": next_st_rev.hex(),
            "sighash_tx_user_hex": pair["tx_user"]["sighash32"].hex(),
            "sighash_tx_station_hex": pair["tx_station"]["sighash32"].hex(),
        }

    def pay_from_channel_to_pocket(self, body):
        """Executes an instant 1-step 2-of-2 -> Pocket transfer while enforcing 1-for-1 Vault PoR solvency."""
        with self._step_session_ctx(body) as (cfg, cid, step_ctx):
            amt = self._parse_capped_payment_nah(body, cfg)
            recip_addr = self._validate_user_addr(body.get("recipient_address"), "Recipient address")

            ch_ro = self._load_active_channel_ro(
                cid, no_htlc_msg="Settle or cancel the pending locked payment on this account first"
            )
            op_fee = compute_operator_fee_nah(amt, effective_channel_fee_ppm(ch_ro, cfg))
            _assert_quoted_channel_fee(body, op_fee)

            _, now_ts = self._auth_channel_user(
                ch_ro, body,
                station_auth_msg_fn("ch_pay", cid, recip_addr, amt, op_fee),
                cfg, amount_nah=amt,
            )
            self._assert_channel_funding_unspent(ch_ro)

            tot_debit = amt + op_fee
            if int(ch_ro["user_nah"]) < tot_debit:
                raise ValueError("Not enough nah on your 2-of-2 account to cover amount plus fee")

            art = self._cosign_step(
                ch_ro, step_ctx,
                int(ch_ro["user_nah"]) - tot_debit,
                int(ch_ro["station_nah"]) + tot_debit,
            )

            with self._live_channel_step_tx(
                cid, ch_ro,
                no_htlc_msg="A locked payment became active on this account — finish it first",
            ) as (cur, live):
                self.db.assert_recipient_pocket_can_receive_ro(cur, recip_addr, amt, cfg)
                self.db.commit_step_db(cur, live, art, now_ts, volume_delta_nah=amt)
                self.db.credit_pocket_balance_db(
                    cur, recip_addr, amt, cfg, now_ts, enforce_floor=True, allow_over_cap=False
                )
                self.db.assert_vault_por_solvent_ro(
                    cur, now_ts,
                    "Station Vault does not have enough free liquid nah to credit a Pocket right now — "
                    "pay directly to the recipient's 2-of-2 account instead",
                    cfg=cfg,
                )
                rcpt = self.db.record_signed_transfer(
                    cur, "", live["user_address"], recip_addr, amt, op_fee,
                    "CHANNEL_TO_POCKET", self._channel_priv32, now_ts,
                )

            return {**art["response"], "receipt": rcpt}

    def refill_channel_from_pocket(self, body):
        """Moves nah from the user's own Pocket onto their 2-of-2 account at 0 fee."""
        with self._step_session_ctx(body) as (cfg, cid, step_ctx):
            amt = parse_strict_int(
                body.get("amount_nah"), "Refill amount", cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
            )
            auth_nonce = parse_pocket_auth_nonce(body)

            ch_ro = self._load_active_channel_ro(cid)
            with self.db.read_cursor() as rcur:
                in_res = self.db.inbound_reserved_nah(rcur, cid)

            _, now_ts = self._auth_channel_user(
                ch_ro, body,
                station_auth_msg_fn("ch_refill", cid, amt, auth_nonce),
                cfg,
            )
            self._assert_channel_funding_unspent(ch_ro)

            new_u_nah, new_st_nah = plan_channel_pocket_refill(ch_ro, amt, in_res)
            art = self._cosign_step(ch_ro, step_ctx, new_u_nah, new_st_nah)

            with self._live_channel_step_tx(cid, ch_ro) as (cur, live):
                plan_channel_pocket_refill(live, amt, self.db.inbound_reserved_nah(cur, cid))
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

    def offer_channel_htlc(self, body):
        """Locks an outbound USER_TO_STATION HTLC toward a local 2-of-2 account, Pocket, or peer Station."""
        btc_tip = self.node.require_synced_tip()
        with self._step_session_ctx(body) as (cfg, cid, step_ctx):
            ch_ro = self._load_active_channel_ro(
                cid, no_htlc_msg="Only one active locked payment per 2-of-2 account is permitted at a time"
            )
            with self.db.read_cursor() as rcur:
                if self.db.has_pending_inbound_channel_htlc_ro(rcur, cid, acked_only=True):
                    raise ValueError(
                        "An incoming locked payment with an active lock receipt is reserved for this 2-of-2 account — pull or claim it first"
                    )

            deliver_nah, ph32, ph_hex, plan, tot_locked, tot_fee, up_cltv, now_ts = self._prepare_outbound_htlc_offer(
                body, ch_ro["user_address"], bytes.fromhex(ch_ro["user_pubkey"]),
                btc_tip, cfg,
                source_type="CHANNEL",
                base_fee_ppm=effective_channel_fee_ppm(ch_ro, cfg),
                min_nah=effective_min_channel_htlc_nah(cfg),
                exclude_cid=cid,
                msg_fn=lambda tgt, amt, fee, ph, cltv, ts: format_station_auth_msg(
                    "ch_htlc_offer", cid, tgt, amt, fee, ph, cltv, ts=ts
                ),
            )
            _assert_quoted_channel_fee(body, tot_fee)
            self._assert_channel_funding_unspent(ch_ro)

            if int(ch_ro["user_nah"]) < tot_locked:
                raise ValueError("Not enough nah on your 2-of-2 account to cover locked payment plus fee")

            art = self._cosign_step(
                ch_ro, step_ctx,
                int(ch_ro["user_nah"]) - tot_locked,
                int(ch_ro["station_nah"]),
                {
                    "direction": "USER_TO_STATION",
                    "amount_nah": tot_locked,
                    "payment_hash32": ph32,
                    "cltv_expiry": up_cltv,
                },
            )

            with self._live_channel_step_tx(
                cid, ch_ro,
                no_htlc_msg="Another locked payment is already active on this 2-of-2 account",
            ) as (cur, live):
                if self.db.has_pending_inbound_channel_htlc_ro(cur, cid, acked_only=True):
                    raise ValueError(
                        "An incoming locked payment with an active lock receipt is reserved for this 2-of-2 account — pull or claim it first"
                    )
                route_out = self._commit_outbound_htlc_route_db(
                    cur, secrets.token_hex(16), "CHANNEL", live["user_address"], cid,
                    ph_hex, deliver_nah, plan, now_ts, cfg,
                )
                self.db.commit_step_db(cur, live, art, now_ts, volume_delta_nah=0)
                self.db.assert_vault_por_solvent_ro(
                    cur, now_ts,
                    "Station Vault does not have enough free liquid nah to lock a Pocket payout right now",
                    cfg=cfg,
                )

            return {**art["response"], **route_out}

    def _load_and_validate_pull_route_ro(self, cur, ch_row, ph_hex, down_cltv, missing_err):
        rt = self.db.get_htlc_route_ro(cur, ph_hex)
        if rt is None or rt["preimage_hex"] != "":
            raise ValueError(missing_err)
        if self.db.has_active_downstream_channel_htlc_ro(cur, ph_hex):
            raise ValueError("Incoming locked payment is already committed to a 2-of-2 account")
        cid = ch_row["channel_id"]
        if self.db.has_pending_inbound_channel_htlc_ro(cur, cid, exclude_ph_hex=ph_hex):
            raise ValueError("Another incoming locked payment is already reserved for this 2-of-2 account")

        rcid = str(rt["recipient_channel_id"] or "")
        orig_avail = True
        if rcid and rcid != cid:
            orig_ch = self.db.get_channel_ro(cur, rcid)
            orig_avail = bool(
                orig_ch is not None
                and orig_ch["status"] == "ACTIVE"
                and int(orig_ch["htlc_amount_nah"]) == 0
                and not self.db.has_pending_inbound_channel_htlc_ro(
                    cur, rcid, exclude_ph_hex=ph_hex
                )
                and self.db.available_channel_inbound_nah_ro(
                    cur, orig_ch, exclude_ph_hex=ph_hex
                ) >= int(rt["amount_nah"])
            )
        validate_inbound_route_pull_target(
            ch_row, rt, down_cltv, orig_target_available=orig_avail
        )
        return rt

    def pull_inbound_channel_htlc(self, body):
        """Commits an awaiting inbound HTLC route onto the recipient's (or connector's) 2-of-2 account."""
        btc_tip = self.node.require_synced_tip()
        with self._step_session_ctx(body) as (cfg, cid, step_ctx):
            ph32 = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID")
            ph_hex = ph32.hex()
            down_cltv = validate_inbound_htlc_cltv(body.get("cltv_expiry"), btc_tip, is_route_pull=True)

            ch_ro = self._load_active_channel_ro(
                cid, no_htlc_msg="Only one active locked payment per 2-of-2 account is permitted at a time"
            )
            _, now_ts = self._auth_channel_user(
                ch_ro, body,
                station_auth_msg_fn("ch_htlc_pull", cid, ph_hex, down_cltv),
                cfg,
            )
            self._assert_channel_funding_unspent(ch_ro)

            with self.db.read_cursor() as rcur:
                rt_ro = self._load_and_validate_pull_route_ro(
                    rcur, ch_ro, ph_hex, down_cltv,
                    "Incoming locked payment was not found or was already claimed",
                )
            route_amt = int(rt_ro["amount_nah"])
            if int(ch_ro["station_nah"]) < route_amt:
                raise ValueError("Not enough receiving room on this 2-of-2 account for this locked payment")

            art = self._cosign_step(
                ch_ro, step_ctx,
                int(ch_ro["user_nah"]),
                int(ch_ro["station_nah"]) - route_amt,
                {
                    "direction": "STATION_TO_USER",
                    "amount_nah": route_amt,
                    "payment_hash32": ph32,
                    "cltv_expiry": down_cltv,
                },
            )

            with self._live_channel_step_tx(
                cid, ch_ro,
                no_htlc_msg="2-of-2 account state changed concurrently — refresh your wallet",
            ) as (cur, live_ch):
                self._load_and_validate_pull_route_ro(
                    cur, live_ch, ph_hex, down_cltv,
                    "Incoming locked payment state changed concurrently",
                )
                if self.db.available_channel_inbound_nah_ro(cur, live_ch, exclude_ph_hex=ph_hex) < route_amt:
                    raise ValueError("Receiving room on this 2-of-2 account is reserved by another incoming payment")

                self.db.commit_step_db(cur, live_ch, art, now_ts, volume_delta_nah=0)
                cur.execute(
                    "UPDATE htlc_routes SET recipient_channel_id = ?, downstream_cltv = ?, "
                    "route_status = 'DOWNSTREAM_LOCKED', updated_at = ? "
                    "WHERE payment_hash_hex = ? AND preimage_hex = '' "
                    "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED')",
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
                out["forward_envelope"] = json_loads_or(rt_ro["forward_envelope_json"], {})
            return out

    def _plan_channel_htlc_collapse_ro(
        self, cur, ch_row, ph_hex, eff_res, pre_b, btc_tip, now_ts, cfg
    ):
        rt_row = self.db.get_htlc_route_ro(cur, ph_hex)
        if rt_row is None:
            raise ValueError("Locked payment route record not found")
        _, can_jam = self.db.resolve_route_jam_credit_eligibility_ro(
            cur, rt_row, int(ch_row["htlc_amount_nah"]), cfg, now_ts
        )
        has_down = (
            self.db.has_active_downstream_channel_htlc_ro(cur, ph_hex)
            if ch_row["htlc_direction"] == "USER_TO_STATION" else False
        )
        u_nah, st_nah, pre_hex = plan_htlc_collapse_transition(
            ch_row, rt_row, eff_res, pre_b, btc_tip,
            hold_fee_nah=cfg.htlc_hold_fee_nah,
            max_jam_fee_nah=cfg.max_bridge_jam_fee_nah,
            can_credit_jam_pocket=can_jam,
            now_ts=now_ts,
            has_active_downstream_htlc=has_down,
        )
        return rt_row, can_jam, u_nah, st_nah, pre_hex

    def collapse_channel_htlc(self, body):
        """Settles (with 32-byte preimage) or cancels/refunds an active 2-of-2 locked payment."""
        btc_tip = self.node.require_synced_tip()
        with self._step_session_ctx(body) as (cfg, cid, step_ctx):
            raw_res = str(body.get("resolution") or "").strip().upper()
            if raw_res not in ("SETTLE", "TIMEOUT", "CANCEL"):
                raise ValueError("Locked-payment resolution must be SETTLE, TIMEOUT, or CANCEL")
            eff_res = "SETTLE" if raw_res == "SETTLE" else "TIMEOUT"
            pre_b = (
                parse_strict_hex(body.get("preimage_hex"), 32, "Payment unlock code")
                if body.get("preimage_hex") else None
            )

            ch_ro = self._load_active_channel_ro(
                cid, require_htlc_msg="No active locked payment is present on this 2-of-2 account"
            )
            ph_hex = str(ch_ro["htlc_hash_hex"]).lower()
            pre_tok = pre_b.hex() if pre_b is not None else ""
            _, now_ts = self._auth_channel_user(
                ch_ro, body,
                station_auth_msg_fn("ch_htlc_collapse", cid, raw_res, ph_hex, pre_tok),
                cfg,
            )
            self._assert_channel_funding_unspent(ch_ro)

            with self.db.read_cursor() as rcur:
                _, _, new_u_nah, new_st_nah, _ = self._plan_channel_htlc_collapse_ro(
                    rcur, ch_ro, ph_hex, eff_res, pre_b, btc_tip, now_ts, cfg
                )
            art = self._cosign_step(ch_ro, step_ctx, new_u_nah, new_st_nah)

            settled_tid, cancel_terms = "", None
            with self._live_channel_step_tx(cid, ch_ro, require_active_htlc=True) as (cur, live_ch):
                live_rt, can_jam_live, chk_u, chk_st, chk_pre = self._plan_channel_htlc_collapse_ro(
                    cur, live_ch, ph_hex, eff_res, pre_b, btc_tip, now_ts, cfg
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
                        preimage_verified=True,
                    )
                    self.db.assert_vault_por_solvent_ro(
                        cur, now_ts,
                        "Station Vault liquidity changed concurrently — retry in a moment",
                        cfg=cfg,
                    )
                elif live_ch["htlc_direction"] == "USER_TO_STATION":
                    cancel_terms = self.db.apply_channel_htlc_hold_fees_db(
                        cur, live_ch, live_rt, eff_res, cfg, now_ts,
                        can_credit_jam_pocket=can_jam_live,
                    )
                    self.db.cancel_unclaimed_htlc_route_db(cur, ph_hex, now_ts)
                else:
                    self.db.timeout_downstream_htlc_route_db(
                        cur, ph_hex, btc_tip, now_ts, cfg=cfg
                    )

            out = {**art["response"], "payment_hash_hex": ph_hex, "resolution": eff_res}
            if settled_tid:
                out["transfer_id"] = settled_tid
            if cancel_terms is not None:
                out["cancel_settlement"] = cancel_terms
            return out

    def _verify_and_plan_coop_close_ro(self, cid, fee_sats, body, msg_fn, cfg):
        ch = self._get_channel_ro(cid, "2-of-2 account not found")
        pk_user32, now_ts = self._auth_channel_user(ch, body, msg_fn, cfg)
        _assert_channel_coop_closable(ch)
        if ch["status"] == "COOP_CLOSING" and int(ch["closing_last_fee_sats"]) > 0:
            _assert_rbf_fee_bump(fee_sats, ch["closing_last_fee_sats"], "mutual-close")
        self._assert_channel_funding_unspent(ch, allow_unconfirmed_coop_rbf=True)

        fees = self.node.get_fee_estimates()
        with self.db.read_cursor() as rcur:
            peel_min = self._resolve_carrier_peel_min_ro(rcur, now_ts, cfg)

        plan = build_cooperative_close_tx(
            ch["funding_txid"], int(ch["funding_vout"]), int(ch["funding_sats"]),
            pk_user32, self.channel_pubkey32, self.vault_pubkey32,
            int(ch["user_nah"]), int(ch["station_nah"]), int(fee_sats),
            station_fee_sats=effective_channel_close_fee_sats(ch, cfg),
            min_relay_feerate=cfg.min_relay_feerate,
            peel_threshold_sats=peel_min,
        )
        self._assert_ceremony_network_fee(
            plan["effective_fee_sats"], plan["vsize"], fees, cfg, "mutual close"
        )
        return ch, pk_user32, now_ts, plan

    def prepare_cooperative_close(self, body):
        cfg = self._require_req_cfg(body)
        self.node.require_synced_tip()
        cid = _parse_channel_id(body)
        fee_sats = _parse_ceremony_fee_sats(body)
        ch, _, _, plan = self._verify_and_plan_coop_close_ro(
            cid, fee_sats, body,
            station_auth_msg_fn("close_prep", cid, fee_sats),
            cfg,
        )
        eff_fee, st_fee, u_nah = int(plan["effective_fee_sats"]), int(plan["station_fee_sats"]), int(ch["user_nah"])
        return {
            "channel_id": cid,
            "close_txid": plan["txid"],
            **unsigned_plan_fields(plan),
            "fee_sats": eff_fee,
            "station_fee_sats": st_fee,
            "user_nah": u_nah,
            "station_nah": int(ch["station_nah"]),
            "fee_summary": compute_fee_summary(u_nah, 0, eff_fee, st_fee, "COOP_CLOSE"),
        }

    def confirm_cooperative_close(self, body):
        self.node.require_synced_tip()
        with self._single_sig_session_ctx(body, "COOP_CLOSE") as (cfg, sess):
            cid = _parse_channel_id(body)
            if sess.get("channel_id") != cid:
                raise ValueError("Signing session does not match this 2-of-2 account")
            fee_sats = _parse_ceremony_fee_sats(body)
            s_u_hex, s_user = parse_partial_sig(
                body.get("user_partial_sig_hex"), "Your partial close signature"
            )

            ch_ro, pk_user32, now_ts, plan = self._verify_and_plan_coop_close_ro(
                cid, fee_sats, body,
                station_auth_msg_fn("close_conf", cid, fee_sats, s_u_hex),
                cfg,
            )
            close_txid, raw_close_hex = self._cosign_2of2_tx(
                sess, plan, s_user, pk_user32, "Close"
            )
            was_already_closing = (ch_ro["status"] == "COOP_CLOSING")

            with self.db.write_tx() as cur:
                live = self.db.get_channel_ro(cur, cid)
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

            def _revert_close(_b_res):
                with self.db.write_tx() as cur:
                    self.db.purge_unconfirmed_origin_coins_db(cur, cid, close_txid)
                    cur.execute(
                        "UPDATE channels SET closing_holder = '', closing_txid = '', "
                        "closing_tx_hex = '', closing_sat_change_json = '', "
                        "closing_last_fee_sats = 0, closing_started_at = 0, "
                        "status = 'ACTIVE', updated_at = ? "
                        "WHERE channel_id = ? AND status = 'COOP_CLOSING' AND closing_txid = ?",
                        (unix_ts(), cid, close_txid),
                    )

            self._broadcast_ceremony_or_rollback(
                raw_close_hex, "Mutual close broadcast",
                on_reject=(None if was_already_closing else _revert_close),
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

    def _check_refund_conflicts_and_rbf_ro(self, cur, tx_l, vo_i, vtx_id, coin_sats, coin_nah, fee_sats):
        mismatch_cid = self.db.check_refund_outpoint_conflict_ro(
            cur, tx_l, vo_i, coin_sats=coin_sats, coin_nah=coin_nah
        )
        vtx_row = self.db.get_vault_tx_ro(cur, vtx_id, tx_kind="REFUND")
        if vtx_row is not None and vtx_row["status"] == "MEMPOOL":
            cands = parse_refund_candidates_json(vtx_row["parent_meta_json"])
            max_prev = max([int(vtx_row["fee_sats"])] + [int(c["fee_sats"]) for c in cands])
            _assert_rbf_fee_bump(fee_sats, max_prev, "refund")
        return mismatch_cid, (dict(vtx_row) if vtx_row is not None else None)

    def _auth_and_inspect_refund(self, body, cfg, *, include_partial_sig=False):
        clean_u, pk_user32, vtx_id, f_spk, exp_faddr, tx_l, vo_i = self._parse_user_refund_target(body)
        op = f"{tx_l}:{vo_i}"
        fee_sats = _parse_ceremony_fee_sats(body)
        if include_partial_sig:
            sig_hex, s_user = parse_partial_sig(
                body.get("user_partial_sig_hex"), "Your partial refund signature"
            )
            tag, sig_args = "conf", (sig_hex,)
        else:
            s_user, tag, sig_args = 0, "prep", ()

        _, now_ts = self._auth_user_pk(
            pk_user32, clean_u, body,
            station_auth_msg_fn(f"refund_{tag}", clean_u, exp_faddr, op, fee_sats, *sig_args),
            cfg,
        )
        eff_tip = self.node.require_synced_tip()
        coin = self.node.verify_confirmed_outpoint_for_spk(
            tx_l, vo_i, f_spk,
            eff_tip=eff_tip,
            coin_label="Deposit coin",
            owner_desc="your 2-of-2 deposit address",
        )
        coin_sats, coin_nah = int(coin["sats_value"]), int(coin["nah_amount"])

        with self.db.read_cursor() as rcur:
            self._check_refund_conflicts_and_rbf_ro(
                rcur, tx_l, vo_i, vtx_id, coin_sats, coin_nah, fee_sats
            )

        fees = self.node.get_fee_estimates()
        plan = build_cooperative_close_tx(
            tx_l, vo_i, coin_sats, pk_user32, self.channel_pubkey32, self.vault_pubkey32,
            coin_nah, 0, int(fee_sats), station_fee_sats=0,
            allow_mismatched_refund=True, internal_station_payout=False,
            min_relay_feerate=cfg.min_relay_feerate,
        )
        eff_fee = int(plan["effective_fee_sats"])
        self._assert_ceremony_network_fee(eff_fee, plan["vsize"], fees, cfg, "deposit refund")
        return {
            "pk_user32": pk_user32,
            "tx_l": tx_l,
            "vo_i": vo_i,
            "now_ts": now_ts,
            "s_user": s_user,
            "vtx_id": vtx_id,
            "funding_address": exp_faddr,
            "outpoint": coin["outpoint"],
            "coin_sats": coin_sats,
            "plan": plan,
            "base_resp": {
                "refund_id": vtx_id,
                "refund_txid": plan["txid"],
                "fee_sats": eff_fee,
                "refund_nah": coin_nah,
            },
        }

    def prepare_channel_refund(self, body):
        cfg = self._require_req_cfg(body)
        info = self._auth_and_inspect_refund(body, cfg)
        return {
            **info["base_resp"],
            "funding_address": info["funding_address"],
            "funding_outpoint": info["outpoint"],
            **unsigned_plan_fields(info["plan"]),
            "refund_sats": info["coin_sats"] - info["base_resp"]["fee_sats"],
        }

    def confirm_channel_refund(self, body):
        with self._single_sig_session_ctx(body, "REFUND") as (cfg, sess):
            info = self._auth_and_inspect_refund(body, cfg, include_partial_sig=True)
            vtx_id = info["vtx_id"]
            if sess.get("target_id") != vtx_id:
                raise ValueError("Signing session does not match this deposit coin")

            now_ts = info["now_ts"]
            fee_sats = info["base_resp"]["fee_sats"]
            refund_nah = info["base_resp"]["refund_nah"]

            with self.db.write_tx() as cur:
                mismatch_cid, prev_snap = self._check_refund_conflicts_and_rbf_ro(
                    cur, info["tx_l"], info["vo_i"], vtx_id,
                    info["coin_sats"], refund_nah, fee_sats,
                )
                ref_txid, raw_ref_hex = self._cosign_2of2_tx(
                    sess, info["plan"], info["s_user"], info["pk_user32"], "Refund"
                )
                if mismatch_cid:
                    self.db.rollback_single_open_db(cur, mismatch_cid, now_ts, cfg=cfg)
                for (pres_cid,) in cur.execute(
                    "SELECT channel_id FROM channels WHERE funding_txid = ? AND funding_vout = ? AND status = 'PRESIGNED'",
                    (info["tx_l"], info["vo_i"]),
                ).fetchall():
                    self.db.delete_presigned_channel_db(cur, pres_cid)

                self.db.record_refund_broadcast_db(
                    cur, vtx_id, info["outpoint"], ref_txid, raw_ref_hex,
                    fee_sats, True, now_ts,
                )

            def _revert_refund(_b_res):
                with self.db.write_tx() as cur:
                    if prev_snap is None:
                        cur.execute(
                            "DELETE FROM vault_txs WHERE vtx_id = ? AND txid = ? AND status = 'MEMPOOL'",
                            (vtx_id, ref_txid),
                        )
                    else:
                        cur.execute(
                            "UPDATE vault_txs SET txid = ?, raw_tx_hex = ?, parent_meta_json = ?, "
                            "fee_sats = ?, status = ?, updated_at = ? WHERE vtx_id = ? AND txid = ?",
                            (
                                prev_snap["txid"], prev_snap["raw_tx_hex"],
                                prev_snap["parent_meta_json"], int(prev_snap["fee_sats"]),
                                prev_snap["status"], int(prev_snap["updated_at"]),
                                vtx_id, ref_txid,
                            ),
                        )

            accepted = self._broadcast_ceremony_or_rollback(
                raw_ref_hex, "Deposit refund broadcast", on_reject=_revert_refund
            )
            if not accepted and prev_snap is not None:
                with self.db.write_tx() as cur:
                    cur.execute(
                        "UPDATE vault_txs SET raw_tx_hex = '' WHERE vtx_id = ? AND txid = ? AND status = 'MEMPOOL'",
                        (vtx_id, ref_txid),
                    )

            return {
                **info["base_resp"],
                "refund_txid": ref_txid,
                "raw_tx_hex": raw_ref_hex,
                "broadcast_accepted": accepted,
            }

    def export_channel_backups(self, body):
        """Exports Station-signed Sovereign Exit Kits & Shachain histories for all active user 2-of-2 accounts."""
        cfg = self._require_req_cfg(body)
        include_raw = parse_opt_bool_flag(body.get("include_raw_tx", True), "include_raw_tx")
        clean_u, _, now_ts = self._verify_role_auth(
            body, role_auth_msg_fn("backups"), rate_cfg=cfg
        )
        with self.db.read_cursor() as rcur:
            views = _query_channel_views_ro(rcur, clean_u, now_ts, cfg, backup_mode=True)
        return build_signed_channel_backups(
            clean_u, views, include_raw, now_ts,
            self._channel_priv32, self.channel_pubkey32,
            self.vault_pubkey32, self._rev_seed32,
        )

    # --- E. Outbound HTLC Router, Cross-Station Connectors & Zero-Probe /quote Engine ---
    def resolve_outbound_htlc_target(
        self, body, sender_address, deliver_nah, btc_tip, now_ts,
        *, source_type="POCKET", base_fee_ppm=None, exclude_cid="",
        pocket_balance_nah=None, signed_fee_nah=None, require_cltv=True,
        rcur=None, cfg=None,
    ):
        """Resolves local Pocket, local 2-of-2, or cross-Station connector HTLC target, fees & CLTV windows."""
        require_json_dict(body, "Payment details")
        eff_cfg = self.cfg if cfg is None else cfg
        pub_u = eff_cfg.public_url
        src_u = str(source_type or "POCKET").strip().upper()
        clean_s = parse_opt_p2tr(sender_address, "Sender address")
        final_recip_addr = self._validate_user_addr(body.get("recipient_address"), "Recipient address")
        final_recip_cid = parse_opt_hex(body.get("recipient_channel_id"), 16, "Recipient 2-of-2 account ID")
        dest_url = _resolve_remote_dest_url(body, eff_cfg)
        emit_ack = parse_opt_bool_flag(body.get("emit_lock_ack", False), "emit_lock_ack")
        eff_ppm = int(eff_cfg.send_fee_ppm) if base_fee_ppm is None else int(base_fee_ppm)
        min_ch_fl = effective_min_channel_htlc_nah(eff_cfg)

        def _htlc_fees(br_ppm=0):
            if src_u == "POCKET" and pocket_balance_nah is not None and signed_fee_nah is not None:
                lf, bf, _ = resolve_pocket_send_fees(
                    deliver_nah, signed_fee_nah, pocket_balance_nah, eff_ppm, br_ppm
                )
            else:
                lf, bf, _ = compute_pocket_send_fee_nah(deliver_nah, eff_ppm, br_ppm)
            return int(lf), int(bf)

        def _pick_up_cltv(min_d, emit_ack_flag=False):
            if require_cltv or body.get("cltv_expiry") not in (None, "", 0):
                return validate_outbound_htlc_cltv(
                    body.get("cltv_expiry"), btc_tip,
                    min_delta_blocks=min_d,
                    max_delta_blocks=MAX_OUTBOUND_CLTV_DELTA,
                    emit_lock_ack=emit_ack_flag,
                )
            return int(btc_tip) + int(min_d)

        has_inv_fields = bool(body.get("invoice_sig_hex") or body.get("invoice_expiry"))
        if has_inv_fields or bool(
            require_cltv and final_recip_cid and not dest_url and clean_s != final_recip_addr
        ):
            ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
            verify_recipient_htlc_invoice_payload(
                body, final_recip_cid, deliver_nah, ph_hex,
                decode_p2tr_address(final_recip_addr),
                now_ts=now_ts, station_url=dest_url,
                local_station_url=pub_u,
                allow_loopback_http=eff_cfg.allow_loopback_peers,
            )

        if not dest_url:
            if src_u == "POCKET" and not final_recip_cid and clean_s and clean_s == final_recip_addr:
                raise ValueError("Sender and recipient Pocket addresses must be different")
            loc_fee, _ = _htlc_fees(0)
            route_amt = int(deliver_nah)
            up_gap = route_upstream_cltv_gap(src_u)
            if src_u == "CHANNEL":
                min_delta = compute_outbound_channel_htlc_min_delta(up_gap, emit_lock_ack=emit_ack)
            else:
                min_delta = max(OUTBOUND_HTLC_CLTV_DELTA, up_gap + INBOUND_HTLC_CLTV_DELTA)
                if emit_ack:
                    min_delta = max(min_delta, up_gap + LOCK_ACK_MIN_CLTV_LEAD_BLOCKS)

            up_cltv = _pick_up_cltv(min_delta, emit_ack_flag=emit_ack)

            with _opt_read_cursor(self.db, rcur) as cur:
                if final_recip_cid:
                    self.db.assert_channel_can_receive_htlc_ro(
                        cur, final_recip_cid, route_amt,
                        expected_user_addr=final_recip_addr,
                        min_channel_htlc_nah=min_ch_fl,
                        exclude_cid=exclude_cid,
                        check_no_active_htlc=True,
                    )
                    target_ch_id = final_recip_cid
                else:
                    self.db.assert_recipient_pocket_can_receive_ro(cur, final_recip_addr, route_amt, eff_cfg)
                    if src_u == "CHANNEL" and self.db.free_vault_nah_ro(cur, now_ts, eff_cfg) < route_amt:
                        raise ValueError(
                            "Station Vault does not have enough free liquid nah to lock a Pocket payout right now"
                        )
                    target_ch_id = ""

            return _pack_htlc_route_plan(
                target_ch_id=target_ch_id,
                target_addr=final_recip_addr,
                final_recip_addr=final_recip_addr,
                final_recip_cid=final_recip_cid,
                deliver_nah=deliver_nah,
                loc_fee=loc_fee,
                up_cltv=up_cltv,
                up_gap=up_gap,
                btc_tip=btc_tip,
                min_delta=min_delta,
                emit_ack=emit_ack,
            )

        if not pub_u:
            raise ValueError("Cross-Station routing requires STATION_PUBLIC_URL to be configured on this Station")

        req_bid = parse_opt_hex(body.get("bridge_id"), 16, "Connector quote ID")
        req_baddr = parse_opt_p2tr(body.get("bridge_address"), "Connector address")

        with _opt_read_cursor(self.db, rcur) as cur:
            dest_peer = self.require_verified_dest_peer_ro(cur, dest_url, eff_cfg, now_ts)
            candidates = self.db.list_active_bridges_ro(
                cur, now_ts,
                source_url=pub_u, dest_url=dest_url,
                amount_nah=deliver_nah, cfg=eff_cfg,
                bridge_address=req_baddr,
                exclude_cid=exclude_cid,
                require_free_vault=False,
            )
            if req_bid:
                candidates = [c for c in candidates if c["bridge_id"] == req_bid]
            elif not req_baddr and clean_s:
                non_self = [c for c in candidates if c["bridge_address"] != clean_s]
                if non_self:
                    candidates = non_self
            if not candidates:
                raise ValueError(
                    "No active cross-Station connector currently has enough receiving room for this destination and amount"
                )

            chosen, target_ch_id = None, ""
            free_v = 0 if src_u == "POCKET" else self.db.free_vault_nah_ro(cur, now_ts, eff_cfg)

            for bq in candidates:
                b_addr = bq["bridge_address"]
                loc_fee, br_fee = _htlc_fees(int(bq["fee_ppm"]))
                r_amt = int(deliver_nah) + br_fee

                pocket_ok = False
                if src_u == "POCKET" or free_v >= r_amt:
                    with contextlib.suppress(ValueError):
                        self.db.assert_recipient_pocket_can_receive_ro(cur, b_addr, r_amt, eff_cfg)
                        pocket_ok = True

                if pocket_ok:
                    chosen, target_ch_id = (bq, loc_fee, br_fee), ""
                    break

                if r_amt >= min_ch_fl:
                    for bch in _query_ready_user_channels_ro(
                        cur, b_addr, order_col="station_nah",
                        exclude_cid=exclude_cid, require_no_queued_inbound=True,
                    ):
                        if self.db.available_channel_inbound_nah_ro(cur, bch) >= r_amt:
                            chosen, target_ch_id = (bq, loc_fee, br_fee), bch["channel_id"]
                            break
                    if chosen is not None:
                        break

            if chosen is None:
                raise ValueError(
                    "Cross-Station connector receiving room is temporarily busy — try again in a few seconds"
                )

        bq, loc_fee, br_fee = chosen
        up_gap = route_upstream_cltv_gap(src_u, bool(target_ch_id))
        min_bridge_delta = max(
            BRIDGE_OUTBOUND_HTLC_CLTV_DELTA,
            up_gap + BRIDGE_MIN_CLTV_GAP + BRIDGE_DEST_MIN_FORWARD_BLOCKS,
        )
        up_cltv = _pick_up_cltv(min_bridge_delta, emit_ack_flag=False)
        max_dest_cltv = (up_cltv - up_gap) - BRIDGE_MIN_CLTV_GAP
        fwd_env = {
            "dest_station_url": dest_url,
            "dest_station_pubkey_hex": dest_peer["channel_pubkey_hex"],
            "bridge_id": bq["bridge_id"],
            "bridge_address": bq["bridge_address"],
            "final_recipient_address": final_recip_addr,
            "final_recipient_channel_id": final_recip_cid,
            "final_deliver_nah": int(deliver_nah),
            "bridge_fee_nah": int(br_fee),
            "max_downstream_cltv": int(max_dest_cltv),
            **bridge_pickup_deadlines(now_ts),
        }
        return _pack_htlc_route_plan(
            dest_url=dest_url,
            target_ch_id=target_ch_id,
            target_addr=bq["bridge_address"],
            final_recip_addr=final_recip_addr,
            final_recip_cid=final_recip_cid,
            deliver_nah=deliver_nah,
            loc_fee=loc_fee,
            br_fee=br_fee,
            br_ppm=bq["fee_ppm"],
            bridge_id=bq["bridge_id"],
            up_cltv=up_cltv,
            up_gap=up_gap,
            btc_tip=btc_tip,
            min_delta=min_bridge_delta,
            fwd_env=fwd_env,
            max_dest_cltv=max_dest_cltv,
        )

    def _prepare_outbound_htlc_offer(
        self, body, sender_addr, pk_sender32, btc_tip, cfg, *,
        source_type, base_fee_ppm, msg_fn, min_nah=None, exclude_cid="",
        pocket_balance_nah=None, signed_fee_nah=None, check_micro_rate=False,
    ):
        deliver_nah = self._parse_capped_payment_nah(
            body, cfg, min_nah=min_nah,
            field_label="Locked-payment amount", cap_label="Locked payment",
        )
        ph32 = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID")
        ph_hex = ph32.hex()
        plan = self.resolve_outbound_htlc_target(
            body, sender_addr, deliver_nah, btc_tip, unix_ts(),
            source_type=source_type, base_fee_ppm=base_fee_ppm,
            exclude_cid=exclude_cid, pocket_balance_nah=pocket_balance_nah,
            signed_fee_nah=signed_fee_nah, cfg=cfg,
        )
        tot_locked = int(plan["total_debit_nah"])
        tot_fee = tot_locked - deliver_nah
        up_cltv = int(plan["upstream_cltv"])
        now_ts = verify_htlc_target_auth(
            pk_sender32, body,
            plan["final_recipient_channel_id"], plan["final_recipient_address"],
            plan["dest_station_url"],
            lambda tgt, ts: msg_fn(tgt, deliver_nah, tot_fee, ph_hex, up_cltv, ts),
            self.channel_pubkey32,
        )
        self._check_wallet_rate_limits(
            sender_addr, cfg, amount_nah=(deliver_nah if check_micro_rate else None)
        )
        return deliver_nah, ph32, ph_hex, plan, tot_locked, tot_fee, up_cltv, now_ts

    def _commit_outbound_htlc_route_db(
        self, cur, route_id, source_type, sender_addr, upstream_cid,
        ph_hex, deliver_nah, plan, now_ts, cfg, *, loc_fee=None, br_fee=None,
    ):
        src_u = str(source_type).upper()
        eff_loc = int(plan["local_fee_nah"] if loc_fee is None else loc_fee)
        eff_br = int(plan["bridge_fee_nah"] if br_fee is None else br_fee)
        route_amt = int(deliver_nah) + eff_br
        up_cltv = int(plan["upstream_cltv"])
        deadlines = bridge_pickup_deadlines(now_ts)
        fwd_json = plan["forward_envelope_json"]
        if fwd_json and isinstance(env := json_loads_or(fwd_json, None), dict):
            fwd_json = compact_json({**env, **deadlines})

        eff_target_ch_id = plan["target_channel_id"]
        if plan["dest_station_url"] and eff_target_ch_id:
            min_ch_fl = effective_min_channel_htlc_nah(cfg)
            slot_ready = False
            with contextlib.suppress(ValueError):
                self.db.assert_channel_can_receive_htlc_ro(
                    cur, eff_target_ch_id, route_amt,
                    expected_user_addr=plan["target_address"],
                    min_channel_htlc_nah=min_ch_fl,
                    exclude_cid=str(upstream_cid or ""),
                    check_no_active_htlc=True,
                )
                slot_ready = True
            if not slot_ready:
                for bch in _query_ready_user_channels_ro(
                    cur, plan["target_address"], order_col="station_nah",
                    exclude_cid=upstream_cid, require_no_queued_inbound=True,
                ):
                    if self.db.available_channel_inbound_nah_ro(cur, bch) >= route_amt:
                        eff_target_ch_id = bch["channel_id"]
                        slot_ready = True
                        break
                if not slot_ready and (
                    src_u == "POCKET"
                    or self.db.free_vault_nah_ro(cur, now_ts, cfg, clamp_zero=False) >= route_amt
                ):
                    with contextlib.suppress(ValueError):
                        self.db.assert_recipient_pocket_can_receive_ro(
                            cur, plan["target_address"], route_amt, cfg
                        )
                        eff_target_ch_id = ""

        lock_ack, init_st = self.db.insert_outbound_htlc_route_db(
            cur, route_id, src_u, sender_addr, upstream_cid,
            ph_hex, eff_target_ch_id, plan["target_address"],
            plan["final_recipient_address"], plan["dest_station_url"],
            deliver_nah, route_amt, eff_loc, eff_br,
            up_cltv, plan["downstream_cltv"],
            fwd_json, plan["emit_lock_ack"],
            self._channel_priv32, cfg, now_ts,
        )
        out = {
            "route_id": route_id,
            "payment_hash_hex": ph_hex,
            "route_status": init_st,
            "deliver_nah": int(deliver_nah),
            "total_locked_nah": route_amt + eff_loc,
            "cltv_expiry": up_cltv,
        }
        if init_st == "UPSTREAM_LOCKED" and lock_ack is None:
            out.update(deadlines)
        if src_u == "POCKET":
            out["operator_fee_nah"] = eff_loc
            out["bridge_fee_nah"] = eff_br
        if lock_ack is not None:
            out["lock_ack"] = lock_ack
        return out

    def list_bridges(self, query_params=None):
        cfg = self.cfg
        q = query_params if isinstance(query_params, dict) else {}
        lim, _ = parse_peers_page_params(q)
        req_amt = parse_peers_filter_amount_nah(q)
        dst_u = normalize_optional_peer_url(
            q.get("dest_station_url") or q.get("dest_url"),
            allow_loopback_http=cfg.allow_loopback_peers,
        )
        src_u = (
            normalize_optional_peer_url(
                q.get("source_station_url") or q.get("source_url"),
                allow_loopback_http=cfg.allow_loopback_peers,
            )
            or cfg.public_url
        )
        b_addr = parse_opt_p2tr(q.get("bridge_address"), "Connector address")

        with self.db.read_cursor() as rcur:
            items = self.db.list_active_bridges_ro(
                rcur, unix_ts(),
                source_url=src_u, dest_url=dst_u,
                amount_nah=req_amt, cfg=cfg,
                bridge_address=b_addr, limit=lim,
            )
        return {"bridges": items, "count": len(items)}

    def register_bridge_quote(self, body):
        cfg = self._require_req_cfg(body)
        pub_u = cfg.public_url
        if not pub_u:
            raise ValueError("This Station does not have a public URL configured for cross-Station connectors")

        now_ts = unix_ts()
        q_info = verify_bridge_quote(
            body, now_ts=now_ts, allow_loopback_http=cfg.allow_loopback_peers
        )
        if q_info["source_station_url"] != pub_u:
            raise ValueError("Connector quote source_station_url does not match this Station's public URL")
        b_addr = self._validate_user_addr(q_info["bridge_address"], "Connector address")
        self._check_wallet_rate_limits(b_addr, cfg)

        min_ch_fl = effective_min_channel_htlc_nah(cfg)
        with self.db.write_tx() as cur:
            self.db.reject_vault_2of2_destination(cur, b_addr)
            self.require_verified_dest_peer_ro(cur, q_info["dest_station_url"], cfg, now_ts)

            rm = self.db.compute_bridge_account_room_ro(cur, b_addr, cfg, now_ts)
            if not rm["has_skin_in_game"]:
                raise ValueError(
                    "Connector wallet must hold an active Pocket balance or 2-of-2 account on this Station before publishing quotes"
                )
            win = evaluate_bridge_quote_window(
                q_info["min_amount_nah"], q_info["max_amount_nah"],
                cfg.max_payment_nahs, q_info["fee_ppm"], rm,
                min_channel_htlc_nah=min_ch_fl,
            )
            if not win["eligible"]:
                raise ValueError(
                    "Connector account does not currently have enough receiving room to cover quote minimum amount"
                )

            avail_nah = int(win["max_deliver_nah"])
            bid = self.db.upsert_bridge_quote_db(
                cur, q_info, avail_nah, now_ts,
                max_per_address=cfg.max_bridges_per_address,
                max_per_dest=cfg.max_bridges_per_dest,
                max_tracked=cfg.max_tracked_bridges,
            )

        return {
            "bridge_id": bid,
            "bridge_address": b_addr,
            "source_station_url": pub_u,
            "dest_station_url": q_info["dest_station_url"],
            "fee_ppm": int(q_info["fee_ppm"]),
            "available_nah": avail_nah,
            "expires_at": int(q_info["expires_at"]),
        }

    def accept_bridge_htlc(self, body):
        cfg = self._require_req_cfg(body)
        btc_tip = self.node.require_synced_tip()

        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        raw_down = body.get("downstream_cltv")
        down_req = (
            parse_strict_int(raw_down, "Connector timeout block", 0, 10_000_000)
            if raw_down not in (None, "") else 0
        )
        clean_b, _, now_ts = self._verify_role_auth(
            body,
            role_auth_msg_fn("bridge_accept", ph_hex, down_req),
            role_key="bridge_address", field_name="Connector address", rate_cfg=cfg,
        )

        ack_raw = require_json_dict(body.get("lock_ack"), "Destination lock_ack")
        validate_lock_ack_cltv_lead(ack_raw.get("cltv_expiry"), btc_tip)

        with self.db.read_cursor() as rcur:
            rt_ro = self.db.get_htlc_route_ro(rcur, ph_hex)
            if rt_ro is None or not rt_ro["dest_station_url"]:
                raise ValueError("No matching cross-Station locked payment found for this payment lock ID")
            peer = self.db.get_verified_peer_ro(
                rcur, rt_ro["dest_station_url"], cfg, now_ts, allow_solvent_fallback=True
            )
            if peer is None:
                raise ValueError("Destination Station is not verified or is currently insolvent")
            dest_pk32 = bytes.fromhex(peer["channel_pubkey_hex"])

        ack_info = verify_htlc_lock_ack(
            ack_raw, dest_pk32, now_ts=now_ts,
            allow_loopback_http=cfg.allow_loopback_peers,
        )

        with self.db.write_tx() as cur:
            updated_rt, idempotent = self.db.accept_bridge_htlc_db(
                cur, ph_hex, clean_b, ack_info, down_req, now_ts, cfg=cfg
            )

        return {
            "route_id": updated_rt["route_id"],
            "payment_hash_hex": ph_hex,
            "bridge_address": clean_b,
            "recipient_channel_id": updated_rt["recipient_channel_id"],
            "dest_station_url": updated_rt["dest_station_url"],
            "downstream_cltv": int(updated_rt["downstream_cltv"]),
            "route_status": updated_rt["route_status"],
            "already_accepted": bool(idempotent),
        }

    def _quote_l1_ceremony(self, rail, p, now_ts, cfg):
        half_rate = float(self.node.get_fee_estimates()["half_hour_sat_vb"])
        relay_fl = float(cfg.min_relay_feerate)
        u_ins = parse_strict_int(p.get("user_input_count", 1), "User coin count", 1, 12)

        with self.db.read_cursor() as rcur:
            peel_min = self._resolve_carrier_peel_min_ro(rcur, now_ts, cfg)

            if rail in ("WITHDRAW", "POCKET_WITHDRAW", "SPONSORED_WITHDRAW"):
                amt = parse_strict_int(
                    p.get("amount_nah", cfg.min_l1_withdraw_nah),
                    "Withdrawal amount", cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS,
                )
                v_list = self._select_and_lock_vault_packets_db(
                    rcur, amt, now_ts,
                    max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
                    confirmed_only=False, raise_on_shortfall=False,
                )
                std_q = quote_peeled_ceremony(
                    "POCKET_WITHDRAW", half_rate, relay_fl, peel_min, amt,
                    v_list=v_list, target_nah=amt,
                    st_fee=int(cfg.l1_exit_fee_sats), u_ins=min(4, u_ins),
                )
                _, _, spons_rec_fee, spons_q = self._price_sponsored_exit_ro(
                    rcur, v_list, amt, half_rate, now_ts, cfg, strict_errors=False
                )
                return {
                    "rail": ("SPONSORED_WITHDRAW" if (rail == "SPONSORED_WITHDRAW" and spons_q["available"]) else "POCKET_WITHDRAW"),
                    "amount_nah": amt,
                    "vault_packets_available": bool(v_list),
                    "standard_withdraw": std_q,
                    "sponsored_withdraw": {
                        **spons_q,
                        "recommended_fee_sats": spons_rec_fee,
                        "fee_summary": compute_fee_summary(
                            amt, spons_q["sponsored_fee_nah"], 0, 0,
                            "SPONSORED_WITHDRAW",
                            sponsored_sats_covered=spons_q["sponsored_sats_total"],
                        ),
                    },
                }

            if rail in ("DUAL_OPEN", "SINGLE_OPEN"):
                u_nah = parse_strict_int(p.get("user_nah", 0), "Your nah deposit", 0, MAX_CIRCULATING_NAHS)
                g_nah = (
                    parse_strict_int(
                        p.get("inbound_grant_nah", cfg.min_inbound_grant_nahs),
                        "Requested receiving room", 1, MAX_CIRCULATING_NAHS,
                    )
                    if rail == "DUAL_OPEN" else 0
                )
                enforce_channel_nah_cap(u_nah + g_nah, cfg.max_channel_nahs, cfg.cold_wallet_url)
                hr = self.db.query_por_lease_headroom_ro(rcur, now_ts, cfg)

                if rail == "DUAL_OPEN":
                    v_list = self._select_and_lock_vault_packets_db(
                        rcur, g_nah, now_ts,
                        max_inputs=MAX_DUAL_OPEN_VAULT_INPUTS,
                        confirmed_only=True, raise_on_shortfall=False,
                        keep_spare_packet=True,
                    )
                    st_fee = int(cfg.dual_open_fee_sats)
                    grant_ok = bool(
                        int(cfg.min_inbound_grant_nahs) <= g_nah <= int(cfg.max_inbound_grant_nahs)
                        and g_nah <= int(hr["max_single_grant_nahs"])
                        and bool(v_list)
                    )
                else:
                    v_list, st_fee, grant_ok = (), 0, True

                return {
                    "rail": rail,
                    "user_nah": u_nah,
                    "inbound_grant_nah": g_nah,
                    "grant_available": grant_ok,
                    "por_lease_headroom": hr,
                    **quote_peeled_ceremony(
                        rail, half_rate, relay_fl, peel_min, u_nah,
                        v_list=v_list, target_nah=g_nah, st_fee=st_fee, u_ins=u_ins,
                    ),
                }

            cid = parse_opt_hex(p.get("channel_id"), 16, "2-of-2 account ID")
            ch_row = self.db.get_channel_ro(rcur, cid) if cid else None
            st_nah = int(ch_row["station_nah"]) if ch_row is not None else 0
            u_nah = int(ch_row["user_nah"]) if ch_row is not None else (safe_nonneg_int(p.get("amount_nah")) or 0)
            st_fee = 0 if rail == "REFUND" else effective_channel_close_fee_sats(ch_row, cfg)
            return {
                "rail": rail,
                **quote_peeled_ceremony(
                    rail, half_rate, relay_fl, peel_min, u_nah,
                    target_nah=st_nah, st_fee=st_fee, has_station_nah=bool(st_nah > 0),
                ),
            }

    def _quote_offchain_transfer(self, rail, p, now_ts, cfg):
        """Quotes instant & HTLC transfers inside one consistent MVCC read-only SQLite snapshot."""
        pub_u = cfg.public_url
        amt = self._parse_capped_payment_nah(
            {"amount_nah": p.get("amount_nah", cfg.min_transfer_nah)}, cfg
        )

        clean_s = parse_opt_p2tr(p.get("sender_address"), "Sender address")
        sender_cid = parse_opt_hex(
            p.get("sender_channel_id") or p.get("channel_id"), 16, "Sender 2-of-2 account ID"
        )
        raw_recip = str(p.get("recipient_address") or "").strip()
        clean_r = self._validate_user_addr(raw_recip, "Recipient address") if raw_recip else ""
        recip_cid = parse_opt_hex(p.get("recipient_channel_id"), 16, "Recipient 2-of-2 account ID")

        dest_url = _resolve_remote_dest_url(p, cfg)
        st_sync = self.node.get_sync_state()
        eff_tip = int(st_sync["effective_tip"] or st_sync["btc_tip"] or 950_000)
        needs_htlc = bool(
            dest_url or recip_cid or p.get("payment_hash_hex")
            or rail in ("HTLC", "POCKET_HTLC", "CHANNEL_HTLC", "BRIDGE")
        )

        with self.db.read_cursor() as rcur:
            p_row = self.db.get_pocket_ro(rcur, clean_s) if clean_s else None
            if sender_cid:
                ch_row = self.db.get_channel_ro(rcur, sender_cid)
            elif clean_s:
                ready_chs = _query_ready_user_channels_ro(
                    rcur, clean_s, require_no_queued_inbound=needs_htlc, limit=1
                )
                ch_row = ready_chs[0] if ready_chs else None
            else:
                ch_row = None

            ch_ppm = effective_channel_fee_ppm(ch_row, cfg)
            pk_ppm = int(cfg.send_fee_ppm)

            if (
                not dest_url and recip_cid and clean_s and clean_r
                and clean_s == clean_r and rail in ("AUTO", "POCKET_TO_CHANNEL", "REFILL")
            ):
                rch = self.db.get_channel_ro(rcur, recip_cid)
                room = self.db.available_channel_inbound_nah_ro(rcur, rch) if _is_channel_ready_no_htlc(rch) else 0
                if room >= amt:
                    return _format_offchain_quote(
                        "POCKET_TO_CHANNEL", amt, channel_receiving_room_nah=room
                    )

            if not needs_htlc:
                recip_pocket_ok, recip_err = True, ""
                if clean_r:
                    try:
                        self.db.assert_recipient_pocket_can_receive_ro(rcur, clean_r, amt, cfg)
                    except ValueError as exc:
                        recip_pocket_ok, recip_err = False, str(exc)

                bounds = _compute_pocket_spendable_bounds_ro(self.db, rcur, clean_s, p_row, cfg)
                tot_f = _apply_full_sweep_quote_fee(
                    amt, compute_pocket_send_fee_nah(amt, pk_ppm, 0)[2], p_row, bounds
                )
                ch_f = compute_operator_fee_nah(amt, ch_ppm)
                pk_funded = bool(p_row is None or int(bounds["max_spendable_send_nah"]) >= amt)
                ch_funded = bool(
                    _is_channel_ready_no_htlc(ch_row)
                    and int(ch_row["user_nah"]) >= (amt + ch_f)
                    and self.db.free_vault_nah_ro(rcur, now_ts, cfg) >= amt
                )
                use_ch = (
                    rail == "CHANNEL_TO_POCKET"
                    or (rail == "AUTO" and not (p_row is not None and pk_funded) and ch_funded)
                )
                out = _format_offchain_quote(
                    ("CHANNEL_TO_POCKET" if use_ch else "POCKET_TO_POCKET"),
                    amt, (ch_f if use_ch else tot_f),
                    recipient_eligible=recip_pocket_ok,
                    pocket_bounds=bounds,
                )
                if recip_err:
                    out["recipient_note"] = recip_err
                return out

            prefer_ch = bool(
                rail == "CHANNEL_HTLC"
                or (
                    rail in ("AUTO", "HTLC", "BRIDGE")
                    and ch_row is not None
                    and (p_row is None or int(p_row["nah_balance"]) < amt)
                )
            )
            src_mode = "CHANNEL" if prefer_ch else "POCKET"
            eff_src_ppm = ch_ppm if src_mode == "CHANNEL" else pk_ppm

            if not clean_r:
                br_ppm, b_id = 0, ""
                if dest_url and pub_u:
                    b_list = self.db.list_active_bridges_ro(
                        rcur, now_ts, source_url=pub_u,
                        dest_url=dest_url, amount_nah=amt, cfg=cfg, limit=1,
                    )
                    if not b_list:
                        raise ValueError("No active cross-Station connector is available for this destination and amount")
                    br_ppm, b_id = int(b_list[0]["fee_ppm"]), b_list[0]["bridge_id"]
                loc_f, br_f, _ = compute_pocket_send_fee_nah(amt, eff_src_ppm, br_ppm)
                return _format_htlc_quote_response(src_mode, dest_url, b_id, amt, loc_f, br_f)

            quote_body = {
                **p,
                "recipient_address": clean_r,
                "recipient_channel_id": recip_cid,
                "dest_station_url": dest_url,
            }
            plan = self.resolve_outbound_htlc_target(
                quote_body, clean_s, amt, eff_tip, now_ts,
                source_type=src_mode,
                base_fee_ppm=eff_src_ppm,
                exclude_cid=(ch_row["channel_id"] if (src_mode == "CHANNEL" and ch_row is not None) else ""),
                require_cltv=False,
                rcur=rcur,
                cfg=cfg,
            )
            tot_fee = int(plan["total_debit_nah"]) - amt
            bounds = _compute_pocket_spendable_bounds_ro(
                self.db, rcur, clean_s, p_row, cfg,
                bridge_fee_ppm=int(plan["bridge_fee_ppm"]),
            )

        if src_mode == "POCKET":
            tot_fee = _apply_full_sweep_quote_fee(amt, tot_fee, p_row, bounds)
        br_fee = int(plan["bridge_fee_nah"])

        return _format_htlc_quote_response(
            src_mode, plan["dest_station_url"], plan["bridge_id"],
            amt, tot_fee - br_fee, br_fee,
            target_address=plan["target_address"],
            target_channel_id=plan["target_channel_id"],
            recommended_cltv_expiry=int(plan["recommended_min_cltv"]),
            downstream_cltv=int(plan["downstream_cltv"]),
            pocket_bounds=bounds,
        )

    def quote_operation(self, params=None):
        """Zero-probe quote engine for nah: QR URIs, instant/HTLC payments & Bitcoin L1 ceremonies."""
        p = dict(params) if isinstance(params, dict) else {}
        cfg, now_ts = self.cfg, unix_ts()

        decoded_uri = None
        raw_uri = p.get("uri") or p.get("nah_uri")
        if raw_uri:
            decoded_uri = decode_nah_payment_uri(
                raw_uri,
                forbidden_addrs=self.forbidden_user_addresses(),
                verify_sig=True, now_ts=now_ts,
                allow_loopback_http=cfg.allow_loopback_peers,
                local_station_url=cfg.public_url,
            )
            for src_k, dst_k in _URI_QUOTE_FIELD_MAP:
                if decoded_uri.get(src_k) and not p.get(dst_k):
                    p[dst_k] = decoded_uri[src_k]

        rail = str(p.get("rail") or p.get("action") or "AUTO").strip().upper()
        if rail in ("DUAL_OPEN", "SINGLE_OPEN", "COOP_CLOSE", "REFUND", "WITHDRAW", "POCKET_WITHDRAW", "SPONSORED_WITHDRAW"):
            res = self._quote_l1_ceremony(rail, p, now_ts, cfg)
        else:
            res = self._quote_offchain_transfer(rail, p, now_ts, cfg)
        if decoded_uri is not None:
            res["decoded_uri"] = decoded_uri
        return res


if __name__ == "__main__":
    print(f"nah_back_pocket.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
