#!/usr/bin/env python3
"""
nah_back_accounts.py (v8.0 — 2-of-2 Commitments, MuSig2 Sessions, Accounts & 1P1C)
Mirrored BIP-431 v3 2-of-2 commitment builders, BIP-327 MuSig2 co-signing, v3
1P1C priority fee-bump child planner, and 2-of-2 account lifecycle mixin
(StationAccountsMixin, inherited by StationBank):
  1. Mirrored BIP-431 v3 2-of-2 recovery commitments, carrier-accreting shared
     opens and mutual closes, and cap-bounded v3 1P1C priority fee-bump planning.
  2. Zero-secret-nonce-on-disk State #0 presigning, scoped MuSig2 signing
     sessions, and anti-jamming / lock-receipt-symmetric state transitions.
  3. Single-funded and shared-liquidity 2-of-2 account opens, instant 1-round
     2-of-2-to-Pocket payments, 0-fee Pocket-to-2-of-2 refills, and HTLCs.
  4. Carrier-accreting BIP-125 RBF mutual closes, 0-fee RBF deposit refunds,
     and Station-signed Sovereign Exit Kit + Shachain revocation backups.
Requires Files 1..4 (keys, rules, vault, pockets).
"""

import contextlib
import json
import math
import secrets
import time

from nah_back_keys import (
    BIP125_MIN_RBF_DELTA, BRIDGE_MIN_CLTV_GAP, CARRIER_PEEL_STEADY_SATS,
    CHANNEL_BACKUP_DOMAIN_TAG, COMMIT_BASE_FEE_SATS, CSV_EXIT_BLOCKS,
    DEFAULT_HTLC_HOLD_FEE_NAH, DEFAULT_MAX_BRIDGE_JAM_FEE_NAH,
    DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    EXTERNAL_CARRIER_SATS, HTLC_CARRIER_SATS, HTLC_CHANNEL_MIN_CLTV_GAP,
    HTLC_POCKET_MIN_CLTV_GAP, INTERNAL_CARRIER_SATS, MAX_CHANNEL_FUNDING_SATS,
    MAX_CIRCULATING_NAHS, MAX_DUAL_OPEN_FEE_SATS, MAX_L1_EXIT_FEE_SATS,
    MAX_P2A_SAT_INPUTS, MAX_SAFE_FEE_SATS, MAX_TRUC_CHILD_VBYTES,
    MIN_CHANNEL_SATS, MIN_CLOSE_FEE_SATS, MIN_L1_CONFIRMATIONS,
    MIN_RELAY_FEERATE_SAT_VB, OFFCHAIN_SETTLE_CLTV_BUFFER, P2A_ANCHOR_SATS,
    P2A_SPK, PROTOCOL_TAG_V, RUNE_BLOCK, SHACHAIN_MAX_INDEX,
    STATION_DELAYED_CARRIER_SATS, STATION_VERSION, TRUC_TX_VERSION,
    build_delayed_taproot, build_htlc_taproot, build_nah_runestone_spk,
    coerce_bytes32, compute_taproot_keypath_sighash, compute_tx_vsize,
    decode_p2tr_address, derive_2of2_funding_output, derive_station_rev_pair,
    export_station_revocation_history, format_sovereign_exit_kit, lift_x,
    musig2_nonce_agg, musig2_nonce_gen_buf, musig2_partial_sig_agg,
    musig2_partial_sign_buf, musig2_partial_verify, p2tr_spk,
    parse_strict_hex, parse_strict_int, schnorr_sign, schnorr_verify,
    serialize_tx, sha256, tagged_hash, validate_distinct_pubnonces,
    verify_nah_conservation_gate, verify_raw_funding_tx_bytes,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    append_change_candidate_json, clamp_carrier_fee_sats, clamp_feerate,
    compute_fee_summary, compute_htlc_cancel_settlement,
    compute_operator_fee_nah, compute_refund_vtx_id,
    effective_channel_close_fee_sats, effective_channel_fee_ppm,
    effective_pocket_exit_fee_sats, effective_route_downstream_cltv,
    enforce_channel_nah_cap, evaluate_outbound_htlc_cancel_readiness,
    extract_utxo_txid_vout, is_acked_bridge_timeout_route,
    parse_opt_bool_flag, parse_pocket_auth_nonce,
    parse_refund_candidates_json, parse_user_outpoint_list,
    project_channel_fields, resolve_utxo_confs, route_has_lock_ack,
    validate_ceremony_fee_sats, validate_inbound_htlc_cltv,
    verify_htlc_target_auth, verify_schnorr_auth_payload,
    verify_user_auth_address,
)
from nah_back_vault import (
    assemble_vault_and_user_signed_tx, assert_ceremony_fee_meets_network,
    assert_min_relay_fee, compute_proportional_boost_cap,
    finalize_user_funded_ceremony_tx, pack_ceremony_inputs,
    require_vault_nah_change_packets, serialize_unsigned_keypath_tx,
    sign_vault_keypath_tx,
)
from nah_back_pockets import (
    CANCEL_DUAL_OPEN_COOLDOWN_SECONDS, PRESIGNED_TTL_SECONDS,
)

MAX_DUAL_OPEN_VAULT_INPUTS = 4
MAX_USER_DUAL_OPEN_INPUTS = 12


def _parse_channel_id(body):
    return parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()


def _parse_close_fee_sats(body):
    return parse_strict_int(
        body.get("fee_sats"), "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS
    )


def _parse_safety_lock_pubkey(raw_val, label):
    pk = parse_strict_hex(raw_val, 32, label)
    if lift_x(pk) is None:
        raise ValueError(f"Invalid {label[0].lower() + label[1:]}")
    return pk


def _parse_dual_user_pubnonces(body):
    r_u_txu = parse_strict_hex(
        body.get("user_pubnonce_tx_user_hex"), 66, "One-time co-signing code for your transaction"
    )
    r_u_txs = parse_strict_hex(
        body.get("user_pubnonce_tx_station_hex"), 66, "One-time co-signing code for Station transaction"
    )
    validate_distinct_pubnonces(r_u_txu, r_u_txs)
    return r_u_txu, r_u_txs


def _assert_quoted_channel_fee(body, expected_fee_nah):
    if body.get("signed_fee_nah") is None:
        return
    req_fee = parse_strict_int(body.get("signed_fee_nah"), "Quoted fee", 0, MAX_CIRCULATING_NAHS)
    if req_fee != int(expected_fee_nah):
        raise ValueError(
            f"Account fee changed ({int(expected_fee_nah):,} nah vs {req_fee:,} nah) — "
            f"refresh your quote and retry"
        )


# === 1. MIRRORED v3 2-OF-2 COMMITMENTS, CEREMONIES & 1P1C CHILD PLANNER ===
def _normalize_htlc_spec(htlc_spec):
    if not htlc_spec:
        return None
    direction = str(htlc_spec["direction"]).strip().upper()
    if direction not in ("USER_TO_STATION", "STATION_TO_USER"):
        raise ValueError("Locked-payment direction must be outgoing or incoming")
    amt = parse_strict_int(htlc_spec["amount_nah"], "Locked-payment amount", 1, MAX_CIRCULATING_NAHS)
    ph32 = coerce_bytes32(htlc_spec["payment_hash32"], "Payment lock ID")
    cltv = parse_strict_int(htlc_spec["cltv_expiry"], "Locked-payment timeout block", RUNE_BLOCK, 10_000_000)
    return {
        "direction": direction,
        "amount_nah": amt,
        "payment_hash32": ph32,
        "cltv_expiry": cltv,
    }


def _append_delayed_output(outputs, edicts, out_sats, nah_amt, pk_owner32, pk_defender32, pk_rev32):
    d_spk, d_leaf, d_ctrl, d_mr = build_delayed_taproot(
        pk_owner32, pk_defender32, pk_rev32, CSV_EXIT_BLOCKS
    )
    d_vo = len(outputs)
    outputs.append((int(out_sats), d_spk))
    if int(nah_amt) > 0:
        edicts.append((int(nah_amt), d_vo))
    return {
        "vout": d_vo,
        "sats": int(out_sats),
        "nah_amount": int(nah_amt),
        "spk": d_spk,
        "leaf_script": d_leaf,
        "ctrl_block": d_ctrl,
        "merkle_root": d_mr,
    }


def _build_single_commitment_tx(
    for_user_holder, f_tx, f_vo, f_sats, funding_spk,
    pk_user32, channel_pubkey32, vault_pubkey32,
    u_rev_pub32, st_rev_pub32, u_nah, st_nah, h_spec,
):
    tot_nah = u_nah + st_nah + (int(h_spec["amount_nah"]) if h_spec else 0)
    vault_spk = p2tr_spk(vault_pubkey32)
    user_spk = p2tr_spk(pk_user32)

    h_sats = HTLC_CARRIER_SATS if h_spec is not None else 0
    avail_sats = int(f_sats) - COMMIT_BASE_FEE_SATS - P2A_ANCHOR_SATS - h_sats

    outputs, edicts = [], []
    if tot_nah > 0:
        outputs.append((0, b""))

    delayed_meta = None
    station_vout = -1

    if for_user_holder:
        st_direct_sats = INTERNAL_CARRIER_SATS if st_nah > 0 else 0
        u_delayed_sats = avail_sats - st_direct_sats
        if u_delayed_sats < EXTERNAL_CARRIER_SATS:
            raise ValueError("Account BTC deposit is too small to cover recovery transaction outputs")

        delayed_meta = _append_delayed_output(
            outputs, edicts, u_delayed_sats, u_nah,
            pk_user32, channel_pubkey32, u_rev_pub32,
        )
        if st_nah > 0:
            station_vout = len(outputs)
            outputs.append((INTERNAL_CARRIER_SATS, vault_spk))
            edicts.append((st_nah, station_vout))
    else:
        st_delayed_sats = STATION_DELAYED_CARRIER_SATS if st_nah > 0 else 0
        u_direct_sats = avail_sats - st_delayed_sats
        if u_direct_sats < EXTERNAL_CARRIER_SATS:
            raise ValueError("Account BTC deposit is too small to cover recovery transaction outputs")

        if st_nah > 0:
            delayed_meta = _append_delayed_output(
                outputs, edicts, st_delayed_sats, st_nah,
                channel_pubkey32, pk_user32, st_rev_pub32,
            )
        u_vo = len(outputs)
        outputs.append((u_direct_sats, user_spk))
        if u_nah > 0:
            edicts.append((u_nah, u_vo))

    htlc_meta = None
    if h_spec is not None:
        is_u2s = (h_spec["direction"] == "USER_TO_STATION")
        pk_claim = channel_pubkey32 if is_u2s else pk_user32
        pk_refund = pk_user32 if is_u2s else channel_pubkey32
        pk_def = channel_pubkey32 if for_user_holder else pk_user32
        pk_rev = u_rev_pub32 if for_user_holder else st_rev_pub32
        ht = build_htlc_taproot(
            h_spec["payment_hash32"], h_spec["cltv_expiry"],
            pk_claim, pk_refund, pk_def, pk_rev,
        )
        h_vo = len(outputs)
        outputs.append((HTLC_CARRIER_SATS, ht["spk"]))
        edicts.append((int(h_spec["amount_nah"]), h_vo))
        htlc_meta = {
            "vout": h_vo,
            "sats": HTLC_CARRIER_SATS,
            "nah_amount": int(h_spec["amount_nah"]),
            "direction": h_spec["direction"],
            "payment_hash32": h_spec["payment_hash32"],
            "cltv_expiry": int(h_spec["cltv_expiry"]),
            **ht,
        }

    p2a_vo = len(outputs)
    outputs.append((P2A_ANCHOR_SATS, P2A_SPK))

    if tot_nah > 0:
        outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))
        verify_nah_conservation_gate(outputs, tot_nah, internal_spk=vault_spk)

    inputs = [(f_tx, int(f_vo), int(f_sats), funding_spk, 0xFFFFFFFD)]
    sh32 = compute_taproot_keypath_sighash(TRUC_TX_VERSION, inputs, outputs, 0, 0)
    txid, unsigned_hex, vsize = serialize_unsigned_keypath_tx(TRUC_TX_VERSION, inputs, outputs)

    return {
        "version": TRUC_TX_VERSION,
        "txid": txid,
        "unsigned_hex": unsigned_hex,
        "inputs": inputs,
        "outputs": outputs,
        "sighash32": sh32,
        "vsize": vsize,
        "p2a_vout": p2a_vo,
        "p2a_sats": P2A_ANCHOR_SATS,
        "station_vout": station_vout,
        "delayed_meta": delayed_meta,
        "htlc_meta": htlc_meta,
    }


def build_mirrored_commitments(
    funding_txid, funding_vout, funding_sats, pk_user32, channel_pubkey32,
    vault_pubkey32, u_rev_pub32, st_rev_pub32, user_nah, station_nah, htlc_spec=None,
):
    f_tx = parse_strict_hex(funding_txid, 32, "Account funding transaction ID").hex()
    f_vo = parse_strict_int(funding_vout, "Account funding output number", 0, 65535)
    f_sats = parse_strict_int(funding_sats, "Account BTC deposit", MIN_CHANNEL_SATS, MAX_CHANNEL_FUNDING_SATS)
    u_nah = parse_strict_int(user_nah, "Your account nah balance", 0, MAX_CIRCULATING_NAHS)
    st_nah = parse_strict_int(station_nah, "Station account nah balance", 0, MAX_CIRCULATING_NAHS)
    h_spec = _normalize_htlc_spec(htlc_spec)

    agg_x32, funding_spk, funding_addr = derive_2of2_funding_output(pk_user32, channel_pubkey32)
    tx_u = _build_single_commitment_tx(
        True, f_tx, f_vo, f_sats, funding_spk, pk_user32, channel_pubkey32,
        vault_pubkey32, u_rev_pub32, st_rev_pub32, u_nah, st_nah, h_spec,
    )
    tx_s = _build_single_commitment_tx(
        False, f_tx, f_vo, f_sats, funding_spk, pk_user32, channel_pubkey32,
        vault_pubkey32, u_rev_pub32, st_rev_pub32, u_nah, st_nah, h_spec,
    )
    return {
        "agg_pubkey32": agg_x32,
        "funding_spk": funding_spk,
        "funding_address": funding_addr,
        "tx_user": tx_u,
        "tx_station": tx_s,
    }


def _build_channel_row_commitments(
    ch_row, channel_pubkey32, vault_pubkey32, rev_seed32,
    state_num, u_rev_pub32, user_nah, station_nah, htlc_spec=None,
):
    pk_u32 = parse_strict_hex(ch_row["user_pubkey"], 32, "Account public key")
    _, st_rev32 = derive_station_rev_pair(rev_seed32, ch_row["channel_id"], int(state_num))
    pair = build_mirrored_commitments(
        ch_row["funding_txid"], int(ch_row["funding_vout"]), int(ch_row["funding_sats"]),
        pk_u32, channel_pubkey32, vault_pubkey32, bytes(u_rev_pub32), st_rev32,
        int(user_nah), int(station_nah), htlc_spec=htlc_spec,
    )
    return pair, st_rev32


def rebuild_channel_commitments(ch_row, channel_pubkey32, vault_pubkey32, rev_seed32):
    u_rev32 = parse_strict_hex(ch_row["current_user_rev_pub"], 32, "Safety-lock public key")
    h_spec = None
    if int(ch_row["htlc_amount_nah"]) > 0:
        h_spec = {
            "direction": ch_row["htlc_direction"],
            "amount_nah": int(ch_row["htlc_amount_nah"]),
            "payment_hash32": bytes.fromhex(ch_row["htlc_hash_hex"]),
            "cltv_expiry": int(ch_row["htlc_cltv_expiry"]),
        }
    pair, _ = _build_channel_row_commitments(
        ch_row, channel_pubkey32, vault_pubkey32, rev_seed32,
        int(ch_row["state_num"]), u_rev32,
        int(ch_row["user_nah"]), int(ch_row["station_nah"]), htlc_spec=h_spec,
    )
    return pair


def build_channel_sovereign_exit_kit(ch_view, channel_pubkey32, vault_pubkey32, rev_seed32):
    pair = rebuild_channel_commitments(ch_view, channel_pubkey32, vault_pubkey32, rev_seed32)
    return format_sovereign_exit_kit(pair["tx_user"], channel_pubkey32)


def build_dual_funding_open_tx(
    verified_u_ins, v_list, pk_user32, channel_pubkey32, vault_pubkey32,
    u_nah, g_nah, ch_sats, fee_sats, station_fee_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    u_nah_i = parse_strict_int(u_nah, "Your nah deposit", 0, MAX_CIRCULATING_NAHS)
    g_nah_i = parse_strict_int(g_nah, "Requested receiving room", 1, MAX_CIRCULATING_NAHS)
    ch_sats_i = parse_strict_int(ch_sats, "Account BTC deposit", MIN_CHANNEL_SATS, MAX_CHANNEL_FUNDING_SATS)
    fee_i = parse_strict_int(fee_sats, "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS)
    st_fee = validate_ceremony_fee_sats(station_fee_sats, "Account opening service fee", MAX_DUAL_OPEN_FEE_SATS)
    peel_min = max(INTERNAL_CARRIER_SATS, int(peel_threshold_sats))

    _, funding_spk, _ = derive_2of2_funding_output(pk_user32, channel_pubkey32)
    user_spk = p2tr_spk(pk_user32)
    vault_spk = p2tr_spk(vault_pubkey32)

    v_in_nah, v_in_sats, chg_amts, v_nah_carrier = require_vault_nah_change_packets(
        v_list, g_nah_i, allow_multi_change=False, shortfall_label="requested receiving room"
    )
    u_in_nah = sum(int(u["nah_amount"]) for u in verified_u_ins)
    u_in_sats = sum(int(u["sats_value"]) for u in verified_u_ins)
    if u_in_nah < u_nah_i:
        raise ValueError("Selected wallet coins do not cover your nah deposit")

    v_recycle_sats = (v_in_sats - v_nah_carrier) + st_fee
    u_chg_nah = u_in_nah - u_nah_i
    u_nah_carrier = EXTERNAL_CARRIER_SATS if u_chg_nah > 0 else 0
    u_rem_sats = u_in_sats - ch_sats_i - u_nah_carrier - st_fee - fee_i
    if u_rem_sats < 0:
        raise ValueError("Selected wallet coins do not cover account BTC deposit plus fees")

    inputs, _, _ = pack_ceremony_inputs(v_list, vault_spk, verified_u_ins, user_spk)
    outputs = [(0, b""), (ch_sats_i, funding_spk)]
    edicts = [(u_nah_i + g_nah_i, 1)]
    if u_chg_nah > 0:
        vo_un = len(outputs)
        outputs.append((EXTERNAL_CARRIER_SATS, user_spk))
        edicts.append((u_chg_nah, vo_un))

    res = finalize_user_funded_ceremony_tx(
        inputs, len(v_list), outputs, edicts, chg_amts, v_recycle_sats,
        u_rem_sats, fee_i, st_fee, peel_min, user_spk, vault_spk,
        (v_in_nah + u_in_nah), min_relay_feerate, "Account open",
    )
    v_chg_outs = res.pop("vault_nah_change_outputs")
    res["sighashes_station"] = res.pop("sighashes_vault")
    res["vault_nah_change_output"] = v_chg_outs[0] if v_chg_outs else None
    return res


def build_cooperative_close_tx(
    funding_txid, funding_vout, funding_sats, pk_user32, channel_pubkey32,
    vault_pubkey32, user_nah, station_nah, fee_sats, station_fee_sats=0,
    allow_mismatched_refund=False, internal_station_payout=True,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    f_tx = parse_strict_hex(funding_txid, 32, "Account funding transaction ID").hex()
    f_vo = parse_strict_int(funding_vout, "Account funding output number", 0, 65535)
    f_sats = parse_strict_int(funding_sats, "Account BTC balance", INTERNAL_CARRIER_SATS, MAX_CHANNEL_FUNDING_SATS)
    u_nah = parse_strict_int(user_nah, "Your account nah balance", 0, MAX_CIRCULATING_NAHS)
    st_nah = parse_strict_int(station_nah, "Station account nah balance", 0, MAX_CIRCULATING_NAHS)
    fee_i = parse_strict_int(fee_sats, "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS)
    st_fee = validate_ceremony_fee_sats(station_fee_sats, "Account close service fee", MAX_L1_EXIT_FEE_SATS)
    peel_min = max(INTERNAL_CARRIER_SATS, int(peel_threshold_sats))

    tot_nah = u_nah + st_nah
    if tot_nah == 0 and not allow_mismatched_refund:
        raise ValueError("Account nah balance must be greater than zero")

    _, funding_spk, _ = derive_2of2_funding_output(pk_user32, channel_pubkey32)
    user_spk = p2tr_spk(pk_user32)
    vault_spk = p2tr_spk(vault_pubkey32)

    st_nah_sats = ((INTERNAL_CARRIER_SATS if internal_station_payout else EXTERNAL_CARRIER_SATS) if st_nah > 0 else 0)
    st_fee_sats = clamp_carrier_fee_sats(st_fee)
    min_u_sats = EXTERNAL_CARRIER_SATS if (u_nah > 0 or st_nah == 0) else 0
    u_sats = f_sats - st_nah_sats - st_fee_sats - fee_i
    if u_sats < min_u_sats:
        raise ValueError("Account BTC balance does not cover close network fee and minimum payout floor")

    outputs, edicts = [], []
    if tot_nah > 0:
        outputs.append((0, b""))

    eff_fee = fee_i
    if u_sats >= EXTERNAL_CARRIER_SATS:
        vo_u = len(outputs)
        outputs.append((u_sats, user_spk))
        if u_nah > 0:
            edicts.append((u_nah, vo_u))
    else:
        eff_fee += u_sats

    v_nah_out, v_sat_out = None, None
    piggyback_close_fee = bool(
        internal_station_payout and st_nah > 0 and 0 < st_fee_sats < peel_min
    )
    if st_nah > 0:
        vo_sn = len(outputs)
        out_st_sats = st_nah_sats + (st_fee_sats if piggyback_close_fee else 0)
        outputs.append((out_st_sats, vault_spk))
        edicts.append((st_nah, vo_sn))
        v_nah_out = {"vout": vo_sn, "nah_amount": st_nah, "sats_value": out_st_sats}

    if st_fee_sats > 0 and not piggyback_close_fee:
        vo_sf = len(outputs)
        outputs.append((st_fee_sats, vault_spk))
        v_sat_out = {"vout": vo_sf, "sats_value": st_fee_sats}

    if tot_nah > 0:
        outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))
        verify_nah_conservation_gate(
            outputs, tot_nah, internal_spk=(vault_spk if internal_station_payout else None)
        )

    inputs = [(f_tx, f_vo, f_sats, funding_spk, 0xFFFFFFFD)]
    sh32 = compute_taproot_keypath_sighash(2, inputs, outputs, 0, 0)
    txid, unsigned_hex, vsize = serialize_unsigned_keypath_tx(2, inputs, outputs)
    assert_min_relay_fee(eff_fee, vsize, min_relay_feerate, "Close")

    return {
        "txid": txid,
        "unsigned_hex": unsigned_hex,
        "inputs": inputs,
        "outputs": outputs,
        "sighash32": sh32,
        "vsize": vsize,
        "effective_fee_sats": eff_fee,
        "station_fee_sats": st_fee_sats,
        "vault_nah_recycle_output": v_nah_out,
        "vault_sat_fee_output": v_sat_out,
    }


def compute_1p1c_bidding_cap(
    parent_vsize, stake_nah, feerate_sat_vb,
    min_economical_nahs=DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    max_urgent_boost_sats=DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS,
    urgent=False, foreign_p2a_in_mempool=False, has_rbf=False,
):
    cap = compute_proportional_boost_cap(
        stake_nah,
        min_economical_nahs=min_economical_nahs,
        max_urgent_boost_sats=max_urgent_boost_sats,
        urgent=urgent,
    )
    if cap <= 0:
        return 0
    rate = clamp_feerate(feerate_sat_vb)
    mult = 2.0 if foreign_p2a_in_mempool else 1.0
    pkg_vb = max(100, int(parent_vsize)) + 240
    need_fee = max(MIN_CLOSE_FEE_SATS, int(math.ceil(pkg_vb * rate * mult)) - COMMIT_BASE_FEE_SATS)
    if has_rbf:
        need_fee += BIP125_MIN_RBF_DELTA
    return min(cap, need_fee)


def plan_optimal_1p1c_child(
    tx_parent, vault_priv32, feerate_sat_vb, max_bid_sats, min_fee_sats,
    prev_child_fee_sats, active_sat_ops, free_sat_utxos, is_rbf,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    """Builds a strictly cap-bounded BIP-431 v3 1P1C priority fee-bump child (at most 1,000 vB)."""
    cap_bid = max(0, int(max_bid_sats))
    if cap_bid < MIN_CLOSE_FEE_SATS:
        return None, ()

    relay_fl = clamp_feerate(min_relay_feerate)
    eff_rate = clamp_feerate(feerate_sat_vb, relay_fl)
    p_txid = str(tx_parent["txid"]).lower()
    p_vsize = int(tx_parent["vsize"])
    p2a_vo = int(tx_parent["p2a_vout"])
    p2a_sats = int(tx_parent.get("p2a_sats", P2A_ANCHOR_SATS))
    vault_spk = p2tr_spk(xonly_pubkey_from_priv(vault_priv32))

    active_list = [(str(t).lower(), int(v), int(val)) for t, v, val in (active_sat_ops or ())]
    active_keys = {f"{t}:{v}" for t, v, _ in active_list}
    fresh_pool = [
        (str(s["txid"]).lower(), int(s["vout"]), int(s["sats_value"]))
        for s in sorted((free_sat_utxos or ()), key=lambda x: int(x["sats_value"]))
        if f"{str(s['txid']).lower()}:{int(s['vout'])}" not in active_keys
    ]

    candidate_sets = []
    if active_list:
        candidate_sets.append(active_list[:MAX_P2A_SAT_INPUTS])
        if len(active_list) < MAX_P2A_SAT_INPUTS:
            for fc in fresh_pool:
                candidate_sets.append([active_list[0], fc])
    for fc in fresh_pool:
        candidate_sets.append([fc])
    if len(fresh_pool) >= 2:
        candidate_sets.append(sorted(fresh_pool, key=lambda x: x[2], reverse=True)[:2])

    for coins in candidate_sets:
        inputs = [(p_txid, p2a_vo, p2a_sats, P2A_SPK, 0xFFFFFFFD)]
        for c_tx, c_vo, c_val in coins:
            inputs.append((c_tx, c_vo, c_val, vault_spk, 0xFFFFFFFD))
        dummy_outs = [(INTERNAL_CARRIER_SATS, vault_spk)]
        dummy_wits = [[]] + [[b"\x00" * 64] for _ in coins]
        c_vb = compute_tx_vsize(TRUC_TX_VERSION, inputs, dummy_outs, dummy_wits, 0)
        if c_vb > MAX_TRUC_CHILD_VBYTES:
            continue

        pkg_target = int(math.ceil((p_vsize + c_vb) * eff_rate)) - COMMIT_BASE_FEE_SATS
        child_min = max(MIN_CLOSE_FEE_SATS, int(min_fee_sats), int(math.ceil(c_vb * relay_fl)))
        if is_rbf:
            child_min = max(child_min, int(prev_child_fee_sats) + BIP125_MIN_RBF_DELTA)
        if child_min > cap_bid:
            continue

        target_fee = min(cap_bid, max(child_min, pkg_target))
        chg_sats = (p2a_sats + sum(c[2] for c in coins)) - target_fee
        if chg_sats < INTERNAL_CARRIER_SATS:
            continue

        outputs = [(chg_sats, vault_spk)]
        c_txid, raw_hex, _ = sign_vault_keypath_tx(
            TRUC_TX_VERSION, inputs, outputs, vault_priv32, start_index=1
        )
        return {
            "child_txid": c_txid,
            "raw_child_tx_hex": raw_hex,
            "vsize": c_vb,
            "fee_sats": target_fee,
            "change_vout": 0,
            "change_sats": chg_sats,
            "spent_sat_outpoints": [f"{c[0]}:{c[1]}:{c[2]}" for c in coins],
        }, ()

    return None, ()


# === 2. MUSIG2 CO-SIGNING, STATE #0 & STATE-TRANSITION HELPERS ===
def _gen_dual_musig_nonces(channel_priv32, pk_user32, sh_u, sh_s, r_u_txu, r_u_txs):
    sec_u, pub_st_u = musig2_nonce_gen_buf(channel_priv32, sh_u, pk_user32)
    sec_s, pub_st_s = musig2_nonce_gen_buf(channel_priv32, sh_s, pk_user32)
    try:
        agg_u = musig2_nonce_agg(r_u_txu, pub_st_u)
        agg_s = musig2_nonce_agg(r_u_txs, pub_st_s)
    except BaseException:
        zero_wipe_bytes(sec_u)
        zero_wipe_bytes(sec_s)
        raise
    return sec_u, pub_st_u, agg_u, sec_s, pub_st_s, agg_s


def _verify_and_cosign_musig_ctx(
    ctx, s_user, sh32, pk_user32, channel_priv32, channel_pubkey32, err_msg
):
    agg_n = ctx["aggnonce66"]
    if not musig2_partial_verify(
        s_user, ctx["user_pubnonce66"], pk_user32, channel_pubkey32, agg_n, sh32
    ):
        raise ValueError(err_msg)
    agg_pk, _, s_st = musig2_partial_sign_buf(
        sh32, channel_priv32, ctx["secnonce64"], agg_n, channel_pubkey32, pk_user32
    )
    sig64 = musig2_partial_sig_agg(s_user, s_st, agg_n, agg_pk, sh32)
    return s_st, sig64


def _serialize_signed_commitment_pair(tx_u, sig_u64, tx_s, sig_s64):
    _, signed_u_hex = serialize_tx(tx_u["version"], tx_u["inputs"], tx_u["outputs"], [[bytes(sig_u64)]], 0)
    _, signed_s_hex = serialize_tx(tx_s["version"], tx_s["inputs"], tx_s["outputs"], [[bytes(sig_s64)]], 0)
    return signed_u_hex, signed_s_hex


def _sign_open_state0_commitments(pair, channel_priv32, channel_pubkey32, pk_user32, r_u_txu, r_u_txs):
    """Co-signs initial commitments & wipes secret nonces in RAM so zero nonces touch SQLite."""
    sh_u, sh_s = pair["tx_user"]["sighash32"], pair["tx_station"]["sighash32"]
    sec_u, pub_st_u, agg_u, sec_s, pub_st_s, agg_s = _gen_dual_musig_nonces(
        channel_priv32, pk_user32, sh_u, sh_s, r_u_txu, r_u_txs
    )
    try:
        _, _, s_st_u = musig2_partial_sign_buf(sh_u, channel_priv32, sec_u, agg_u, channel_pubkey32, pk_user32)
        _, _, s_st_s = musig2_partial_sign_buf(sh_s, channel_priv32, sec_s, agg_s, channel_pubkey32, pk_user32)
    finally:
        zero_wipe_bytes(sec_u)
        zero_wipe_bytes(sec_s)

    txs_open = {
        "user_pubnonce66_hex": bytes(r_u_txs).hex(),
        "aggnonce66_hex": agg_s.hex(),
        "station_partial_sig_hex": s_st_s.to_bytes(32, "big").hex(),
    }
    bundle = {
        "tx_user": {
            "txid": pair["tx_user"]["txid"],
            "unsigned_hex": pair["tx_user"]["unsigned_hex"],
            "sighash_hex": sh_u.hex(),
            "station_pubnonce66_hex": pub_st_u.hex(),
            "aggnonce66_hex": agg_u.hex(),
            "station_partial_sig_hex": s_st_u.to_bytes(32, "big").hex(),
        },
        "tx_station": {
            "txid": pair["tx_station"]["txid"],
            "unsigned_hex": pair["tx_station"]["unsigned_hex"],
            "sighash_hex": sh_s.hex(),
            "station_pubnonce66_hex": pub_st_s.hex(),
            "aggnonce66_hex": agg_s.hex(),
        },
        "sovereign_exit_kit": format_sovereign_exit_kit(pair["tx_user"], channel_pubkey32),
    }
    return txs_open, bundle


def _verify_and_sign_state0_confirm(pair, draft, sig_tx_u64, s_u_txs, pk_user32, channel_pubkey32):
    agg_pk = pair["agg_pubkey32"]
    tx_u, tx_s = pair["tx_user"], pair["tx_station"]
    if not schnorr_verify(tx_u["sighash32"], agg_pk, bytes(sig_tx_u64)):
        raise ValueError("Combined 2-of-2 signature on your initial recovery transaction failed verification")

    txs_open = draft.get("tx_station_open") if isinstance(draft, dict) else None
    if not isinstance(txs_open, dict):
        raise ValueError("Account open draft signing state is missing — prepare a new account open")

    r_u_txs = parse_strict_hex(txs_open.get("user_pubnonce66_hex"), 66, "Your one-time co-signing code")
    agg_s = parse_strict_hex(txs_open.get("aggnonce66_hex"), 66, "Combined one-time co-signing code")
    s_st_s = int.from_bytes(
        parse_strict_hex(txs_open.get("station_partial_sig_hex"), 32, "Station partial signature"), "big"
    )
    if not musig2_partial_verify(s_u_txs, r_u_txs, pk_user32, channel_pubkey32, agg_s, tx_s["sighash32"]):
        raise ValueError("Your partial signature on the initial Station transaction failed verification")

    sig_tx_s64 = musig2_partial_sig_agg(s_u_txs, s_st_s, agg_s, agg_pk, tx_s["sighash32"])
    return _serialize_signed_commitment_pair(tx_u, sig_tx_u64, tx_s, sig_tx_s64)


def _extract_revoked_user_outputs_json(tx_user_dict, station_nah):
    dm = tx_user_dict["delayed_meta"]
    items = [{
        "kind": "DELAYED",
        "vout": int(dm["vout"]),
        "sats": int(dm["sats"]),
        "nah_amount": int(dm["nah_amount"]),
        "spk_hex": dm["spk"].hex(),
        "merkle_root_hex": dm["merkle_root"].hex(),
    }]
    if int(station_nah) > 0 and int(tx_user_dict["station_vout"]) >= 1:
        items.append({
            "kind": "DIRECT_STATION",
            "vout": int(tx_user_dict["station_vout"]),
            "sats": INTERNAL_CARRIER_SATS,
            "nah_amount": int(station_nah),
        })
    hm = tx_user_dict.get("htlc_meta")
    if hm is not None:
        items.append({
            "kind": "HTLC",
            "vout": int(hm["vout"]),
            "sats": int(hm["sats"]),
            "nah_amount": int(hm["nah_amount"]),
            "direction": hm["direction"],
            "payment_hash_hex": hm["payment_hash32"].hex(),
            "cltv_expiry": int(hm["cltv_expiry"]),
            "spk_hex": hm["spk"].hex(),
            "merkle_root_hex": hm["merkle_root"].hex(),
        })
    return json.dumps(items, separators=(",", ":"))


def _plan_channel_pocket_refill(ch_snap, amount_nah, inbound_reserved_nah):
    if int(ch_snap["htlc_amount_nah"]) > 0:
        raise ValueError("Finish or cancel the pending locked payment on this account before refilling")
    amt = int(amount_nah)
    room = int(ch_snap["station_nah"]) - max(0, int(inbound_reserved_nah))
    if amt <= 0 or amt > room:
        raise ValueError("Not enough free receiving room on this 2-of-2 account to refill that amount")
    return int(ch_snap["user_nah"]) + amt, int(ch_snap["station_nah"]) - amt


def _plan_htlc_collapse_transition(
    ch_snap, rt_row, resolution, pre_bytes, btc_tip,
    hold_fee_nah=DEFAULT_HTLC_HOLD_FEE_NAH, max_jam_fee_nah=DEFAULT_MAX_BRIDGE_JAM_FEE_NAH,
    can_credit_jam_pocket=True, now_ts=None, has_active_downstream_htlc=False,
):
    """Validates locked-payment claim or refund transitions with anti-jamming & lock-receipt symmetry."""
    res = str(resolution or "TIMEOUT").strip().upper()
    if rt_row is None:
        raise ValueError("Locked payment record was not found")

    h_dir = str(ch_snap["htlc_direction"] or "").strip().upper()
    h_amt = int(ch_snap["htlc_amount_nah"])
    h_hash = str(ch_snap["htlc_hash_hex"]).strip().lower()
    h_cltv = int(ch_snap["htlc_cltv_expiry"])
    u_nah, st_nah = int(ch_snap["user_nah"]), int(ch_snap["station_nah"])
    tip = int(btc_tip or 0)
    rcid = str(rt_row["recipient_channel_id"] or "").strip()

    if res == "SETTLE":
        eff_pre_b = bytes(pre_bytes) if pre_bytes is not None else (
            bytes.fromhex(rt_row["preimage_hex"]) if rt_row["preimage_hex"] else b""
        )
        if len(eff_pre_b) != 32 or sha256(eff_pre_b).hex() != h_hash:
            raise ValueError("Payment unlock code does not match this locked payment")

        if not rt_row["preimage_hex"]:
            if rt_row["route_status"] in ("CANCELLED", "DOWNSTREAM_TIMED_OUT"):
                raise ValueError("Locked payment window expired before it was claimed")
            if h_dir != "STATION_TO_USER":
                if rcid != "":
                    raise ValueError("Recipient 2-of-2 account must claim this locked payment with the unlock code first")
                if rt_row["route_status"] != "DOWNSTREAM_LOCKED":
                    raise ValueError("Cross-Station connector has not locked the destination payment yet")
            deadline = (
                h_cltv if h_dir == "STATION_TO_USER"
                else effective_route_downstream_cltv(rt_row, upstream_cltv_override=h_cltv)
            )
            if tip < RUNE_BLOCK or (tip + OFFCHAIN_SETTLE_CLTV_BUFFER) > deadline:
                raise ValueError("Locked payment claim window has expired")

        if h_dir == "USER_TO_STATION":
            return u_nah, (st_nah + h_amt), eff_pre_b.hex()
        return (u_nah + h_amt), st_nah, eff_pre_b.hex()

    if str(rt_row["preimage_hex"] or "").strip() or str(rt_row["route_status"] or "").strip().upper() == "SETTLED":
        raise ValueError("Locked payment was already claimed by the recipient and cannot be cancelled")

    cur_ts = int(time.time()) if now_ts is None else int(now_ts)
    if h_dir == "USER_TO_STATION":
        ready, reason, eff_mode = evaluate_outbound_htlc_cancel_readiness(
            rt_row, tip, cur_ts,
            upstream_cltv_override=h_cltv,
            has_active_downstream_htlc=bool(has_active_downstream_htlc),
            allow_already_cancelled=True,
        )
        if not ready:
            raise ValueError(reason)
        eff_res_mode = "TIMEOUT" if (eff_mode == "TIMEOUT" or res == "TIMEOUT") else res
        terms = compute_htlc_cancel_settlement(
            h_amt, int(rt_row["bridge_fee_nah"]),
            is_acked_bridge_timeout=is_acked_bridge_timeout_route(rt_row, eff_res_mode),
            hold_fee_nah=hold_fee_nah, max_jam_fee_nah=max_jam_fee_nah,
            can_credit_jam_pocket=can_credit_jam_pocket,
        )
        ref_u = int(terms["sender_refund_nah"])
        return (u_nah + ref_u), (st_nah + (h_amt - ref_u)), ""

    if route_has_lock_ack(rt_row) and (tip < RUNE_BLOCK or tip < h_cltv):
        raise ValueError(
            "Locked payment with an active lock receipt cannot be released before its timeout block"
        )
    return u_nah, (st_nah + h_amt), ""


# === 3. 2-OF-2 SELF-CUSTODY ACCOUNT LIFECYCLE MIXIN ===
class StationAccountsMixin:
    """2-of-2 self-custody account endpoints and ceremony coordinators."""

    # --- A. Auth, Session Contexts & State Co-Signing ---
    def _auth_user_pk(self, pk_user32, user_address, body, msg_fn, cfg, amount_nah=None):
        now_ts = verify_schnorr_auth_payload(
            pk_user32, body, msg_fn, self.channel_pubkey32
        )
        self._check_wallet_rate_limits(user_address, cfg, amount_nah=amount_nah)
        return pk_user32, now_ts

    def _auth_channel_user(self, ch_row, body, msg_fn, cfg, amount_nah=None):
        return self._auth_user_pk(
            bytes.fromhex(ch_row["user_pubkey"]), ch_row["user_address"],
            body, msg_fn, cfg, amount_nah=amount_nah,
        )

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
            lambda ts: f"nah_session_{PROTOCOL_TAG_V}|{purp}|{target_id}|{sh32.hex()}|{r_u66.hex()}|{ts}",
            cfg,
        )
        self._nonce_ring.register(pk_user32, r_u66)

        sec_buf, pub_st66 = musig2_nonce_gen_buf(self._channel_priv32, sh32, pk_user32)
        try:
            agg66 = musig2_nonce_agg(r_u66, pub_st66)
        except BaseException:
            zero_wipe_bytes(sec_buf)
            raise

        sid = self._put_musig_session(
            purp,
            {
                "target_id": str(target_id),
                "channel_id": str(channel_id),
                "user_pubkey32": bytes(pk_user32),
                "sighash32": sh32,
                "user_pubnonce66": r_u66,
                "aggnonce66": agg66,
                "secnonce64": sec_buf,
            },
        )
        return {
            "session_id": sid,
            "purpose": purp,
            "target_id": str(target_id),
            "station_pubnonce66_hex": pub_st66.hex(),
            "aggnonce66_hex": agg66.hex(),
        }

    def _create_state_step_session(self, cid, expected_next_state, user_addr, pk_user32, body, cfg):
        req_next = parse_strict_int(body.get("next_state_num"), "Next account step number", 1, SHACHAIN_MAX_INDEX)
        sh_u = parse_strict_hex(body.get("sighash_tx_user_hex"), 32, "Your transaction summary to co-sign")
        sh_s = parse_strict_hex(body.get("sighash_tx_station_hex"), 32, "Station transaction summary to co-sign")
        r_u_txu, r_u_txs = _parse_dual_user_pubnonces(body)

        self._auth_user_pk(
            pk_user32, user_addr, body,
            lambda ts: (
                f"nah_session_{PROTOCOL_TAG_V}|STATE_STEP|{cid}|{req_next}|"
                f"{sh_u.hex()}|{sh_s.hex()}|{r_u_txu.hex()}|{r_u_txs.hex()}|{ts}"
            ),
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

        sec_u, pub_st_u, agg_u, sec_s, pub_st_s, agg_s = _gen_dual_musig_nonces(
            self._channel_priv32, pk_user32, sh_u, sh_s, r_u_txu, r_u_txs
        )
        _, next_st_rev_pub = derive_station_rev_pair(self._rev_seed32, cid, exp_next)
        sid = self._put_musig_session(
            "STATE_STEP",
            {
                "channel_id": cid,
                "next_state_num": exp_next,
                "tx_user": {
                    "sighash32": sh_u,
                    "user_pubnonce66": r_u_txu,
                    "aggnonce66": agg_u,
                    "secnonce64": sec_u,
                },
                "tx_station": {
                    "sighash32": sh_s,
                    "user_pubnonce66": r_u_txs,
                    "aggnonce66": agg_s,
                    "secnonce64": sec_s,
                },
            },
        )
        return {
            "session_id": sid,
            "channel_id": cid,
            "next_state_num": exp_next,
            "next_station_revocation_pubkey_hex": next_st_rev_pub.hex(),
            "tx_user": {"station_pubnonce66_hex": pub_st_u.hex(), "aggnonce66_hex": agg_u.hex()},
            "tx_station": {"station_pubnonce66_hex": pub_st_s.hex(), "aggnonce66_hex": agg_s.hex()},
        }

    @contextlib.contextmanager
    def _step_session_ctx(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        sid = parse_strict_hex(body.get("session_id"), 16, "Signing session ID").hex()
        sess = self._session_pool.pop(sid, "STATE_STEP")
        try:
            cid = _parse_channel_id(body)
            if sess.get("channel_id") != cid:
                raise ValueError("Signing session does not match this 2-of-2 account")
            s_u_txu = int.from_bytes(
                parse_strict_hex(body.get("user_partial_sig_tx_user_hex"), 32, "Your partial signature on your transaction"),
                "big",
            )
            s_u_txs = int.from_bytes(
                parse_strict_hex(body.get("user_partial_sig_tx_station_hex"), 32, "Your partial signature on Station transaction"),
                "big",
            )
            prev_u_rev = parse_strict_hex(
                body.get("prev_user_revocation_secret_hex"), 32, "Previous safety-lock secret"
            )
            next_u_rev = _parse_safety_lock_pubkey(
                body.get("next_user_revocation_pubkey_hex"), "Next safety-lock public key"
            )
            yield cid, (sess, prev_u_rev, next_u_rev, s_u_txu, s_u_txs)
        finally:
            self._session_pool.wipe_entry(sess)

    @contextlib.contextmanager
    def _single_sig_session_ctx(self, body, purpose):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        sid = parse_strict_hex(body.get("session_id"), 16, "Signing session ID").hex()
        sess = self._session_pool.pop(sid, purpose)
        try:
            yield sess
        finally:
            self._session_pool.wipe_entry(sess)

    def _sign_channel_step(self, ch_snap, step_ctx, new_u_nah, new_st_nah, htlc_spec=None):
        sess, prev_u_rev, next_u_rev, s_u_txu, s_u_txs = step_ctx
        cid = ch_snap["channel_id"]
        cur_state = int(ch_snap["state_num"])
        next_state = cur_state + 1
        if int(sess.get("next_state_num", -1)) != next_state:
            raise ValueError(
                f"Another update changed this 2-of-2 account while you were confirming "
                f"(expected step #{next_state}) — refresh your wallet and confirm again"
            )

        h_norm = _normalize_htlc_spec(htlc_spec)
        h_amt = int(h_norm["amount_nah"]) if h_norm is not None else 0
        if int(new_u_nah) < 0 or int(new_st_nah) < 0:
            raise ValueError("Account balance cannot become negative")
        if (int(new_u_nah) + int(new_st_nah) + h_amt) != int(ch_snap["total_nah"]):
            raise ValueError("Updated 2-of-2 account balances do not conserve total account nah")
        if xonly_pubkey_from_priv(prev_u_rev) != bytes.fromhex(ch_snap["current_user_rev_pub"]):
            raise ValueError("Previous safety-lock secret does not match the current account step")

        pk_user32 = bytes.fromhex(ch_snap["user_pubkey"])
        prev_pair = rebuild_channel_commitments(
            ch_snap, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
        )
        rev_outs_json = _extract_revoked_user_outputs_json(prev_pair["tx_user"], int(ch_snap["station_nah"]))

        prev_st_rev_sec, _ = derive_station_rev_pair(self._rev_seed32, cid, cur_state)
        _, next_st_rev_pub = derive_station_rev_pair(self._rev_seed32, cid, next_state)
        new_pair = build_mirrored_commitments(
            ch_snap["funding_txid"], int(ch_snap["funding_vout"]), int(ch_snap["funding_sats"]),
            pk_user32, self.channel_pubkey32, self.vault_pubkey32, next_u_rev, next_st_rev_pub,
            int(new_u_nah), int(new_st_nah), htlc_spec=h_norm,
        )

        su_ctx, ss_ctx = sess["tx_user"], sess["tx_station"]
        sh_u, sh_s = new_pair["tx_user"]["sighash32"], new_pair["tx_station"]["sighash32"]
        if sh_u != su_ctx["sighash32"] or sh_s != ss_ctx["sighash32"]:
            raise ValueError(
                "Prepared payment amounts or timeout block changed after the signing session started — "
                "refresh your quote and try again"
            )

        s_st_u, sig_u64 = _verify_and_cosign_musig_ctx(
            su_ctx, s_u_txu, sh_u, pk_user32, self._channel_priv32, self.channel_pubkey32,
            "Your partial signature on your updated transaction failed verification",
        )
        s_st_s, sig_s64 = _verify_and_cosign_musig_ctx(
            ss_ctx, s_u_txs, sh_s, pk_user32, self._channel_priv32, self.channel_pubkey32,
            "Your partial signature on the updated Station transaction failed verification",
        )

        tx_u, tx_s = new_pair["tx_user"], new_pair["tx_station"]
        signed_u_hex, signed_s_hex = _serialize_signed_commitment_pair(tx_u, sig_u64, tx_s, sig_s64)
        return {
            "next_state": next_state,
            "new_u_nah": int(new_u_nah),
            "new_st_nah": int(new_st_nah),
            "new_htlc_spec": h_norm,
            "prev_u_rev_hex": bytes(prev_u_rev).hex(),
            "next_u_rev_hex": bytes(next_u_rev).hex(),
            "rev_outs_json": rev_outs_json,
            "new_u_txid": tx_u["txid"],
            "signed_u_hex": signed_u_hex,
            "new_s_txid": tx_s["txid"],
            "signed_s_hex": signed_s_hex,
            "response": {
                "channel_id": cid,
                "state_num": next_state,
                "user_nah": int(new_u_nah),
                "station_nah": int(new_st_nah),
                "prev_station_revocation_secret_hex": prev_st_rev_sec.hex(),
                "next_station_revocation_pubkey_hex": next_st_rev_pub.hex(),
                "tx_user": {
                    "txid": tx_u["txid"],
                    "raw_tx_hex": signed_u_hex,
                    "station_partial_sig_hex": s_st_u.to_bytes(32, "big").hex(),
                },
                "tx_station": {
                    "txid": tx_s["txid"],
                    "station_partial_sig_hex": s_st_s.to_bytes(32, "big").hex(),
                },
                "sovereign_exit_kit": format_sovereign_exit_kit(tx_u, self.channel_pubkey32),
            },
        }

    def _sign_coop_or_refund_tx(self, sess, plan, s_user, pk_user32, label):
        sh32 = plan["sighash32"]
        if sh32 != sess.get("sighash32") or bytes(pk_user32) != sess.get("user_pubkey32"):
            raise ValueError(f"{label} fee or destination does not match the prepared signing session")
        _, sig64 = _verify_and_cosign_musig_ctx(
            sess, s_user, sh32, pk_user32, self._channel_priv32, self.channel_pubkey32,
            f"Your partial signature on the {label.lower()} transaction failed verification",
        )
        return serialize_tx(2, plan["inputs"], plan["outputs"], [[sig64]], 0)

    def _verify_user_2of2_deposit_address(self, pk_user32, raw_faddr):
        _, f_spk, exp_faddr = derive_2of2_funding_output(pk_user32, self.channel_pubkey32)
        if str(raw_faddr or "").strip().lower() != exp_faddr:
            raise ValueError("2-of-2 deposit address does not match your wallet public key")
        return f_spk, exp_faddr

    def _get_channel_ro(self, cid):
        with self.db.read_cursor() as rcur:
            return self.db.get_channel_ro(rcur, cid)

    def _load_active_channel_ro(self, cid, err_msg="Active 2-of-2 account not found", *, no_htlc_msg=""):
        ch_ro = self._get_channel_ro(cid)
        if ch_ro is None or ch_ro["status"] != "ACTIVE":
            raise ValueError(err_msg)
        if no_htlc_msg and int(ch_ro["htlc_amount_nah"]) > 0:
            raise ValueError(no_htlc_msg)
        return ch_ro

    def _require_active_channel_live_tx(
        self, cur, cid, ch_ro, *,
        no_htlc_msg="", require_active_htlc=False,
        err_msg="2-of-2 account state changed concurrently — refresh your wallet",
    ):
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
        return live

    @staticmethod
    def _check_refund_channel_conflict_ro(rcur, tx_l, vo_i, *, coin_sats=None, coin_nah=None):
        ch_rows = rcur.execute(
            "SELECT channel_id, status, inbound_grant_nah, funding_sats, total_nah "
            "FROM channels WHERE funding_txid = ? AND funding_vout = ?",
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
                coin_sats is None
                or coin_sats != int(ch["funding_sats"])
                or coin_nah != int(ch["total_nah"])
            ):
                mismatch_cid = ch["channel_id"]
                continue
            raise ValueError("This coin backs an active 2-of-2 account — use mutual close instead")
        return mismatch_cid

    def _parse_refund_request_common(self, body, cfg, *, include_partial_sig=False):
        f_addr = str(body.get("funding_address") or "").strip().lower()
        tx_l, vo_i = extract_utxo_txid_vout(body.get("funding_outpoint"))
        op = f"{tx_l}:{vo_i}"
        fee_sats = _parse_close_fee_sats(body)
        if include_partial_sig:
            s_u_b = parse_strict_hex(body.get("user_partial_sig_hex"), 32, "Your partial refund signature")
            tag, sig_tail = "conf", f"|{s_u_b.hex()}"
        else:
            s_u_b = None
            tag, sig_tail = "prep", ""
        clean_u, pk_user32, now_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(), body,
            lambda addr, ts: f"nah_refund_{tag}_{PROTOCOL_TAG_V}|{addr}|{f_addr}|{op}|{fee_sats}{sig_tail}|{ts}",
            self.channel_pubkey32,
        )
        self._check_wallet_rate_limits(clean_u, cfg)
        s_user = int.from_bytes(s_u_b, "big") if s_u_b is not None else 0
        return pk_user32, f_addr, tx_l, vo_i, fee_sats, now_ts, s_user

    # --- B. 2-of-2 Account Open (Single-Funded & Shared Liquidity) ---
    def prepare_channel_open(self, body):
        cfg = self._require_req_cfg(body)
        self.node.require_synced_tip()

        u_nah = parse_strict_int(body.get("user_nah", 0), "Your nah deposit", 0, MAX_CIRCULATING_NAHS)
        g_nah = parse_strict_int(body.get("inbound_grant_nah", 0), "Requested receiving room", 0, MAX_CIRCULATING_NAHS)
        f_sats = parse_strict_int(
            body.get("funding_sats"), "Account BTC deposit", MIN_CHANNEL_SATS, MAX_CHANNEL_FUNDING_SATS
        )
        init_u_rev = _parse_safety_lock_pubkey(
            body.get("initial_user_revocation_pubkey_hex"), "Initial safety-lock public key"
        )
        r_u_txu, r_u_txs = _parse_dual_user_pubnonces(body)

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
            fee_sats = _parse_close_fee_sats(body)
            funding_tok = f"{fee_sats}|{','.join(f'{t}:{v}' for t, v in u_pairs)}"
        else:
            f_tx = parse_strict_hex(body.get("funding_txid"), 32, "Account funding transaction ID").hex()
            f_vo = parse_strict_int(body.get("funding_vout"), "Account funding output number", 0, 65535)
            funding_tok = f"{f_tx}:{f_vo}"

        clean_u, pk_user32, now_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(), body,
            lambda addr, ts: (
                f"nah_open_prep_{PROTOCOL_TAG_V}|{addr}|{u_nah}|{g_nah}|{f_sats}|"
                f"{funding_tok}|{init_u_rev.hex()}|{r_u_txu.hex()}|{r_u_txs.hex()}|{ts}"
            ),
            self.channel_pubkey32,
        )
        self._check_wallet_rate_limits(clean_u, cfg)

        verified_u_ins, fees = [], None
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

            p_row = self.db.get_pocket_ro(cur, clean_u)
            if p_row is not None and int(p_row["cooldown_until"]) > now_ts:
                rem = int(p_row["cooldown_until"]) - now_ts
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
                hr = self.db.query_por_lease_headroom_ro(cur, now_ts, cfg)
                if g_nah > int(hr["max_single_grant_nahs"]):
                    raise ValueError(
                        f"Requested receiving room ({g_nah:,} nah) exceeds currently leasable Station liquidity "
                        f"({int(hr['max_single_grant_nahs']):,} nah)"
                    )

                for u_in in verified_u_ins:
                    self.db.assert_user_outpoint_available(cur, u_in["outpoint"], now_ts, caller_addr=clean_u)

                exp_at = now_ts + int(cfg.prep_lock_seconds)
                v_list = self._select_and_lock_vault_packets_db(
                    cur, g_nah, now_ts,
                    max_inputs=MAX_DUAL_OPEN_VAULT_INPUTS,
                    confirmed_only=True, lock_until=exp_at,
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
                lock_ops = [u["outpoint"] for u in verified_u_ins]
                init_status = "PRESIGNED_DUAL"
            else:
                self.db.assert_user_outpoint_available(cur, f"{f_tx}:{f_vo}", now_ts, caller_addr=clean_u)
                exp_at = now_ts + PRESIGNED_TTL_SECONDS
                lock_ops = [f"{f_tx}:{f_vo}"]
                init_status = "PRESIGNED"

            pair = build_mirrored_commitments(
                f_tx, f_vo, f_sats, pk_user32, self.channel_pubkey32,
                self.vault_pubkey32, init_u_rev, st_rev0_pub, u_nah, g_nah,
            )
            txs_open, bundle = _sign_open_state0_commitments(
                pair, self._channel_priv32, self.channel_pubkey32,
                pk_user32, r_u_txu, r_u_txs,
            )

            if is_dual:
                ins_raw, outs_raw = self._pack_ceremony_io(dual_tx)
                u_fee = int(dual_tx["user_paid_fee_sats"])
                st_f_sats = int(dual_tx["station_fee_sats"])
                vsize = int(dual_tx["vsize"])
                draft_obj = {
                    "mode": "DUAL",
                    "tx_station_open": txs_open,
                    "vault_outpoints": [v["outpoint"] for v in v_list],
                    "vault_inputs_meta": v_list,
                    "user_outpoints": lock_ops,
                    "inputs": ins_raw,
                    "outputs": outs_raw,
                    "sighashes_station": dual_tx["sighashes_station"],
                    "sighashes_user": dual_tx["sighashes_user"],
                    "vault_nah_change_output": dual_tx["vault_nah_change_output"],
                    "vault_sat_recycle_output": dual_tx["vault_sat_recycle_output"],
                    "station_fee_sats": st_f_sats,
                    "user_paid_fee_sats": u_fee,
                    "vsize": vsize,
                }
                dual_resp = {
                    "funding_txid": f_tx,
                    "funding_vout": f_vo,
                    "unsigned_hex": dual_tx["unsigned_hex"],
                    "sighashes_user": dual_tx["sighashes_user"],
                    "vsize": vsize,
                    "user_paid_fee_sats": u_fee,
                    "station_fee_sats": st_f_sats,
                    "fee_summary": compute_fee_summary(u_nah, 0, u_fee, st_f_sats, "DUAL_OPEN"),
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
            "expires_at": exp_at,
        }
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
        s_u_txs_b = parse_strict_hex(
            body.get("user_partial_sig_tx_station_hex"), 32, "Your partial signature on initial Station transaction"
        )
        s_u_txs = int.from_bytes(s_u_txs_b, "big")

        ch_ro = self._get_channel_ro(cid)
        if ch_ro is None:
            raise ValueError("2-of-2 account open draft was not found or expired")

        pk_user32, now_ts = self._auth_channel_user(
            ch_ro, body,
            lambda ts: f"nah_open_conf_{PROTOCOL_TAG_V}|{cid}|{sig_tx_u64.hex()}|{s_u_txs_b.hex()}|{ts}",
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
        if int(ch_ro["created_at"]) < (now_ts - ttl_sec):
            self.db.sweep_expired_locks_committed(now_ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)
            raise ValueError("2-of-2 account open draft expired — prepare a fresh account open")

        draft = json.loads(ch_ro["open_draft_json"] or "{}")
        pair = rebuild_channel_commitments(
            ch_ro, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
        )
        signed_u_hex, signed_s_hex = _verify_and_sign_state0_confirm(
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

            clean_draft = (
                json.dumps({k: v for k, v in draft.items() if k != "tx_station_open"}, separators=(",", ":"))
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

        b_res = self.node.broadcast_raw_tx(signed_funding_hex)
        if not b_res["accepted"] and not b_res["transient"]:
            self.worker._rollback_failed_channel_open(ch_ro, b_res["conflict"], int(time.time()), cfg)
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
        cfg = self._require_req_cfg(body)
        cid = _parse_channel_id(body)

        ch_ro = self._get_channel_ro(cid)
        if ch_ro is None:
            return {"channel_id": cid, "cancelled": True}

        _, now_ts = self._auth_channel_user(
            ch_ro, body, lambda ts: f"nah_open_cancel_{PROTOCOL_TAG_V}|{cid}|{ts}", cfg
        )

        with self.db.write_tx() as cur:
            live = self.db.get_channel_ro(cur, cid)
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

    # --- C. MuSig2 Signing Sessions, Previews, Pays & Refills ---
    def create_channel_session(self, body):
        cfg = self._require_req_cfg(body)
        purp = str(body.get("purpose") or "STATE_STEP").strip().upper()

        if purp == "REFUND":
            vtx_id = compute_refund_vtx_id(body.get("funding_address"), body.get("funding_outpoint"))
            clean_u = self._validate_user_recipient_address(
                body.get("user_address"), field_name="Wallet address"
            )
            pk_user32 = decode_p2tr_address(clean_u)
            self._verify_user_2of2_deposit_address(pk_user32, body.get("funding_address"))
            tx_l, vo_i = extract_utxo_txid_vout(body.get("funding_outpoint"))
            with self.db.read_cursor() as rcur:
                self._check_refund_channel_conflict_ro(rcur, tx_l, vo_i)
            return self._create_single_sig_session("REFUND", vtx_id, clean_u, pk_user32, body, cfg)

        cid = _parse_channel_id(body)
        ch = self._get_channel_ro(cid)
        if ch is None:
            raise ValueError("2-of-2 account not found")
        pk_user32 = bytes.fromhex(ch["user_pubkey"])

        if purp == "STATE_STEP":
            if ch["status"] != "ACTIVE":
                raise ValueError(f"2-of-2 account is currently {ch['status']} (must be ACTIVE)")
            return self._create_state_step_session(
                cid, int(ch["state_num"]) + 1, ch["user_address"], pk_user32, body, cfg
            )

        if purp == "COOP_CLOSE":
            if ch["status"] not in ("ACTIVE", "COOP_CLOSING"):
                raise ValueError(f"2-of-2 account is currently {ch['status']} and cannot start a mutual close")
            if int(ch["htlc_amount_nah"]) > 0:
                raise ValueError("Settle or cancel the pending locked payment on this account before closing")
            return self._create_single_sig_session(
                "COOP_CLOSE", cid, ch["user_address"], pk_user32, body, cfg, channel_id=cid
            )

        raise ValueError("Signing session purpose must be STATE_STEP, COOP_CLOSE, or REFUND")

    def preview_channel_step(self, body):
        self._require_req_cfg(body)
        cid = _parse_channel_id(body)
        next_u_rev = _parse_safety_lock_pubkey(
            body.get("next_user_revocation_pubkey_hex"), "Next safety-lock public key"
        )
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

        ch = self._load_active_channel_ro(cid)
        h_amt = parse_strict_int(h_spec["amount_nah"], "Locked-payment amount", 1, MAX_CIRCULATING_NAHS) if h_spec else 0
        if (new_u_nah + new_st_nah + h_amt) != int(ch["total_nah"]):
            raise ValueError("Previewed 2-of-2 account balances do not conserve total account nah")

        next_st = int(ch["state_num"]) + 1
        pair, next_st_rev = _build_channel_row_commitments(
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
        cfg = self.cfg
        with self._step_session_ctx(body) as (cid, step_ctx):
            amt = self._parse_capped_payment_nah(body, cfg)
            recip_addr = self._validate_user_recipient_address(body.get("recipient_address"))

            ch_ro = self._load_active_channel_ro(
                cid, no_htlc_msg="Settle or cancel the pending locked payment on this account first"
            )
            eff_ppm = effective_channel_fee_ppm(ch_ro, cfg)
            op_fee = compute_operator_fee_nah(amt, eff_ppm)
            _assert_quoted_channel_fee(body, op_fee)

            _, now_ts = self._auth_channel_user(
                ch_ro, body,
                lambda ts: f"nah_ch_pay_{PROTOCOL_TAG_V}|{cid}|{recip_addr}|{amt}|{op_fee}|{ts}",
                cfg, amount_nah=amt,
            )

            tot_debit = amt + op_fee
            if int(ch_ro["user_nah"]) < tot_debit:
                raise ValueError("Not enough nah on your 2-of-2 account to cover amount plus fee")

            art = self._sign_channel_step(
                ch_ro, step_ctx,
                int(ch_ro["user_nah"]) - tot_debit,
                int(ch_ro["station_nah"]) + tot_debit,
            )

            with self.db.write_tx() as cur:
                live = self._require_active_channel_live_tx(
                    cur, cid, ch_ro,
                    no_htlc_msg="A locked payment became active on this account — finish it first",
                )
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
        cfg = self.cfg
        with self._step_session_ctx(body) as (cid, step_ctx):
            amt = parse_strict_int(
                body.get("amount_nah"), "Refill amount", cfg.min_transfer_nah, MAX_CIRCULATING_NAHS
            )
            auth_nonce = parse_pocket_auth_nonce(body)

            ch_ro = self._load_active_channel_ro(cid)
            with self.db.read_cursor() as rcur:
                in_res = self.db.inbound_reserved_nah(rcur, cid)

            _, now_ts = self._auth_channel_user(
                ch_ro, body,
                lambda ts: f"nah_ch_refill_{PROTOCOL_TAG_V}|{cid}|{amt}|{auth_nonce}|{ts}",
                cfg,
            )

            new_u_nah, new_st_nah = _plan_channel_pocket_refill(ch_ro, amt, in_res)
            art = self._sign_channel_step(ch_ro, step_ctx, new_u_nah, new_st_nah)

            with self.db.write_tx() as cur:
                live = self._require_active_channel_live_tx(cur, cid, ch_ro)
                _plan_channel_pocket_refill(live, amt, self.db.inbound_reserved_nah(cur, cid))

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

    # --- D. 2-of-2 Locked Payments (HTLC Offer, Inbound Pull & Collapse) ---
    def offer_channel_htlc(self, body):
        """Locks an outbound USER_TO_STATION HTLC toward a local 2-of-2 account, Pocket, or peer Station."""
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()
        with self._step_session_ctx(body) as (cid, step_ctx):
            min_htlc = max(int(cfg.min_transfer_nah), int(cfg.min_channel_htlc_nah))
            deliver_nah = self._parse_capped_payment_nah(
                body, cfg, min_nah=min_htlc,
                field_label="Locked-payment amount", cap_label="Locked payment",
            )
            ph32 = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID")
            ph_hex = ph32.hex()

            ch_ro = self._load_active_channel_ro(
                cid, no_htlc_msg="Only one active locked payment per 2-of-2 account is permitted at a time"
            )
            pk_user32 = bytes.fromhex(ch_ro["user_pubkey"])
            eff_ppm = effective_channel_fee_ppm(ch_ro, cfg)
            plan = self.resolve_outbound_htlc_target(
                body, ch_ro["user_address"], deliver_nah, btc_tip, int(time.time()),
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
            self._check_wallet_rate_limits(ch_ro["user_address"], cfg)
            _assert_quoted_channel_fee(body, tot_locked - deliver_nah)

            if int(ch_ro["user_nah"]) < tot_locked:
                raise ValueError("Not enough nah on your 2-of-2 account to cover locked payment plus fee")

            h_spec = {
                "direction": "USER_TO_STATION",
                "amount_nah": tot_locked,
                "payment_hash32": ph32,
                "cltv_expiry": up_cltv,
            }
            art = self._sign_channel_step(
                ch_ro, step_ctx,
                int(ch_ro["user_nah"]) - tot_locked,
                int(ch_ro["station_nah"]),
                h_spec,
            )

            route_id = secrets.token_hex(16)
            with self.db.write_tx() as cur:
                live = self._require_active_channel_live_tx(
                    cur, cid, ch_ro,
                    no_htlc_msg="Another locked payment is already active on this 2-of-2 account",
                )
                lock_ack, init_st = self.db.insert_outbound_htlc_route_db(
                    cur, route_id, "CHANNEL", live["user_address"], cid,
                    ph_hex, plan["target_channel_id"], plan["target_address"],
                    plan["final_recipient_address"], plan["dest_station_url"],
                    deliver_nah, plan["route_amount_nah"], plan["local_fee_nah"],
                    plan["bridge_fee_nah"], up_cltv, plan["downstream_cltv"],
                    plan["forward_envelope_json"], plan["emit_lock_ack"],
                    self._channel_priv32, cfg, now_ts,
                )
                self.db.commit_step_db(cur, live, art, now_ts, volume_delta_nah=0)
                if not plan["target_channel_id"]:
                    self.db.assert_vault_por_solvent_ro(
                        cur, now_ts,
                        "Station Vault does not have enough free liquid nah to lock a Pocket payout right now",
                        cfg=cfg,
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

    def pull_inbound_channel_htlc(self, body):
        """Commits an awaiting inbound HTLC route onto the recipient's (or connector's) 2-of-2 account."""
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()
        with self._step_session_ctx(body) as (cid, step_ctx):
            ph32 = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID")
            ph_hex = ph32.hex()
            down_cltv = parse_strict_int(
                body.get("cltv_expiry"), "Locked-payment timeout block", RUNE_BLOCK, 10_000_000
            )
            validate_inbound_htlc_cltv(down_cltv, btc_tip, is_route_pull=True)

            ch_ro = self._load_active_channel_ro(
                cid, no_htlc_msg="Only one active locked payment per 2-of-2 account is permitted at a time"
            )
            with self.db.read_cursor() as rcur:
                rt_ro = self.db.get_htlc_route_ro(rcur, ph_hex)
            if rt_ro is None or rt_ro["preimage_hex"] != "":
                raise ValueError("Incoming locked payment was not found or was already claimed")

            _, now_ts = self._auth_channel_user(
                ch_ro, body,
                lambda ts: f"nah_ch_htlc_pull_{PROTOCOL_TAG_V}|{cid}|{ph_hex}|{down_cltv}|{ts}",
                cfg,
            )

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
            art = self._sign_channel_step(
                ch_ro, step_ctx,
                int(ch_ro["user_nah"]),
                int(ch_ro["station_nah"]) - route_amt,
                h_spec,
            )

            with self.db.write_tx() as cur:
                live_ch = self._require_active_channel_live_tx(
                    cur, cid, ch_ro,
                    no_htlc_msg="2-of-2 account state changed concurrently — refresh your wallet",
                )
                live_rt = self.db.get_htlc_route_ro(cur, ph_hex)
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
            min_ack_cltv = int(ack["cltv_expiry"]) + (BRIDGE_MIN_CLTV_GAP if rt_row["dest_station_url"] else 0)
            if int(down_cltv) < min_ack_cltv:
                raise ValueError(
                    f"Incoming locked-payment timeout block ({int(down_cltv)}) must be at least block {min_ack_cltv}"
                )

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
        u_nah, st_nah, pre_hex = _plan_htlc_collapse_transition(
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
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()
        with self._step_session_ctx(body) as (cid, step_ctx):
            raw_res = str(body.get("resolution") or "").strip().upper()
            if raw_res not in ("SETTLE", "TIMEOUT", "CANCEL"):
                raise ValueError("Locked-payment resolution must be SETTLE, TIMEOUT, or CANCEL")
            eff_res = "SETTLE" if raw_res == "SETTLE" else "TIMEOUT"
            pre_b = (
                parse_strict_hex(body.get("preimage_hex"), 32, "Payment unlock code")
                if body.get("preimage_hex") else None
            )

            ch_ro = self._load_active_channel_ro(cid)
            if int(ch_ro["htlc_amount_nah"]) <= 0:
                raise ValueError("No active locked payment is present on this 2-of-2 account")
            ph_hex = str(ch_ro["htlc_hash_hex"]).lower()
            pre_tok = pre_b.hex() if pre_b is not None else ""
            _, now_ts = self._auth_channel_user(
                ch_ro, body,
                lambda ts: f"nah_ch_htlc_collapse_{PROTOCOL_TAG_V}|{cid}|{raw_res}|{ph_hex}|{pre_tok}|{ts}",
                cfg,
            )

            with self.db.read_cursor() as rcur:
                _, _, new_u_nah, new_st_nah, _ = self._plan_channel_htlc_collapse_ro(
                    rcur, ch_ro, ph_hex, eff_res, pre_b, btc_tip, now_ts, cfg
                )
            art = self._sign_channel_step(ch_ro, step_ctx, new_u_nah, new_st_nah)

            settled_tid, cancel_terms = "", None
            with self.db.write_tx() as cur:
                live_ch = self._require_active_channel_live_tx(
                    cur, cid, ch_ro, require_active_htlc=True
                )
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

    # --- E. RBF Mutual Closes, RBF Deposit Refunds & Sovereign Exit Backups ---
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

    def _verify_and_plan_coop_close_ro(self, cid, fee_sats, body, msg_fn):
        cfg = self.cfg
        with self.db.read_cursor() as rcur:
            ch = self.db.get_channel_ro(rcur, cid)
            if ch is None:
                raise ValueError("2-of-2 account not found")
            pk_user32, now_ts = self._auth_channel_user(ch, body, msg_fn, cfg)
            fees = self.node.get_fee_estimates()
            plan = self._plan_channel_coop_close_ro(rcur, ch, fee_sats, now_ts, cfg, fees)
        return ch, pk_user32, now_ts, plan

    def prepare_cooperative_close(self, body):
        self._require_req_cfg(body)
        self.node.require_synced_tip()
        cid = _parse_channel_id(body)
        fee_sats = _parse_close_fee_sats(body)
        ch, _, _, plan = self._verify_and_plan_coop_close_ro(
            cid, fee_sats, body,
            lambda ts: f"nah_close_prep_{PROTOCOL_TAG_V}|{cid}|{fee_sats}|{ts}",
        )
        eff_fee, st_fee, u_nah = int(plan["effective_fee_sats"]), int(plan["station_fee_sats"]), int(ch["user_nah"])
        return {
            "channel_id": cid,
            "close_txid": plan["txid"],
            "unsigned_hex": plan["unsigned_hex"],
            "sighash_hex": plan["sighash32"].hex(),
            "vsize": int(plan["vsize"]),
            "fee_sats": eff_fee,
            "station_fee_sats": st_fee,
            "user_nah": u_nah,
            "station_nah": int(ch["station_nah"]),
            "fee_summary": compute_fee_summary(u_nah, 0, eff_fee, st_fee, "COOP_CLOSE"),
        }

    def confirm_cooperative_close(self, body):
        cfg = self._require_req_cfg(body)
        self.node.require_synced_tip()
        with self._single_sig_session_ctx(body, "COOP_CLOSE") as sess:
            cid = _parse_channel_id(body)
            if sess.get("channel_id") != cid:
                raise ValueError("Signing session does not match this 2-of-2 account")
            fee_sats = _parse_close_fee_sats(body)
            s_u_b = parse_strict_hex(body.get("user_partial_sig_hex"), 32, "Your partial close signature")
            s_user = int.from_bytes(s_u_b, "big")

            ch_ro, pk_user32, now_ts, plan = self._verify_and_plan_coop_close_ro(
                cid, fee_sats, body,
                lambda ts: f"nah_close_conf_{PROTOCOL_TAG_V}|{cid}|{fee_sats}|{s_u_b.hex()}|{ts}",
            )
            close_txid, raw_close_hex = self._sign_coop_or_refund_tx(
                sess, plan, s_user, pk_user32, label="Close"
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

    def _inspect_refundable_2of2_coin(self, pk_user32, raw_faddr, tx_l, vo_i, fee_sats, cfg):
        eff_tip = self.node.require_synced_tip()
        f_spk, exp_faddr = self._verify_user_2of2_deposit_address(pk_user32, raw_faddr)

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

        bh, confs = resolve_utxo_confs(live_utx, eff_tip)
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
            mismatch_cid = self._check_refund_channel_conflict_ro(
                rcur, tx_l, vo_i, coin_sats=coin_sats, coin_nah=coin_nah
            )
            vtx_row = self.db.get_vault_tx_ro(rcur, vtx_id, tx_kind="REFUND")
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
        cfg = self._require_req_cfg(body)
        pk_user32, f_addr, tx_l, vo_i, fee_sats, _, _ = self._parse_refund_request_common(
            body, cfg, include_partial_sig=False
        )
        info = self._inspect_refundable_2of2_coin(pk_user32, f_addr, tx_l, vo_i, fee_sats, cfg)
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
        cfg = self._require_req_cfg(body)
        with self._single_sig_session_ctx(body, "REFUND") as sess:
            pk_user32, f_addr, tx_l, vo_i, fee_sats, now_ts, s_user = self._parse_refund_request_common(
                body, cfg, include_partial_sig=True
            )
            info = self._inspect_refundable_2of2_coin(pk_user32, f_addr, tx_l, vo_i, fee_sats, cfg)
            if sess.get("target_id") != info["vtx_id"]:
                raise ValueError("Signing session does not match this deposit coin")
            plan = info["plan"]
            ref_txid, raw_ref_hex = self._sign_coop_or_refund_tx(
                sess, plan, s_user, pk_user32, label="Refund"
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
                    cur, info["vtx_id"], info["outpoint"], ref_txid, raw_ref_hex,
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

    def export_channel_backups(self, body):
        """Exports Station-signed Sovereign Exit Kits & Shachain histories for all active user 2-of-2 accounts."""
        cfg = self._require_req_cfg(body)
        include_raw = parse_opt_bool_flag(body.get("include_raw_tx", True), "include_raw_tx")
        clean_u, _, now_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(), body,
            lambda addr, ts: f"nah_backups_{PROTOCOL_TAG_V}|{addr}|{ts}",
            self.channel_pubkey32,
        )
        self._check_wallet_rate_limits(clean_u, cfg)

        with self.db.read_cursor() as rcur:
            views = self.db.query_channel_views_for_address(
                rcur, clean_u, now_ts, backup_mode=True, cfg=cfg
            )

        backups = []
        for ch_v in views:
            cid = ch_v["channel_id"]
            kit = build_channel_sovereign_exit_kit(
                ch_v, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
            )
            rev_hist = export_station_revocation_history(self._rev_seed32, cid, int(ch_v["state_num"]))
            entry = {
                **project_channel_fields(ch_v),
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
        return {
            "user_address": clean_u,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "exported_at": now_ts,
            "channel_count": len(backups),
            "channels": backups,
            "backup_sig_hex": schnorr_sign(digest, self._channel_priv32).hex(),
        }


__all__ = [
    "MAX_DUAL_OPEN_VAULT_INPUTS", "MAX_USER_DUAL_OPEN_INPUTS",
    "StationAccountsMixin", "build_channel_sovereign_exit_kit",
    "build_cooperative_close_tx", "build_dual_funding_open_tx",
    "build_mirrored_commitments", "compute_1p1c_bidding_cap",
    "plan_optimal_1p1c_child", "rebuild_channel_commitments",
]


if __name__ == "__main__":
    print(f"nah_back_accounts.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
