#!/usr/bin/env python3
"""
nah_back_signing.py (v8.0 — 2-of-2 Commitments, Carrier-Accreting Ceremonies & 1P1C)
Pure-CPU transaction construction, 2-of-2 BIP-327 co-signing, and fee-planning
engine for the nah Micro-Bank Station:
mirrored BIP-431 v3 2-of-2 recovery commitments, zero-secret-nonce-on-disk
State #0 open presigning, stale-backup proof detection (StaleBackupStateError),
anti-jamming and lock-receipt-symmetric locked-payment state transitions,
64-input single-midstate deposit ownership verification, carrier-accreting
(satoshi-piggybacking) shared opens, mutual closes, and withdrawals, exact-fee
bond-safe zero-BTC withdrawals, edict-order recycled output extraction, and
strictly cap-bounded v3 1P1C fee-boost child planning.
Requires Files 1 and 2 (nah_back_keys, nah_back_rules).
"""

import json
import math
import secrets
import time

from nah_back_keys import (
    BEACON_SPK, BIP125_MIN_RBF_DELTA, CARRIER_PEEL_STEADY_SATS,
    COMMIT_BASE_FEE_SATS, CSV_EXIT_BLOCKS, DEFAULT_HTLC_HOLD_FEE_NAH,
    DEFAULT_MAX_BRIDGE_JAM_FEE_NAH, DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS,
    DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS, EXTERNAL_CARRIER_SATS,
    HTLC_CARRIER_SATS, INTERNAL_CARRIER_SATS, MAX_CHANNEL_FUNDING_SATS,
    MAX_CIRCULATING_NAHS, MAX_DUAL_OPEN_FEE_SATS, MAX_FEERATE_SAT_VB,
    MAX_L1_EXIT_FEE_SATS, MAX_P2A_SAT_INPUTS, MAX_SAFE_FEE_SATS,
    MAX_TRUC_CHILD_VBYTES, MAX_USER_SAT_INPUTS_PER_WITHDRAW,
    MAX_WITHDRAW_CHANGE_PACKETS, MIN_CHANNEL_SATS, MIN_CLOSE_FEE_SATS,
    MIN_RELAY_FEERATE_SAT_VB, MIN_WITHDRAW_FEE_SATS,
    OFFCHAIN_SETTLE_CLTV_BUFFER, P2A_ANCHOR_SATS, P2A_SPK, PROTOCOL_TAG_V,
    RUNE_BLOCK, SHACHAIN_MAX_INDEX, STATION_DELAYED_CARRIER_SATS,
    STATION_VERSION, TRUC_TX_VERSION, TapSighashMidstate,
    USER_FEE_JITTER_RATIO, VAULT_EMERGENCY_SATS,
    allocate_runestone_nah_outputs, build_delayed_taproot, build_htlc_taproot,
    build_nah_runestone_spk, compute_taproot_keypath_sighash,
    compute_tx_vsize, derive_station_rev_pair, encode_bech32m_p2tr,
    format_sovereign_exit_kit, lift_x, musig2_key_agg, musig2_nonce_agg,
    musig2_nonce_gen_buf, musig2_partial_sig_agg, musig2_partial_sign_buf,
    musig2_partial_verify, parse_raw_segwit_tx, parse_strict_hex,
    parse_strict_int, schnorr_sign, schnorr_verify, serialize_tx, sha256,
    validate_distinct_pubnonces, validate_standard_l1_funding_envelope,
    verify_funding_runestone_safe, verify_nah_conservation_gate,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    check_rate_limit, compute_htlc_cancel_settlement, safe_pos_float,
    unpulled_route_hold_remaining_sec, validate_ceremony_fee_sats,
    verify_schnorr_auth_payload,
)

# ==============================================================================
# IMMUTABLE TRANSACTION VBYTE & FEE CONSTANTS
# ==============================================================================
P2TR_INPUT_EST_VBYTES = 58
P2TR_OUTPUT_EST_VBYTES = 43
RUNESTONE_EST_VBYTES = 46
TX_OVERHEAD_EST_VBYTES = 11


class StaleBackupStateError(ValueError):
    """Raised when a wallet proves the Station restored from an older backup."""


# === 1. MIRRORED v3 2-OF-2 COMMITMENTS & SOVEREIGN RECOVERY KITS ===
def _normalize_htlc_spec(htlc_spec):
    if not htlc_spec:
        return None
    direction = str(htlc_spec["direction"]).strip().upper()
    if direction not in ("USER_TO_STATION", "STATION_TO_USER"):
        raise ValueError("Locked-payment direction must be outgoing or incoming")
    amt = parse_strict_int(htlc_spec["amount_nah"], "Locked-payment amount", 1, MAX_CIRCULATING_NAHS)
    raw_ph = htlc_spec["payment_hash32"]
    ph32 = bytes(raw_ph) if isinstance(raw_ph, (bytes, bytearray)) else parse_strict_hex(raw_ph, 32, "Payment lock ID")
    if len(ph32) != 32:
        raise ValueError("Payment lock ID must be 32 bytes")
    cltv = parse_strict_int(htlc_spec["cltv_expiry"], "Payment expiry block", RUNE_BLOCK, 10_000_000)
    return {
        "direction": direction,
        "amount_nah": amt,
        "payment_hash32": ph32,
        "cltv_expiry": cltv,
    }


def _build_single_commitment_tx(
    for_user_holder, f_tx, f_vo, f_sats, funding_spk,
    pk_user32, channel_pubkey32, vault_pubkey32,
    u_rev_pub32, st_rev_pub32, u_nah, st_nah, h_spec,
):
    tot_nah = u_nah + st_nah + (int(h_spec["amount_nah"]) if h_spec else 0)
    vault_spk = b"\x51\x20" + bytes(vault_pubkey32)
    user_spk = b"\x51\x20" + bytes(pk_user32)

    h_sats = HTLC_CARRIER_SATS if h_spec is not None else 0
    avail_sats = int(f_sats) - COMMIT_BASE_FEE_SATS - P2A_ANCHOR_SATS - h_sats

    outputs = []
    edicts = []
    if tot_nah > 0:
        outputs.append((0, b""))

    delayed_meta = None
    station_vout = -1

    if for_user_holder:
        st_direct_sats = INTERNAL_CARRIER_SATS if st_nah > 0 else 0
        u_delayed_sats = avail_sats - st_direct_sats
        if u_delayed_sats < EXTERNAL_CARRIER_SATS:
            raise ValueError("Account BTC deposit is too small to cover recovery transaction outputs")

        d_spk, d_leaf, d_ctrl, d_mr = build_delayed_taproot(
            pk_user32, channel_pubkey32, u_rev_pub32, CSV_EXIT_BLOCKS
        )
        d_vo = len(outputs)
        outputs.append((u_delayed_sats, d_spk))
        if u_nah > 0:
            edicts.append((u_nah, d_vo))
        delayed_meta = {
            "vout": d_vo, "sats": u_delayed_sats, "nah_amount": u_nah,
            "spk": d_spk, "leaf_script": d_leaf, "ctrl_block": d_ctrl, "merkle_root": d_mr,
        }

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
            d_spk, d_leaf, d_ctrl, d_mr = build_delayed_taproot(
                channel_pubkey32, pk_user32, st_rev_pub32, CSV_EXIT_BLOCKS
            )
            d_vo = len(outputs)
            outputs.append((st_delayed_sats, d_spk))
            edicts.append((st_nah, d_vo))
            delayed_meta = {
                "vout": d_vo, "sats": st_delayed_sats, "nah_amount": st_nah,
                "spk": d_spk, "leaf_script": d_leaf, "ctrl_block": d_ctrl, "merkle_root": d_mr,
            }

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
    txid, unsigned_hex = serialize_tx(TRUC_TX_VERSION, inputs, outputs, None, 0)
    vsize = compute_tx_vsize(TRUC_TX_VERSION, inputs, outputs, [[b"\x00" * 64]], 0)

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

    agg_x32, _, _, _ = musig2_key_agg(pk_user32, channel_pubkey32)
    funding_spk = b"\x51\x20" + agg_x32
    funding_addr = encode_bech32m_p2tr(agg_x32)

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


def rebuild_channel_commitments(ch_row, channel_pubkey32, vault_pubkey32, rev_seed32):
    cid = ch_row["channel_id"]
    st_num = int(ch_row["state_num"])
    pk_u32 = parse_strict_hex(ch_row["user_pubkey"], 32, "Account public key")
    u_rev32 = parse_strict_hex(ch_row["current_user_rev_pub"], 32, "Balance-cancel public key")
    _, st_rev32 = derive_station_rev_pair(rev_seed32, cid, st_num)
    h_spec = None
    if int(ch_row["htlc_amount_nah"]) > 0:
        h_spec = {
            "direction": ch_row["htlc_direction"],
            "amount_nah": int(ch_row["htlc_amount_nah"]),
            "payment_hash32": bytes.fromhex(ch_row["htlc_hash_hex"]),
            "cltv_expiry": int(ch_row["htlc_cltv_expiry"]),
        }
    return build_mirrored_commitments(
        ch_row["funding_txid"], int(ch_row["funding_vout"]), int(ch_row["funding_sats"]),
        pk_u32, channel_pubkey32, vault_pubkey32, u_rev32, st_rev32,
        int(ch_row["user_nah"]), int(ch_row["station_nah"]), htlc_spec=h_spec,
    )


def preview_commitment_sighashes(
    ch_row, channel_pubkey32, vault_pubkey32, rev_seed32,
    next_user_rev_pub32, new_u_nah, new_st_nah, htlc_spec=None,
):
    cid = ch_row["channel_id"]
    next_st = int(ch_row["state_num"]) + 1
    pk_u32 = parse_strict_hex(ch_row["user_pubkey"], 32, "Account public key")
    _, next_st_rev = derive_station_rev_pair(rev_seed32, cid, next_st)
    pair = build_mirrored_commitments(
        ch_row["funding_txid"], int(ch_row["funding_vout"]), int(ch_row["funding_sats"]),
        pk_u32, channel_pubkey32, vault_pubkey32, bytes(next_user_rev_pub32), next_st_rev,
        new_u_nah, new_st_nah, htlc_spec=htlc_spec,
    )
    return pair["tx_user"]["sighash32"], pair["tx_station"]["sighash32"]


def build_channel_sovereign_exit_kit(ch_view, channel_pubkey32, vault_pubkey32, rev_seed32):
    pair = rebuild_channel_commitments(ch_view, channel_pubkey32, vault_pubkey32, rev_seed32)
    return format_sovereign_exit_kit(pair["tx_user"], channel_pubkey32)


# === 2. 2-OF-2 SESSIONS, STATE #0 CO-SIGNING & ATOMIC STEP TRANSITIONS ===
def sign_open_state0_commitments(pair, channel_priv32, channel_pubkey32, pk_user32, r_u_txu, r_u_txs):
    """Co-signs initial commitments & wipes secret nonces in RAM so zero nonces touch SQLite."""
    sh_u = pair["tx_user"]["sighash32"]
    sh_s = pair["tx_station"]["sighash32"]
    sec_u, pub_st_u = musig2_nonce_gen_buf(channel_priv32, sh_u, pk_user32)
    sec_s, pub_st_s = musig2_nonce_gen_buf(channel_priv32, sh_s, pk_user32)
    try:
        agg_u = musig2_nonce_agg(r_u_txu, pub_st_u)
        agg_s = musig2_nonce_agg(r_u_txs, pub_st_s)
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


def verify_and_sign_state0_confirm(pair, draft, sig_tx_u64, s_u_txs, pk_user32, channel_pubkey32):
    agg_pk = pair["agg_pubkey32"]
    tx_u = pair["tx_user"]
    tx_s = pair["tx_station"]
    if not schnorr_verify(tx_u["sighash32"], agg_pk, bytes(sig_tx_u64)):
        raise ValueError("Combined 2-of-2 signature on your initial recovery transaction failed verification")

    txs_open = draft.get("tx_station_open") if isinstance(draft, dict) else None
    if not isinstance(txs_open, dict):
        raise ValueError("Account open draft signing state is missing — prepare a new account open")

    r_u_txs = parse_strict_hex(txs_open.get("user_pubnonce66_hex"), 66, "Your one-time signing code")
    agg_s = parse_strict_hex(txs_open.get("aggnonce66_hex"), 66, "Combined one-time signing code")
    s_st_s = int.from_bytes(
        parse_strict_hex(txs_open.get("station_partial_sig_hex"), 32, "Station partial signature"), "big"
    )
    if not musig2_partial_verify(s_u_txs, r_u_txs, pk_user32, channel_pubkey32, agg_s, tx_s["sighash32"]):
        raise ValueError("Your partial signature on the initial Station transaction failed verification")

    sig_tx_s64 = musig2_partial_sig_agg(s_u_txs, s_st_s, agg_s, agg_pk, tx_s["sighash32"])
    _, signed_u_hex = serialize_tx(tx_u["version"], tx_u["inputs"], tx_u["outputs"], [[bytes(sig_tx_u64)]], 0)
    _, signed_s_hex = serialize_tx(tx_s["version"], tx_s["inputs"], tx_s["outputs"], [[sig_tx_s64]], 0)
    return signed_u_hex, signed_s_hex


def verify_stale_proof_session_request(
    cid, current_state_num, user_addr, pk_user32, body,
    addr_buckets, limit_per_min, rev_seed32, channel_pubkey32,
):
    known_raw = body.get("known_state_num") if body.get("known_state_num") is not None else body.get("client_state_num")
    known_st = parse_strict_int(known_raw, "Known account update number", 0, SHACHAIN_MAX_INDEX)
    st_rev_hex = parse_strict_hex(
        body.get("station_revocation_pubkey_hex"), 32, "Station balance-cancel public key"
    ).hex()

    verify_schnorr_auth_payload(
        pk_user32, body,
        lambda ts: f"nah_session_{PROTOCOL_TAG_V}|STALE_PROOF|{cid}|{known_st}|{st_rev_hex}|{ts}",
        channel_pubkey32,
    )
    check_rate_limit(addr_buckets, user_addr, limit_per_min)

    if known_st <= int(current_state_num):
        return {
            "channel_id": cid,
            "stale_backup_detected": False,
            "station_state_num": int(current_state_num),
        }

    _, exp_pub = derive_station_rev_pair(rev_seed32, cid, known_st)
    if bytes.fromhex(st_rev_hex) != exp_pub:
        raise ValueError("Provided Station balance-cancel key does not match that update number")

    raise StaleBackupStateError(
        f"This 2-of-2 account ({cid}) is ahead of the Station's restored backup "
        f"(your update #{known_st} vs Station update #{current_state_num}) — account paused after a "
        f"Station backup restore for your safety; withdraw directly on Bitcoin using your saved recovery file"
    )


def create_single_sig_musig_session(
    purpose, target_id, user_addr, pk_user32, body, addr_buckets, limit_per_min,
    nonce_ring, session_pool, channel_priv32, channel_id, channel_pubkey32,
):
    purp = str(purpose).strip().upper()
    sh32 = parse_strict_hex(body.get("target_sighash_hex"), 32, "Transaction signature check value")
    r_u66 = parse_strict_hex(body.get("user_pubnonce66_hex"), 66, "Your one-time signing code")

    verify_schnorr_auth_payload(
        pk_user32, body,
        lambda ts: f"nah_session_{PROTOCOL_TAG_V}|{purp}|{target_id}|{sh32.hex()}|{r_u66.hex()}|{ts}",
        channel_pubkey32,
    )
    check_rate_limit(addr_buckets, user_addr, limit_per_min)
    nonce_ring.register(pk_user32, r_u66)

    sec_buf, pub_st66 = musig2_nonce_gen_buf(channel_priv32, sh32, pk_user32)
    try:
        agg66 = musig2_nonce_agg(r_u66, pub_st66)
    except BaseException:
        zero_wipe_bytes(sec_buf)
        raise

    sid = secrets.token_hex(16)
    session_pool.put(
        sid, purp,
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


def create_state_step_musig_session(
    cid, expected_next_state, user_addr, pk_user32, body, addr_buckets, limit_per_min,
    nonce_ring, session_pool, channel_priv32, rev_seed32, channel_pubkey32,
):
    req_next = parse_strict_int(body.get("next_state_num"), "Next account update number", 1, SHACHAIN_MAX_INDEX)
    sh_u = parse_strict_hex(body.get("sighash_tx_user_hex"), 32, "Your transaction signature check value")
    sh_s = parse_strict_hex(body.get("sighash_tx_station_hex"), 32, "Station transaction signature check value")
    r_u_txu = parse_strict_hex(body.get("user_pubnonce_tx_user_hex"), 66, "One-time signing code for your transaction")
    r_u_txs = parse_strict_hex(body.get("user_pubnonce_tx_station_hex"), 66, "One-time signing code for Station transaction")
    validate_distinct_pubnonces(r_u_txu, r_u_txs)

    verify_schnorr_auth_payload(
        pk_user32, body,
        lambda ts: (
            f"nah_session_{PROTOCOL_TAG_V}|STATE_STEP|{cid}|{req_next}|"
            f"{sh_u.hex()}|{sh_s.hex()}|{r_u_txu.hex()}|{r_u_txs.hex()}|{ts}"
        ),
        channel_pubkey32,
    )
    check_rate_limit(addr_buckets, user_addr, limit_per_min)

    exp_next = int(expected_next_state)
    if req_next != exp_next:
        raw_known_pub = body.get("known_station_revocation_pubkey_hex")
        if req_next > exp_next and raw_known_pub:
            known_pub = parse_strict_hex(raw_known_pub, 32, "Known Station balance-cancel key")
            _, exp_pub = derive_station_rev_pair(rev_seed32, cid, req_next - 1)
            if known_pub == exp_pub:
                raise StaleBackupStateError(
                    f"This 2-of-2 account ({cid}) is ahead of the Station's restored backup "
                    f"(your update #{req_next - 1} vs Station update #{exp_next - 1}) — account paused after a "
                    f"Station backup restore for your safety; withdraw directly on Bitcoin using your saved recovery file"
                )
        raise ValueError(
            f"Account update number mismatch (expected update #{exp_next}, got #{req_next}) — refresh your wallet"
        )

    if sh_u == sh_s:
        raise ValueError("Your transaction and the Station transaction cannot share the same signature check value")
    nonce_ring.register(pk_user32, r_u_txu, r_u_txs)

    sec_u, pub_st_u = musig2_nonce_gen_buf(channel_priv32, sh_u, pk_user32)
    sec_s, pub_st_s = musig2_nonce_gen_buf(channel_priv32, sh_s, pk_user32)
    try:
        agg_u = musig2_nonce_agg(r_u_txu, pub_st_u)
        agg_s = musig2_nonce_agg(r_u_txs, pub_st_s)
    except BaseException:
        zero_wipe_bytes(sec_u)
        zero_wipe_bytes(sec_s)
        raise

    _, next_st_rev_pub = derive_station_rev_pair(rev_seed32, cid, exp_next)
    sid = secrets.token_hex(16)
    session_pool.put(
        sid, "STATE_STEP",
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
        "tx_user": {
            "station_pubnonce66_hex": pub_st_u.hex(),
            "aggnonce66_hex": agg_u.hex(),
        },
        "tx_station": {
            "station_pubnonce66_hex": pub_st_s.hex(),
            "aggnonce66_hex": agg_s.hex(),
        },
    }


def pop_and_parse_step_session(session_pool, body):
    if not isinstance(body, dict):
        raise ValueError("Request body must be a JSON object")
    sid = parse_strict_hex(body.get("session_id"), 16, "Signing session ID").hex()
    sess = session_pool.pop(sid, "STATE_STEP")
    try:
        cid = parse_strict_hex(body.get("channel_id"), 16, "2-of-2 account ID").hex()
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
            body.get("prev_user_revocation_secret_hex"), 32, "Previous balance-cancel secret"
        )
        next_u_rev = parse_strict_hex(
            body.get("next_user_revocation_pubkey_hex"), 32, "Next balance-cancel public key"
        )
        if lift_x(next_u_rev) is None:
            raise ValueError("Invalid next balance-cancel public key")
        return sess, cid, s_u_txu, s_u_txs, prev_u_rev, next_u_rev
    except BaseException:
        session_pool.wipe_entry(sess)
        raise


def _extract_revoked_user_outputs_json(tx_user_dict, station_nah):
    items = []
    dm = tx_user_dict["delayed_meta"]
    items.append({
        "kind": "DELAYED",
        "vout": int(dm["vout"]),
        "sats": int(dm["sats"]),
        "nah_amount": int(dm["nah_amount"]),
        "spk_hex": dm["spk"].hex(),
        "merkle_root_hex": dm["merkle_root"].hex(),
    })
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


def verify_and_sign_commitment_step(
    ch_snap, sess, channel_priv32, channel_pubkey32, vault_pubkey32, rev_seed32,
    prev_u_rev, next_u_rev, s_u_txu, s_u_txs, new_u_nah, new_st_nah, new_htlc_spec,
):
    cid = ch_snap["channel_id"]
    cur_state = int(ch_snap["state_num"])
    next_state = cur_state + 1
    if int(sess.get("next_state_num", -1)) != next_state:
        raise ValueError(
            f"Account update number mismatch (expected update #{next_state}) — refresh your wallet"
        )

    h_norm = _normalize_htlc_spec(new_htlc_spec)
    h_amt = int(h_norm["amount_nah"]) if h_norm is not None else 0
    if int(new_u_nah) < 0 or int(new_st_nah) < 0:
        raise ValueError("Account balance cannot become negative")
    if (int(new_u_nah) + int(new_st_nah) + h_amt) != int(ch_snap["total_nah"]):
        raise ValueError("Updated 2-of-2 account balances do not conserve total account nah")

    if xonly_pubkey_from_priv(prev_u_rev) != bytes.fromhex(ch_snap["current_user_rev_pub"]):
        raise ValueError("Previous balance-cancel secret does not match the current account state")

    pk_user32 = bytes.fromhex(ch_snap["user_pubkey"])
    prev_pair = rebuild_channel_commitments(ch_snap, channel_pubkey32, vault_pubkey32, rev_seed32)
    rev_outs_json = _extract_revoked_user_outputs_json(prev_pair["tx_user"], int(ch_snap["station_nah"]))

    prev_st_rev_sec, _ = derive_station_rev_pair(rev_seed32, cid, cur_state)
    _, next_st_rev_pub = derive_station_rev_pair(rev_seed32, cid, next_state)
    new_pair = build_mirrored_commitments(
        ch_snap["funding_txid"], int(ch_snap["funding_vout"]), int(ch_snap["funding_sats"]),
        pk_user32, channel_pubkey32, vault_pubkey32, next_u_rev, next_st_rev_pub,
        int(new_u_nah), int(new_st_nah), htlc_spec=h_norm,
    )

    su_ctx = sess["tx_user"]
    ss_ctx = sess["tx_station"]
    sh_u = new_pair["tx_user"]["sighash32"]
    sh_s = new_pair["tx_station"]["sighash32"]
    if sh_u != su_ctx["sighash32"] or sh_s != ss_ctx["sighash32"]:
        raise ValueError("Prepared transaction amounts or expiry do not match the requested signing session")

    if not musig2_partial_verify(
        s_u_txu, su_ctx["user_pubnonce66"], pk_user32, channel_pubkey32, su_ctx["aggnonce66"], sh_u
    ):
        raise ValueError("Your partial signature on your updated transaction failed verification")
    if not musig2_partial_verify(
        s_u_txs, ss_ctx["user_pubnonce66"], pk_user32, channel_pubkey32, ss_ctx["aggnonce66"], sh_s
    ):
        raise ValueError("Your partial signature on the updated Station transaction failed verification")

    agg_pk = new_pair["agg_pubkey32"]
    _, _, s_st_u = musig2_partial_sign_buf(
        sh_u, channel_priv32, su_ctx["secnonce64"], su_ctx["aggnonce66"], channel_pubkey32, pk_user32
    )
    _, _, s_st_s = musig2_partial_sign_buf(
        sh_s, channel_priv32, ss_ctx["secnonce64"], ss_ctx["aggnonce66"], channel_pubkey32, pk_user32
    )
    sig_u64 = musig2_partial_sig_agg(s_u_txu, s_st_u, su_ctx["aggnonce66"], agg_pk, sh_u)
    sig_s64 = musig2_partial_sig_agg(s_u_txs, s_st_s, ss_ctx["aggnonce66"], agg_pk, sh_s)

    tx_u = new_pair["tx_user"]
    tx_s = new_pair["tx_station"]
    _, signed_u_hex = serialize_tx(tx_u["version"], tx_u["inputs"], tx_u["outputs"], [[sig_u64]], 0)
    _, signed_s_hex = serialize_tx(tx_s["version"], tx_s["inputs"], tx_s["outputs"], [[sig_s64]], 0)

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
            "sovereign_exit_kit": format_sovereign_exit_kit(tx_u, channel_pubkey32),
        },
    }


def verify_and_sign_coop_or_refund_tx(
    sess, plan, s_user, pk_user32, channel_priv32, channel_pubkey32, label="Close"
):
    sh32 = plan["sighash32"]
    if sh32 != sess.get("sighash32") or bytes(pk_user32) != sess.get("user_pubkey32"):
        raise ValueError(f"{label} fee or destination does not match the prepared signing session")
    if not musig2_partial_verify(
        s_user, sess["user_pubnonce66"], pk_user32, channel_pubkey32, sess["aggnonce66"], sh32
    ):
        raise ValueError(f"Your partial signature on the {label.lower()} transaction failed verification")
    agg_pk, _, s_st = musig2_partial_sign_buf(
        sh32, channel_priv32, sess["secnonce64"], sess["aggnonce66"], channel_pubkey32, pk_user32
    )
    sig64 = musig2_partial_sig_agg(s_user, s_st, sess["aggnonce66"], agg_pk, sh32)
    txid, raw_hex = serialize_tx(2, plan["inputs"], plan["outputs"], [[sig64]], 0)
    return txid, raw_hex


def plan_channel_pocket_refill(ch_snap, amount_nah, inbound_reserved_nah):
    if int(ch_snap["htlc_amount_nah"]) > 0:
        raise ValueError("Finish or cancel the pending locked payment on this account before refilling")
    amt = int(amount_nah)
    room = int(ch_snap["station_nah"]) - max(0, int(inbound_reserved_nah))
    if amt <= 0 or amt > room:
        raise ValueError("Not enough free receiving room on this 2-of-2 account to refill that amount")
    return int(ch_snap["user_nah"]) + amt, int(ch_snap["station_nah"]) - amt


def plan_htlc_collapse_transition(
    ch_snap, rt_row, resolution, pre_bytes, btc_tip,
    hold_fee_nah=DEFAULT_HTLC_HOLD_FEE_NAH, max_jam_fee_nah=DEFAULT_MAX_BRIDGE_JAM_FEE_NAH,
    can_credit_jam_pocket=True, now_ts=None, has_active_downstream_htlc=False,
):
    """Validates locked-payment claim or refund transitions with anti-jamming & lock-receipt symmetry."""
    res = str(resolution).strip().upper()
    h_dir = ch_snap["htlc_direction"]
    h_amt = int(ch_snap["htlc_amount_nah"])
    h_hash = str(ch_snap["htlc_hash_hex"]).strip().lower()
    h_cltv = int(ch_snap["htlc_cltv_expiry"])
    u_nah = int(ch_snap["user_nah"])
    st_nah = int(ch_snap["station_nah"])
    tip = int(btc_tip or 0)
    rcid = str(rt_row["recipient_channel_id"] or "").strip()

    if res == "SETTLE":
        eff_pre_b = bytes(pre_bytes) if pre_bytes is not None else (
            bytes.fromhex(rt_row["preimage_hex"]) if rt_row["preimage_hex"] else b""
        )
        if len(eff_pre_b) != 32 or sha256(eff_pre_b).hex() != h_hash:
            raise ValueError("Payment unlock code does not match this locked payment")

        already_settled = bool(rt_row["preimage_hex"])
        if not already_settled:
            if rt_row["route_status"] in ("CANCELLED", "DOWNSTREAM_TIMED_OUT"):
                raise ValueError("Locked payment window expired before it was claimed")
            if h_dir == "STATION_TO_USER":
                if tip < RUNE_BLOCK or (tip + OFFCHAIN_SETTLE_CLTV_BUFFER) > h_cltv:
                    raise ValueError("Locked payment claim window has expired")
            else:
                if rcid != "":
                    raise ValueError("Recipient 2-of-2 account must claim this locked payment with the unlock code first")
                if rt_row["route_status"] != "DOWNSTREAM_LOCKED":
                    raise ValueError("Cross-Station connector has not locked the destination payment yet")
                eff_down = int(rt_row["downstream_cltv"]) if int(rt_row["downstream_cltv"]) > 0 else h_cltv
                if tip < RUNE_BLOCK or (tip + OFFCHAIN_SETTLE_CLTV_BUFFER) > eff_down:
                    raise ValueError("Locked payment claim window has expired")

        if h_dir == "USER_TO_STATION":
            return u_nah, (st_nah + h_amt), eff_pre_b.hex()
        return (u_nah + h_amt), st_nah, eff_pre_b.hex()

    if rt_row["preimage_hex"] or rt_row["route_status"] == "SETTLED":
        raise ValueError("Locked payment was already claimed by the recipient and cannot be cancelled")

    if h_dir == "USER_TO_STATION":
        if has_active_downstream_htlc:
            raise ValueError("Locked payment is still active on the recipient's 2-of-2 account until its expiry block")
        if rt_row["route_status"] == "DOWNSTREAM_LOCKED" and rcid != "":
            raise ValueError(
                "Locked payment is committed to the recipient's 2-of-2 account until Bitcoin timeout recovery completes"
            )
        eff_down = int(rt_row["downstream_cltv"]) if int(rt_row["downstream_cltv"]) > 0 else h_cltv
        cur_ts = int(time.time()) if now_ts is None else int(now_ts)

        if rt_row["route_status"] in ("CANCELLED", "DOWNSTREAM_TIMED_OUT"):
            can_cancel = True
        elif rt_row["route_status"] == "UPSTREAM_LOCKED":
            rem_hold = unpulled_route_hold_remaining_sec(rt_row, tip, cur_ts)
            if rem_hold > 0:
                raise ValueError(f"Recipient pickup window is still active ({rem_hold}s remaining)")
            can_cancel = True
        elif rcid == "" and tip >= RUNE_BLOCK and (tip >= eff_down or tip >= h_cltv):
            can_cancel = True
        else:
            can_cancel = False

        if not can_cancel:
            raise ValueError("Locked payment is still active with the recipient until its expiry block")

        is_acked_to = bool(rt_row["dest_station_url"] and rt_row["lock_ack_json"])
        terms = compute_htlc_cancel_settlement(
            h_amt, int(rt_row["bridge_fee_nah"]),
            is_acked_bridge_timeout=is_acked_to,
            hold_fee_nah=hold_fee_nah, max_jam_fee_nah=max_jam_fee_nah,
            can_credit_jam_pocket=can_credit_jam_pocket,
        )
        ref_u = int(terms["sender_refund_nah"])
        return (u_nah + ref_u), (st_nah + (h_amt - ref_u)), ""

    # STATION_TO_USER: allow 0-second voluntary release ONLY when no destination lock receipt was issued
    r_keys = rt_row.keys() if hasattr(rt_row, "keys") else ()
    has_lock_ack = bool(
        (int(rt_row["lock_ack_issued"]) if "lock_ack_issued" in r_keys else 0)
        or str(rt_row["lock_ack_json"] or "").strip()
    )
    if has_lock_ack and (tip < RUNE_BLOCK or tip < h_cltv):
        raise ValueError(
            "Locked payment with an active lock receipt cannot be released before its expiry block"
        )
    return u_nah, (st_nah + h_amt), ""


# === 3. CARRIER-ACCRETING BITCOIN L1 CEREMONY BUILDERS, DEPOSITS & WITHDRAWALS ===
def compute_user_ceremony_min_fee_sats(
    vsize, half_hr_rate, min_mempool_rate=MIN_RELAY_FEERATE_SAT_VB,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, floor_sats=MIN_CLOSE_FEE_SATS,
):
    vb = max(1, int(vsize))
    relay_fl = max(0.1, float(min_relay_feerate))
    mem_fl = max(relay_fl, float(min_mempool_rate or relay_fl))
    jitter_rate = max(mem_fl, float(half_hr_rate) * USER_FEE_JITTER_RATIO)
    return max(int(floor_sats), int(math.ceil(vb * jitter_rate)))


def _split_vault_withdraw_change_amounts(change_nah, max_packets):
    rem = int(change_nah)
    if rem <= 0:
        return []
    if max_packets >= 2 and rem >= 200_000:
        half = rem // 2
        return [half, rem - half]
    return [rem]


def will_ceremony_peel_sats(
    rail, vault_nah_list=(), target_nah=0, station_fee_sats=0,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    """Predicts whether a carrier-accreting ceremony will peel a standalone plain-BTC Vault output."""
    r = str(rail or "").strip().upper()
    peel_min = max(INTERNAL_CARRIER_SATS, int(peel_threshold_sats))
    st_f = max(0, int(station_fee_sats))

    if r == "COOP_CLOSE":
        return bool(int(target_nah) > 0 and st_f >= peel_min)

    v_list = list(vault_nah_list or ())
    if not v_list:
        return False
    v_in_nah = sum(int(v["nah_amount"]) for v in v_list)
    v_in_sats = sum(int(v["sats_value"]) for v in v_list)
    v_chg_nah = v_in_nah - max(0, int(target_nah))
    if v_chg_nah <= 0:
        return False

    if r == "DUAL_OPEN":
        v_recycle = max(0, v_in_sats - INTERNAL_CARRIER_SATS) + st_f
        return v_recycle >= peel_min
    if r == "POCKET_WITHDRAW":
        max_pkts = min(
            MAX_WITHDRAW_CHANGE_PACKETS, len(v_list), max(1, v_in_sats // INTERNAL_CARRIER_SATS)
        )
        chg_cnt = len(_split_vault_withdraw_change_amounts(v_chg_nah, max_pkts))
        v_recycle = max(0, v_in_sats - chg_cnt * INTERNAL_CARRIER_SATS) + st_f
        return v_recycle >= peel_min
    return False


def estimate_l1_ceremony_fee_quote(
    rail, feerate_sat_vb, vault_input_count=1, user_input_count=1,
    has_station_nah=True, station_fee_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, peel_sat_output=False,
):
    """Budgets exact vbytes per ceremony rail under satoshi piggybacking (including zero-BTC Vault change)."""
    r = str(rail or "").strip().upper()
    v_ins = max(1, int(vault_input_count))
    u_ins = max(1, int(user_input_count))
    st_f = max(0, int(station_fee_sats))
    peel = 1 if bool(peel_sat_output) else 0
    rate = min(MAX_FEERATE_SAT_VB, max(0.1, float(min_relay_feerate), float(safe_pos_float(feerate_sat_vb, 1.5))))

    if r == "DUAL_OPEN":
        n_ins = v_ins + u_ins
        n_outs = 4 + peel
        has_rs, floor_s = True, MIN_CLOSE_FEE_SATS
    elif r == "POCKET_WITHDRAW":
        n_ins = v_ins + u_ins
        chg_pkts = 2 if v_ins >= 2 else 1
        n_outs = 2 + chg_pkts + peel
        has_rs, floor_s = True, MIN_WITHDRAW_FEE_SATS
    elif r == "SPONSORED_WITHDRAW":
        n_ins = v_ins + u_ins
        chg_pkts = 2 if v_ins >= 2 else 1
        n_outs = 3 + chg_pkts
        has_rs, floor_s = True, MIN_WITHDRAW_FEE_SATS
    elif r == "COOP_CLOSE":
        n_ins = 1
        if has_station_nah:
            n_outs = 2 + (1 if (peel and st_f >= INTERNAL_CARRIER_SATS) else 0)
        else:
            n_outs = 1 + (1 if st_f >= INTERNAL_CARRIER_SATS else 0)
        has_rs, floor_s = True, MIN_CLOSE_FEE_SATS
    elif r == "REFUND":
        n_ins, n_outs, has_rs, floor_s = 1, 1, True, MIN_CLOSE_FEE_SATS
    else:
        n_ins, n_outs, has_rs, floor_s = u_ins, 3, True, MIN_CLOSE_FEE_SATS

    est_vb = (
        TX_OVERHEAD_EST_VBYTES
        + n_ins * P2TR_INPUT_EST_VBYTES
        + n_outs * P2TR_OUTPUT_EST_VBYTES
        + (RUNESTONE_EST_VBYTES if has_rs else 0)
    )
    rec_fee = max(floor_s, int(math.ceil(est_vb * rate)))
    return {
        "estimated_vsize": est_vb,
        "feerate_sat_vb": round(rate, 3),
        "recommended_fee_sats": rec_fee,
    }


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

    agg_x32, _, _, _ = musig2_key_agg(pk_user32, channel_pubkey32)
    funding_spk = b"\x51\x20" + agg_x32
    user_spk = b"\x51\x20" + bytes(pk_user32)
    vault_spk = b"\x51\x20" + bytes(vault_pubkey32)

    v_in_nah = sum(int(v["nah_amount"]) for v in v_list)
    v_in_sats = sum(int(v["sats_value"]) for v in v_list)
    u_in_nah = sum(int(u["nah_amount"]) for u in verified_u_ins)
    u_in_sats = sum(int(u["sats_value"]) for u in verified_u_ins)

    if v_in_nah < g_nah_i:
        raise ValueError("Selected Station Vault coins do not cover requested receiving room")
    if u_in_nah < u_nah_i:
        raise ValueError("Selected wallet coins do not cover your nah deposit")

    v_chg_nah = v_in_nah - g_nah_i
    u_chg_nah = u_in_nah - u_nah_i
    v_nah_carrier = INTERNAL_CARRIER_SATS if v_chg_nah > 0 else 0
    if v_in_sats < v_nah_carrier:
        raise ValueError("Vault coin BTC balance is below 330-sat safety floor")
    v_rem_sats = v_in_sats - v_nah_carrier
    v_recycle_sats = v_rem_sats + st_fee

    u_nah_carrier = EXTERNAL_CARRIER_SATS if u_chg_nah > 0 else 0
    u_rem_sats = u_in_sats - ch_sats_i - u_nah_carrier - st_fee - fee_i
    if u_rem_sats < 0:
        raise ValueError("Selected wallet coins do not cover account BTC deposit plus fees")

    inputs = []
    for v in v_list:
        inputs.append((str(v["txid"]).lower(), int(v["vout"]), int(v["sats_value"]), vault_spk, 0xFFFFFFFD))
    for u in verified_u_ins:
        inputs.append((str(u["txid"]).lower(), int(u["vout"]), int(u["sats_value"]), user_spk, 0xFFFFFFFD))

    tot_ch_nah = u_nah_i + g_nah_i
    outputs = [(0, b""), (ch_sats_i, funding_spk)]
    edicts = [(tot_ch_nah, 1)]

    if u_chg_nah > 0:
        vo_un = len(outputs)
        outputs.append((EXTERNAL_CARRIER_SATS, user_spk))
        edicts.append((u_chg_nah, vo_un))

    v_nah_out = None
    vo_vn = -1
    if v_chg_nah > 0:
        vo_vn = len(outputs)
        outputs.append((INTERNAL_CARRIER_SATS, vault_spk))
        edicts.append((v_chg_nah, vo_vn))
        v_nah_out = {"vout": vo_vn, "nah_amount": v_chg_nah, "sats_value": INTERNAL_CARRIER_SATS}

    v_sat_out = None
    user_paid_fee = fee_i + (0 if u_rem_sats >= EXTERNAL_CARRIER_SATS else u_rem_sats)
    eff_fee = user_paid_fee

    # Carrier accretion: piggyback harvested sats onto v_nah_out until peel_min is reached
    if vo_vn >= 0:
        if v_recycle_sats >= peel_min:
            vo_vs = len(outputs)
            outputs.append((v_recycle_sats, vault_spk))
            v_sat_out = {"vout": vo_vs, "sats_value": v_recycle_sats}
        elif v_recycle_sats > 0:
            new_carrier = INTERNAL_CARRIER_SATS + v_recycle_sats
            outputs[vo_vn] = (new_carrier, vault_spk)
            v_nah_out["sats_value"] = new_carrier
    elif v_recycle_sats >= INTERNAL_CARRIER_SATS:
        vo_vs = len(outputs)
        outputs.append((v_recycle_sats, vault_spk))
        v_sat_out = {"vout": vo_vs, "sats_value": v_recycle_sats}
    else:
        eff_fee += v_recycle_sats

    if u_rem_sats >= EXTERNAL_CARRIER_SATS:
        outputs.append((u_rem_sats, user_spk))

    outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))
    verify_nah_conservation_gate(outputs, v_in_nah + u_in_nah, internal_spk=vault_spk)

    mid = TapSighashMidstate(2, inputs, outputs, 0)
    sh_all = [compute_taproot_keypath_sighash(2, inputs, outputs, i, 0, midstate=mid).hex() for i in range(len(inputs))]
    v_cnt = len(v_list)
    txid, unsigned_hex = serialize_tx(2, inputs, outputs, None, 0)
    vsize = compute_tx_vsize(2, inputs, outputs, [[b"\x00" * 64] for _ in inputs], 0)
    min_req = int(math.ceil(vsize * max(0.1, float(min_relay_feerate))))
    if user_paid_fee < min_req:
        raise ValueError(
            f"Account open network fee ({user_paid_fee} sats) is below the minimum Bitcoin network fee ({min_req} sats)"
        )

    return {
        "txid": txid,
        "unsigned_hex": unsigned_hex,
        "inputs": inputs,
        "outputs": outputs,
        "vsize": vsize,
        "effective_fee_sats": eff_fee,
        "user_paid_fee_sats": user_paid_fee,
        "station_fee_sats": st_fee,
        "sighashes_station": sh_all[:v_cnt],
        "sighashes_user": sh_all[v_cnt:],
        "vault_nah_change_output": v_nah_out,
        "vault_sat_recycle_output": v_sat_out,
    }


def verify_and_assemble_signed_dual_open(ch_snap, draft, raw_user_sigs, pk_user32, vault_priv32):
    sh_st = draft.get("sighashes_station") or []
    sh_u = draft.get("sighashes_user") or []
    if not isinstance(raw_user_sigs, list) or len(raw_user_sigs) != len(sh_u) or not sh_u:
        raise ValueError(f"Expected {len(sh_u)} wallet funding signatures")

    user_wits = []
    for sig_h, sh_h in zip(raw_user_sigs, sh_u):
        sig64 = parse_strict_hex(sig_h, 64, "Wallet funding signature")
        if not schnorr_verify(bytes.fromhex(sh_h), bytes(pk_user32), sig64):
            raise ValueError("Wallet funding signature failed verification")
        user_wits.append([sig64])

    st_wits = [[schnorr_sign(bytes.fromhex(sh_h), vault_priv32)] for sh_h in sh_st]
    ins = [(t, int(v), int(val), bytes.fromhex(spk_h), int(sq)) for t, v, val, spk_h, sq in draft["inputs"]]
    outs = [(int(val), bytes.fromhex(spk_h)) for val, spk_h in draft["outputs"]]
    txid, raw_hex = serialize_tx(2, ins, outs, st_wits + user_wits, 0)
    if txid != str(ch_snap["funding_txid"]).lower():
        raise ValueError("Assembled funding transaction ID does not match prepared account")
    return raw_hex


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

    agg_x32, _, _, _ = musig2_key_agg(pk_user32, channel_pubkey32)
    funding_spk = b"\x51\x20" + agg_x32
    user_spk = b"\x51\x20" + bytes(pk_user32)
    vault_spk = b"\x51\x20" + bytes(vault_pubkey32)

    st_nah_sats = ((INTERNAL_CARRIER_SATS if internal_station_payout else EXTERNAL_CARRIER_SATS) if st_nah > 0 else 0)
    st_fee_sats = st_fee if st_fee >= INTERNAL_CARRIER_SATS else 0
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

    v_nah_out = None
    v_sat_out = None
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
    txid, unsigned_hex = serialize_tx(2, inputs, outputs, None, 0)
    vsize = compute_tx_vsize(2, inputs, outputs, [[b"\x00" * 64]], 0)
    min_req = int(math.ceil(vsize * max(0.1, float(min_relay_feerate))))
    if eff_fee < min_req:
        raise ValueError(
            f"Close network fee ({eff_fee} sats) is below the minimum Bitcoin network fee ({min_req} sats)"
        )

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


def verify_and_extract_l1_deposit_tx(
    raw_hex, dep_vout, amount_nah, vault_pubkey32,
    current_height=0, current_time=0, parsed_tx=None,
):
    parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
    validate_standard_l1_funding_envelope(
        parsed, current_height=current_height, current_time=current_time,
        label="Deposit transaction",
    )
    vo = parse_strict_int(dep_vout, "Deposit output number", 0, len(parsed["outputs"]) - 1)
    amt = parse_strict_int(amount_nah, "Deposit amount", 1, MAX_CIRCULATING_NAHS)
    sats_v, spk_b = parsed["outputs"][vo]
    vault_spk = b"\x51\x20" + bytes(vault_pubkey32)
    if bytes(spk_b) != vault_spk:
        raise ValueError("Deposit output does not pay this Station's Vault address")
    if int(sats_v) < INTERNAL_CARRIER_SATS:
        raise ValueError(f"Deposit output BTC balance ({sats_v} sats) must be at least {INTERNAL_CARRIER_SATS} sats")
    verify_funding_runestone_safe(parsed["outputs"], vo, amt)
    return {
        "txid": parsed["txid"],
        "vout": vo,
        "amount_nah": amt,
        "sats_value": int(sats_v),
        "inputs": parsed["inputs"],
        "input0_txid": parsed["inputs"][0][0],
        "input0_vout": int(parsed["inputs"][0][1]),
    }


def find_verified_deposit_owner_input(raw_tx_hex, pk_depositor32, prevouts, parsed_tx=None):
    """Scans up to 64 inputs with one shared BIP-341 midstate to prove wallet coin ownership."""
    parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=False)
    ins_raw = parsed["inputs"]
    if len(prevouts) != len(ins_raw):
        raise ValueError("Deposit input coin count mismatch")
    target_spk = b"\x51\x20" + bytes(pk_depositor32)
    full_ins = [
        (in_tx, int(in_vo), int(prevouts[i][0]), bytes(prevouts[i][1]), int(seq))
        for i, (in_tx, in_vo, seq) in enumerate(ins_raw)
    ]
    mid = TapSighashMidstate(parsed["version"], full_ins, parsed["outputs"], parsed["locktime"])

    for idx, (in_tx, in_vo, _, spk_b, _) in enumerate(full_ins):
        if spk_b != target_spk:
            continue
        wit = parsed["witnesses"][idx]
        if len(wit) != 1 or len(wit[0]) not in (64, 65):
            continue
        if len(wit[0]) == 64:
            sig64, ht = wit[0], 0x00
        elif wit[0][64] == 0x01:
            sig64, ht = wit[0][:64], 0x01
        else:
            continue
        sh32 = compute_taproot_keypath_sighash(
            parsed["version"], full_ins, parsed["outputs"], idx,
            parsed["locktime"], hash_type=ht, midstate=mid,
        )
        if schnorr_verify(sh32, bytes(pk_depositor32), sig64):
            return idx, in_tx, int(in_vo)

    raise ValueError("Deposit transaction must spend at least one coin signed by your wallet address")


def build_vault_withdraw_tx(
    v_list, verified_u_sats, pk_user32, vault_pubkey32,
    amount_nah, fee_sats, station_fee_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    amt = parse_strict_int(amount_nah, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
    fee_i = parse_strict_int(fee_sats, "Bitcoin network fee", MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS)
    st_fee = validate_ceremony_fee_sats(station_fee_sats, "Bitcoin withdrawal service fee", MAX_L1_EXIT_FEE_SATS)
    peel_min = max(INTERNAL_CARRIER_SATS, int(peel_threshold_sats))

    user_spk = b"\x51\x20" + bytes(pk_user32)
    vault_spk = b"\x51\x20" + bytes(vault_pubkey32)
    v_in_nah = sum(int(v["nah_amount"]) for v in v_list)
    v_in_sats = sum(int(v["sats_value"]) for v in v_list)
    u_in_sats = sum(int(u["sats_value"]) for u in verified_u_sats)
    if v_in_nah < amt:
        raise ValueError("Selected Station Vault coins do not cover withdrawal amount")

    v_chg_nah = v_in_nah - amt
    max_chg_pkts = min(
        MAX_WITHDRAW_CHANGE_PACKETS, max(1, len(v_list)), max(1, v_in_sats // INTERNAL_CARRIER_SATS)
    )
    chg_amts = _split_vault_withdraw_change_amounts(v_chg_nah, max_chg_pkts)
    v_nah_carriers = len(chg_amts) * INTERNAL_CARRIER_SATS
    if v_in_sats < v_nah_carriers:
        raise ValueError("Vault coin BTC balance is below 330-sat safety floor")
    v_rem_sats = v_in_sats - v_nah_carriers
    v_recycle_sats = v_rem_sats + st_fee

    u_rem_sats = u_in_sats - EXTERNAL_CARRIER_SATS - st_fee - fee_i
    if u_rem_sats < 0:
        raise ValueError("Selected BTC fee coins do not cover withdrawal output and network fees")

    inputs = []
    for v in v_list:
        inputs.append((str(v["txid"]).lower(), int(v["vout"]), int(v["sats_value"]), vault_spk, 0xFFFFFFFD))
    for u in verified_u_sats:
        inputs.append((str(u["txid"]).lower(), int(u["vout"]), int(u["sats_value"]), user_spk, 0xFFFFFFFD))

    outputs = [(0, b""), (EXTERNAL_CARRIER_SATS, user_spk)]
    edicts = [(amt, 1)]
    v_chg_outs = []
    for c_amt in chg_amts:
        vo_c = len(outputs)
        outputs.append((INTERNAL_CARRIER_SATS, vault_spk))
        edicts.append((c_amt, vo_c))
        v_chg_outs.append({"vout": vo_c, "nah_amount": c_amt, "sats_value": INTERNAL_CARRIER_SATS})

    v_sat_out = None
    user_paid_fee = fee_i + (0 if u_rem_sats >= EXTERNAL_CARRIER_SATS else u_rem_sats)
    eff_fee = user_paid_fee

    # Carrier accretion: piggyback harvested sats onto v_chg_outs[0] until peel_min is reached
    if v_chg_outs:
        if v_recycle_sats >= peel_min:
            vo_vs = len(outputs)
            outputs.append((v_recycle_sats, vault_spk))
            v_sat_out = {"vout": vo_vs, "sats_value": v_recycle_sats}
        elif v_recycle_sats > 0:
            vo_first = int(v_chg_outs[0]["vout"])
            new_carrier = INTERNAL_CARRIER_SATS + v_recycle_sats
            outputs[vo_first] = (new_carrier, vault_spk)
            v_chg_outs[0]["sats_value"] = new_carrier
    elif v_recycle_sats >= INTERNAL_CARRIER_SATS:
        vo_vs = len(outputs)
        outputs.append((v_recycle_sats, vault_spk))
        v_sat_out = {"vout": vo_vs, "sats_value": v_recycle_sats}
    else:
        eff_fee += v_recycle_sats

    if u_rem_sats >= EXTERNAL_CARRIER_SATS:
        outputs.append((u_rem_sats, user_spk))

    outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))
    verify_nah_conservation_gate(outputs, v_in_nah, internal_spk=vault_spk)

    mid = TapSighashMidstate(2, inputs, outputs, 0)
    sh_all = [compute_taproot_keypath_sighash(2, inputs, outputs, i, 0, midstate=mid).hex() for i in range(len(inputs))]
    v_cnt = len(v_list)
    txid, unsigned_hex = serialize_tx(2, inputs, outputs, None, 0)
    vsize = compute_tx_vsize(2, inputs, outputs, [[b"\x00" * 64] for _ in inputs], 0)
    min_req = int(math.ceil(vsize * max(0.1, float(min_relay_feerate))))
    if user_paid_fee < min_req:
        raise ValueError(
            f"Withdrawal network fee ({user_paid_fee} sats) is below the minimum Bitcoin network fee ({min_req} sats)"
        )

    return {
        "txid": txid,
        "unsigned_hex": unsigned_hex,
        "inputs": inputs,
        "outputs": outputs,
        "vsize": vsize,
        "effective_fee_sats": eff_fee,
        "user_paid_fee_sats": user_paid_fee,
        "station_fee_sats": st_fee,
        "sighashes_vault": sh_all[:v_cnt],
        "sighashes_user": sh_all[v_cnt:],
        "vault_nah_change_outputs": v_chg_outs,
        "vault_sat_recycle_output": v_sat_out,
    }


def verify_and_assemble_signed_withdrawal(w_snap, body, vault_priv32, vault_pubkey32):
    if not isinstance(body, dict):
        raise ValueError("Withdrawal confirmation must be a JSON object")
    sh_v = json.loads(w_snap["sighashes_vault_json"] or "[]")
    sh_u = json.loads(w_snap["sighashes_user_json"] or "[]")
    raw_sigs = body.get("user_sat_sigs_hex")
    if raw_sigs is None and body.get("user_sat_sig_hex") is not None:
        raw_sigs = [body["user_sat_sig_hex"]]
    if not isinstance(raw_sigs, list) or len(raw_sigs) != len(sh_u) or not sh_u:
        raise ValueError(f"Expected {len(sh_u)} BTC fee-coin signatures")

    ins = [(t, int(v), int(val), bytes.fromhex(spk_h), int(sq)) for t, v, val, spk_h, sq in json.loads(w_snap["inputs_json"])]
    outs = [(int(val), bytes.fromhex(spk_h)) for val, spk_h in json.loads(w_snap["outputs_json"])]
    v_cnt = len(sh_v)
    vault_spk = b"\x51\x20" + bytes(vault_pubkey32)

    u_wits = []
    for idx, (sig_h, sh_h) in enumerate(zip(raw_sigs, sh_u)):
        sig64 = parse_strict_hex(sig_h, 64, "BTC fee-coin signature")
        u_spk = ins[v_cnt + idx][3]
        if len(u_spk) != 34 or u_spk[:2] != b"\x51\x20" or u_spk == vault_spk:
            raise ValueError("Invalid withdrawal BTC fee-coin address")
        if not schnorr_verify(bytes.fromhex(sh_h), u_spk[2:], sig64):
            raise ValueError("BTC fee-coin signature failed verification")
        u_wits.append([sig64])

    v_wits = [[schnorr_sign(bytes.fromhex(sh_h), vault_priv32)] for sh_h in sh_v]
    txid, raw_hex = serialize_tx(2, ins, outs, v_wits + u_wits, 0)
    if txid != str(w_snap["txid"]).strip().lower():
        raise ValueError("Assembled withdrawal transaction ID does not match prepared withdrawal")
    return txid, raw_hex


def select_sponsored_sat_inputs(
    free_sats, vault_nah_list, feerate_sat_vb,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    protected_sat_floor=VAULT_EMERGENCY_SATS,
    total_vault_bond_sats=None, min_peer_bond_sats=0,
):
    if not free_sats:
        return []
    rate = min(MAX_FEERATE_SAT_VB, max(0.1, float(min_relay_feerate), float(feerate_sat_vb)))
    v_cnt = max(1, len(vault_nah_list or ()))
    min_yield_sats = int(math.ceil(P2TR_INPUT_EST_VBYTES * rate)) + 1
    viable = [dict(s) for s in free_sats if int(s["sats_value"]) >= max(INTERNAL_CARRIER_SATS, min_yield_sats)]
    if not viable:
        return []

    usable_tot = sum(int(s["sats_value"]) for s in free_sats)
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    min_bond = max(0, int(min_peer_bond_sats)) if total_vault_bond_sats is not None else 0

    def _fits(cand_list):
        est = estimate_l1_ceremony_fee_quote(
            "SPONSORED_WITHDRAW", rate, vault_input_count=v_cnt,
            user_input_count=len(cand_list), min_relay_feerate=min_relay_feerate,
        )
        net_drain = EXTERNAL_CARRIER_SATS + int(est["recommended_fee_sats"])
        if (usable_tot - net_drain) < prot:
            return False
        if min_bond > 0 and (int(total_vault_bond_sats) - net_drain) < min_bond:
            return False
        pk_s = sum(int(c["sats_value"]) for c in cand_list)
        need_plain = max(0, prot - max(0, usable_tot - pk_s))
        need_bond = max(0, min_bond - max(0, int(total_vault_bond_sats) - pk_s)) if min_bond > 0 else 0
        need_here = max(need_plain, need_bond)
        req_chg = max(INTERNAL_CARRIER_SATS, need_here) if need_here > 0 else 0
        return pk_s >= (net_drain + req_chg)

    for single in sorted(viable, key=lambda s: int(s["sats_value"])):
        if _fits([single]):
            return [single]

    picked = []
    for coin in sorted(viable, key=lambda s: int(s["sats_value"]), reverse=True):
        picked.append(coin)
        if _fits(picked):
            return picked
        if len(picked) >= MAX_USER_SAT_INPUTS_PER_WITHDRAW:
            break
    return []


def _plan_sponsored_withdraw_unsigned(
    v_list, sat_pick, user_spk, vault_spk, amount_nah, feerate_sat_vb,
    min_vault_sat_change=0, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    amt = parse_strict_int(amount_nah, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
    rate = min(MAX_FEERATE_SAT_VB, max(0.1, float(min_relay_feerate), float(feerate_sat_vb)))

    v_in_nah = sum(int(v["nah_amount"]) for v in v_list)
    v_in_sats = sum(int(v["sats_value"]) for v in v_list)
    s_in_sats = sum(int(s["sats_value"]) for s in sat_pick)
    if v_in_nah < amt:
        raise ValueError("Selected Station Vault coins do not cover withdrawal amount")

    v_chg_nah = v_in_nah - amt
    max_chg_pkts = min(
        MAX_WITHDRAW_CHANGE_PACKETS, max(1, len(v_list)), max(1, v_in_sats // INTERNAL_CARRIER_SATS)
    )
    chg_amts = _split_vault_withdraw_change_amounts(v_chg_nah, max_chg_pkts)
    v_nah_carriers = len(chg_amts) * INTERNAL_CARRIER_SATS
    if v_in_sats < v_nah_carriers:
        raise ValueError("Vault coin BTC balance is below 330-sat safety floor")

    inputs, spent_nah_ops, spent_sat_ops = [], [], []
    for v in v_list:
        tx_low, vo_i = str(v["txid"]).lower(), int(v["vout"])
        inputs.append((tx_low, vo_i, int(v["sats_value"]), vault_spk, 0xFFFFFFFD))
        spent_nah_ops.append(f"{tx_low}:{vo_i}")
    for s in sat_pick:
        tx_low, vo_i = str(s["txid"]).lower(), int(s["vout"])
        inputs.append((tx_low, vo_i, int(s["sats_value"]), vault_spk, 0xFFFFFFFD))
        spent_sat_ops.append(f"{tx_low}:{vo_i}")

    base_outs = [(0, b""), (EXTERNAL_CARRIER_SATS, user_spk)]
    edicts = [(amt, 1)]
    v_chg_outs = []
    for c_amt in chg_amts:
        vo_c = len(base_outs)
        base_outs.append((INTERNAL_CARRIER_SATS, vault_spk))
        edicts.append((c_amt, vo_c))
        v_chg_outs.append({"vout": vo_c, "nah_amount": c_amt, "sats_value": INTERNAL_CARRIER_SATS})

    avail_for_fee_and_chg = (v_in_sats - v_nah_carriers) + s_in_sats - EXTERNAL_CARRIER_SATS
    min_chg = max(0, int(min_vault_sat_change))
    dummy_wits = [[b"\x00" * 64] for _ in inputs]

    outs_with_chg = list(base_outs) + [(INTERNAL_CARRIER_SATS, vault_spk)]
    outs_with_chg[0] = (0, build_nah_runestone_spk(edicts, len(outs_with_chg)))
    vb_chg = compute_tx_vsize(2, inputs, outs_with_chg, dummy_wits, 0)
    fee_chg = max(MIN_WITHDRAW_FEE_SATS, int(math.ceil(vb_chg * rate)))
    rem_chg = avail_for_fee_and_chg - fee_chg

    v_sat_out = None
    if rem_chg >= max(INTERNAL_CARRIER_SATS, min_chg):
        outputs = list(base_outs) + [(rem_chg, vault_spk)]
        outputs[0] = outs_with_chg[0]
        v_sat_out = {"vout": len(outputs) - 1, "sats_value": rem_chg}
        eff_fee = fee_chg
        vsize = vb_chg
    else:
        if min_chg > 0:
            raise ValueError("Not enough spare BTC fee sats above protected Vault reserve")
        outputs = list(base_outs)
        outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))
        vb_no = compute_tx_vsize(2, inputs, outputs, dummy_wits, 0)
        fee_no = max(MIN_WITHDRAW_FEE_SATS, int(math.ceil(vb_no * rate)))
        if avail_for_fee_and_chg < fee_no:
            raise ValueError("Not enough spare BTC fee sats to cover network fee")
        leftover_sats = avail_for_fee_and_chg - fee_no
        if leftover_sats > 0 and v_chg_outs:
            vo_first = int(v_chg_outs[0]["vout"])
            new_carrier = INTERNAL_CARRIER_SATS + leftover_sats
            outputs[vo_first] = (new_carrier, vault_spk)
            v_chg_outs[0]["sats_value"] = new_carrier
            eff_fee = fee_no
        else:
            eff_fee = avail_for_fee_and_chg
        vsize = vb_no

    verify_nah_conservation_gate(outputs, v_in_nah, internal_spk=vault_spk)
    return {
        "inputs": inputs,
        "outputs": outputs,
        "vsize": vsize,
        "effective_fee_sats": eff_fee,
        "spent_nah_outpoints": spent_nah_ops,
        "spent_sat_outpoints": spent_sat_ops,
        "vault_nah_change_outputs": v_chg_outs,
        "vault_sat_change_output": v_sat_out,
    }


def estimate_exact_sponsored_withdraw_fee_sats(
    v_list, sat_pick, vault_pubkey32, amount_nah, feerate_sat_vb,
    usable_sats=0, protected_sat_floor=VAULT_EMERGENCY_SATS,
    total_vault_bond_sats=None, min_peer_bond_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    """Computes exact unsigned SPONSORED_WITHDRAW vsize & miner fee so quotes match 1-for-1 with execution."""
    if not v_list or not sat_pick or int(amount_nah or 0) <= 0:
        return None
    picked_sats = sum(int(s["sats_value"]) for s in sat_pick)
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    min_bond = max(0, int(min_peer_bond_sats)) if total_vault_bond_sats is not None else 0
    need_plain = max(0, prot - max(0, int(usable_sats) - picked_sats))
    need_bond = (
        max(0, min_bond - max(0, int(total_vault_bond_sats) - picked_sats))
        if min_bond > 0 else 0
    )
    need_here = max(need_plain, need_bond)
    min_chg = max(INTERNAL_CARRIER_SATS, need_here) if need_here > 0 else 0
    vault_spk = b"\x51\x20" + bytes(vault_pubkey32)
    try:
        plan = _plan_sponsored_withdraw_unsigned(
            v_list, sat_pick, vault_spk, vault_spk, amount_nah, feerate_sat_vb,
            min_vault_sat_change=min_chg, min_relay_feerate=min_relay_feerate,
        )
    except ValueError:
        return None
    return {
        "estimated_vsize": int(plan["vsize"]),
        "recommended_fee_sats": int(plan["effective_fee_sats"]),
        "min_vault_sat_change": min_chg,
    }


def build_sponsored_withdraw_tx(
    v_list, sat_pick, pk_user32, vault_pubkey32, amount_nah, feerate_sat_vb,
    vault_priv32, min_vault_sat_change=0, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    user_spk = b"\x51\x20" + bytes(pk_user32)
    vault_spk = b"\x51\x20" + bytes(vault_pubkey32)
    plan = _plan_sponsored_withdraw_unsigned(
        v_list, sat_pick, user_spk, vault_spk, amount_nah, feerate_sat_vb,
        min_vault_sat_change=min_vault_sat_change,
        min_relay_feerate=min_relay_feerate,
    )
    inputs = plan["inputs"]
    outputs = plan["outputs"]
    mid = TapSighashMidstate(2, inputs, outputs, 0)
    wits = [
        [schnorr_sign(compute_taproot_keypath_sighash(2, inputs, outputs, i, 0, midstate=mid), vault_priv32)]
        for i in range(len(inputs))
    ]
    txid, raw_hex = serialize_tx(2, inputs, outputs, wits, 0)
    vsize = compute_tx_vsize(2, inputs, outputs, wits, 0)
    return {
        "txid": txid,
        "raw_hex": raw_hex,
        "vsize": vsize,
        "effective_fee_sats": int(plan["effective_fee_sats"]),
        "spent_nah_outpoints": plan["spent_nah_outpoints"],
        "spent_sat_outpoints": plan["spent_sat_outpoints"],
        "vault_nah_change_outputs": plan["vault_nah_change_outputs"],
        "vault_sat_change_output": plan["vault_sat_change_output"],
    }


# === 4. BIP-431 v3 1P1C FEE-BOOST BIDDING & RECYCLED OUTPUT EXTRACTION ===
def compute_1p1c_bidding_cap(
    parent_vsize, stake_nah, feerate_sat_vb,
    min_economical_nahs=DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    max_urgent_boost_sats=DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS,
    urgent=False, foreign_p2a_in_mempool=False, has_rbf=False,
):
    stake = max(0, int(stake_nah))
    if stake <= 0 and not urgent:
        return 0
    econ_fl = max(1, int(min_economical_nahs))
    urg_cap = max(0, int(max_urgent_boost_sats))
    rate = min(MAX_FEERATE_SAT_VB, max(MIN_RELAY_FEERATE_SAT_VB, float(feerate_sat_vb)))
    mult = 2.0 if foreign_p2a_in_mempool else 1.0
    pkg_vb = max(100, int(parent_vsize)) + 240
    need_fee = max(MIN_CLOSE_FEE_SATS, int(math.ceil(pkg_vb * rate * mult)) - COMMIT_BASE_FEE_SATS)
    if has_rbf:
        need_fee += BIP125_MIN_RBF_DELTA

    if stake >= econ_fl:
        return min(MAX_SAFE_FEE_SATS, need_fee)
    prop_cap = max(MIN_CLOSE_FEE_SATS if urgent else 0, (urg_cap * stake) // econ_fl)
    cap_here = urg_cap if urgent else prop_cap
    return min(cap_here, need_fee)


def plan_optimal_1p1c_child(
    tx_parent, vault_priv32, feerate_sat_vb, max_bid_sats, min_fee_sats,
    prev_child_fee_sats, active_sat_ops, free_sat_utxos, is_rbf,
    foreign_p2a_in_mempool=False, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    """Builds a strictly cap-bounded BIP-431 v3 1P1C fee-boost child (at most 1,000 vB)."""
    _ = foreign_p2a_in_mempool
    cap_bid = max(0, int(max_bid_sats))
    if cap_bid < MIN_CLOSE_FEE_SATS:
        return None, []

    relay_fl = max(0.1, float(min_relay_feerate))
    eff_rate = min(MAX_FEERATE_SAT_VB, max(relay_fl, float(feerate_sat_vb)))
    p_txid = str(tx_parent["txid"]).lower()
    p_vsize = int(tx_parent["vsize"])
    p2a_vo = int(tx_parent["p2a_vout"])
    p2a_sats = int(tx_parent.get("p2a_sats", P2A_ANCHOR_SATS))
    vault_pk32 = xonly_pubkey_from_priv(vault_priv32)
    vault_spk = b"\x51\x20" + vault_pk32

    active_list = [(str(t).lower(), int(v), int(val)) for t, v, val in (active_sat_ops or ())]
    active_keys = {f"{t}:{v}" for t, v, _ in active_list}
    fresh_pool = [
        (str(s["txid"]).lower(), int(s["vout"]), int(s["sats_value"]))
        for s in sorted((free_sat_utxos or ()), key=lambda x: int(x["sats_value"]))
        if f"{str(s['txid']).lower()}:{int(s['vout'])}" not in active_keys
    ]

    candidate_sets = []
    if active_list:
        candidate_sets.append((active_list[:MAX_P2A_SAT_INPUTS], []))
        if len(active_list) < MAX_P2A_SAT_INPUTS:
            for fc in fresh_pool:
                candidate_sets.append(([active_list[0], fc], [f"{fc[0]}:{fc[1]}"]))
    for fc in fresh_pool:
        candidate_sets.append(([fc], [f"{fc[0]}:{fc[1]}"]))
    if len(fresh_pool) >= 2:
        top2 = sorted(fresh_pool, key=lambda x: x[2], reverse=True)[:2]
        candidate_sets.append((top2, [f"{c[0]}:{c[1]}" for c in top2]))

    for coins, new_locks in candidate_sets:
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
        tot_in_sats = p2a_sats + sum(c[2] for c in coins)
        chg_sats = tot_in_sats - target_fee
        if chg_sats < INTERNAL_CARRIER_SATS:
            continue

        outputs = [(chg_sats, vault_spk)]
        mid = TapSighashMidstate(TRUC_TX_VERSION, inputs, outputs, 0)
        wits = [[]]
        for idx in range(1, len(inputs)):
            sh = compute_taproot_keypath_sighash(TRUC_TX_VERSION, inputs, outputs, idx, 0, midstate=mid)
            wits.append([schnorr_sign(sh, vault_priv32)])
        c_txid, raw_hex = serialize_tx(TRUC_TX_VERSION, inputs, outputs, wits, 0)
        return {
            "child_txid": c_txid,
            "raw_child_tx_hex": raw_hex,
            "vsize": c_vb,
            "fee_sats": target_fee,
            "change_vout": 0,
            "change_sats": chg_sats,
            "spent_sat_outpoints": [f"{c[0]}:{c[1]}:{c[2]}" for c in coins],
        }, new_locks

    return None, []


def extract_recycled_outputs_from_raw_tx(raw_tx_hex, vault_spk, max_nah_cap, exact_input_nah=True):
    """Extracts recycled Vault nah & plain-BTC outputs in exact ord edict order."""
    parsed = parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=True)
    outs = parsed["outputs"]
    v_spk = bytes(vault_spk)
    cap_n = max(0, int(max_nah_cap))

    rs_known = allocate_runestone_nah_outputs(outs, input_nah=cap_n)
    if exact_input_nah:
        multi_open = False
        tainted = set(rs_known["non_nah_vouts"])
    else:
        rs_open = allocate_runestone_nah_outputs(outs, input_nah=None)
        multi_open = len(rs_open["open_vouts"]) > 1
        tainted = (
            set(rs_known["non_nah_vouts"])
            | set(rs_open["non_nah_vouts"])
            | {vo for vo, a in rs_open["alloc"].items() if int(a) > 0}
            | (set() if cap_n == 0 else set(rs_open["open_vouts"]))
        )

    rem_cap = cap_n
    v_nah_out, v_sat_out = None, None
    for idx, (sats_v, spk_b) in enumerate(outs):
        sats_i = int(sats_v)
        if bytes(spk_b) != v_spk or sats_i < INTERNAL_CARRIER_SATS or spk_b == BEACON_SPK:
            continue
        if cap_n > 0 and rs_known["status"] != "CENOTAPH" and idx not in rs_known["non_nah_vouts"]:
            raw_amt = (
                0 if (not exact_input_nah and multi_open and idx in rs_open["open_vouts"])
                else int(rs_known["alloc"].get(idx, 0))
            )
        else:
            raw_amt = 0

        credited = raw_amt if exact_input_nah else min(rem_cap, raw_amt)
        if not exact_input_nah and credited > 0:
            rem_cap = max(0, rem_cap - credited)

        if credited > 0:
            if v_nah_out is None or credited > int(v_nah_out["nah_amount"]):
                v_nah_out = {"vout": idx, "nah_amount": min(cap_n, credited), "sats_value": sats_i}
        elif raw_amt == 0 and idx not in tainted:
            if v_sat_out is None or sats_i > int(v_sat_out["sats_value"]):
                v_sat_out = {"vout": idx, "sats_value": sats_i}

    return v_nah_out, v_sat_out


__all__ = [
    "P2TR_INPUT_EST_VBYTES", "P2TR_OUTPUT_EST_VBYTES",
    "RUNESTONE_EST_VBYTES", "StaleBackupStateError",
    "TX_OVERHEAD_EST_VBYTES", "build_channel_sovereign_exit_kit",
    "build_cooperative_close_tx", "build_dual_funding_open_tx",
    "build_mirrored_commitments", "build_sponsored_withdraw_tx",
    "build_vault_withdraw_tx", "compute_1p1c_bidding_cap",
    "compute_user_ceremony_min_fee_sats", "create_single_sig_musig_session",
    "create_state_step_musig_session",
    "estimate_exact_sponsored_withdraw_fee_sats",
    "estimate_l1_ceremony_fee_quote", "extract_recycled_outputs_from_raw_tx",
    "find_verified_deposit_owner_input", "plan_channel_pocket_refill",
    "plan_htlc_collapse_transition", "plan_optimal_1p1c_child",
    "pop_and_parse_step_session", "preview_commitment_sighashes",
    "rebuild_channel_commitments", "select_sponsored_sat_inputs",
    "sign_open_state0_commitments", "verify_and_assemble_signed_dual_open",
    "verify_and_assemble_signed_withdrawal",
    "verify_and_extract_l1_deposit_tx", "verify_and_sign_commitment_step",
    "verify_and_sign_coop_or_refund_tx", "verify_and_sign_state0_confirm",
    "verify_stale_proof_session_request", "will_ceremony_peel_sats",
]


if __name__ == "__main__":
    print(f"nah_back_signing.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
