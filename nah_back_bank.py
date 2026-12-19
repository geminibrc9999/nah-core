#!/usr/bin/env python3
"""nah_back_bank.py (v8.0 — Banking/Peer Rules, MVCC Sparse Merkle-Sum PoR Tree & L1 Tx Planners)"""

import collections
import contextlib
import math
import threading
import urllib.parse

from nah_back_keys import (
    BEACON_SPK, CARRIER_PEEL_LOW_RESERVE_SATS, CARRIER_PEEL_STEADY_SATS,
    DEFAULT_COLD_ADDRESS, DEFAULT_L1_EXIT_FEE_SATS,
    DEFAULT_MAX_ACTIVE_POCKETS, DEFAULT_MAX_POCKET_NAHS,
    DEFAULT_MIN_NAH_SWEEP_GAS_SATS, DEFAULT_MIN_PEER_BOND_NAHS,
    DEFAULT_MIN_PEER_BOND_SATS, DEFAULT_MIN_POCKET_BALANCE_NAH,
    DEFAULT_MIN_TRANSFER_NAH, DEFAULT_PEERS_PAGE_LIMIT, DEFAULT_SEND_FEE_PPM,
    DEFAULT_SPONSORED_MAX_FEERATE, DEFAULT_TARGET_SAT_UTXOS,
    EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS,
    MAX_CONSOLIDATE_INPUTS, MAX_L1_EXIT_FEE_SATS, MAX_SAFE_FEE_SATS,
    MAX_SATS_SUPPLY, MAX_SEND_FEE_PPM, MAX_SPLIT_PACKETS,
    MAX_SPONSORED_NAH_PER_KSAT, MAX_TREASURY_SWEEP_INPUTS,
    MAX_USER_SAT_INPUTS_PER_WITHDRAW, MAX_VAULT_INPUTS_PER_WITHDRAW,
    MAX_WITHDRAW_CHANGE_PACKETS, MIN_RELAY_FEERATE_SAT_VB,
    MIN_VAULT_FEE_SATS, MIN_WITHDRAW_FEE_SATS, PEER_ANNOUNCE_DOMAIN_TAG,
    PEER_ANNOUNCE_TTL_SEC, PEER_MAX_CONSEC_FAILS, POR_LEAF_BLIND_TAG,
    POR_LEAF_HASH_TAG, POR_NODE_HASH_TAG, POR_ROOT_MAX_CACHE_AGE_SEC,
    SURGE_BASE_BPS, SURGE_DECAY_HALF_LIFE_SEC, SURGE_MAX_BPS,
    SURGE_RATCHET_STEP_BPS, USER_FEE_JITTER_RATIO, VAULT_EMERGENCY_SATS,
    _addr_in_list, append_nah_output, build_l1_beacon_opret_spk,
    build_nah_runestone_spk, cfg_or_default, clamp_feerate, coerce_bytes32,
    compact_json, compute_keypath_sighashes, compute_por_empty_root_hash,
    compute_por_root_digest, compute_sponsored_fee_nah, decode_p2tr_address,
    encode_bech32m_p2tr, hmac_sha256, json_loads_or,
    normalize_bond_utxo_hints, normalize_optional_peer_url,
    normalize_p2tr_address, normalize_peer_station_url, opt_query_int,
    outpoint_dict, p2tr_spk, parse_epoch_int, parse_feerate, parse_hex_str,
    parse_strict_hex, parse_strict_int, project_row, require_fresh_timestamp,
    require_json_dict, require_schnorr_sig, row_get, sanitize_log_str,
    schnorr_sign, schnorr_verify, serialize_tx,
    serialize_unsigned_keypath_tx, sign_vault_bind_proof, tagged_hash,
    tagged_protocol_digest, unix_ts, validate_ceremony_fee_sats,
    validate_distinct_user_p2tr, verify_nah_conservation_gate,
    verify_por_root_envelope, xonly_pubkey_from_priv, zero_wipe_bytes,
)

MVCC_MAX_SNAPSHOTS = 512
P2TR_INPUT_EST_VBYTES, P2TR_OUTPUT_EST_VBYTES = 58, 43
RUNESTONE_EST_VBYTES, TX_OVERHEAD_EST_VBYTES = 46, 11
BEACON_EST_VBYTES = 172

_ALLOWED_URI_KEYS = frozenset(("amount", "station", "rail", "memo"))
_PEER_HEALTH_REASONS = (
    ("reported_solvent", "Peer Station Vault backing is below 1-for-1 user Pocket balances"),
    ("indexer_synced", "Peer Station is not synced to the latest Bitcoin block yet"),
    ("workers_healthy", "Peer Station background service is not ready"),
)
_PEER_ROW_STR_KEYS = ("station_url", "station_pubkey_hex", "station_address", "vault_address")
_PEER_ROW_INT_KEYS = (
    "send_fee_ppm", "l1_exit_fee_sats", "sponsored_nah_per_ksat",
    "free_unallocated_nahs", "confirmed_bond_nahs", "confirmed_bond_sats",
    "fail_count", "verified_at",
)


# === 1. POCKET BOUNDS, VAULT RESERVE FLOORS, SURGE PRICING, QR URI & 120-PT PEER SCORING ===
def resolve_carrier_peel_threshold_sats(
    usable_sats=None, protected_sat_floor=VAULT_EMERGENCY_SATS,
    sat_utxo_count=None, target_sat_utxos=DEFAULT_TARGET_SAT_UTXOS,
):
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    if (usable_sats is not None and int(usable_sats) < prot) or (
        sat_utxo_count is not None and int(sat_utxo_count) < max(1, int(target_sat_utxos))
    ):
        return CARRIER_PEEL_LOW_RESERVE_SATS
    return CARRIER_PEEL_STEADY_SATS


def _eff_min_bond_sats(total_vault_bond_sats, min_peer_bond_sats):
    return max(0, int(min_peer_bond_sats)) if total_vault_bond_sats is not None else 0


def vault_bond_sats_ok(total_vault_bond_sats, min_peer_bond_sats, sat_loss=0):
    min_bond = _eff_min_bond_sats(total_vault_bond_sats, min_peer_bond_sats)
    return min_bond <= 0 or (int(total_vault_bond_sats) - int(sat_loss)) >= min_bond


def compute_required_vault_sat_change(
    picked_sats, usable_sats, protected_sat_floor=VAULT_EMERGENCY_SATS,
    total_vault_bond_sats=None, min_peer_bond_sats=0,
):
    if (pk_s := max(0, int(picked_sats))) <= 0:
        return 0
    prot, u_tot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor)), max(0, int(usable_sats))
    min_bond = _eff_min_bond_sats(total_vault_bond_sats, min_peer_bond_sats)
    need_plain = max(0, prot - max(0, u_tot - pk_s))
    need_bond = max(0, min_bond - max(0, int(total_vault_bond_sats) - pk_s)) if min_bond > 0 else 0
    need_here = max(need_plain, need_bond)
    return max(INTERNAL_CARRIER_SATS, need_here) if need_here > 0 else 0


def check_vault_sat_spend_floors(
    net_drain, usable_sats, protected_sat_floor=VAULT_EMERGENCY_SATS, *,
    picked_sats=0, total_vault_bond_sats=None, min_peer_bond_sats=0,
):
    drain, prot = max(0, int(net_drain)), max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    u_tot, pk_s = max(0, int(usable_sats)), max(0, int(picked_sats))
    req_chg = compute_required_vault_sat_change(
        pk_s, u_tot, prot, total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=min_peer_bond_sats
    )
    ok = (
        (u_tot - drain) >= prot
        and vault_bond_sats_ok(total_vault_bond_sats, min_peer_bond_sats, drain)
        and (pk_s == 0 or pk_s >= (drain + req_chg))
    )
    return ok, req_chg


def compute_operator_fee_nah(amount_nah, fee_ppm):
    amt = max(0, int(amount_nah))
    ppm = max(0, min(MAX_SEND_FEE_PPM, int(fee_ppm)))
    return ((amt * ppm + 999_999) // 1_000_000) if (amt > 0 and ppm > 0) else 0


def compute_dynamic_pocket_floor_nah(
    active_pockets, max_active_pockets=DEFAULT_MAX_ACTIVE_POCKETS,
    base_floor_nah=DEFAULT_MIN_POCKET_BALANCE_NAH, max_pocket_nahs=DEFAULT_MAX_POCKET_NAHS,
):
    act, cap = max(0, int(active_pockets)), max(1, int(max_active_pockets))
    if act >= cap:
        return None
    base, ratio_bps = max(1, int(base_floor_nah)), (act * 10_000) // cap
    for threshold_bps, mult in ((8_000, 1), (9_000, 2), (9_500, 4), (9_800, 8)):
        if ratio_bps < threshold_bps:
            return min(int(max_pocket_nahs), base * mult)
    return min(int(max_pocket_nahs), base * 16)


def validate_pocket_balance_transition(
    old_bal, new_bal, cfg=None, *,
    new_pocket_floor_nah=DEFAULT_MIN_POCKET_BALANCE_NAH,
    allow_over_cap=False, enforce_floor=True,
):
    c, ob, nb = cfg_or_default(cfg), int(old_bal), int(new_bal)
    if nb < 0:
        raise ValueError("Not enough nah in your Pocket to cover this transfer")
    if nb > MAX_CIRCULATING_NAHS:
        raise ValueError("Pocket balance cannot exceed total circulating nah supply")

    min_fl, max_cap = int(c.min_pocket_balance_nah), int(c.max_pocket_nahs)
    if not allow_over_cap and nb > ob and nb > max_cap:
        raise ValueError(f"Pocket balance cannot exceed {max_cap:,} nah")
    if not enforce_floor or nb == 0:
        return True

    if ob == 0:
        if new_pocket_floor_nah is None:
            raise ValueError("Station active Pocket slots are full — withdraw or use direct Bitcoin self-custody instead")
        if nb < (req_fl := max(min_fl, int(new_pocket_floor_nah))):
            raise ValueError(f"Amount ({nb:,} nah) is below the minimum new-Pocket balance ({req_fl:,} nah)")
        return True

    if nb < min_fl:
        raise ValueError(
            f"Remaining Pocket balance ({nb:,} nah) cannot be between 1 and {min_fl - 1:,} nah — "
            f"keep at least {min_fl:,} nah or send your full balance"
        )
    return True


def max_send_for_budget(
    budget_nah, current_fee_ppm,
    min_transfer_nah=DEFAULT_MIN_TRANSFER_NAH, max_payment_nahs=MAX_CIRCULATING_NAHS,
):
    bgt, min_tr = max(0, int(budget_nah)), max(1, int(min_transfer_nah))
    hi = min(bgt, int(max_payment_nahs))
    if hi < min_tr:
        return 0
    lo, best = min_tr, 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if (mid + compute_operator_fee_nah(mid, current_fee_ppm)) <= bgt:
            best, lo = mid, mid + 1
        else:
            hi = mid - 1
    return best


def compute_pocket_spendable_bounds(pocket_row_or_bal, cfg=None, *, current_fee_ppm=None):
    c = cfg_or_default(cfg)
    cur_ppm = int(c.send_fee_ppm if current_fee_ppm is None else current_fee_ppm)
    min_fl, min_tr, max_pay = int(c.min_pocket_balance_nah), int(c.min_transfer_nah), int(c.max_payment_nahs)
    p_bal = max(
        0,
        int(pocket_row_or_bal) if isinstance(pocket_row_or_bal, int) else int(row_get(pocket_row_or_bal, "nah_balance", 0)),
    )
    max_send = part_max = fs_send = fs_fee = 0
    if p_bal >= min_tr:
        part_max = max_send_for_budget(max(0, p_bal - min_fl), cur_ppm, min_tr, max_pay)
        if (best := max_send_for_budget(p_bal, cur_ppm, min_tr, max_pay)) > 0:
            base_f = compute_operator_fee_nah(best, cur_ppm)
            if 0 <= (rem := p_bal - (best + base_f)) <= 2:
                fs_send, fs_fee = best, base_f + rem
        max_send = max(part_max, fs_send)

    return {
        "pocket_nahs": p_bal, "send_fee_ppm": cur_ppm, "exit_fee_sats": int(c.l1_exit_fee_sats),
        "max_spendable_send_nah": max_send, "max_partial_send_nah": part_max,
        "full_sweep_send_nah": fs_send, "full_sweep_fee_nah": fs_fee,
    }


def validate_stateless_pocket_fee_range(amount_nah, signed_fee_nah, current_fee_ppm):
    base_f, sig_f = compute_operator_fee_nah(amount_nah, current_fee_ppm), int(signed_fee_nah)
    if not (base_f <= sig_f <= base_f + 2):
        raise ValueError(
            f"The Station fee rate changed while you were reviewing this payment "
            f"(quoted fee {sig_f:,} nah, current fee {base_f:,} nah) — refresh your quote and confirm again"
        )


def resolve_pocket_send_fee(amount_nah, signed_fee_nah, pocket_balance_nah, current_fee_ppm):
    amt, sig_f, bal = int(amount_nah), int(signed_fee_nah), max(0, int(pocket_balance_nah))
    eff_f = compute_operator_fee_nah(amt, current_fee_ppm)
    if 0 < (rem := bal - (amt + eff_f)) <= 2 and sig_f == (eff_f + rem):
        eff_f += rem
    if sig_f != eff_f:
        raise ValueError(
            f"The payment fee changed while you were reviewing this transfer "
            f"(quoted {sig_f:,} nah, current fee {eff_f:,} nah) — refresh your quote and confirm again"
        )
    return eff_f


def decay_sponsored_surge_bps(surge_bps, updated_at, now_ts):
    cur = max(SURGE_BASE_BPS, int(surge_bps or SURGE_BASE_BPS))
    if cur <= SURGE_BASE_BPS:
        return SURGE_BASE_BPS
    if (dt := max(0, int(now_ts) - int(updated_at or 0))) <= 0:
        return min(SURGE_MAX_BPS, cur)
    steps = dt / float(SURGE_DECAY_HALF_LIFE_SEC)
    if steps >= 16.0:
        return SURGE_BASE_BPS
    decayed = int((cur - SURGE_BASE_BPS) * (0.5 ** steps))
    return SURGE_BASE_BPS + max(0, min(SURGE_MAX_BPS - SURGE_BASE_BPS, decayed))


def ratchet_sponsored_surge_bps(cur_bps):
    return min(SURGE_MAX_BPS, max(SURGE_BASE_BPS, int(cur_bps or SURGE_BASE_BPS)) + SURGE_RATCHET_STEP_BPS)


def compute_sponsored_exit_quote(
    recommended_fee_sats, exit_fee_sats, base_nah_per_ksat,
    usable_sats, protected_sat_floor, surge_bps=SURGE_BASE_BPS,
    picked_sats=0, total_vault_bond_sats=None, min_peer_bond_sats=0,
):
    base_k = max(0, int(base_nah_per_ksat))
    net_drain = EXTERNAL_CARRIER_SATS + max(MIN_WITHDRAW_FEE_SATS, int(recommended_fee_sats))
    sats_cov = net_drain + max(0, int(exit_fee_sats))
    eff_ksat, fee_nah = compute_sponsored_fee_nah(sats_cov, base_k, surge_bps=surge_bps)
    floors_ok, req_chg = check_vault_sat_spend_floors(
        net_drain, usable_sats, protected_sat_floor,
        picked_sats=picked_sats, total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=min_peer_bond_sats,
    )
    return {
        "available": bool(base_k > 0 and fee_nah > 0 and floors_ok),
        "sponsored_fee_nah": fee_nah,
        "sponsored_sats_total": sats_cov,
        "net_vault_sat_drain": net_drain,
        "effective_nah_per_ksat": eff_ksat,
        "required_vault_sat_change": req_chg,
    }


def compute_fee_summary(
    amount_nah, operator_fee_nah, miner_fee_sats, station_fee_sats, rail, sponsored_sats_covered=0
):
    amt, op_f = max(0, int(amount_nah)), max(0, int(operator_fee_nah))
    m_s, st_s = max(0, int(miner_fee_sats)), max(0, int(station_fee_sats))
    return {
        "rail": str(rail or "").strip().upper(),
        "amount_nah": amt, "operator_fee_nah": op_f, "total_nah": amt + op_f,
        "network_fee_sats": m_s, "service_fee_sats": st_s, "total_sats": m_s + st_s,
        "sponsored_sats_covered": max(0, int(sponsored_sats_covered)),
        "effective_fee_pct": (round((op_f * 100.0) / amt, 6) if amt > 0 else 0.0),
    }


def enforce_payment_nah_cap(amount_nah, max_payment_nahs, cold_wallet_url, label="Payment"):
    val_i, cap_i = int(amount_nah), int(max_payment_nahs)
    if val_i > cap_i:
        raise ValueError(
            f"{label} ({val_i:,} nah) exceeds this Station's single-transfer limit ({cap_i:,} nah) — "
            f"use direct Bitcoin self-custody ({cold_wallet_url}) for large treasury transfers"
        )


def decode_nah_payment_uri(raw_uri, forbidden_addrs=(), allow_loopback_http=False, local_station_url=""):
    s = str(raw_uri or "").strip()
    if len(s) > 1_024 or not s.lower().startswith("nah:"):
        raise ValueError("QR code must start with nah: followed by a bc1p address")
    addr_part, _, qs = s[4:].lstrip("/").partition("?")
    clean_r = validate_distinct_user_p2tr(urllib.parse.unquote(addr_part), forbidden_addrs, field_name="Recipient address")

    pairs = urllib.parse.parse_qsl(qs, keep_blank_values=False, encoding="utf-8", errors="strict") if qs else []
    if len(pairs) > 8:
        raise ValueError("QR payment link contains too many parameters")
    q = {}
    for k, v in pairs:
        kl, vs = k.strip().lower(), v.strip()
        if not kl or (not vs and kl != "memo"):
            raise ValueError("QR payment link contains an empty parameter")
        if kl not in _ALLOWED_URI_KEYS:
            raise ValueError(f"Unsupported QR parameter '{sanitize_log_str(kl, 16)}'")
        if kl in q:
            raise ValueError(f"Duplicate QR parameter '{sanitize_log_str(kl, 16)}'")
        q[kl] = vs

    amt = opt_query_int(q, "amount", "QR amount", 1, MAX_CIRCULATING_NAHS, 0)
    st_u = normalize_optional_peer_url(q.get("station", ""), allow_loopback_http=allow_loopback_http)
    loc_u = normalize_optional_peer_url(local_station_url, allow_loopback_http=allow_loopback_http)
    return {
        "recipient_address": clean_r,
        "amount_nah": amt,
        "station_url": st_u,
        "preferred_rail": sanitize_log_str(q.get("rail", ""), 32).upper(),
        "memo": sanitize_log_str(q.get("memo", ""), 80),
        "is_local_station": bool(not st_u or (loc_u and st_u == loc_u)),
    }


def validate_peer_keys(st_pk32, raw_vault_addr, forbidden_addrs=()):
    st_addr = encode_bech32m_p2tr(coerce_bytes32(st_pk32, "Peer Station signing key"))
    if _addr_in_list(st_addr, forbidden_addrs):
        raise ValueError("Peer Station shares a signing key with this Station")
    v_addr = validate_distinct_user_p2tr(
        raw_vault_addr, (DEFAULT_COLD_ADDRESS, st_addr, *(forbidden_addrs or ())), field_name="Peer Vault address"
    )
    return st_addr, v_addr


def meets_peer_directory_bond(
    confirmed_bond_nahs, confirmed_bond_sats, total_liabilities_nah=0,
    min_bond_nahs=DEFAULT_MIN_PEER_BOND_NAHS, min_bond_sats=DEFAULT_MIN_PEER_BOND_SATS,
):
    req_nahs = max(0, int(total_liabilities_nah)) + max(0, int(min_bond_nahs))
    return int(confirmed_bond_nahs) >= req_nahs and int(confirmed_bond_sats) >= int(min_bond_sats)


def _parse_peer_schedule_fields(
    send_fee_ppm, l1_exit_fee_sats, sponsored_nah_per_ksat, free_unallocated_nahs, prefix=""
):
    clean_p = str(prefix or "").strip()
    lbl = lambda base: f"{clean_p} {base}" if clean_p else (base[0].upper() + base[1:])
    return (
        parse_strict_int(send_fee_ppm, lbl("payment fee rate (nah per million)"), 0, MAX_SEND_FEE_PPM),
        validate_ceremony_fee_sats(l1_exit_fee_sats, lbl("withdrawal fee"), MAX_L1_EXIT_FEE_SATS),
        parse_strict_int(sponsored_nah_per_ksat, lbl("sponsored exit rate"), 0, MAX_SPONSORED_NAH_PER_KSAT),
        parse_strict_int(free_unallocated_nahs, lbl("free Vault nah"), 0, MAX_CIRCULATING_NAHS),
    )


def _pack_peer_announcement_fields(
    station_url, st_pk32, vault_address, send_fee_ppm, l1_exit_fee_sats,
    sponsored_nah_per_ksat, free_unallocated_nahs, usable_sats, ts,
    bond_utxo_hints, allow_loopback_http, forbidden_addrs=(),
):
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    st_addr, v_addr = validate_peer_keys(st_pk32, vault_address, forbidden_addrs)
    s_ppm, e_sats, spons_k, free_n = _parse_peer_schedule_fields(
        send_fee_ppm, l1_exit_fee_sats, sponsored_nah_per_ksat, free_unallocated_nahs
    )
    u_sats = parse_strict_int(usable_sats, "Usable BTC sats", 0, MAX_SATS_SUPPLY)
    ts_i = parse_epoch_int(ts, "Announcement timestamp")
    hints = normalize_bond_utxo_hints(bond_utxo_hints)
    return {
        "station_url": norm_u, "station_pubkey_hex": st_pk32.hex(),
        "station_address": st_addr, "vault_address": v_addr,
        "send_fee_ppm": s_ppm, "l1_exit_fee_sats": e_sats,
        "sponsored_nah_per_ksat": spons_k,
        "free_unallocated_nahs": free_n, "usable_sats": u_sats,
        "bond_utxo_hints": hints, "timestamp": ts_i,
    }, decode_p2tr_address(v_addr), tagged_protocol_digest(
        PEER_ANNOUNCE_DOMAIN_TAG, "peer_ann",
        norm_u, st_pk32.hex(), v_addr, s_ppm, e_sats, spons_k, free_n, u_sats, ts_i, ",".join(hints),
    )


def sign_peer_announcement(
    station_url, station_priv32, vault_priv32, send_fee_ppm, l1_exit_fee_sats,
    free_unallocated_nahs, usable_sats=0, sponsored_nah_per_ksat=0,
    timestamp=None, bond_utxo_hints=(), allow_loopback_http=False,
):
    st_pk32, v_pk32 = xonly_pubkey_from_priv(station_priv32), xonly_pubkey_from_priv(vault_priv32)
    if st_pk32 == v_pk32:
        raise ValueError("Station signing key and Vault key must be distinct")
    fields, _, digest = _pack_peer_announcement_fields(
        station_url, st_pk32, encode_bech32m_p2tr(v_pk32), send_fee_ppm,
        l1_exit_fee_sats, sponsored_nah_per_ksat, free_unallocated_nahs,
        usable_sats, unix_ts(timestamp), bond_utxo_hints, allow_loopback_http,
    )
    return {
        **fields,
        "station_sig_hex": schnorr_sign(digest, station_priv32).hex(),
        "vault_sig_hex": schnorr_sign(digest, vault_priv32).hex(),
    }


def verify_peer_announcement(body, now_ts=None, allow_loopback_http=False, *, forbidden_addrs=()):
    require_json_dict(body, "Peer Station announcement")
    st_pk32 = parse_strict_hex(body.get("station_pubkey_hex"), 32, "Peer Station signing key")
    fields, v_pk32, digest = _pack_peer_announcement_fields(
        body.get("station_url"), st_pk32, body.get("vault_address"),
        body.get("send_fee_ppm"), body.get("l1_exit_fee_sats"),
        body.get("sponsored_nah_per_ksat", 0), body.get("free_unallocated_nahs", 0),
        body.get("usable_sats", 0), body.get("timestamp"),
        (body.get("bond_utxo_hints") or ()), allow_loopback_http,
        forbidden_addrs=forbidden_addrs,
    )
    require_fresh_timestamp(
        fields["timestamp"], now_ts, PEER_ANNOUNCE_TTL_SEC, "Peer Station announcement timestamp has expired"
    )
    err_msg = "Peer Station dual-key announcement signature failed verification"
    require_schnorr_sig(body.get("station_sig_hex"), digest, st_pk32, "Peer Station signature", err_msg)
    require_schnorr_sig(body.get("vault_sig_hex"), digest, v_pk32, "Peer Vault signature", err_msg)
    return fields


def verify_peer_info_envelope(
    info, *, forbidden_addrs=(), now_ts=None, expected_station_url="", allow_loopback_http=False
):
    if not isinstance(info, dict):
        raise ValueError("Peer Station status response is invalid")
    exp_u = normalize_optional_peer_url(expected_station_url, allow_loopback_http=allow_loopback_http)
    rep_u = normalize_optional_peer_url(info.get("public_url"), allow_loopback_http=allow_loopback_http)
    if exp_u and rep_u != exp_u:
        raise ValueError("Peer Station reported public URL does not match probed URL")

    st_pk32 = parse_strict_hex(info.get("station_pubkey_hex"), 32, "Peer Station signing key")
    st_addr, v_addr = validate_peer_keys(st_pk32, info.get("vault_address"), forbidden_addrs)

    _, tot_liab, _, _ = verify_por_root_envelope(
        info.get("por_root"), st_pk32, v_addr,
        require_vault_bind=True, public_url=rep_u,
        allow_loopback_http=allow_loopback_http, now_ts=now_ts,
        max_age_sec=PEER_ANNOUNCE_TTL_SEC, label_prefix="Peer Station",
    )
    if not isinstance(fs := info.get("fee_schedule"), dict):
        raise ValueError("Peer Station fee schedule is missing")
    s_ppm, e_sats, spons_k, rep_free = _parse_peer_schedule_fields(
        fs.get("send_fee_ppm"), fs.get("l1_exit_fee_sats"),
        fs.get("sponsored_nah_per_ksat", 0), info.get("free_unallocated_nahs", 0),
        prefix="Peer",
    )
    spons_max_r = parse_feerate(
        fs.get("sponsored_max_feerate", DEFAULT_SPONSORED_MAX_FEERATE), "Peer sponsored max feerate"
    )
    return {
        "station_pubkey_hex": st_pk32.hex(),
        "station_address": st_addr,
        "vault_address": v_addr,
        "send_fee_ppm": s_ppm,
        "l1_exit_fee_sats": e_sats,
        "sponsored_nah_per_ksat": spons_k,
        "sponsored_max_feerate": spons_max_r,
        "free_unallocated_nahs": rep_free,
        "por_total_liabilities_nah": tot_liab,
        "reported_solvent": bool(info.get("proof_of_reserves_solvent", False)),
        "indexer_synced": bool(info.get("indexer_synced", False)),
        "workers_healthy": bool(info.get("workers_healthy", False)),
    }


def validate_peer_info_payload(
    info, confirmed_bond_nahs, confirmed_bond_sats,
    min_bond_nahs=DEFAULT_MIN_PEER_BOND_NAHS, min_bond_sats=DEFAULT_MIN_PEER_BOND_SATS,
    forbidden_addrs=(), now_ts=None, expected_station_url="", allow_loopback_http=False,
    *, preverified_env=None,
):
    env = (
        preverified_env
        if preverified_env is not None
        else verify_peer_info_envelope(
            info, forbidden_addrs=forbidden_addrs, now_ts=now_ts,
            expected_station_url=expected_station_url, allow_loopback_http=allow_loopback_http,
        )
    )
    for flag_k, plain_reason in _PEER_HEALTH_REASONS:
        if not bool(env.get(flag_k, False)):
            raise ValueError(plain_reason)

    bond_n, bond_s, tot_liab = int(confirmed_bond_nahs), int(confirmed_bond_sats), int(env["por_total_liabilities_nah"])
    if not meets_peer_directory_bond(bond_n, bond_s, tot_liab, min_bond_nahs, min_bond_sats):
        raise ValueError("Peer Station confirmed Bitcoin Vault bond is below required backing plus directory bond floor")

    return project_row(
        env,
        ("station_pubkey_hex", "station_address", "vault_address"),
        ("send_fee_ppm", "l1_exit_fee_sats", "sponsored_nah_per_ksat"),
        sponsored_max_feerate=float(env["sponsored_max_feerate"]),
        free_unallocated_nahs=min(int(env["free_unallocated_nahs"]), max(0, bond_n - tot_liab)),
    )


def score_station_candidate(
    cand, min_bond_nahs, min_bond_sats, required_amount_nah=0, now_ts=None, *, require_sponsored=False
):
    if not isinstance(cand, dict):
        return {"eligible": False, "score": 0.0}
    if any(k in cand and not bool(cand[k]) for k in ("indexer_synced", "workers_healthy")):
        return {"eligible": False, "score": 0.0}
    fails = max(0, int(cand.get("fail_count", 0)))
    if not bool(cand.get("proof_of_reserves_solvent", True)) or fails >= PEER_MAX_CONSEC_FAILS:
        return {"eligible": False, "score": 0.0}
    if require_sponsored and int(cand.get("sponsored_nah_per_ksat", 0)) <= 0:
        return {"eligible": False, "score": 0.0}

    bond_n, bond_s = int(cand.get("confirmed_bond_nahs", 0)), int(cand.get("confirmed_bond_sats", 0))
    tot_liab = max(0, int(cand.get("por_total_liabilities_nah", 0)))
    free_n, req_amt = int(cand.get("free_unallocated_nahs", 0)), max(0, int(required_amount_nah))
    if not meets_peer_directory_bond(bond_n, bond_s, tot_liab, min_bond_nahs, min_bond_sats) or free_n < req_amt:
        return {"eligible": False, "score": 0.0}

    ppm = max(0, int(cand.get("send_fee_ppm", DEFAULT_SEND_FEE_PPM)))
    exit_sats = max(0, int(cand.get("l1_exit_fee_sats", DEFAULT_L1_EXIT_FEE_SATS)))
    excess_sats = max(0.0, float(exit_sats) - float(INTERNAL_CARRIER_SATS))
    price_score = (28.0 / (1.0 + ppm / 5.0)) + (12.0 / (1.0 + excess_sats / 670.0))

    proximity_score = 35.0 / (1.0 + max(0.5, float(cand.get("latency_ms", 50.0))) / 40.0)
    rel_score = 16.0 if fails == 0 else (8.0 if fails == 1 else 2.0)
    ver_at = int(cand.get("verified_at", 0) or 0)
    fresh_score = (4.0 / (1.0 + max(0, unix_ts(now_ts) - ver_at) / 3_600.0)) if ver_at > 0 else 4.0
    room_ratio = (float(free_n) / float(max(1, int(min_bond_nahs), req_amt * 4))) if free_n > 0 else 0.0
    room_score = (15.0 * (room_ratio / (room_ratio + 1.0))) if room_ratio > 0.0 else 0.0
    net_bond_n = max(1, bond_n - tot_liab)
    bond_score = min(10.0, 5.0 + 5.0 * math.log10(max(1.0, float(net_bond_n) / float(max(1, int(min_bond_nahs))))))

    return {"eligible": True, "score": round(price_score + proximity_score + rel_score + fresh_score + room_score + bond_score, 4)}


def rank_and_paginate_peer_candidates(
    peer_rows, cfg, self_candidate=None, limit=DEFAULT_PEERS_PAGE_LIMIT,
    offset=0, required_amount_nah=0, now_ts=None, *, require_sponsored=False,
):
    c = cfg_or_default(cfg)
    min_bn, min_bs, req_amt = int(c.min_peer_bond_nahs), int(c.min_peer_bond_sats), max(0, int(required_amount_nah))
    ranked, seen_urls = [], set()

    def _try_rank(cand, is_self):
        sc = score_station_candidate(cand, min_bn, min_bs, req_amt, now_ts=now_ts, require_sponsored=require_sponsored)
        if sc["eligible"]:
            seen_urls.add(cand["station_url"])
            item = {**cand, "is_self": is_self, "score": sc["score"]}
            item.pop("por_total_liabilities_nah", None)
            if not is_self:
                item.pop("fail_count", None)
            ranked.append(item)

    if isinstance(self_candidate, dict) and self_candidate.get("station_url"):
        _try_rank(self_candidate, True)
    for r in (peer_rows or ()):
        if r["station_url"] not in seen_urls:
            _try_rank(
                project_row(
                    r, _PEER_ROW_STR_KEYS, _PEER_ROW_INT_KEYS,
                    sponsored_max_feerate=float(row_get(r, "sponsored_max_feerate", DEFAULT_SPONSORED_MAX_FEERATE)),
                    proof_of_reserves_solvent=bool(int(r["por_solvent"])),
                    latency_ms=float(r["latency_ms"]),
                ),
                False,
            )

    ranked.sort(key=lambda x: (-float(x["score"]), int(x["send_fee_ppm"]), float(x["latency_ms"]), x["station_url"]))
    off, lim = max(0, int(offset)), max(1, int(limit))
    return ranked[off : off + lim], len(ranked)


# === 2. SPARSE MERKLE-SUM PRIMITIVES & INCREMENTAL MVCC 1-FOR-1 BACKING TREE ===
def _key_bit(key_int, depth):
    return (int(key_int) >> (255 - int(depth))) & 1


def _por_key_pair(clean_addr):
    k32 = tagged_hash(POR_LEAF_HASH_TAG, b"KEY|", clean_addr.encode("ascii"))
    return k32, int.from_bytes(k32, "big")


def _por_leaf_hash(key32, liability_nah, blind32):
    return tagged_hash(POR_LEAF_HASH_TAG, b"LEAF|", bytes(key32), int(liability_nah).to_bytes(8, "big"), bytes(blind32))


def _por_node_hash(depth, left_hash32, left_sum, right_hash32, right_sum):
    return tagged_hash(
        POR_NODE_HASH_TAG, bytes([int(depth)]),
        bytes(left_hash32), int(left_sum).to_bytes(8, "big"),
        bytes(right_hash32), int(right_sum).to_bytes(8, "big"),
    )


def _combine_por_pair(depth, key_int, own_h, own_s, sib_h, sib_s):
    if _key_bit(key_int, depth):
        return _por_node_hash(depth, sib_h, sib_s, own_h, own_s)
    return _por_node_hash(depth, own_h, own_s, sib_h, sib_s)


def _build_empty_subtree_hashes():
    arr = [b""] * 257
    arr[256] = tagged_hash(POR_LEAF_HASH_TAG, b"EMPTY")
    for d in range(255, -1, -1):
        arr[d] = _por_node_hash(d, arr[d + 1], 0, arr[d + 1], 0)
    return tuple(arr)


_EMPTY_SUBTREE_HASHES = _build_empty_subtree_hashes()


def _fold_empty_range(hash32, sum_nah, key_int, from_depth, to_depth):
    cur_h, cur_s = bytes(hash32), int(sum_nah)
    for d in range(int(from_depth) - 1, int(to_depth) - 1, -1):
        cur_h = _combine_por_pair(d, key_int, cur_h, cur_s, _EMPTY_SUBTREE_HASHES[d + 1], 0)
    return cur_h


def _fold_node_to(node, to_depth):
    return _fold_empty_range(node.node_hash32, node.sum_nah, node.sample_key_int, node.depth, to_depth)


class _PorLeaf:
    __slots__ = ("is_leaf", "depth", "sample_key_int", "key32", "sum_nah", "blind32", "node_hash32")

    def __init__(self, key32, key_int, sum_nah, blind32):
        self.is_leaf, self.depth = True, 256
        self.sample_key_int, self.key32 = int(key_int), bytes(key32)
        self.sum_nah, self.blind32 = int(sum_nah), bytes(blind32)
        self.node_hash32 = _por_leaf_hash(self.key32, self.sum_nah, self.blind32)


class _PorBranch:
    __slots__ = (
        "is_leaf", "depth", "sample_key_int", "left", "right",
        "sum_nah", "left_edge_hash32", "right_edge_hash32", "node_hash32",
    )

    def __init__(self, depth, left_node, right_node):
        self.is_leaf, self.depth = False, int(depth)
        self.sample_key_int = left_node.sample_key_int
        self.left, self.right = left_node, right_node
        self.sum_nah = int(left_node.sum_nah) + int(right_node.sum_nah)
        self.left_edge_hash32 = _fold_node_to(left_node, self.depth + 1)
        self.right_edge_hash32 = _fold_node_to(right_node, self.depth + 1)
        self.node_hash32 = _por_node_hash(
            self.depth, self.left_edge_hash32, left_node.sum_nah,
            self.right_edge_hash32, right_node.sum_nah,
        )


def _trie_upsert(node, new_leaf):
    if node is None:
        return new_leaf, 1
    if (xor_v := new_leaf.sample_key_int ^ node.sample_key_int) == 0:
        return new_leaf, 0
    if (diff_d := 256 - xor_v.bit_length()) < node.depth:
        l_n, r_n = (node, new_leaf) if _key_bit(new_leaf.sample_key_int, diff_d) else (new_leaf, node)
        return _PorBranch(diff_d, l_n, r_n), 1
    if _key_bit(new_leaf.sample_key_int, node.depth):
        new_r, delta = _trie_upsert(node.right, new_leaf)
        return _PorBranch(node.depth, node.left, new_r), delta
    new_l, delta = _trie_upsert(node.left, new_leaf)
    return _PorBranch(node.depth, new_l, node.right), delta


def _trie_delete(node, target_key_int):
    if node is None:
        return None, 0
    xor_v = target_key_int ^ node.sample_key_int
    if xor_v == 0 and node.is_leaf:
        return None, -1
    if (xor_v != 0 and (256 - xor_v.bit_length()) < node.depth) or node.is_leaf:
        return node, 0
    go_right = bool(_key_bit(target_key_int, node.depth))
    child, keep = (node.right, node.left) if go_right else (node.left, node.right)
    new_child, delta = _trie_delete(child, target_key_int)
    if delta == 0:
        return node, 0
    if new_child is None:
        return keep, -1
    l_n, r_n = (keep, new_child) if go_right else (new_child, keep)
    return _PorBranch(node.depth, l_n, r_n), -1


def _trie_extract_path(root_node, target_key_int):
    top_down_steps, cur, matched = [], root_node, None
    while cur is not None:
        if (xor_v := target_key_int ^ cur.sample_key_int) != 0 and (diff_d := 256 - xor_v.bit_length()) < cur.depth:
            top_down_steps.append({
                "depth": diff_d,
                "sibling_hash_hex": _fold_node_to(cur, diff_d + 1).hex(),
                "sibling_sum_nah": int(cur.sum_nah),
            })
            break
        if cur.is_leaf:
            matched = cur
            break
        d = cur.depth
        go_right = bool(_key_bit(target_key_int, d))
        sib_h = cur.left_edge_hash32 if go_right else cur.right_edge_hash32
        sib_s = cur.left.sum_nah if go_right else cur.right.sum_nah
        top_down_steps.append({"depth": d, "sibling_hash_hex": sib_h.hex(), "sibling_sum_nah": int(sib_s)})
        cur = cur.right if go_right else cur.left
    top_down_steps.reverse()
    return matched, top_down_steps


class _PorSnapshot:
    __slots__ = ("seq", "root_node", "leaf_count", "total_nah", "nonempty_root_hex", "cached_ts", "cached_meta")

    def __init__(self, seq, root_node, leaf_count):
        self.seq, self.root_node, self.leaf_count = int(seq), root_node, int(leaf_count)
        self.total_nah = int(root_node.sum_nah) if root_node is not None else 0
        self.nonempty_root_hex = _fold_node_to(root_node, 0).hex() if root_node is not None else ""
        self.cached_ts, self.cached_meta = 0, None


class IncrementalPorMerkleTree:
    def __init__(
        self, blind_seed32, station_priv32, vault_address, initial_map=None,
        root_ts=None, initial_seq=1, vault_priv32=None, public_url="", allow_loopback_http=False,
    ):
        self._blind_seed32 = bytearray(blind_seed32)
        self._station_priv32 = bytearray(station_priv32)
        self._station_pubkey32 = xonly_pubkey_from_priv(self._station_priv32)
        self._vault_priv32 = bytearray(vault_priv32) if vault_priv32 is not None else None
        self.vault_address = normalize_p2tr_address(vault_address, "Vault address")
        self.allow_loopback_http = bool(allow_loopback_http)
        self.public_url = normalize_optional_peer_url(public_url, self.allow_loopback_http)

        self._lock = threading.RLock()
        self._closed = False
        self._snapshots = collections.OrderedDict()
        self._staged = {}

        root_node, leaf_cnt = None, 0
        for raw_addr, raw_amt in (initial_map or {}).items():
            if (amt := int(raw_amt or 0)) > 0:
                root_node, delta = _trie_upsert(root_node, self._make_leaf(normalize_p2tr_address(raw_addr, "Wallet address"), amt))
                leaf_cnt += delta

        init_s = max(1, int(initial_seq))
        snap = _PorSnapshot(init_s, root_node, leaf_cnt)
        if root_ts is not None:
            self._sign_snapshot_meta(snap, root_ts=root_ts)
        self._snapshots[init_s] = snap
        self._head_seq = init_s

    def set_public_url(self, public_url, allow_loopback_http=None):
        with self._lock:
            if self._closed:
                return
            if allow_loopback_http is not None:
                self.allow_loopback_http = bool(allow_loopback_http)
            norm_u = normalize_optional_peer_url(public_url, self.allow_loopback_http)
            if norm_u != self.public_url:
                self.public_url = norm_u
                for snap in self._snapshots.values():
                    snap.cached_meta, snap.cached_ts = None, 0

    def close(self):
        with self._lock:
            self._closed = True
            self._snapshots.clear()
            self._staged.clear()
            zero_wipe_bytes(self._blind_seed32, self._station_priv32, self._vault_priv32)

    def _make_leaf(self, clean_addr, amount_nah):
        amt = parse_strict_int(amount_nah, "Pocket balance", 1, MAX_CIRCULATING_NAHS)
        k32, k_int = _por_key_pair(clean_addr)
        blind32 = hmac_sha256(self._blind_seed32, POR_LEAF_BLIND_TAG + b"|" + clean_addr.encode("ascii"))
        return _PorLeaf(k32, k_int, amt, blind32)

    def _get_snap(self, seq=None):
        if self._closed:
            if seq is None:
                raise ValueError("Balance proof tree is closed")
            return None
        return self._snapshots[self._head_seq] if seq is None else self._snapshots.get(int(seq))

    def _sign_snapshot_meta(self, snap, root_ts=None):
        eff_ts = unix_ts(root_ts)
        if (
            snap.cached_meta is not None
            and snap.cached_ts > 0
            and 0 <= (eff_ts - snap.cached_ts) <= POR_ROOT_MAX_CACHE_AGE_SEC
        ):
            return dict(snap.cached_meta)

        r_hex = snap.nonempty_root_hex if snap.leaf_count > 0 else compute_por_empty_root_hash(self.vault_address, eff_ts)
        r_digest = compute_por_root_digest(self.vault_address, r_hex, snap.total_nah, snap.leaf_count, eff_ts)
        meta = {
            "por_seq": snap.seq,
            "vault_address": self.vault_address,
            "por_root_hex": r_hex,
            "por_total_liabilities_nah": snap.total_nah,
            "por_leaf_count": snap.leaf_count,
            "por_root_ts": eff_ts,
            "por_sig_hex": schnorr_sign(r_digest, self._station_priv32).hex(),
            "station_pubkey_hex": self._station_pubkey32.hex(),
        }
        if self._vault_priv32 is not None:
            meta["vault_bind_sig_hex"] = sign_vault_bind_proof(
                self.public_url, self._station_pubkey32, self._vault_priv32,
                r_hex, eff_ts, allow_loopback_http=self.allow_loopback_http,
            )
        snap.cached_ts, snap.cached_meta = eff_ts, meta
        return dict(meta)

    def stage_updates(self, updates_dict, next_seq=None):
        with self._lock:
            if self._closed:
                return None
            base = self._snapshots[self._head_seq]
            root_node, leaf_cnt = base.root_node, base.leaf_count
            for raw_addr, raw_amt in (updates_dict or {}).items():
                clean_a = normalize_p2tr_address(raw_addr, "Wallet address")
                amt = int(raw_amt or 0)
                if not (0 <= amt <= MAX_CIRCULATING_NAHS):
                    raise ValueError("Pocket balance is outside valid nah supply bounds")
                if amt == 0:
                    root_node, delta = _trie_delete(root_node, _por_key_pair(clean_a)[1])
                else:
                    root_node, delta = _trie_upsert(root_node, self._make_leaf(clean_a, amt))
                leaf_cnt += delta

            seq = (self._head_seq + 1) if next_seq is None else int(next_seq)
            staged_snap = self._staged[seq] = _PorSnapshot(seq, root_node, leaf_cnt)
            return {"seq": seq, "total_liabilities_nah": staged_snap.total_nah, "leaf_count": staged_snap.leaf_count}

    def commit_staged(self, seq):
        with self._lock:
            if self._closed or seq is None or (snap := self._staged.pop(int(seq), None)) is None:
                return False
            self._snapshots[snap.seq] = snap
            self._snapshots.move_to_end(snap.seq)
            self._head_seq = snap.seq
            while len(self._snapshots) > MVCC_MAX_SNAPSHOTS:
                if (oldest_k := next(iter(self._snapshots))) == self._head_seq:
                    break
                self._snapshots.pop(oldest_k, None)
            return True

    def abort_staged(self, seq=None):
        with self._lock:
            if seq is None:
                self._staged.clear()
            else:
                self._staged.pop(int(seq), None)

    def get_root(self, root_ts=None, seq=None):
        with self._lock:
            return None if (snap := self._get_snap(seq)) is None else self._sign_snapshot_meta(snap, root_ts=root_ts)

    def extract_proof(self, address, root_ts=None, seq=None):
        clean_addr = normalize_p2tr_address(address, "Wallet address")
        with self._lock:
            if (snap := self._get_snap(seq)) is None:
                return None
            meta = self._sign_snapshot_meta(snap, root_ts=root_ts)
        k32, k_int = _por_key_pair(clean_addr)
        leaf, steps = _trie_extract_path(snap.root_node, k_int)
        return {
            **meta,
            "address": clean_addr,
            "liability_nah": (int(leaf.sum_nah) if leaf is not None else 0),
            "leaf_key_hex": k32.hex(),
            "leaf_blind_hex": (leaf.blind32.hex() if leaf is not None else ""),
            "steps": steps,
        }


def verify_por_merkle_sum_proof(
    proof, address, station_pubkey, vault_address="",
    expected_liability_nah=None, require_vault_bind=False,
    public_url="", allow_loopback_http=False, now_ts=None,
    max_proof_age_sec=PEER_ANNOUNCE_TTL_SEC,
):
    try:
        if not isinstance(proof, dict):
            return False
        clean_a = normalize_p2tr_address(address, "Wallet address")
        if proof.get("address") and normalize_p2tr_address(proof["address"], "Proof address") != clean_a:
            return False

        clean_v = normalize_p2tr_address((vault_address or proof.get("vault_address")), "Vault address")
        r_hex, tot_liab, leaf_cnt, _ = verify_por_root_envelope(
            proof, station_pubkey, clean_v,
            require_vault_bind=require_vault_bind, public_url=public_url,
            allow_loopback_http=allow_loopback_http, now_ts=now_ts, max_age_sec=max_proof_age_sec,
        )
        liab = parse_strict_int(proof.get("liability_nah"), "Pocket balance", 0, MAX_CIRCULATING_NAHS)
        if expected_liability_nah is not None and liab != int(expected_liability_nah):
            return False

        steps = proof.get("steps")
        if not isinstance(steps, list) or len(steps) > 256:
            return False

        k32, k_int = _por_key_pair(clean_a)
        if proof.get("leaf_key_hex") and parse_strict_hex(proof["leaf_key_hex"], 32, "Pocket proof key") != k32:
            return False

        if leaf_cnt == 0:
            return liab == 0 and not steps and not proof.get("leaf_blind_hex")
        if liab > tot_liab:
            return False
        if leaf_cnt == 1:
            if (liab > 0 and (len(steps) != 0 or liab != tot_liab)) or (liab == 0 and len(steps) != 1):
                return False
        elif liab > 0 and not steps:
            return False

        if liab > 0:
            cur_h = _por_leaf_hash(k32, liab, parse_strict_hex(proof["leaf_blind_hex"], 32, "Balance privacy code"))
            cur_s = liab
        else:
            if proof.get("leaf_blind_hex"):
                return False
            cur_h, cur_s = _EMPTY_SUBTREE_HASHES[256], 0

        cur_depth = 256
        for st in steps:
            if not isinstance(st, dict):
                return False
            if (d := parse_strict_int(st.get("depth"), "Step depth", 0, 255)) >= cur_depth:
                return False
            sib_h = parse_strict_hex(st.get("sibling_hash_hex"), 32, "Branch hash")
            sib_s = parse_strict_int(st.get("sibling_sum_nah"), "Branch sum", 1, MAX_CIRCULATING_NAHS)
            cur_h = _combine_por_pair(d, k_int, _fold_empty_range(cur_h, cur_s, k_int, cur_depth, d + 1), cur_s, sib_h, sib_s)
            cur_s += sib_s
            if cur_s > MAX_CIRCULATING_NAHS:
                return False
            cur_depth = d

        return cur_s == tot_liab and _fold_empty_range(cur_h, cur_s, k_int, cur_depth, 0).hex() == r_hex
    except ValueError:
        return False


# === 3. VAULT META HELPERS, PACKET SELECTOR & POCKET WITHDRAWAL BUILDERS ===
def iter_dict_items(val):
    return [val] if isinstance(val, dict) else [it for it in (val or ()) if isinstance(it, dict)]


def nah_out_meta(vout, nah_amount, sats_value):
    return {"vout": int(vout), "nah_amount": int(nah_amount), "sats_value": int(sats_value)}


def sat_out_meta(vout, sats_value):
    return {"vout": int(vout), "sats_value": int(sats_value)}


def pack_sat_input_meta(row):
    base = outpoint_dict(
        row["txid"], row["vout"],
        sats_value=int(row["sats_value"]),
        confirmed_l1=int(row_get(row, "confirmed_l1", 1)),
        origin_id=str(row_get(row, "origin_id", "")),
    )
    if raw_op := str(row_get(row, "outpoint", "")).strip().lower():
        base["outpoint"] = raw_op
    return base


def pack_vault_input_meta(row):
    return {
        **pack_sat_input_meta(row),
        "nah_amount": int(row["nah_amount"]),
        "mempool_depth": int(row_get(row, "mempool_depth", 0)),
        "trusted_internal": int(row_get(row, "trusted_internal", 1)),
    }


def pack_treasury_meta_json(nah_inputs=(), sat_inputs=()):
    return compact_json({
        "nah_inputs": [pack_vault_input_meta(v) for v in (nah_inputs or ())],
        "sats": [pack_sat_input_meta(s) for s in (sat_inputs or ())],
    })


def unpack_treasury_meta_json(raw_json):
    if not isinstance(pm := json_loads_or(raw_json, None), dict):
        return [], []
    return iter_dict_items(pm.get("nah_inputs")), iter_dict_items(pm.get("sats"))


def format_reserve_deficit_note(deficit_nah):
    return (
        f"URGENT: Deposit at least {max(1, int(deficit_nah)):,} nah to the Station Vault immediately "
        f"to restore 100% 1-for-1 user Pocket backing."
    )


def evaluate_vault_reserve_status(eff_v, tot_l, u_sats, mem_sats, cfg=None, had_activity_fn=None):
    eff_v_i, tot_l_i = int(eff_v), int(tot_l)
    if eff_v_i < tot_l_i:
        return ("RESERVE_DEFICIT", format_reserve_deficit_note(tot_l_i - eff_v_i))

    c = cfg_or_default(cfg)
    u_i, m_i, low_sats = int(u_sats), int(mem_sats), int(c.low_usable_sats_alert)
    had_act = (lambda: bool(had_activity_fn())) if had_activity_fn is not None else (lambda: True)

    if (u_i + m_i) < low_sats:
        if eff_v_i == 0 and u_i == 0 and m_i == 0 and not had_act():
            return (
                "LOW_FEE_SATS",
                f"Initial Vault deposit needed — send at least {low_sats:,} plain BTC fee sats plus working nah liquidity to your Vault address to start operating.",
            )
        mem_lbl = f" (+ {m_i:,} confirming)" if m_i > 0 else ""
        return (
            "LOW_FEE_SATS",
            f"Plain-BTC emergency fee reserve ({u_i:,} sats{mem_lbl}) is below warning threshold ({low_sats:,} sats) — send plain BTC sats to the Vault address.",
        )

    free_n, low_nah = eff_v_i - tot_l_i, int(c.low_free_nahs_alert)
    if low_nah > 0 and free_n < low_nah:
        if eff_v_i == 0 and not had_act():
            return (
                "LOW_FREE_NAH",
                f"Plain-BTC fee reserve is ready ({u_i + m_i:,} sats) — send working nah liquidity (at least {low_nah:,} nah) to your Vault address to finish initial funding.",
            )
        return ("LOW_FREE_NAH", f"Free unallocated Vault nah ({free_n:,} nah) is below warning threshold ({low_nah:,} nah).")

    if u_i < low_sats:
        return (
            "WARMING_UP",
            f"Vault maintenance transaction confirming on Bitcoin ({u_i:,} confirmed + {m_i:,} confirming plain sats) — full fee reserve activates at 3 confirmations (no deposit needed).",
        )
    return ("HEALTHY", "Station is healthy and harvesting hands-off.")


def _coin_sats(c):
    return int(c["sats_value"])


def _coin_nah(c):
    return int(c["nah_amount"])


def sum_coin_sats(coins):
    return sum(int(c["sats_value"]) for c in coins)


def _sum_nah(coins):
    return sum(int(c["nah_amount"]) for c in coins)


def _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32):
    return clamp_feerate(feerate_sat_vb, min_relay_feerate), p2tr_spk(xonly_pubkey_from_priv(vault_priv32))


def _p2tr_input_yield_floor(rate):
    return int(math.ceil(P2TR_INPUT_EST_VBYTES * rate)) + 1


def _viable_fee_sats(s_list, rate):
    min_sats = _p2tr_input_yield_floor(rate)
    return [s for s in s_list if _coin_sats(s) >= min_sats]


def _max_bond_fee_cap(total_vault_bond_sats, min_peer_bond_sats):
    if total_vault_bond_sats is None or int(min_peer_bond_sats or 0) <= 0:
        return None
    return int(total_vault_bond_sats) - int(min_peer_bond_sats)


def _max_nah_sweep_slots(s_pool):
    return MAX_TREASURY_SWEEP_INPUTS - (1 if s_pool else 0)


def _sweep_fee_buf(n_ins, n_outs, rate):
    vb = 68 + int(n_ins) * P2TR_INPUT_EST_VBYTES + int(n_outs) * P2TR_OUTPUT_EST_VBYTES
    return max(2_500, int(math.ceil(vb * rate)) + INTERNAL_CARRIER_SATS)


def parse_vault_coin_triple(raw_txid, raw_vout, raw_sats, label):
    return (
        parse_hex_str(raw_txid, 32, f"{label} transaction ID"),
        parse_strict_int(raw_vout, f"{label} output number", 0, 65535),
        parse_strict_int(raw_sats, f"{label} BTC balance", INTERNAL_CARRIER_SATS),
    )


def _accumulate_coins(sorted_coins, max_count, val_fn, *, target=0, min_after_first=0):
    cap, tgt, min_af = int(max_count), int(target), int(min_after_first)
    if cap <= 0:
        return [], 0
    picks, acc = [], 0
    for c in sorted_coins:
        v = int(val_fn(c))
        if min_af > 0 and v < min_af and picks:
            break
        picks.append(c)
        acc += v
        if len(picks) >= cap or (tgt > 0 and acc >= tgt):
            break
    return picks, acc


def assert_min_relay_fee(paid_fee_sats, vsize, min_relay_feerate, label):
    min_req = int(math.ceil(int(vsize) * clamp_feerate(min_relay_feerate)))
    if int(paid_fee_sats) < min_req:
        raise ValueError(
            f"{label} network fee ({int(paid_fee_sats)} sats) is below the minimum Bitcoin network fee ({min_req} sats)"
        )


def pack_keypath_coin_inputs(coins, spk, seq=0xFFFFFFFD):
    spk_b, seq_i = bytes(spk), int(seq)
    inputs, spent_ops = [], []
    for c in (coins or ()):
        tx_l, vo_i = str(c["txid"]).lower(), int(c["vout"])
        inputs.append((tx_l, vo_i, int(c["sats_value"]), spk_b, seq_i))
        spent_ops.append(str(c["outpoint"]).strip().lower() if c.get("outpoint") else f"{tx_l}:{vo_i}")
    return inputs, spent_ops


def sign_vault_keypath_tx(inputs, outputs, vault_priv32):
    wits = [[schnorr_sign(sh32, vault_priv32)] for sh32 in compute_keypath_sighashes(2, inputs, outputs)]
    return serialize_tx(2, inputs, outputs, wits, 0)


def _estimate_v2_keypath_vsize_and_fee(inputs, outputs, rate, min_fee_sats=MIN_VAULT_FEE_SATS):
    _, _, vb = serialize_unsigned_keypath_tx(2, inputs, outputs)
    return vb, max(int(min_fee_sats), int(math.ceil(vb * rate)))


def select_vault_packets(rows, required_nah, max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW, raise_on_shortfall=True):
    req = parse_strict_int(required_nah, "Required Vault nah", 1, MAX_CIRCULATING_NAHS)
    cap, pool = max(1, int(max_inputs)), list(rows or ())
    if not pool:
        if not raise_on_shortfall:
            return []
        raise ValueError("Station Vault liquidity is temporarily busy — retry in a few seconds")

    if singles := [r for r in pool if _coin_nah(r) >= req]:
        singles.sort(key=lambda r: (-int(r["confirmed_l1"]), _coin_nah(r), -_coin_sats(r)))
        return [singles[0]]

    pool.sort(key=lambda r: (int(r["confirmed_l1"]), _coin_nah(r), _coin_sats(r)), reverse=True)
    picked, acc = _accumulate_coins(pool, cap, _coin_nah, target=req)
    if acc < req:
        if not raise_on_shortfall:
            return []
        raise ValueError(
            "Station Vault packets are fragmented or busy — try a smaller amount or wait for automatic Vault consolidation"
        )
    return picked


def assert_ceremony_fee_meets_network(
    paid_fee_sats, vsize, half_hr_rate, min_mempool_rate=MIN_RELAY_FEERATE_SAT_VB,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, floor_sats=MIN_WITHDRAW_FEE_SATS,
    action_label="Bitcoin withdrawal",
):
    paid, vb = int(paid_fee_sats), max(1, int(vsize))
    relay_fl = clamp_feerate(min_relay_feerate)
    mem_fl = max(relay_fl, float(min_mempool_rate or relay_fl))
    req_fee = max(int(floor_sats), int(math.ceil(vb * max(mem_fl, float(half_hr_rate) * USER_FEE_JITTER_RATIO))))
    if paid < req_fee:
        raise ValueError(
            f"Bitcoin network fees rose while you were reviewing this {action_label} "
            f"(quoted {paid} sats, current minimum {req_fee} sats) — refresh your quote and confirm again"
        )
    return req_fee


def _plan_vault_nah_change_packets(v_list, target_nah):
    v_in_nah, v_in_sats = _sum_nah(v_list), sum_coin_sats(v_list)
    rem = v_in_nah - int(target_nah)
    max_pkts = min(MAX_WITHDRAW_CHANGE_PACKETS, max(1, len(v_list)), max(1, v_in_sats // INTERNAL_CARRIER_SATS))
    chg_amts = [] if rem <= 0 else ([rem // 2, rem - (rem // 2)] if (max_pkts >= 2 and rem >= 200_000) else [rem])
    return v_in_nah, v_in_sats, chg_amts, len(chg_amts) * INTERNAL_CARRIER_SATS


def require_vault_nah_change_packets(v_list, target_nah):
    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = _plan_vault_nah_change_packets(v_list, target_nah)
    if v_in_nah < int(target_nah):
        raise ValueError("Selected Station Vault coins do not cover withdrawal amount")
    if v_in_sats < v_nah_carriers:
        raise ValueError("Vault coin BTC balance is below 330-sat safety floor")
    return v_in_nah, v_in_sats, chg_amts, v_nah_carriers


def pack_ceremony_inputs(primary_list, primary_spk, secondary_list, secondary_spk):
    p_ins, p_ops = pack_keypath_coin_inputs(primary_list, primary_spk)
    s_ins, s_ops = pack_keypath_coin_inputs(secondary_list, secondary_spk)
    return (p_ins + s_ins), p_ops, s_ops


def pack_ceremony_io(plan_dict):
    return (
        [[t, int(v), int(val), bytes(spk).hex(), int(sq)] for t, v, val, spk, sq in plan_dict["inputs"]],
        [[int(val), bytes(spk).hex()] for val, spk in plan_dict["outputs"]],
    )


def _append_vault_nah_change_outputs(outputs, edicts, chg_amts, vault_spk):
    return [
        nah_out_meta(
            append_nah_output(outputs, edicts, INTERNAL_CARRIER_SATS, vault_spk, c_amt), c_amt, INTERNAL_CARRIER_SATS
        )
        for c_amt in chg_amts
    ]


def _accrete_first_nah_carrier(outputs, v_chg_outs, extra_sats, vault_spk):
    vo_first = int(v_chg_outs[0]["vout"])
    new_carrier = INTERNAL_CARRIER_SATS + int(extra_sats)
    outputs[vo_first] = (new_carrier, vault_spk)
    v_chg_outs[0]["sats_value"] = new_carrier


def _plan_two_pass_vault_sat_change_v2(
    inputs, base_outs, vault_spk, avail_sats, rate, *,
    min_fee_sats=MIN_VAULT_FEE_SATS, min_vault_sat_change=0,
    min_peel_sats=INTERNAL_CARRIER_SATS, max_fee_sats=None,
    edicts=None, v_chg_outs=(), reserve_err="Vault BTC reserve shortfall",
    fee_err="Vault BTC fee shortfall",
):
    avail, min_chg = int(avail_sats), max(0, int(min_vault_sat_change))
    peel_fl = max(INTERNAL_CARRIER_SATS, min_chg, int(min_peel_sats))

    def _make_outs(extra_sat_val=None):
        outs = list(base_outs)
        if extra_sat_val is not None:
            outs.append((int(extra_sat_val), vault_spk))
        if edicts is not None:
            outs[0] = (0, build_nah_runestone_spk(edicts, len(outs)))
        return outs

    probe_chg = _make_outs(INTERNAL_CARRIER_SATS)
    vb_chg, fee_chg = _estimate_v2_keypath_vsize_and_fee(inputs, probe_chg, rate, min_fee_sats)
    rem_chg = avail - fee_chg
    if rem_chg >= peel_fl and (max_fee_sats is None or fee_chg <= int(max_fee_sats)):
        outputs = list(probe_chg)
        outputs[-1] = (rem_chg, vault_spk)
        return outputs, vb_chg, fee_chg, sat_out_meta(len(outputs) - 1, rem_chg)

    if min_chg > 0:
        raise ValueError(reserve_err)
    outputs = _make_outs(None)
    vb_no, fee_no = _estimate_v2_keypath_vsize_and_fee(inputs, outputs, rate, min_fee_sats)
    if avail < fee_no:
        raise ValueError(fee_err)
    if (leftover := avail - fee_no) > 0 and v_chg_outs:
        _accrete_first_nah_carrier(outputs, v_chg_outs, leftover, vault_spk)
        eff_fee = fee_no
    else:
        eff_fee = avail
    if max_fee_sats is not None and eff_fee > int(max_fee_sats):
        raise ValueError(fee_err)
    return outputs, vb_no, eff_fee, None


def _plan_runestone_vault_outputs_v2(
    inputs, chg_amts, vault_spk, avail_sats, rate, total_in_nah, *,
    lead_out=None, min_fee_sats=MIN_VAULT_FEE_SATS, min_vault_sat_change=0,
    min_peel_sats=INTERNAL_CARRIER_SATS, max_fee_sats=None,
    reserve_err="Vault BTC reserve shortfall", fee_err="Vault BTC fee shortfall",
):
    base_outs, edicts = [(0, b"")], []
    if lead_out is not None:
        append_nah_output(base_outs, edicts, lead_out[0], lead_out[1], lead_out[2])
    v_chg_outs = _append_vault_nah_change_outputs(base_outs, edicts, chg_amts, vault_spk)
    outputs, vsize, eff_fee, v_sat_out = _plan_two_pass_vault_sat_change_v2(
        inputs, base_outs, vault_spk, avail_sats, rate,
        min_fee_sats=min_fee_sats, min_vault_sat_change=min_vault_sat_change,
        min_peel_sats=min_peel_sats, max_fee_sats=max_fee_sats,
        edicts=edicts, v_chg_outs=v_chg_outs, reserve_err=reserve_err, fee_err=fee_err,
    )
    verify_nah_conservation_gate(outputs, total_in_nah, internal_spk=vault_spk)
    return outputs, vsize, eff_fee, v_chg_outs, v_sat_out


def build_vault_withdraw_tx(
    v_list, verified_u_sats, pk_user32, vault_pubkey32,
    amount_nah, fee_sats, station_fee_sats=0, *,
    recipient_pubkey32=None, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    amt = parse_strict_int(amount_nah, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
    fee_i = parse_strict_int(fee_sats, "Bitcoin network fee", MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS)
    st_fee = validate_ceremony_fee_sats(station_fee_sats, "Bitcoin withdrawal service fee", MAX_L1_EXIT_FEE_SATS)
    peel_min = max(INTERNAL_CARRIER_SATS, int(peel_threshold_sats))

    eff_recip_pk32 = pk_user32 if recipient_pubkey32 is None else coerce_bytes32(recipient_pubkey32, "Recipient public key")
    user_spk, recip_spk, vault_spk = p2tr_spk(pk_user32), p2tr_spk(eff_recip_pk32), p2tr_spk(vault_pubkey32)

    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = require_vault_nah_change_packets(v_list, amt)
    u_rem_sats = sum_coin_sats(verified_u_sats) - EXTERNAL_CARRIER_SATS - st_fee - fee_i
    if u_rem_sats < 0:
        raise ValueError("Selected BTC fee coins do not cover withdrawal output and network fees")

    inputs, _, _ = pack_ceremony_inputs(v_list, vault_spk, verified_u_sats, user_spk)
    outputs, edicts = [(0, b"")], []
    append_nah_output(outputs, edicts, EXTERNAL_CARRIER_SATS, recip_spk, amt)
    v_chg_outs = _append_vault_nah_change_outputs(outputs, edicts, chg_amts, vault_spk)

    v_recycle_sats = (v_in_sats - v_nah_carriers) + st_fee
    user_paid_fee = fee_i + (0 if u_rem_sats >= EXTERNAL_CARRIER_SATS else u_rem_sats)
    v_sat_out = None

    if v_recycle_sats >= (peel_min if v_chg_outs else INTERNAL_CARRIER_SATS):
        v_sat_out = sat_out_meta(len(outputs), v_recycle_sats)
        outputs.append((v_recycle_sats, vault_spk))
    elif v_chg_outs and v_recycle_sats > 0:
        _accrete_first_nah_carrier(outputs, v_chg_outs, v_recycle_sats, vault_spk)

    if u_rem_sats >= EXTERNAL_CARRIER_SATS:
        outputs.append((u_rem_sats, user_spk))

    outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))
    verify_nah_conservation_gate(outputs, v_in_nah, internal_spk=vault_spk)

    sh_all = [sh.hex() for sh in compute_keypath_sighashes(2, inputs, outputs)]
    txid, unsigned_hex, vsize = serialize_unsigned_keypath_tx(2, inputs, outputs)
    assert_min_relay_fee(user_paid_fee, vsize, min_relay_feerate, "Withdrawal")

    v_cnt = len(v_list)
    return {
        "txid": txid, "unsigned_hex": unsigned_hex, "inputs": inputs, "outputs": outputs,
        "vsize": vsize, "user_paid_fee_sats": user_paid_fee,
        "station_fee_sats": st_fee, "sighashes_vault": sh_all[:v_cnt], "sighashes_user": sh_all[v_cnt:],
        "vault_nah_change_outputs": v_chg_outs, "vault_sat_recycle_output": v_sat_out,
    }


def verify_and_assemble_signed_withdrawal(w_snap, body, vault_priv32, vault_pubkey32):
    require_json_dict(body, "Withdrawal confirmation")
    raw_inputs = json_loads_or(w_snap["inputs_json"], [])
    raw_outputs = json_loads_or(w_snap["outputs_json"], [])
    sh_vault = json_loads_or(w_snap["sighashes_vault_json"], [])
    sh_user = json_loads_or(w_snap["sighashes_user_json"], [])
    raw_user_sigs = body.get("user_sat_sigs_hex")

    if not isinstance(raw_user_sigs, list) or len(raw_user_sigs) != len(sh_user) or not sh_user:
        raise ValueError(f"Expected {len(sh_user)} BTC fee-coin signatures")
    ins = [(t, int(v), int(val), bytes.fromhex(spk_h), int(sq)) for t, v, val, spk_h, sq in raw_inputs]
    outs = [(int(val), bytes.fromhex(spk_h)) for val, spk_h in raw_outputs]
    v_cnt = len(sh_vault)
    if (v_cnt + len(sh_user)) != len(ins):
        raise ValueError("Prepared transaction input count does not match signature summaries")
    vault_spk = p2tr_spk(vault_pubkey32)

    u_wits = []
    for idx, (sig_h, sh_h) in enumerate(zip(raw_user_sigs, sh_user)):
        sig64 = parse_strict_hex(sig_h, 64, "BTC fee-coin signature")
        u_spk = ins[v_cnt + idx][3]
        if len(u_spk) != 34 or u_spk[:2] != b"\x51\x20" or u_spk == vault_spk:
            raise ValueError("Invalid withdrawal BTC fee-coin address")
        if not schnorr_verify(bytes.fromhex(sh_h), u_spk[2:], sig64):
            raise ValueError("BTC fee-coin signature failed verification")
        u_wits.append([sig64])

    v_wits = [[schnorr_sign(bytes.fromhex(sh_h), vault_priv32)] for sh_h in sh_vault]
    txid, raw_hex = serialize_tx(2, ins, outs, v_wits + u_wits, 0)
    if txid != str(w_snap["txid"]).strip().lower():
        raise ValueError("Assembled withdrawal transaction ID does not match prepared withdrawal")
    return txid, raw_hex


def estimate_l1_ceremony_fee_quote(
    feerate_sat_vb, vault_input_count=1, user_input_count=1,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, extra_output=False,
):
    v_ins, u_ins = max(1, int(vault_input_count)), max(1, int(user_input_count))
    rate = clamp_feerate(feerate_sat_vb, min_relay_feerate, default=1.5)
    n_outs = (2 + int(bool(extra_output))) + (2 if v_ins >= 2 else 1)
    est_vb = TX_OVERHEAD_EST_VBYTES + (v_ins + u_ins) * P2TR_INPUT_EST_VBYTES + n_outs * P2TR_OUTPUT_EST_VBYTES + RUNESTONE_EST_VBYTES
    return {
        "estimated_vsize": est_vb,
        "feerate_sat_vb": round(rate, 3),
        "recommended_fee_sats": max(MIN_WITHDRAW_FEE_SATS, int(math.ceil(est_vb * rate))),
    }


def quote_peeled_ceremony(half_rate, relay_fl, peel_min, target_nah, *, v_list=(), st_fee=0, u_ins=1):
    eff_peel, st_f, amt = max(INTERNAL_CARRIER_SATS, int(peel_min)), max(0, int(st_fee)), max(0, int(target_nah))
    peels = False
    if v_list:
        _, v_in_sats, chg_amts, v_nah_carriers = _plan_vault_nah_change_packets(v_list, amt)
        peels = bool(chg_amts) and (max(0, v_in_sats - v_nah_carriers) + st_f) >= eff_peel
    est = estimate_l1_ceremony_fee_quote(
        half_rate, vault_input_count=max(1, len(v_list)),
        user_input_count=u_ins, min_relay_feerate=relay_fl, extra_output=peels,
    )
    return {
        **est,
        "station_fee_sats": int(st_fee),
        "fee_summary": compute_fee_summary(amt, 0, est["recommended_fee_sats"], st_fee, "POCKET_WITHDRAW"),
    }


def _plan_sponsored_withdraw_unsigned(
    v_list, sat_pick, recip_spk, vault_spk, amount_nah, feerate_sat_vb,
    min_vault_sat_change=0, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    amt = parse_strict_int(amount_nah, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
    rate = clamp_feerate(feerate_sat_vb, min_relay_feerate)

    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = require_vault_nah_change_packets(v_list, amt)
    inputs, spent_nah_ops, spent_sat_ops = pack_ceremony_inputs(v_list, vault_spk, sat_pick, vault_spk)
    avail_for_fee_and_chg = (v_in_sats - v_nah_carriers) + sum_coin_sats(sat_pick) - EXTERNAL_CARRIER_SATS
    outputs, vsize, eff_fee, v_chg_outs, v_sat_out = _plan_runestone_vault_outputs_v2(
        inputs, chg_amts, vault_spk, avail_for_fee_and_chg, rate, v_in_nah,
        lead_out=(EXTERNAL_CARRIER_SATS, recip_spk, amt),
        min_fee_sats=MIN_WITHDRAW_FEE_SATS, min_vault_sat_change=min_vault_sat_change,
        reserve_err="Not enough spare BTC fee sats above protected Vault reserve",
        fee_err="Not enough spare BTC fee sats to cover network fee",
    )
    return {
        "inputs": inputs, "outputs": outputs, "vsize": int(vsize), "effective_fee_sats": int(eff_fee),
        "spent_nah_outpoints": spent_nah_ops, "spent_sat_outpoints": spent_sat_ops,
        "vault_nah_change_outputs": v_chg_outs, "vault_sat_change_output": v_sat_out,
    }


def price_sponsored_vault_exit(
    free_sats, v_list, vault_pubkey32, amt, half_rate, cfg, *,
    surge_bps=SURGE_BASE_BPS, total_vault_bond_sats=None,
    trusted_mempool_sats=0, recipient_pubkey32=None, strict_errors=False,
):
    c = cfg_or_default(cfg)
    relay_fl = clamp_feerate(c.min_relay_feerate)
    rate = clamp_feerate(half_rate, relay_fl, default=1.5)
    exit_fee = int(c.l1_exit_fee_sats)
    reserve_sats = sum_coin_sats(free_sats) + max(0, int(trusted_mempool_sats))
    v_cnt = max(1, len(v_list or ()))
    est_fee = lambda u_cnt: int(estimate_l1_ceremony_fee_quote(
        rate, vault_input_count=v_cnt, user_input_count=u_cnt,
        min_relay_feerate=relay_fl, extra_output=True,
    )["recommended_fee_sats"])
    fee_1 = est_fee(1)

    sat_pick = []
    if int(c.sponsored_nah_per_ksat) > 0 and float(half_rate) <= float(c.sponsored_max_feerate) and v_list and free_sats:
        min_coin_sats = max(INTERNAL_CARRIER_SATS, _p2tr_input_yield_floor(rate))
        viable = [dict(s) for s in free_sats if _coin_sats(s) >= min_coin_sats]

        def _fits(cand_list):
            req_f = fee_1 if len(cand_list) == 1 else est_fee(len(cand_list))
            return check_vault_sat_spend_floors(
                EXTERNAL_CARRIER_SATS + req_f,
                reserve_sats, VAULT_EMERGENCY_SATS,
                picked_sats=sum_coin_sats(cand_list),
                total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=c.min_peer_bond_sats,
            )[0]

        for single in sorted(viable, key=_coin_sats):
            if _fits([single]):
                sat_pick = [single]
                break
        if not sat_pick:
            cand = []
            for coin in sorted(viable, key=_coin_sats, reverse=True):
                cand.append(coin)
                if _fits(cand):
                    sat_pick = cand
                    break
                if len(cand) >= MAX_USER_SAT_INPUTS_PER_WITHDRAW:
                    break

    if strict_errors and not sat_pick:
        raise ValueError("Station spare BTC fee reserve is temporarily low — attach a BTC fee coin or retry shortly")

    exact_est = None
    if sat_pick and int(amt or 0) > 0:
        min_chg = compute_required_vault_sat_change(
            sum_coin_sats(sat_pick), reserve_sats, VAULT_EMERGENCY_SATS,
            total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=c.min_peer_bond_sats,
        )
        vault_spk = p2tr_spk(vault_pubkey32)
        recip_spk = vault_spk if recipient_pubkey32 is None else p2tr_spk(recipient_pubkey32)
        with contextlib.suppress(ValueError):
            plan = _plan_sponsored_withdraw_unsigned(
                v_list, sat_pick, recip_spk, vault_spk, amt, rate,
                min_vault_sat_change=min_chg, min_relay_feerate=relay_fl,
            )
            exact_est = {
                "estimated_vsize": plan["vsize"],
                "recommended_fee_sats": plan["effective_fee_sats"],
                "min_vault_sat_change": min_chg,
                "plan": plan,
            }

    if strict_errors and exact_est is None:
        raise ValueError("Station spare BTC fee reserve cannot cover this zero-BTC withdrawal right now")

    rec_fee = int(exact_est["recommended_fee_sats"]) if exact_est is not None else fee_1
    spons_q = compute_sponsored_exit_quote(
        rec_fee, exit_fee, (c.sponsored_nah_per_ksat if exact_est is not None else 0),
        reserve_sats, VAULT_EMERGENCY_SATS, surge_bps=surge_bps,
        picked_sats=sum_coin_sats(sat_pick),
        total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=c.min_peer_bond_sats,
    )
    if strict_errors and not spons_q["available"]:
        raise ValueError("Zero-BTC withdrawal is temporarily unavailable to protect Station Vault reserves")
    return sat_pick, exact_est, rec_fee, spons_q


def build_sponsored_withdraw_tx(
    v_list, sat_pick, pk_recipient32, vault_pubkey32, amount_nah, feerate_sat_vb,
    vault_priv32, min_vault_sat_change=0, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    *, unsigned_plan=None,
):
    recip_spk = p2tr_spk(pk_recipient32)
    plan = (
        dict(unsigned_plan)
        if (
            isinstance(unsigned_plan, dict)
            and len(unsigned_plan.get("outputs") or ()) > 1
            and unsigned_plan["outputs"][1][1] == recip_spk
        )
        else _plan_sponsored_withdraw_unsigned(
            v_list, sat_pick, recip_spk, p2tr_spk(vault_pubkey32),
            amount_nah, feerate_sat_vb,
            min_vault_sat_change=min_vault_sat_change, min_relay_feerate=min_relay_feerate,
        )
    )
    txid, raw_hex = sign_vault_keypath_tx(plan.pop("inputs"), plan.pop("outputs"), vault_priv32)
    return {"txid": txid, "raw_hex": raw_hex, **plan}


# === 4. SELF-FUNDING SPLITS, FANOUTS, CONSOLIDATIONS, BEACONS & COLD SWEEPS ===
def compute_cold_sweep_surplus(
    total_vault_nah, total_liabilities_nah, total_sat_utxos_sats,
    vault_keep_nahs, cold_sweep_min_nahs, protected_sat_floor, cold_sweep_min_sats,
    total_vault_bond_sats=None, min_peer_bond_sats=0,
    min_nah_sweep_gas_sats=DEFAULT_MIN_NAH_SWEEP_GAS_SATS, excess_carrier_sats=0,
    cold_keep_sats=None,
):
    req_nah = max(0, int(total_liabilities_nah)) + max(0, int(vault_keep_nahs))
    surplus_nah = max(0, max(0, int(total_vault_nah)) - req_nah)

    prot_sats = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    keep_sats = prot_sats if cold_keep_sats is None else max(prot_sats, int(cold_keep_sats))
    tot_liquid_sats = max(0, int(total_sat_utxos_sats)) + max(0, int(excess_carrier_sats))
    surplus_sats = max(0, tot_liquid_sats - keep_sats)

    if (min_bond := _eff_min_bond_sats(total_vault_bond_sats, min_peer_bond_sats)) > 0:
        surplus_sats = min(surplus_sats, max(0, int(total_vault_bond_sats) - min_bond))

    min_nah_cost = EXTERNAL_CARRIER_SATS + MIN_VAULT_FEE_SATS
    has_gas = bool(
        tot_liquid_sats >= max(prot_sats + min_nah_cost, int(min_nah_sweep_gas_sats))
        and vault_bond_sats_ok(total_vault_bond_sats, min_bond, min_nah_cost)
    )
    sweep_nah = surplus_nah if (surplus_nah >= max(1, int(cold_sweep_min_nahs)) and has_gas) else 0
    sweep_sats = surplus_sats if surplus_sats >= max(EXTERNAL_CARRIER_SATS, int(cold_sweep_min_sats)) else 0
    return {"should_sweep": bool(sweep_nah > 0 or sweep_sats > 0), "sweep_nah": sweep_nah, "sweep_sats": sweep_sats}


def split_even_with_lead_remainder(total, n_ways):
    base, rem = divmod(int(total), int(n_ways))
    amts = [base] * int(n_ways)
    amts[0] += rem
    return amts


def _pick_split_lump_and_ways(pool, target_count, key_fn, min_lump, min_each):
    target = max(1, int(target_count))
    if not pool or len(pool) >= target:
        return None, 0
    lump = max(pool, key=key_fn)
    if (val := key_fn(lump)) < int(min_lump):
        return None, 0
    ways = min(MAX_SPLIT_PACKETS, target - len(pool) + 1, val // max(1, int(min_each)))
    return (lump, ways) if ways >= 2 else (None, 0)


def _pick_greedy_nah_packets(v_pool, target_nah, max_inputs):
    return _accumulate_coins(
        sorted(v_pool, key=lambda x: (_coin_nah(x), _coin_sats(x)), reverse=True),
        max(1, int(max_inputs)), _coin_nah, target=max(1, int(target_nah)),
    )[0]


def _pick_top_sat_coins(s_pool, max_slots, *, min_yield=0, target_sats=0):
    if max_slots <= 0 or not s_pool:
        return []
    return _accumulate_coins(
        sorted(s_pool, key=_coin_sats, reverse=True),
        max_slots, _coin_sats, target=target_sats, min_after_first=min_yield,
    )[0]


def _sign_and_pack_vault_v2_plan(inputs, outputs, spent_ops, fee_sats, vault_priv32, **extra):
    txid, raw_hex = sign_vault_keypath_tx(inputs, outputs, vault_priv32)
    return {"txid": txid, "raw_hex": raw_hex, "fee_sats": int(fee_sats), "spent_outpoints": list(spent_ops), **extra}


def _unpack_sweep_pools(conf_vault, conf_sats):
    v_pool, s_pool = [dict(v) for v in (conf_vault or ())], [dict(s) for s in (conf_sats or ())]
    return v_pool, s_pool, _sum_nah(v_pool), sum_coin_sats(s_pool)


def _try_build_vault_nah_reshape_tx(
    input_coins, pkt_amts, vault_spk, vault_priv32, rate, *,
    min_vault_sat_change=0, min_peel_sats=INTERNAL_CARRIER_SATS,
    max_fee_sats=None, single_packet_key="",
):
    tot_nah, tot_in_sats = sum(int(a) for a in pkt_amts), sum_coin_sats(input_coins)
    carriers_needed = len(pkt_amts) * INTERNAL_CARRIER_SATS
    if tot_in_sats <= carriers_needed:
        return None
    ins, spent_ops = pack_keypath_coin_inputs(input_coins, vault_spk)
    try:
        outs, _, fee, pkts, sat_chg = _plan_runestone_vault_outputs_v2(
            ins, pkt_amts, vault_spk, tot_in_sats - carriers_needed, rate, tot_nah,
            min_vault_sat_change=min_vault_sat_change, min_peel_sats=min_peel_sats, max_fee_sats=max_fee_sats,
        )
    except ValueError:
        return None
    pkt_kw = {single_packet_key: pkts[0]} if single_packet_key else {"split_packets": pkts}
    return _sign_and_pack_vault_v2_plan(ins, outs, spent_ops, fee, vault_priv32, sat_change_output=sat_chg, **pkt_kw)


def _try_build_vault_sat_reshape_tx(
    sat_inputs, n_ways, min_dist_sats, usable_tot, cfg, rate, vault_spk, vault_priv32, total_vault_bond_sats
):
    ins, spent_ops = pack_keypath_coin_inputs(sat_inputs, vault_spk)
    _, fee = _estimate_v2_keypath_vsize_and_fee(ins, [(INTERNAL_CARRIER_SATS, vault_spk)] * int(n_ways), rate)
    if (dist_sats := sum_coin_sats(sat_inputs) - fee) < int(min_dist_sats):
        return None, ""
    if not check_vault_sat_spend_floors(
        fee, usable_tot, VAULT_EMERGENCY_SATS,
        total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=cfg.min_peer_bond_sats,
    )[0]:
        return None, ""
    amts = split_even_with_lead_remainder(dist_sats, n_ways)
    outputs = [(a, vault_spk) for a in amts]
    out_kw = (
        {"sat_change_output": sat_out_meta(0, dist_sats)}
        if int(n_ways) == 1
        else {"sat_outputs": [sat_out_meta(idx, a) for idx, a in enumerate(amts)]}
    )
    return (
        _sign_and_pack_vault_v2_plan(ins, outputs, spent_ops, fee, vault_priv32, **out_kw),
        pack_treasury_meta_json(sat_inputs=sat_inputs),
    )


def _build_cold_sweep_probe(
    inputs, picked_v_nah, swept_nah, chg_nah, cold_spk, vault_spk, include_cold_sats, include_vault_sat_chg, rate
):
    has_rs = picked_v_nah > 0
    outs, edicts = ([(0, b"")] if has_rs else []), []
    vo_cn = append_nah_output(outs, edicts, EXTERNAL_CARRIER_SATS, cold_spk, swept_nah) if swept_nah > 0 else -1
    vo_vn = append_nah_output(outs, edicts, INTERNAL_CARRIER_SATS, vault_spk, chg_nah) if chg_nah > 0 else -1
    vo_cs = append_nah_output(outs, edicts, EXTERNAL_CARRIER_SATS, cold_spk, 0) if include_cold_sats else -1
    vo_vs = append_nah_output(outs, edicts, INTERNAL_CARRIER_SATS, vault_spk, 0) if include_vault_sat_chg else -1
    if not outs or (has_rs and len(outs) == 1):
        return None
    if has_rs:
        outs[0] = (0, build_nah_runestone_spk(edicts, len(outs)))
    return outs, _estimate_v2_keypath_vsize_and_fee(inputs, outs, rate)[1], vo_cn, vo_vn, vo_cs, vo_vs


def _try_resolve_sweep_layout(
    inputs, nah_picks, sat_picks, spent_ops, picked_v_nah,
    picked_tot_sats, swept_nah, chg_nah, v_nah_carrier,
    cold_spk, vault_spk, vault_priv32, rate, *,
    inc_cs, inc_vs, eff_min_v_keep, cap_cs_sats, min_cs_sats, accrete_leftover_to_cold=False,
):
    if (not inc_cs and swept_nah <= 0) or (not inc_vs and eff_min_v_keep > 0):
        return None
    probe = _build_cold_sweep_probe(inputs, picked_v_nah, swept_nah, chg_nah, cold_spk, vault_spk, inc_cs, inc_vs, rate)
    if probe is None:
        return None
    outs, fee, vo_cn, vo_vn, vo_cs, vo_vs = probe

    cold_nah_carrier = EXTERNAL_CARRIER_SATS if swept_nah > 0 else 0
    if (avail := int(picked_tot_sats) - cold_nah_carrier - v_nah_carrier - fee) < eff_min_v_keep:
        return None

    req_vs_floor = max(INTERNAL_CARRIER_SATS, eff_min_v_keep)
    v_nah_sats, v_sat_val, swept_sats = INTERNAL_CARRIER_SATS, 0, 0

    if inc_cs:
        if (cs_val := min(int(cap_cs_sats), avail - (req_vs_floor if inc_vs else 0))) < int(min_cs_sats):
            return None
        rem_v = avail - cs_val
        if inc_vs:
            if rem_v < req_vs_floor:
                return None
            outs[vo_cs], outs[vo_vs], v_sat_val = (cs_val, cold_spk), (rem_v, vault_spk), rem_v
        else:
            cs_val += rem_v
            outs[vo_cs] = (cs_val, cold_spk)
        swept_sats = cs_val
    elif inc_vs:
        if avail < req_vs_floor:
            return None
        outs[vo_vs], v_sat_val = (avail, vault_spk), avail
    elif avail > 0:
        if accrete_leftover_to_cold and vo_cn >= 0:
            cold_nah_carrier += avail
            outs[vo_cn] = (cold_nah_carrier, cold_spk)
        elif not accrete_leftover_to_cold and vo_vn >= 0:
            v_nah_sats = INTERNAL_CARRIER_SATS + avail
            outs[vo_vn] = (v_nah_sats, vault_spk)
        else:
            fee += avail

    if picked_v_nah > 0:
        verify_nah_conservation_gate(outs, picked_v_nah, internal_spk=vault_spk)
    plan = _sign_and_pack_vault_v2_plan(
        inputs, outs, spent_ops, fee, vault_priv32,
        swept_nah=swept_nah, swept_sats=swept_sats, cold_nah_carrier_sats=cold_nah_carrier,
        nah_change_output=(nah_out_meta(vo_vn, chg_nah, v_nah_sats) if vo_vn >= 0 else None),
        sat_change_output=(sat_out_meta(vo_vs, v_sat_val) if vo_vs >= 0 else None),
    )
    return plan, pack_treasury_meta_json(nah_picks, sat_picks)


def _resolve_picked_sweep_tx(
    nah_picks, sat_picks, swept_nah, tot_s_sats,
    cold_spk, vault_spk, vault_priv32, rate, *,
    cap_cs_sats, min_cs_sats, accrete_leftover_to_cold, layouts_fn,
):
    picked_v_nah, picked_s_sats = _sum_nah(nah_picks), sum_coin_sats(sat_picks)
    picked_tot_sats = sum_coin_sats(nah_picks) + picked_s_sats
    unpicked_s_sats = int(tot_s_sats) - picked_s_sats
    chg_nah = picked_v_nah - int(swept_nah)
    v_nah_carrier = INTERNAL_CARRIER_SATS if chg_nah > 0 else 0
    inputs, spent_ops = pack_keypath_coin_inputs((*nah_picks, *sat_picks), vault_spk)

    for inc_cs, inc_vs, eff_min_v_keep in layouts_fn(picked_tot_sats, unpicked_s_sats, v_nah_carrier):
        res = _try_resolve_sweep_layout(
            inputs, nah_picks, sat_picks, spent_ops, picked_v_nah,
            picked_tot_sats, swept_nah, chg_nah, v_nah_carrier,
            cold_spk, vault_spk, vault_priv32, rate,
            inc_cs=inc_cs, inc_vs=inc_vs, eff_min_v_keep=eff_min_v_keep,
            cap_cs_sats=cap_cs_sats, min_cs_sats=min_cs_sats,
            accrete_leftover_to_cold=accrete_leftover_to_cold,
        )
        if res is not None:
            return res
    return None, ""


def select_beacon_sat_coin(
    free_sats, protected_sat_floor=VAULT_EMERGENCY_SATS,
    total_vault_bond_sats=None, min_peer_bond_sats=0, feerate_sat_vb=1.5,
):
    s_list = [dict(s) for s in (free_sats or ())]
    if not s_list:
        raise ValueError("No confirmed plain-BTC fee coins available in Vault to publish directory announcement")
    usable_tot = sum_coin_sats(s_list)
    est_drain = EXTERNAL_CARRIER_SATS + max(MIN_VAULT_FEE_SATS, int(math.ceil(BEACON_EST_VBYTES * clamp_feerate(feerate_sat_vb))))
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))

    if (usable_tot - est_drain) < prot:
        raise ValueError(
            f"Vault plain-BTC reserve ({usable_tot:,} sats) needs at least {prot + est_drain:,} sats "
            f"before publishing a directory announcement"
        )
    if not vault_bond_sats_ok(total_vault_bond_sats, min_peer_bond_sats, est_drain):
        raise ValueError(
            f"Vault confirmed BTC bond ({int(total_vault_bond_sats):,} sats) would dip below the "
            f"{max(0, int(min_peer_bond_sats)):,}-sat directory bond floor"
        )

    for coin in sorted(s_list, key=_coin_sats):
        if (c_val := _coin_sats(coin)) > 0:
            ok, min_chg = check_vault_sat_spend_floors(
                est_drain, usable_tot, prot,
                picked_sats=c_val, total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=min_peer_bond_sats,
            )
            if ok:
                return coin, min_chg

    raise ValueError(
        "No single Vault BTC fee coin is large enough to cover the directory announcement — "
        "wait for automatic fee-coin consolidation or send plain BTC sats to your Vault address"
    )


def build_l1_beacon_announce_tx(
    station_url, sat_coin, feerate_sat_vb, vault_priv32,
    min_vault_sat_change=0, allow_loopback_http=False, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    opret_spk = build_l1_beacon_opret_spk(station_url, allow_loopback_http=allow_loopback_http)
    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32)
    tx_low, vo_i, in_sats = parse_vault_coin_triple(sat_coin["txid"], sat_coin["vout"], sat_coin["sats_value"], "Fee-coin")
    inputs = [(tx_low, vo_i, in_sats, vault_spk, 0xFFFFFFFD)]
    outputs, _, eff_fee, sat_chg_out = _plan_two_pass_vault_sat_change_v2(
        inputs, [(0, opret_spk), (EXTERNAL_CARRIER_SATS, BEACON_SPK)],
        vault_spk, in_sats - EXTERNAL_CARRIER_SATS, rate,
        min_fee_sats=MIN_VAULT_FEE_SATS, min_vault_sat_change=min_vault_sat_change,
        reserve_err="Selected Vault BTC fee coin cannot preserve protected Vault BTC reserve",
        fee_err="Selected Vault BTC fee coin does not cover directory announcement network fee",
    )
    return _sign_and_pack_vault_v2_plan(
        inputs, outputs, (f"{tx_low}:{vo_i}",), eff_fee, vault_priv32, sat_change_output=sat_chg_out
    )


def _plan_vault_split(
    v_list, s_list, usable_tot, cfg, rate, vault_spk, vault_priv32, bond_fee_cap, total_vault_bond_sats
):
    lump, n_ways = _pick_split_lump_and_ways(
        v_list, cfg.target_vault_packets, _coin_nah,
        cfg.effective_min_lump_split_nahs(), max(100_000, int(cfg.min_l1_withdraw_nah)),
    )
    if lump is None:
        return None, ""

    pkt_amts = split_even_with_lead_remainder(_coin_nah(lump), n_ways)
    self_plan = _try_build_vault_nah_reshape_tx(
        (lump,), pkt_amts, vault_spk, vault_priv32, rate,
        min_peel_sats=CARRIER_PEEL_STEADY_SATS, max_fee_sats=bond_fee_cap,
    )
    if self_plan is not None:
        return self_plan, pack_treasury_meta_json((lump,))

    for sat_c in sorted(_viable_fee_sats(s_list, rate), key=_coin_sats):
        min_chg = compute_required_vault_sat_change(
            _coin_sats(sat_c), usable_tot, VAULT_EMERGENCY_SATS,
            total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=cfg.min_peer_bond_sats,
        )
        plan = _try_build_vault_nah_reshape_tx(
            (lump, sat_c), pkt_amts, vault_spk, vault_priv32, rate,
            min_vault_sat_change=min_chg, max_fee_sats=bond_fee_cap,
        )
        if plan is not None:
            return plan, pack_treasury_meta_json((lump,), (sat_c,))
    return None, ""


def _plan_sat_fanout(s_list, usable_tot, cfg, rate, vault_spk, vault_priv32, total_vault_bond_sats):
    min_each = max(2_500, VAULT_EMERGENCY_SATS // max(1, int(cfg.target_sat_utxos)))
    big_s, n_ways = _pick_split_lump_and_ways(s_list, cfg.target_sat_utxos, _coin_sats, min_each * 2, min_each)
    if big_s is None:
        return None, ""
    return _try_build_vault_sat_reshape_tx(
        (big_s,), n_ways, n_ways * min_each, usable_tot, cfg, rate, vault_spk, vault_priv32, total_vault_bond_sats
    )


def _plan_consolidation(
    v_list, s_list, usable_tot, cfg, rate, vault_spk, vault_priv32, bond_fee_cap, total_vault_bond_sats
):
    target_pkts, target_sats = max(1, int(cfg.target_vault_packets)), max(1, int(cfg.target_sat_utxos))
    if len(v_list) > max(target_pkts + 1, 3):
        merge_cnt = min(MAX_CONSOLIDATE_INPUTS, len(v_list) - target_pkts + 1)
        picks = sorted(v_list, key=lambda v: (_coin_nah(v), -_coin_sats(v)))[:merge_cnt]
        plan = _try_build_vault_nah_reshape_tx(
            picks, (_sum_nah(picks),), vault_spk, vault_priv32, rate,
            max_fee_sats=bond_fee_cap, single_packet_key="merged_nah_packet",
        )
        if plan is not None:
            return plan, pack_treasury_meta_json(picks)

    viable_s = _viable_fee_sats(s_list, rate)
    if len(viable_s) > max(target_sats + 2, 4):
        merge_s_cnt = min(MAX_CONSOLIDATE_INPUTS, len(viable_s) - target_sats + 1)
        s_picks = sorted(viable_s, key=_coin_sats)[:merge_s_cnt]
        return _try_build_vault_sat_reshape_tx(
            s_picks, 1, max(INTERNAL_CARRIER_SATS, (sum_coin_sats(s_picks) + 1) // 2),
            usable_tot, cfg, rate, vault_spk, vault_priv32, total_vault_bond_sats,
        )
    return None, ""


def _plan_cold_sweep(
    v_pool, s_pool, tot_v_nah, tot_s_sats, tot_liab, cfg,
    rate, vault_spk, vault_priv32, cold_pubkey32, total_vault_bond_sats,
):
    cold_keep_sats = max(VAULT_EMERGENCY_SATS, int(cfg.vault_keep_sats))
    target_pkts = max(1, int(cfg.target_vault_packets))
    is_public = bool(cfg.public_url) or (total_vault_bond_sats is not None)
    min_bond_nahs = int(cfg.min_peer_bond_nahs) if is_public else 0
    min_bond_sats = _eff_min_bond_sats(total_vault_bond_sats, cfg.min_peer_bond_sats)
    eff_keep_nahs = max(int(cfg.vault_keep_nahs), min_bond_nahs)

    max_carrier_pulls = min(MAX_TREASURY_SWEEP_INPUTS, max(1, len(v_pool) - target_pkts + 1))
    rich_carriers = sorted(
        [v for v in v_pool if _coin_sats(v) > INTERNAL_CARRIER_SATS],
        key=lambda v: _coin_sats(v) - INTERNAL_CARRIER_SATS,
        reverse=True,
    )
    surplus = compute_cold_sweep_surplus(
        tot_v_nah, tot_liab, tot_s_sats,
        eff_keep_nahs, cfg.cold_sweep_min_nahs, VAULT_EMERGENCY_SATS, cfg.cold_sweep_min_sats,
        total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=min_bond_sats,
        min_nah_sweep_gas_sats=cfg.min_nah_sweep_gas_sats,
        excess_carrier_sats=sum(_coin_sats(v) - INTERNAL_CARRIER_SATS for v in rich_carriers[:max_carrier_pulls]),
        cold_keep_sats=cold_keep_sats,
    )
    if not surplus["should_sweep"]:
        return None, ""

    want_nah, want_sats = int(surplus["sweep_nah"]), int(surplus["sweep_sats"])
    plain_s_surplus = max(0, tot_s_sats - cold_keep_sats)
    req_carrier_gas = max(0, (VAULT_EMERGENCY_SATS + EXTERNAL_CARRIER_SATS + _sweep_fee_buf(3, 3, rate)) - tot_s_sats)
    max_n_slots, nah_picks = _max_nah_sweep_slots(s_pool), []

    def _top_up_rich_carriers(candidates, needed_excess):
        if needed_excess <= 0:
            return
        picked_ops = {v["outpoint"] for v in nah_picks}
        cur_exc = sum(max(0, _coin_sats(x) - INTERNAL_CARRIER_SATS) for x in nah_picks)
        for rc in candidates:
            if cur_exc >= needed_excess or len(nah_picks) >= max_n_slots:
                break
            if rc["outpoint"] not in picked_ops:
                nah_picks.append(rc)
                picked_ops.add(rc["outpoint"])
                cur_exc += max(0, _coin_sats(rc) - INTERNAL_CARRIER_SATS)

    if want_nah > 0:
        gas_fits = [
            v for v in v_pool
            if req_carrier_gas > 0 and _coin_nah(v) >= want_nah and max(0, _coin_sats(v) - INTERNAL_CARRIER_SATS) >= req_carrier_gas
        ]
        if gas_fits:
            nah_picks.append(max(gas_fits, key=lambda x: (_coin_sats(x), _coin_nah(x))))
        else:
            nah_picks = _pick_greedy_nah_packets(v_pool, want_nah, MAX_TREASURY_SWEEP_INPUTS - 1)
        _top_up_rich_carriers(rich_carriers, req_carrier_gas)

    swept_nah = min(want_nah, _sum_nah(nah_picks)) if want_nah > 0 else 0
    if want_nah > 0 and swept_nah < int(cfg.cold_sweep_min_nahs):
        swept_nah, nah_picks = 0, []
        if want_sats <= 0:
            return None, ""

    if want_sats > 0 and plain_s_surplus < want_sats:
        _top_up_rich_carriers(rich_carriers[:max_carrier_pulls], want_sats - plain_s_surplus)

    init_carrier = INTERNAL_CARRIER_SATS if (_sum_nah(nah_picks) - swept_nah) > 0 else 0
    cold_nah_carrier = EXTERNAL_CARRIER_SATS if swept_nah > 0 else 0
    picked_carrier_excess = max(0, sum_coin_sats(nah_picks) - init_carrier)
    est_fee_buf = _sweep_fee_buf(len(nah_picks) + 2, 4, rate)
    min_gas_from_s = max(0, (cold_nah_carrier + est_fee_buf) - picked_carrier_excess) if swept_nah > 0 else 0
    s_target_sats = (
        max(
            min_gas_from_s,
            min(
                max(0, (want_sats + cold_nah_carrier + est_fee_buf) - picked_carrier_excess),
                (plain_s_surplus + INTERNAL_CARRIER_SATS) if plain_s_surplus > 0 else 0,
            ),
        )
        if want_sats > 0 else min_gas_from_s
    )

    sat_picks = (
        _pick_top_sat_coins(
            s_pool, max(0, MAX_TREASURY_SWEEP_INPUTS - len(nah_picks)),
            min_yield=_p2tr_input_yield_floor(rate), target_sats=s_target_sats,
        )
        if s_target_sats > 0 else []
    )
    if not nah_picks and not sat_picks:
        return None, ""

    def _cold_layouts(picked_tot_sats, unpicked_s_sats, v_nah_carrier):
        req_bond_keep = (
            max(0, min_bond_sats - (int(total_vault_bond_sats) - picked_tot_sats + v_nah_carrier))
            if min_bond_sats > 0 else 0
        )
        for inc_cs in ((True, False) if want_sats > 0 else (False,)):
            eff_keep = max(max(0, (cold_keep_sats if inc_cs else VAULT_EMERGENCY_SATS) - unpicked_s_sats), req_bond_keep)
            for inc_vs in (True, False):
                yield inc_cs, inc_vs, eff_keep

    return _resolve_picked_sweep_tx(
        nah_picks, sat_picks, swept_nah, tot_s_sats,
        p2tr_spk(cold_pubkey32), vault_spk, vault_priv32, rate,
        cap_cs_sats=want_sats,
        min_cs_sats=max(EXTERNAL_CARRIER_SATS, int(cfg.cold_sweep_min_sats)),
        accrete_leftover_to_cold=False, layouts_fn=_cold_layouts,
    )


def plan_next_treasury_upkeep(
    conf_vault, conf_sats, tot_liab, econ_rate, cfg, vault_priv32, *, total_vault_bond_sats=None
):
    v_pool, s_pool, tot_v_nah, tot_s_sats = _unpack_sweep_pools(conf_vault, conf_sats)
    if not v_pool and not s_pool:
        return "", None, ""

    c, raw_rate = cfg_or_default(cfg), float(econ_rate)
    rate, vault_spk = _vault_rate_and_spk(raw_rate, c.min_relay_feerate, vault_priv32)
    bond_fee_cap = _max_bond_fee_cap(total_vault_bond_sats, c.min_peer_bond_sats)
    auto_cap, boot_cap = float(c.auto_split_max_feerate), float(c.bootstrap_split_max_feerate)
    within_split_cap = lambda pool: bool(pool) and raw_rate <= (boot_cap if len(pool) == 1 else auto_cap)

    cold_addr = str(c.cold_address or "").strip().lower()
    cold_pk32 = (
        decode_p2tr_address(cold_addr)
        if (cold_addr and cold_addr != DEFAULT_COLD_ADDRESS and raw_rate <= float(c.cold_sweep_max_feerate))
        else None
    )

    for tx_kind, enabled, planner_fn in (
        ("SPLIT", within_split_cap(v_pool), lambda: _plan_vault_split(
            v_pool, s_pool, tot_s_sats, c, rate, vault_spk, vault_priv32, bond_fee_cap, total_vault_bond_sats
        )),
        ("SAT_FANOUT", within_split_cap(s_pool), lambda: _plan_sat_fanout(
            s_pool, tot_s_sats, c, rate, vault_spk, vault_priv32, total_vault_bond_sats
        )),
        ("CONSOLIDATE", raw_rate <= auto_cap, lambda: _plan_consolidation(
            v_pool, s_pool, tot_s_sats, c, rate, vault_spk, vault_priv32, bond_fee_cap, total_vault_bond_sats
        )),
        ("COLD_SWEEP", cold_pk32 is not None, lambda: _plan_cold_sweep(
            v_pool, s_pool, tot_v_nah, tot_s_sats, tot_liab, c,
            rate, vault_spk, vault_priv32, cold_pk32, total_vault_bond_sats,
        )),
    ):
        if enabled:
            plan, meta_j = planner_fn()
            if plan is not None:
                return tx_kind, plan, meta_j
    return "", None, ""


def plan_evacuation_sweep_batch(
    conf_vault, conf_sats, protected_nah, keep_sats, feerate_sat_vb,
    vault_priv32, cold_pubkey32, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    v_pool, s_pool, tot_v_nah, tot_s_sats = _unpack_sweep_pools(conf_vault, conf_sats)
    if not v_pool and not s_pool:
        return None, ""

    prot_nah, req_keep_sats = max(0, int(protected_nah)), max(0, int(keep_sats))
    avail_nah = max(0, tot_v_nah - prot_nah)
    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32)
    max_n_slots = _max_nah_sweep_slots(s_pool)

    if avail_nah > 0:
        nah_picks = _pick_greedy_nah_packets(v_pool, avail_nah, max_n_slots)
    else:
        min_carrier_yield = INTERNAL_CARRIER_SATS + _p2tr_input_yield_floor(rate)
        nah_picks = [v for v in sorted(v_pool, key=_coin_sats, reverse=True) if _coin_sats(v) >= min_carrier_yield][:max_n_slots]

    sat_picks = _pick_top_sat_coins(s_pool, max(0, MAX_TREASURY_SWEEP_INPUTS - len(nah_picks)))
    if not nah_picks and not sat_picks:
        return None, ""

    picked_v_nah_raw = _sum_nah(nah_picks)
    swept_nah = max(0, picked_v_nah_raw - max(0, prot_nah - (tot_v_nah - picked_v_nah_raw)))

    def _evac_layouts(_picked_tot_sats, unpicked_s_sats, _v_nah_carrier):
        min_sat_chg = max(0, req_keep_sats - unpicked_s_sats)
        if 0 < min_sat_chg < INTERNAL_CARRIER_SATS:
            min_sat_chg = INTERNAL_CARRIER_SATS
        for inc_cs in (True, False):
            yield inc_cs, (min_sat_chg > 0), min_sat_chg

    return _resolve_picked_sweep_tx(
        nah_picks, sat_picks, swept_nah, tot_s_sats,
        p2tr_spk(cold_pubkey32), vault_spk, vault_priv32, rate,
        cap_cs_sats=MAX_SATS_SUPPLY, min_cs_sats=EXTERNAL_CARRIER_SATS,
        accrete_leftover_to_cold=True, layouts_fn=_evac_layouts,
    )
