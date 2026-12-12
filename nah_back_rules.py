#!/usr/bin/env python3
"""
nah_back_rules.py (v8.0 — Fee Math, Game-Theory Rules, Auth & Peer Verification)
Stateless economic, authentication, and network-validation rules for the nah
Micro-Bank Station: IPv6 /64 rate-limit buckets, MuSig2 nonce replay rings and
zero-wiping session pools, sub-sat micro-payment fee schedules, unit-pure
Pocket grandfathering and full-sweep dust absorption, carrier-accretion peel
thresholds, public-bond-safe zero-BTC withdrawal surge pricing, Schnorr auth,
receipts, locked-payment invoices, lock receipts, nah: QR URIs, unified Pocket
and 2-of-2 locked-payment refund gates, Vault-bound peer Station proofs, and
Bitcoin directory announcement encoding.
Requires File 1 (nah_back_keys).
"""

import collections
import ipaddress
import json
import math
import threading
import time
import urllib.parse

from nah_back_keys import (
    AUTH_MAX_FUTURE_SKEW_SEC, AUTH_MAX_PAST_SKEW_SEC, BEACON_ADDRESS,
    BRIDGE_MIN_CLTV_GAP, BRIDGE_PICKUP_TTL_SECONDS, BRIDGE_QUOTE_DOMAIN_TAG,
    BRIDGE_QUOTE_MAX_TTL_SEC, CARRIER_PEEL_LOW_RESERVE_SATS,
    CARRIER_PEEL_STEADY_SATS, DEFAULT_COLD_ADDRESS,
    DEFAULT_DUAL_OPEN_FEE_SATS, DEFAULT_HTLC_HOLD_FEE_NAH,
    DEFAULT_L1_EXIT_FEE_SATS, DEFAULT_MAX_ACTIVE_POCKETS,
    DEFAULT_MAX_BRIDGE_JAM_FEE_NAH, DEFAULT_MAX_POCKET_NAHS,
    DEFAULT_MIN_CHANNEL_HTLC_NAH, DEFAULT_MIN_NAH_SWEEP_GAS_SATS,
    DEFAULT_MIN_PEER_BOND_NAHS, DEFAULT_MIN_PEER_BOND_SATS,
    DEFAULT_MIN_POCKET_BALANCE_NAH, DEFAULT_MIN_TRANSFER_NAH,
    DEFAULT_PEERS_PAGE_LIMIT, DEFAULT_SEND_FEE_PPM, DEFAULT_TARGET_SAT_UTXOS,
    EXTERNAL_CARRIER_SATS, HTLC_INVOICE_DOMAIN_TAG, HTLC_LOCK_ACK_DOMAIN_TAG,
    INBOUND_HTLC_CLTV_DELTA, INTERNAL_CARRIER_SATS, INVOICE_MAX_TTL_SEC,
    L1_BEACON_MAGIC, LOCAL_LOCK_ACK_MAX_CLTV_DELTA,
    LOCK_ACK_MIN_CLTV_LEAD_BLOCKS, MAX_BOND_UTXO_HINTS, MAX_CIRCULATING_NAHS,
    MAX_DUAL_OPEN_FEE_SATS, MAX_L1_EXIT_FEE_SATS, MAX_OUTBOUND_CLTV_DELTA,
    MAX_PEERS_PAGE_LIMIT, MAX_SATS_SUPPLY, MAX_SEND_FEE_PPM,
    MIN_CLOSE_FEE_SATS, MIN_WITHDRAW_FEE_SATS, OUTBOUND_HTLC_CLTV_DELTA,
    PAYMENT_RECEIPT_DOMAIN_TAG, PEER_ANNOUNCE_DOMAIN_TAG,
    PEER_ANNOUNCE_TTL_SEC, POR_ROOT_DOMAIN_TAG, PROTOCOL_TAG_V,
    PUBLIC_CHANNEL_FIELDS, RUNE_BLOCK, RUNE_TX, STATION_AUTH_DOMAIN_TAG,
    STATION_VERSION, SURGE_BASE_BPS, VAULT_BIND_DOMAIN_TAG,
    VAULT_EMERGENCY_SATS, decode_p2tr_address, encode_bech32m_p2tr, is_hex64,
    normalize_p2tr_address, parse_strict_hex, parse_strict_int, schnorr_sign,
    schnorr_verify, sha256, tagged_hash, validate_distinct_user_p2tr,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)

# ==============================================================================
# IMMUTABLE POLICY & DIRECTORY CONSTANTS
# ==============================================================================
PEER_MAX_CONSEC_FAILS = 3
SURGE_RATCHET_STEP_BPS = 1_500
SURGE_MAX_BPS = 100_000
SURGE_DECAY_HALF_LIFE_SEC = 300
MAX_CHANGE_CANDIDATES = 16

_BENCHMARK_NET = ipaddress.IPv4Network("198.18.0.0/15")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_NAH_RUNE_ID_STR = f"{RUNE_BLOCK}:{RUNE_TX}"
_NAH_RUNE_CLEAN = "NAHSOVEREIGNDIAMOND"
_PEER_HEALTH_REASONS = (
    ("proof_of_reserves_solvent", "Peer Station Vault backing is below 1-for-1 user Pocket balances"),
    ("startup_vault_synced", "Peer Station has not finished starting up yet"),
    ("indexer_synced", "Peer Station is not synced to the latest Bitcoin block yet"),
    ("safety_guard_healthy", "Peer Station background Bitcoin watcher is not ready"),
    ("workers_healthy", "Peer Station background service is not ready"),
)


# === 1. SANITIZERS, IP GUARDS, RATE BUCKETS, NONCE RING & SESSION POOL ===
def sanitize_log_str(val, max_len=160):
    raw = str(val if val is not None else "")
    cleaned = "".join(
        ch if (32 <= ord(ch) < 127 or ord(ch) >= 160) else " "
        for ch in raw
    )
    compact = " ".join(cleaned.split())
    cap = max(8, int(max_len))
    return compact if len(compact) <= cap else (compact[: cap - 3] + "...")


def safe_nonneg_int(val):
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if val >= 0 else None
    if isinstance(val, str):
        s = val.strip()
        if s.isdigit():
            return int(s, 10)
    return None


def safe_pos_float(val, default=None):
    if isinstance(val, bool) or val is None:
        return default
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(f) or f <= 0.0:
        return default
    return f


def parse_opt_bool_flag(val, field_name="Option", allow_str=False):
    if val is None:
        return False
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str) and (allow_str or val.strip().lower() in ("true", "false", "1", "0", "")):
        low = val.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off", ""):
            return False
    raise ValueError(f"{field_name} must be true or false")


def _reject_json_constant(tok):
    raise ValueError(f"Invalid number in request ({sanitize_log_str(tok, 16)})")


def parse_strict_json(raw_bytes_or_str):
    if isinstance(raw_bytes_or_str, (bytes, bytearray, memoryview)):
        try:
            txt = bytes(raw_bytes_or_str).decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("Request body must be valid UTF-8 JSON")
    elif isinstance(raw_bytes_or_str, str):
        txt = raw_bytes_or_str
    else:
        raise ValueError("Request body must be a JSON object")
    clean = txt.strip()
    if not clean:
        return {}
    try:
        obj = json.loads(clean, parse_constant=_reject_json_constant)
    except ValueError as exc:
        raise ValueError(f"Invalid request format: {sanitize_log_str(exc, 80)}")
    if not isinstance(obj, dict):
        raise ValueError("Request body must be a JSON object")
    return obj


def parse_ip_literal(host_or_ip):
    raw = str(host_or_ip or "").strip().strip("[]")
    if not raw:
        return None
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def is_loopback_peer(host_or_ip):
    raw = str(host_or_ip or "").strip().strip("[]").lower()
    if raw == "localhost":
        return True
    ip_obj = parse_ip_literal(raw)
    return bool(ip_obj is not None and ip_obj.is_loopback)


def is_restricted_ip_address(host_or_ip, allow_private=False, allow_loopback=False):
    """Returns True when host_or_ip is an IP literal outside permitted public/private/loopback bounds."""
    ip_obj = (
        host_or_ip
        if isinstance(host_or_ip, (ipaddress.IPv4Address, ipaddress.IPv6Address))
        else parse_ip_literal(host_or_ip)
    )
    if ip_obj is None:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj.is_loopback:
        return not bool(allow_loopback)
    if (
        ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_link_local
        or (isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in _CGNAT_NET or ip_obj in _BENCHMARK_NET))
    ):
        return True
    if not allow_private and (ip_obj.is_private or ip_obj.is_reserved):
        return True
    return False


def normalize_rate_limit_ip(raw_ip):
    """Collapses IPv6 addresses to /64 prefixes so subnet rotation cannot evade rate limits."""
    ip_obj = parse_ip_literal(raw_ip)
    if ip_obj is None:
        return sanitize_log_str(raw_ip, 64).lower() or "unknown"
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj.exploded
    net64 = ipaddress.IPv6Network((ip_obj, 64), strict=False)
    return f"{net64.network_address.compressed}/64"


class BoundedLRUBuckets:
    """Thread-safe 60-second sliding token bucket map with bounded LRU memory."""

    def __init__(self, max_keys=16_384, window_sec=60.0):
        self._max = max(64, int(max_keys))
        self._win = max(1.0, float(window_sec))
        self._lock = threading.Lock()
        self._map = collections.OrderedDict()

    def check_and_record(self, key, limit_per_min):
        cap = max(1, int(limit_per_min))
        k = str(key or "anon")
        now_m = time.monotonic()
        with self._lock:
            ent = self._map.get(k)
            if ent is None or (now_m - ent[0]) >= self._win:
                self._map[k] = [now_m, 1]
                self._map.move_to_end(k)
                while len(self._map) > self._max:
                    self._map.popitem(last=False)
                return True
            if ent[1] >= cap:
                return False
            ent[1] += 1
            self._map.move_to_end(k)
            return True


def check_rate_limit(buckets, key, limit_per_min):
    if not buckets.check_and_record(key, limit_per_min):
        raise ValueError("Too many requests — wait a moment and try again")


class ScopedNonceReplayRing:
    """Blocks 2-of-2 co-signing code reuse across signing sessions."""

    def __init__(self, max_entries=32_768):
        self._max = max(256, int(max_entries))
        self._lock = threading.Lock()
        self._seen = collections.OrderedDict()

    def register(self, pk_user32, *pubnonces66):
        pk_b = bytes(pk_user32)
        items = [bytes(pn) for pn in pubnonces66]
        if len(set(items)) != len(items):
            raise ValueError("One-time co-signing codes must be distinct")
        with self._lock:
            for pn in items:
                if (pk_b, pn) in self._seen:
                    raise ValueError("One-time co-signing code was already used — generate a fresh co-signing code")
            for pn in items:
                self._seen[(pk_b, pn)] = True
            while len(self._seen) > self._max:
                self._seen.popitem(last=False)

    def clear(self):
        with self._lock:
            self._seen.clear()


class MuSigSessionPool:
    """Single-use 2-of-2 signing session pool that zero-wipes secret nonces on pop, expiry, or eviction."""

    def __init__(self, max_sessions=8_192, ttl_sec=180.0):
        self._max = max(64, int(max_sessions))
        self._ttl = max(15.0, float(ttl_sec))
        self._lock = threading.Lock()
        self._pool = collections.OrderedDict()

    @staticmethod
    def wipe_entry(sess_dict):
        if not isinstance(sess_dict, dict):
            return
        if "secnonce64" in sess_dict:
            zero_wipe_bytes(sess_dict["secnonce64"])
        for sub_k in ("tx_user", "tx_station"):
            sub = sess_dict.get(sub_k)
            if isinstance(sub, dict) and "secnonce64" in sub:
                zero_wipe_bytes(sub["secnonce64"])

    def _sweep_unlocked(self, now_m):
        while self._pool:
            oldest_k, (exp_m, _, payload) = next(iter(self._pool.items()))
            if exp_m > now_m:
                break
            self._pool.pop(oldest_k, None)
            self.wipe_entry(payload)

    def put(self, session_id, purpose, payload_dict):
        sid = str(session_id)
        purp = str(purpose).strip().upper()
        now_m = time.monotonic()
        with self._lock:
            self._sweep_unlocked(now_m)
            old = self._pool.pop(sid, None)
            if old is not None:
                self.wipe_entry(old[2])
            self._pool[sid] = (now_m + self._ttl, purp, payload_dict)
            while len(self._pool) > self._max:
                _, (_, _, evicted) = self._pool.popitem(last=False)
                self.wipe_entry(evicted)

    def pop(self, session_id, expected_purpose):
        sid = str(session_id)
        want = str(expected_purpose).strip().upper()
        now_m = time.monotonic()
        with self._lock:
            self._sweep_unlocked(now_m)
            hit = self._pool.pop(sid, None)
        if hit is None:
            raise ValueError("Signing session expired or was already used — request a fresh signing session")
        exp_m, purp, payload = hit
        if now_m >= exp_m or purp != want:
            self.wipe_entry(payload)
            raise ValueError("Signing session expired or does not match this action")
        return payload

    def sweep_expired(self):
        with self._lock:
            self._sweep_unlocked(time.monotonic())

    def clear(self):
        with self._lock:
            items = list(self._pool.values())
            self._pool.clear()
        for _, _, payload in items:
            self.wipe_entry(payload)


# === 2. MICRO-FEE SCHEDULE, GRANDFATHERING, CARRIER PEEL & TREASURY RULES ===
def validate_ceremony_fee_sats(val, field_name="Service fee", max_sats=MAX_L1_EXIT_FEE_SATS):
    fee = parse_strict_int(val, field_name, 0, int(max_sats))
    if 0 < fee < INTERNAL_CARRIER_SATS:
        raise ValueError(f"{field_name} must be 0 or at least {INTERNAL_CARRIER_SATS} sats")
    return fee


def resolve_carrier_peel_threshold_sats(
    usable_sats=None, protected_sat_floor=VAULT_EMERGENCY_SATS,
    sat_utxo_count=None, target_sat_utxos=DEFAULT_TARGET_SAT_UTXOS,
):
    """Returns 5,000 sats while replenishing plain-BTC reserves, or 25,000 sats in steady state (99.77%+ yield)."""
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    if usable_sats is not None and int(usable_sats) < prot:
        return CARRIER_PEEL_LOW_RESERVE_SATS
    if sat_utxo_count is not None and int(sat_utxo_count) < max(1, int(target_sat_utxos)):
        return CARRIER_PEEL_LOW_RESERVE_SATS
    return CARRIER_PEEL_STEADY_SATS


def compute_required_vault_sat_change(
    picked_sats, usable_sats, protected_sat_floor=VAULT_EMERGENCY_SATS,
    total_vault_bond_sats=None, min_peer_bond_sats=0,
):
    """Computes the minimum Vault BTC change output required to preserve emergency & peer-bond floors."""
    pk_s = max(0, int(picked_sats))
    if pk_s <= 0:
        return 0
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    u_tot = max(0, int(usable_sats))
    min_bond = max(0, int(min_peer_bond_sats)) if total_vault_bond_sats is not None else 0
    need_plain = max(0, prot - max(0, u_tot - pk_s))
    need_bond = (
        max(0, min_bond - max(0, int(total_vault_bond_sats) - pk_s))
        if min_bond > 0 else 0
    )
    need_here = max(need_plain, need_bond)
    return max(INTERNAL_CARRIER_SATS, need_here) if need_here > 0 else 0


def compute_operator_fee_nah(amount_nah, fee_ppm):
    amt = max(0, int(amount_nah))
    ppm = max(0, min(MAX_SEND_FEE_PPM, int(fee_ppm)))
    if amt == 0 or ppm == 0:
        return 0
    return (amt * ppm + 999_999) // 1_000_000


def effective_channel_fee_ppm(ch_row, cfg):
    st_ppm = int(getattr(cfg, "send_fee_ppm", DEFAULT_SEND_FEE_PPM)) if cfg is not None else DEFAULT_SEND_FEE_PPM
    if not ch_row:
        return st_ppm
    return min(st_ppm, max(0, int(ch_row["fee_ppm"])))


def effective_channel_close_fee_sats(ch_row, cfg):
    st_ex = int(getattr(cfg, "l1_exit_fee_sats", DEFAULT_L1_EXIT_FEE_SATS)) if cfg is not None else DEFAULT_L1_EXIT_FEE_SATS
    if not ch_row:
        return st_ex
    lk = max(0, int(ch_row["close_fee_sats"]))
    eff = min(st_ex, lk)
    return 0 if eff < INTERNAL_CARRIER_SATS else eff


def compute_dynamic_pocket_floor_nah(
    active_pockets, max_active_pockets=DEFAULT_MAX_ACTIVE_POCKETS,
    base_floor_nah=DEFAULT_MIN_POCKET_BALANCE_NAH, max_pocket_nahs=DEFAULT_MAX_POCKET_NAHS,
):
    act = max(0, int(active_pockets))
    cap = max(1, int(max_active_pockets))
    if act >= cap:
        return None
    base = max(1, int(base_floor_nah))
    ratio_bps = (act * 10_000) // cap
    if ratio_bps < 8_000:
        mult = 1
    elif ratio_bps < 9_000:
        mult = 2
    elif ratio_bps < 9_500:
        mult = 4
    elif ratio_bps < 9_800:
        mult = 8
    else:
        mult = 16
    return min(int(max_pocket_nahs), base * mult)


def compute_grandfathered_send_fee_nah(
    amount_nah, locked_fee_ppm, grandfathered_nah, current_fee_ppm, bridge_fee_ppm=0
):
    amt = max(0, int(amount_nah))
    cur_ppm = max(0, int(current_fee_ppm))
    lk_ppm = cur_ppm if locked_fee_ppm is None else min(cur_ppm, max(0, int(locked_fee_ppm)))
    gf_amt = min(amt, max(0, int(grandfathered_nah)))
    new_amt = amt - gf_amt
    if amt == 0:
        loc_fee = 0
    elif gf_amt == 0 or lk_ppm >= cur_ppm:
        loc_fee = compute_operator_fee_nah(amt, cur_ppm)
    else:
        num = gf_amt * lk_ppm + new_amt * cur_ppm
        loc_fee = (num + 999_999) // 1_000_000 if num > 0 else 0
    br_fee = compute_operator_fee_nah(amt, bridge_fee_ppm)
    return loc_fee, br_fee, (loc_fee + br_fee)


def max_send_for_budget(
    budget_nah, current_fee_ppm, bridge_fee_ppm=0,
    min_transfer_nah=DEFAULT_MIN_TRANSFER_NAH, max_payment_nahs=MAX_CIRCULATING_NAHS,
    locked_fee_ppm=None, grandfathered_nah=0,
):
    bgt = max(0, int(budget_nah))
    min_tr = max(1, int(min_transfer_nah))
    hi = min(bgt, int(max_payment_nahs))
    if hi < min_tr:
        return 0
    lo, best = min_tr, 0
    while lo <= hi:
        mid = (lo + hi) // 2
        _, _, f = compute_grandfathered_send_fee_nah(
            mid, locked_fee_ppm, grandfathered_nah, current_fee_ppm, bridge_fee_ppm
        )
        if (mid + f) <= bgt:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def compute_full_sweep_send_terms(
    balance_nah, current_fee_ppm, bridge_fee_ppm=0,
    min_transfer_nah=DEFAULT_MIN_TRANSFER_NAH, max_payment_nahs=MAX_CIRCULATING_NAHS,
    locked_fee_ppm=None, grandfathered_nah=0,
):
    bal = max(0, int(balance_nah))
    best = max_send_for_budget(
        bal, current_fee_ppm, bridge_fee_ppm, min_transfer_nah,
        max_payment_nahs, locked_fee_ppm=locked_fee_ppm,
        grandfathered_nah=grandfathered_nah,
    )
    if best <= 0:
        return {"full_sweep_send_nah": 0, "full_sweep_fee_nah": 0}
    _, _, base_f = compute_grandfathered_send_fee_nah(
        best, locked_fee_ppm, grandfathered_nah, current_fee_ppm, bridge_fee_ppm
    )
    rem = bal - (best + base_f)
    if rem == 0:
        return {"full_sweep_send_nah": best, "full_sweep_fee_nah": base_f}
    if 0 < rem <= 2:
        return {"full_sweep_send_nah": best, "full_sweep_fee_nah": base_f + rem}
    return {"full_sweep_send_nah": 0, "full_sweep_fee_nah": 0}


def validate_stateless_pocket_fee_range(amount_nah, signed_fee_nah, current_fee_ppm, bridge_fee_ppm=0):
    max_std = compute_operator_fee_nah(amount_nah, current_fee_ppm) + compute_operator_fee_nah(amount_nah, bridge_fee_ppm) + 2
    sig_f = int(signed_fee_nah)
    if sig_f < 0 or sig_f > max_std:
        raise ValueError(
            f"The Station fee rate changed while you were reviewing this payment "
            f"(quoted fee {sig_f:,} nah, current fee up to {max_std:,} nah) — refresh your quote and confirm again"
        )


def resolve_pocket_send_fees(
    amount_nah, signed_fee_nah, pocket_balance_nah, current_fee_ppm,
    bridge_fee_ppm=0, locked_fee_ppm=None, grandfathered_nah=0,
):
    amt = int(amount_nah)
    sig_f = int(signed_fee_nah)
    bal = max(0, int(pocket_balance_nah))
    loc_f, br_f, tot_f = compute_grandfathered_send_fee_nah(
        amt, locked_fee_ppm, grandfathered_nah, current_fee_ppm, bridge_fee_ppm
    )
    rem = bal - (amt + tot_f)
    if 0 < rem <= 2 and sig_f == (tot_f + rem):
        loc_f += rem
        tot_f += rem
    if sig_f != tot_f:
        raise ValueError(
            f"The payment fee changed while you were reviewing this transfer "
            f"(quoted {sig_f:,} nah, current fee {tot_f:,} nah) — refresh your quote and confirm again"
        )
    return loc_f, br_f, tot_f


def compute_pocket_grandfather_after_credit(
    cur_bal, locked_ppm, locked_exit_sats, cur_gf_nah, add_nah,
    station_ppm, station_exit_sats, restore_grandfathered=False,
    restored_gf_nah=None, restored_ppm=None, restored_exit_sats=None,
):
    cb = max(0, int(cur_bal))
    add_i = max(0, int(add_nah))
    nb = cb + add_i
    st_p = max(0, int(station_ppm))
    st_e = max(0, int(station_exit_sats))
    gf_cur = min(cb, max(0, int(cur_gf_nah)))

    if restore_grandfathered:
        r_gf = min(add_i, max(0, int(add_i if restored_gf_nah is None else restored_gf_nah)))
        if gf_cur > 0 and r_gf > 0:
            p = min(st_p, max(int(locked_ppm), int(st_p if restored_ppm is None else restored_ppm)))
            e = min(st_e, max(int(locked_exit_sats), int(st_e if restored_exit_sats is None else restored_exit_sats)))
            return p, e, min(nb, gf_cur + r_gf)
        if r_gf > 0:
            p = min(st_p, max(0, int(st_p if restored_ppm is None else restored_ppm)))
            e = min(st_e, max(0, int(st_e if restored_exit_sats is None else restored_exit_sats)))
            return p, e, min(nb, r_gf)

    if gf_cur <= 0:
        return st_p, st_e, nb
    eff_p = min(st_p, max(0, int(locked_ppm)))
    eff_e = min(st_e, max(0, int(locked_exit_sats)))
    if eff_p == st_p and eff_e == st_e:
        return st_p, st_e, nb
    return eff_p, eff_e, gf_cur


def compute_pocket_escrow_slice(
    cur_bal, locked_ppm, locked_exit_sats, cur_gf_nah, debit_nah, station_ppm, station_exit_sats
):
    cb = max(0, int(cur_bal))
    deb = max(0, int(debit_nah))
    gf_cur = min(cb, max(0, int(cur_gf_nah)))
    gf_used = min(deb, gf_cur)
    st_p, st_e = max(0, int(station_ppm)), max(0, int(station_exit_sats))
    if gf_used <= 0:
        return 0, st_p, st_e
    return gf_used, min(st_p, max(0, int(locked_ppm))), min(st_e, max(0, int(locked_exit_sats)))


def compute_pocket_grandfather_after_debit(
    new_bal, locked_ppm, locked_exit_sats, cur_gf_nah, debit_nah, station_ppm, station_exit_sats
):
    nb = max(0, int(new_bal))
    gf_rem = min(nb, max(0, int(cur_gf_nah) - max(0, int(debit_nah))))
    st_p, st_e = max(0, int(station_ppm)), max(0, int(station_exit_sats))
    if gf_rem <= 0:
        return st_p, st_e, nb
    eff_p = min(st_p, max(0, int(locked_ppm)))
    eff_e = min(st_e, max(0, int(locked_exit_sats)))
    if eff_p == st_p and eff_e == st_e:
        return st_p, st_e, nb
    return eff_p, eff_e, gf_rem


def resolve_effective_pocket_exit_sats(
    station_exit_sats, locked_exit_sats, pocket_bal_nah, grandfathered_nah=0, withdraw_amount_nah=0
):
    st_e = max(0, int(station_exit_sats))
    gf = min(max(0, int(pocket_bal_nah)), max(0, int(grandfathered_nah)))
    req = max(1, int(withdraw_amount_nah))
    if gf >= req:
        eff = min(st_e, max(0, int(locked_exit_sats)))
    else:
        eff = st_e
    return 0 if eff < INTERNAL_CARRIER_SATS else eff


def decay_sponsored_surge_bps(surge_bps, updated_at, now_ts):
    cur = max(SURGE_BASE_BPS, int(surge_bps or SURGE_BASE_BPS))
    if cur <= SURGE_BASE_BPS:
        return SURGE_BASE_BPS
    dt = max(0, int(now_ts) - int(updated_at or 0))
    if dt <= 0:
        return min(SURGE_MAX_BPS, cur)
    excess = cur - SURGE_BASE_BPS
    steps = dt / float(SURGE_DECAY_HALF_LIFE_SEC)
    if steps >= 16.0:
        return SURGE_BASE_BPS
    decayed = int(excess * (0.5 ** steps))
    return SURGE_BASE_BPS + max(0, min(SURGE_MAX_BPS - SURGE_BASE_BPS, decayed))


def ratchet_sponsored_surge_bps(cur_bps):
    base = max(SURGE_BASE_BPS, int(cur_bps or SURGE_BASE_BPS))
    return min(SURGE_MAX_BPS, base + SURGE_RATCHET_STEP_BPS)


def compute_sponsored_fee_nah(sats_covered, base_nah_per_ksat, surge_bps=SURGE_BASE_BPS):
    base_k = max(0, int(base_nah_per_ksat))
    if base_k <= 0:
        return 0, 0
    s_bps = max(SURGE_BASE_BPS, min(SURGE_MAX_BPS, int(surge_bps or SURGE_BASE_BPS)))
    eff_ksat = (base_k * s_bps + 9_999) // 10_000
    sats_i = max(0, int(sats_covered))
    fee_nah = max(1, (sats_i * eff_ksat + 999) // 1_000) if sats_i > 0 else 0
    return eff_ksat, fee_nah


def compute_sponsored_exit_quote(
    recommended_fee_sats, exit_fee_sats, base_nah_per_ksat,
    usable_sats, protected_sat_floor, surge_bps=SURGE_BASE_BPS,
    picked_sats=0, total_vault_bond_sats=None, min_peer_bond_sats=0,
):
    """Prices a 1-round zero-BTC withdrawal while protecting VAULT_EMERGENCY_SATS & public MIN_PEER_BOND_SATS."""
    base_k = max(0, int(base_nah_per_ksat))
    net_drain = EXTERNAL_CARRIER_SATS + max(MIN_WITHDRAW_FEE_SATS, int(recommended_fee_sats))
    sats_cov = net_drain + max(0, int(exit_fee_sats))
    eff_ksat, fee_nah = compute_sponsored_fee_nah(sats_cov, base_k, surge_bps=surge_bps)

    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    u_tot = max(0, int(usable_sats))
    min_bond = max(0, int(min_peer_bond_sats)) if total_vault_bond_sats is not None else 0

    reserve_ok = (u_tot - net_drain) >= prot
    bond_ok = True if min_bond <= 0 else ((int(total_vault_bond_sats) - net_drain) >= min_bond)

    pk_s = max(0, int(picked_sats))
    req_chg = compute_required_vault_sat_change(
        pk_s, u_tot, prot,
        total_vault_bond_sats=total_vault_bond_sats,
        min_peer_bond_sats=min_bond,
    )
    if pk_s > 0 and pk_s < (net_drain + req_chg):
        reserve_ok = False

    avail = bool(base_k > 0 and fee_nah > 0 and reserve_ok and bond_ok)
    return {
        "available": avail,
        "sponsored_fee_nah": fee_nah,
        "sponsored_sats_total": sats_cov,
        "net_vault_sat_drain": net_drain,
        "effective_nah_per_ksat": eff_ksat,
        "required_vault_sat_change": req_chg,
    }


def compute_fee_summary(
    amount_nah, operator_fee_nah, miner_fee_sats, station_fee_sats, rail, sponsored_sats_covered=0
):
    amt = max(0, int(amount_nah))
    op_f = max(0, int(operator_fee_nah))
    m_s = max(0, int(miner_fee_sats))
    st_s = max(0, int(station_fee_sats))
    pct = round((op_f * 100.0) / amt, 6) if amt > 0 else 0.0
    return {
        "rail": str(rail or "").strip().upper(),
        "amount_nah": amt,
        "operator_fee_nah": op_f,
        "total_nah": amt + op_f,
        "network_fee_sats": m_s,
        "service_fee_sats": st_s,
        "total_sats": m_s + st_s,
        "sponsored_sats_covered": max(0, int(sponsored_sats_covered)),
        "effective_fee_pct": pct,
    }


def enforce_payment_nah_cap(amount_nah, max_payment_nahs, cold_wallet_url, label="Payment"):
    amt, cap = int(amount_nah), int(max_payment_nahs)
    if amt > cap:
        raise ValueError(
            f"{label} ({amt:,} nah) exceeds this Station's single-transfer limit ({cap:,} nah) — "
            f"use direct Bitcoin self-custody ({cold_wallet_url}) for large treasury transfers"
        )


def enforce_channel_nah_cap(total_nah, max_channel_nahs, cold_wallet_url):
    tot, cap = int(total_nah), int(max_channel_nahs)
    if tot > cap:
        raise ValueError(
            f"2-of-2 account total ({tot:,} nah) exceeds this Station's account limit ({cap:,} nah) — "
            f"keep larger savings in direct Bitcoin self-custody ({cold_wallet_url})"
        )


def compute_por_lease_headroom_nah(effective_vault_nah, total_liabilities_nah, min_por_reserve_bps, packet_count=1):
    eff_v = max(0, int(effective_vault_nah))
    tot_l = max(0, int(total_liabilities_nah))
    free_n = max(0, eff_v - tot_l)
    bps = max(0, min(9_000, int(min_por_reserve_bps)))
    buf = (tot_l * bps + 9_999) // 10_000
    leasable = max(0, free_n - buf)
    pkts = max(1, int(packet_count))
    max_single = leasable if pkts <= 1 else max(leasable // 2, (leasable * 3) // 4)
    return {
        "free_unallocated_nahs": free_n,
        "reserve_buffer_nahs": buf,
        "leasable_pool_nahs": leasable,
        "max_single_grant_nahs": max_single,
    }


def compute_cold_sweep_surplus(
    total_vault_nah, total_liabilities_nah, pending_holds_nah, total_sat_utxos_sats,
    vault_keep_nahs, cold_sweep_min_nahs, protected_sat_floor, cold_sweep_min_sats,
    total_vault_bond_sats=None, min_peer_bond_sats=0,
    min_nah_sweep_gas_sats=DEFAULT_MIN_NAH_SWEEP_GAS_SATS, excess_carrier_sats=0,
    cold_keep_sats=None,
):
    """Computes surplus Vault nah & BTC sats ready to sweep to Cold Wallet (decoupling sat keep ceiling from nah sweep gas)."""
    v_nah = max(0, int(total_vault_nah))
    req_nah = max(0, int(total_liabilities_nah)) + max(0, int(pending_holds_nah)) + max(0, int(vault_keep_nahs))
    surplus_nah = max(0, v_nah - req_nah)

    prot_sats = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    keep_sats = prot_sats if cold_keep_sats is None else max(prot_sats, int(cold_keep_sats))
    tot_liquid_sats = max(0, int(total_sat_utxos_sats)) + max(0, int(excess_carrier_sats))
    surplus_sats = max(0, tot_liquid_sats - keep_sats)

    min_bond = max(0, int(min_peer_bond_sats)) if total_vault_bond_sats is not None else 0
    if min_bond > 0:
        bond_excess = max(0, int(total_vault_bond_sats) - min_bond)
        surplus_sats = min(surplus_sats, bond_excess)

    min_nah_cost = EXTERNAL_CARRIER_SATS + MIN_CLOSE_FEE_SATS
    has_gas = bool(
        tot_liquid_sats >= max(prot_sats + min_nah_cost, int(min_nah_sweep_gas_sats))
        and (min_bond <= 0 or (int(total_vault_bond_sats) - min_nah_cost) >= min_bond)
    )
    sweep_nah = surplus_nah if (surplus_nah >= max(1, int(cold_sweep_min_nahs)) and has_gas) else 0
    min_s_sweep = max(EXTERNAL_CARRIER_SATS, int(cold_sweep_min_sats))
    sweep_sats = surplus_sats if surplus_sats >= min_s_sweep else 0

    return {
        "should_sweep": bool(sweep_nah > 0 or sweep_sats > 0),
        "sweep_nah": sweep_nah,
        "sweep_sats": sweep_sats,
        "free_nah_after_keep": surplus_nah,
        "free_sats_after_keep": surplus_sats,
    }


def compute_htlc_cancel_settlement(
    locked_nah, bridge_fee_nah, is_acked_bridge_timeout=False,
    hold_fee_nah=DEFAULT_HTLC_HOLD_FEE_NAH,
    max_jam_fee_nah=DEFAULT_MAX_BRIDGE_JAM_FEE_NAH,
    can_credit_jam_pocket=True,
):
    tot = max(0, int(locked_nah))
    st_hold = min(tot, max(0, int(hold_fee_nah)))
    rem = tot - st_hold
    if is_acked_bridge_timeout and can_credit_jam_pocket:
        jam = min(rem, max(0, int(bridge_fee_nah)), max(0, int(max_jam_fee_nah)))
    else:
        jam = 0
    return {
        "sender_refund_nah": rem - jam,
        "station_hold_fee_nah": st_hold,
        "bridge_jam_fee_nah": jam,
    }


def is_inbound_grant_reclaim_eligible(
    ch_row, now_ts, depleted_bps, depleted_idle_sec,
    zero_vol_idle_sec, inbound_idle_sec, grant_vol_bps, min_reclaim_nahs=0,
):
    grant = int(ch_row["inbound_grant_nah"])
    st_nah = int(ch_row["station_nah"])
    if grant <= 0 or st_nah <= 0 or st_nah < int(min_reclaim_nahs) or int(ch_row["htlc_amount_nah"]) > 0:
        return False
    idle = max(0, int(now_ts) - int(ch_row["updated_at"]))
    vol = max(0, int(ch_row["cumulative_volume_nah"]))
    tot = max(1, int(ch_row["total_nah"]))

    if vol == 0 and idle >= int(zero_vol_idle_sec):
        return True
    if (st_nah * 10_000) >= (tot * int(depleted_bps)) and idle >= int(depleted_idle_sec):
        return True
    req_vol = (grant * int(grant_vol_bps)) // 10_000
    if vol < req_vol and idle >= int(inbound_idle_sec):
        return True
    return False


# === 3. SCHNORR AUTH, RECEIPTS, INVOICES, LOCK RECEIPTS, QR URIS & TIMELOCKS ===
def compute_station_auth_digest(station_pubkey32, message_str):
    pk_b = (
        bytes(station_pubkey32)
        if isinstance(station_pubkey32, (bytes, bytearray, memoryview))
        else parse_strict_hex(station_pubkey32, 32, "Station account public key")
    )
    return tagged_hash(STATION_AUTH_DOMAIN_TAG, pk_b, b"|", str(message_str).encode("utf-8"))


def verify_schnorr_auth_payload(pk_user32, body, msg_builder, station_pubkey32, now_ts=None):
    if not isinstance(body, dict):
        raise ValueError("Request body must be a JSON object")
    ts = parse_strict_int(body.get("timestamp"), "Request timestamp", 1, 10_000_000_000)
    cur_ts = int(time.time()) if now_ts is None else int(now_ts)
    if ts < (cur_ts - AUTH_MAX_PAST_SKEW_SEC) or ts > (cur_ts + AUTH_MAX_FUTURE_SKEW_SEC):
        raise ValueError("Wallet clock is out of sync with Station time — check your device clock and retry")
    sig64 = parse_strict_hex(body.get("auth_sig_hex"), 64, "Wallet signature")
    digest = compute_station_auth_digest(station_pubkey32, msg_builder(ts))
    if not schnorr_verify(digest, bytes(pk_user32), sig64):
        raise ValueError("Invalid wallet signature")
    return cur_ts


def verify_user_auth_address(
    raw_addr, forbidden_addrs, body, msg_builder, station_pubkey32,
    now_ts=None, field_name="Wallet address",
):
    """Validates bc1p address & wallet signature in one pass (accepts 2-arg (addr, ts) or 1-arg (ts) callables)."""
    clean = validate_distinct_user_p2tr(raw_addr, forbidden_addrs, field_name=field_name)
    pk32 = decode_p2tr_address(clean)

    def _wrap_msg(ts):
        try:
            return msg_builder(clean, ts)
        except TypeError:
            return msg_builder(ts)

    cur_ts = verify_schnorr_auth_payload(pk32, body, _wrap_msg, station_pubkey32, now_ts=now_ts)
    return clean, pk32, cur_ts


def verify_htlc_target_auth(pk_user32, body, recip_ch_id, recip_addr, dest_url, msg_builder, station_pubkey32):
    if dest_url:
        target_id = f"{dest_url}|{recip_ch_id if recip_ch_id else recip_addr}"
    else:
        target_id = recip_ch_id if recip_ch_id else recip_addr
    return verify_schnorr_auth_payload(
        pk_user32, body, lambda ts: msg_builder(target_id, ts), station_pubkey32
    )


def _payment_receipt_digest(transfer_id, sender, recipient, amount_nah, operator_fee_nah, rail, created_at):
    msg = (
        f"nah_receipt_{PROTOCOL_TAG_V}|{str(transfer_id).lower()}|"
        f"{str(sender).lower()}|{str(recipient).lower()}|"
        f"{int(amount_nah)}|{int(operator_fee_nah)}|"
        f"{str(rail).strip().upper()}|{int(created_at)}"
    )
    return tagged_hash(PAYMENT_RECEIPT_DOMAIN_TAG, msg.encode("ascii"))


def sign_payment_receipt(transfer_id, sender, recipient, amount_nah, operator_fee_nah, rail, created_at, station_priv32):
    digest = _payment_receipt_digest(transfer_id, sender, recipient, amount_nah, operator_fee_nah, rail, created_at)
    return schnorr_sign(digest, station_priv32).hex()


def verify_payment_receipt(receipt_dict, station_pubkey):
    try:
        if not isinstance(receipt_dict, dict):
            return False
        pk32 = (
            bytes(station_pubkey)
            if isinstance(station_pubkey, (bytes, bytearray, memoryview))
            else parse_strict_hex(station_pubkey, 32, "Station account key")
        )
        tid = parse_strict_hex(receipt_dict.get("transfer_id"), 16, "Receipt ID").hex()
        s_a = normalize_p2tr_address(receipt_dict.get("sender") or receipt_dict.get("sender_address"))
        r_a = normalize_p2tr_address(receipt_dict.get("recipient") or receipt_dict.get("recipient_address"))
        amt = parse_strict_int(receipt_dict.get("amount_nah"), "Amount", 0, MAX_CIRCULATING_NAHS)
        fee = parse_strict_int(receipt_dict.get("operator_fee_nah", 0), "Fee", 0, MAX_CIRCULATING_NAHS)
        rail = str(receipt_dict.get("rail") or "").strip().upper()
        ts = parse_strict_int(receipt_dict.get("created_at"), "Timestamp", 1, 10_000_000_000)
        sig64 = parse_strict_hex(receipt_dict.get("receipt_sig_hex"), 64, "Receipt signature")
        return schnorr_verify(_payment_receipt_digest(tid, s_a, r_a, amt, fee, rail, ts), pk32, sig64)
    except ValueError:
        return False


def _htlc_invoice_digest(rcid, amount_nah, payment_hash_hex, invoice_expiry, station_url=""):
    msg = (
        f"nah_invoice_{PROTOCOL_TAG_V}|{str(station_url or '')}|"
        f"{str(rcid or '').lower()}|{int(amount_nah)}|"
        f"{str(payment_hash_hex).lower()}|{int(invoice_expiry)}"
    )
    return tagged_hash(HTLC_INVOICE_DOMAIN_TAG, msg.encode("utf-8"))


def sign_htlc_invoice(
    recipient_channel_id, amount_nah, payment_hash_hex, invoice_expiry,
    recipient_priv32, station_url="", allow_loopback_http=False,
):
    rcid = parse_strict_hex(recipient_channel_id, 16, "Recipient account ID").hex() if recipient_channel_id else ""
    amt = parse_strict_int(amount_nah, "Payment request amount", 1, MAX_CIRCULATING_NAHS)
    ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
    exp = parse_strict_int(invoice_expiry, "Payment request expiry", 1, 10_000_000_000)
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http) if station_url else ""
    return schnorr_sign(_htlc_invoice_digest(rcid, amt, ph, exp, norm_u), recipient_priv32).hex()


def verify_recipient_htlc_invoice_payload(
    body, recipient_channel_id, amount_nah, payment_hash_hex, recipient_pubkey_hex,
    now_ts=None, station_url="", local_station_url="", allow_loopback_http=False,
):
    if not isinstance(body, dict):
        raise ValueError("Payment request details are missing")
    cur_ts = int(time.time()) if now_ts is None else int(now_ts)
    exp = parse_strict_int(body.get("invoice_expiry"), "Payment request expiry", 1, 10_000_000_000)
    if exp <= cur_ts:
        raise ValueError("Recipient payment request has expired — ask for a fresh QR or payment request")
    if exp > (cur_ts + INVOICE_MAX_TTL_SEC):
        raise ValueError("Recipient payment request expiry exceeds the 24-hour safety limit")

    sig64 = parse_strict_hex(body.get("invoice_sig_hex"), 64, "Recipient payment request signature")
    pk32 = parse_strict_hex(recipient_pubkey_hex, 32, "Recipient public key")
    rcid = str(recipient_channel_id or "").strip().lower()
    ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
    amt = parse_strict_int(amount_nah, "Payment amount", 1, MAX_CIRCULATING_NAHS)

    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http) if station_url else ""
    if schnorr_verify(_htlc_invoice_digest(rcid, amt, ph, exp, norm_u), pk32, sig64):
        return True
    if not norm_u and local_station_url:
        loc_u = normalize_peer_station_url(local_station_url, allow_loopback_http=allow_loopback_http)
        if schnorr_verify(_htlc_invoice_digest(rcid, amt, ph, exp, loc_u), pk32, sig64):
            return True
    raise ValueError("Recipient payment request signature does not match amount or destination")


def _htlc_lock_ack_digest(station_url, payment_hash_hex, sender_addr, recipient_addr, deliver_nah, cltv_expiry, ts):
    msg = (
        f"nah_lock_ack_{PROTOCOL_TAG_V}|{station_url}|{payment_hash_hex}|"
        f"{sender_addr}|{recipient_addr}|{int(deliver_nah)}|{int(cltv_expiry)}|{int(ts)}"
    )
    return tagged_hash(HTLC_LOCK_ACK_DOMAIN_TAG, msg.encode("utf-8"))


def sign_htlc_lock_ack(
    station_url, payment_hash_hex, sender_address, recipient_address,
    deliver_nah, cltv_expiry, station_priv32, timestamp=None, allow_loopback_http=False,
):
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
    s_a = normalize_p2tr_address(sender_address, "Sender address")
    r_a = normalize_p2tr_address(recipient_address, "Recipient address")
    amt = parse_strict_int(deliver_nah, "Delivered nah amount", 1, MAX_CIRCULATING_NAHS)
    cltv = parse_strict_int(cltv_expiry, "Locked-payment timeout block", RUNE_BLOCK, 10_000_000)
    ts = int(time.time()) if timestamp is None else int(timestamp)
    sig_hex = schnorr_sign(
        _htlc_lock_ack_digest(norm_u, ph, s_a, r_a, amt, cltv, ts), station_priv32
    ).hex()
    return {
        "station_url": norm_u,
        "payment_hash_hex": ph,
        "sender_address": s_a,
        "recipient_address": r_a,
        "deliver_nah": amt,
        "cltv_expiry": cltv,
        "timestamp": ts,
        "lock_ack_sig_hex": sig_hex,
    }


def verify_htlc_lock_ack(ack_dict, dest_station_pubkey32, now_ts=None, allow_loopback_http=False):
    if not isinstance(ack_dict, dict):
        raise ValueError("Destination payment lock receipt must be a JSON object")
    norm_u = normalize_peer_station_url(ack_dict.get("station_url"), allow_loopback_http=allow_loopback_http)
    ph = parse_strict_hex(ack_dict.get("payment_hash_hex"), 32, "Payment lock ID").hex()
    s_a = normalize_p2tr_address(ack_dict.get("sender_address"), "Lock receipt sender address")
    r_a = normalize_p2tr_address(ack_dict.get("recipient_address"), "Lock receipt recipient address")
    amt = parse_strict_int(ack_dict.get("deliver_nah"), "Lock receipt amount", 1, MAX_CIRCULATING_NAHS)
    cltv = parse_strict_int(ack_dict.get("cltv_expiry"), "Lock receipt timeout block", RUNE_BLOCK, 10_000_000)
    ts = parse_strict_int(ack_dict.get("timestamp"), "Lock receipt timestamp", 1, 10_000_000_000)
    cur_ts = int(time.time()) if now_ts is None else int(now_ts)
    if ts < (cur_ts - PEER_ANNOUNCE_TTL_SEC) or ts > (cur_ts + AUTH_MAX_FUTURE_SKEW_SEC):
        raise ValueError("Destination payment lock receipt timestamp has expired")
    sig64 = parse_strict_hex(ack_dict.get("lock_ack_sig_hex"), 64, "Destination lock receipt signature")
    digest = _htlc_lock_ack_digest(norm_u, ph, s_a, r_a, amt, cltv, ts)
    if not schnorr_verify(digest, bytes(dest_station_pubkey32), sig64):
        raise ValueError("Destination payment lock receipt signature failed verification")
    return {
        "station_url": norm_u,
        "payment_hash_hex": ph,
        "sender_address": s_a,
        "recipient_address": r_a,
        "deliver_nah": amt,
        "cltv_expiry": cltv,
        "timestamp": ts,
        "lock_ack_sig_hex": sig64.hex(),
    }


def encode_nah_payment_uri(
    recipient_address, amount_nah=0, recipient_channel_id="", station_url="",
    preferred_rail="", payment_hash_hex="", invoice_expiry=0,
    invoice_sig_hex="", memo="", allow_loopback_http=False,
):
    clean_r = normalize_p2tr_address(recipient_address, "Recipient address")
    params = []
    if int(amount_nah or 0) > 0:
        params.append(("amount", str(parse_strict_int(amount_nah, "Amount", 1, MAX_CIRCULATING_NAHS))))
    if recipient_channel_id:
        params.append(("rcid", parse_strict_hex(recipient_channel_id, 16, "Recipient account ID").hex()))
    if station_url:
        params.append(("station", normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)))
    if preferred_rail:
        params.append(("rail", sanitize_log_str(preferred_rail, 32).upper()))
    if payment_hash_hex:
        params.append(("ph", parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()))
    if int(invoice_expiry or 0) > 0:
        params.append(("exp", str(parse_strict_int(invoice_expiry, "Payment request expiry", 1, 10_000_000_000))))
    if invoice_sig_hex:
        params.append(("sig", parse_strict_hex(invoice_sig_hex, 64, "Payment request signature").hex()))
    if memo:
        params.append(("memo", sanitize_log_str(memo, 80)))
    qs = urllib.parse.urlencode(params)
    return f"nah:{clean_r}?{qs}" if qs else f"nah:{clean_r}"


def decode_nah_payment_uri(
    raw_uri, forbidden_addrs=(), verify_sig=True, now_ts=None,
    allow_loopback_http=False, local_station_url="",
):
    s = str(raw_uri or "").strip()
    if len(s) > 1_024 or not s.lower().startswith("nah:"):
        raise ValueError("QR code must start with nah: followed by a bc1p address")
    rest = s[4:].lstrip("/")
    addr_part, _, qs = rest.partition("?")
    clean_r = validate_distinct_user_p2tr(urllib.parse.unquote(addr_part), forbidden_addrs, field_name="Recipient address")

    pairs = urllib.parse.parse_qsl(qs, keep_blank_values=False, encoding="utf-8", errors="strict") if qs else []
    if len(pairs) > 16:
        raise ValueError("QR payment link contains too many parameters")
    q = {}
    for k, v in pairs:
        kl = k.strip().lower()
        if kl in q:
            raise ValueError(f"Duplicate QR parameter '{sanitize_log_str(kl, 16)}'")
        q[kl] = v.strip()

    amt = parse_strict_int(q["amount"], "QR amount", 1, MAX_CIRCULATING_NAHS) if "amount" in q else 0
    rcid = parse_strict_hex(q["rcid"], 16, "QR recipient account ID").hex() if "rcid" in q else ""
    st_u = normalize_peer_station_url(q["station"], allow_loopback_http=allow_loopback_http) if "station" in q else ""
    rail = sanitize_log_str(q.get("rail", ""), 32).upper()
    ph = parse_strict_hex(q["ph"], 32, "QR payment lock ID").hex() if "ph" in q else ""
    exp = parse_strict_int(q["exp"], "QR expiry", 1, 10_000_000_000) if "exp" in q else 0
    sig = parse_strict_hex(q["sig"], 64, "QR signature").hex() if "sig" in q else ""
    memo = sanitize_log_str(q.get("memo", ""), 80)

    inv_ok = False
    if verify_sig and (ph or sig or exp > 0):
        if not (ph and sig and exp > 0 and amt > 0):
            raise ValueError("Locked-payment QR code is missing amount, lock ID, expiry, or signature")
        verify_recipient_htlc_invoice_payload(
            {"invoice_expiry": exp, "invoice_sig_hex": sig},
            rcid, amt, ph, decode_p2tr_address(clean_r).hex(),
            now_ts=now_ts, station_url=(st_u if st_u != local_station_url else ""),
            local_station_url=local_station_url, allow_loopback_http=allow_loopback_http,
        )
        inv_ok = True

    return {
        "recipient_address": clean_r,
        "amount_nah": amt,
        "recipient_channel_id": rcid,
        "station_url": st_u,
        "preferred_rail": rail,
        "payment_hash_hex": ph,
        "invoice_expiry": exp,
        "invoice_sig_hex": sig,
        "memo": memo,
        "invoice_verified": inv_ok,
    }


def compute_outbound_channel_htlc_min_delta(upstream_gap_blocks, emit_lock_ack=False):
    gap = max(0, int(upstream_gap_blocks))
    base = gap + INBOUND_HTLC_CLTV_DELTA
    if emit_lock_ack:
        return max(base, gap + BRIDGE_MIN_CLTV_GAP + LOCK_ACK_MIN_CLTV_LEAD_BLOCKS)
    return base


def validate_outbound_htlc_cltv(
    cltv_expiry, btc_tip, min_delta_blocks=OUTBOUND_HTLC_CLTV_DELTA,
    max_delta_blocks=MAX_OUTBOUND_CLTV_DELTA, emit_lock_ack=False,
):
    tip = int(btc_tip or 0)
    if tip < RUNE_BLOCK:
        raise ValueError("Station is catching up with Bitcoin — try again in a few seconds")
    cltv = parse_strict_int(cltv_expiry, "Locked-payment timeout block", RUNE_BLOCK, 10_000_000)
    min_b = tip + max(1, int(min_delta_blocks))
    eff_max_d = min(int(max_delta_blocks), LOCAL_LOCK_ACK_MAX_CLTV_DELTA) if emit_lock_ack else int(max_delta_blocks)
    max_b = tip + max(int(min_delta_blocks), eff_max_d)
    if not (min_b <= cltv <= max_b):
        raise ValueError(f"Locked-payment timeout block ({cltv}) must be between block {min_b} and block {max_b}")
    return cltv


def validate_inbound_htlc_cltv(cltv_expiry, btc_tip, is_route_pull=False):
    tip = int(btc_tip or 0)
    if tip < RUNE_BLOCK:
        raise ValueError("Station is catching up with Bitcoin — try again in a few seconds")
    cltv = parse_strict_int(cltv_expiry, "Incoming locked-payment timeout block", RUNE_BLOCK, 10_000_000)
    min_lead = LOCK_ACK_MIN_CLTV_LEAD_BLOCKS if is_route_pull else INBOUND_HTLC_CLTV_DELTA
    if cltv < (tip + min_lead) or cltv > (tip + MAX_OUTBOUND_CLTV_DELTA):
        raise ValueError(
            f"Incoming locked-payment timeout block ({cltv}) must be at least {min_lead} blocks ahead of current block {tip}"
        )
    return cltv


def validate_lock_ack_cltv_lead(ack_cltv_expiry, btc_tip):
    tip = int(btc_tip or 0)
    if tip < RUNE_BLOCK:
        raise ValueError("Station is catching up with Bitcoin — try again in a few seconds")
    cltv = parse_strict_int(ack_cltv_expiry, "Lock receipt timeout block", RUNE_BLOCK, 10_000_000)
    if cltv < (tip + LOCK_ACK_MIN_CLTV_LEAD_BLOCKS):
        raise ValueError(
            f"Destination lock receipt timeout block ({cltv}) is too close to current Bitcoin block ({tip})"
        )
    return cltv


def route_has_lock_ack(rt_row):
    """Returns True when a locked-payment route has issued or recorded a destination lock receipt."""
    if not rt_row:
        return False
    r_keys = rt_row.keys() if hasattr(rt_row, "keys") else ()
    issued = (
        int(rt_row["lock_ack_issued"])
        if ("lock_ack_issued" in r_keys and rt_row["lock_ack_issued"] is not None)
        else 0
    )
    ack_j = str((rt_row["lock_ack_json"] if "lock_ack_json" in r_keys else "") or "").strip()
    return bool(issued or ack_j)


def unpulled_route_hold_remaining_sec(rt_row, btc_tip, now_ts):
    if not route_has_lock_ack(rt_row):
        return max(0, (int(rt_row["created_at"]) + BRIDGE_PICKUP_TTL_SECONDS) - int(now_ts))
    tip = int(btc_tip or 0)
    if tip < RUNE_BLOCK:
        return 3_600
    eff_down = int(rt_row["downstream_cltv"]) if int(rt_row["downstream_cltv"]) > 0 else int(rt_row["upstream_cltv"])
    if tip >= eff_down:
        return 0
    return (eff_down - tip) * 600


def evaluate_outbound_htlc_cancel_readiness(
    rt_row, btc_tip, now_ts, upstream_cltv_override=None,
    has_active_downstream_htlc=False, allow_already_cancelled=False,
):
    """Evaluates outbound locked-payment refund/timeout eligibility identically across Pocket and 2-of-2 rails."""
    if not rt_row:
        return False, "Locked payment record was not found", "TIMEOUT"
    r_keys = rt_row.keys() if hasattr(rt_row, "keys") else ()
    pre_s = str((rt_row["preimage_hex"] if "preimage_hex" in r_keys else "") or "").strip()
    st = str((rt_row["route_status"] if "route_status" in r_keys else "") or "").strip().upper()
    if pre_s or st == "SETTLED":
        return False, "Locked payment was already claimed by the recipient and cannot be cancelled", "TIMEOUT"
    if st == "CANCELLED" and not allow_already_cancelled:
        return False, "Locked payment was already cancelled", "CANCEL_UNROUTED"

    if has_active_downstream_htlc:
        return (
            False,
            "Locked payment is still active on the recipient's 2-of-2 account until its timeout block",
            "TIMEOUT",
        )
    rcid = str((rt_row["recipient_channel_id"] if "recipient_channel_id" in r_keys else "") or "").strip()
    if st == "DOWNSTREAM_LOCKED" and rcid:
        return (
            False,
            "Locked payment is committed to the recipient's 2-of-2 account until Bitcoin timeout recovery completes",
            "TIMEOUT",
        )

    up_cltv = (
        int(rt_row["upstream_cltv"])
        if upstream_cltv_override is None else int(upstream_cltv_override)
    )
    raw_down = (
        int(rt_row["downstream_cltv"])
        if ("downstream_cltv" in r_keys and rt_row["downstream_cltv"] is not None) else 0
    )
    eff_down = raw_down if raw_down > 0 else up_cltv
    tip = int(btc_tip or 0)
    cur_ts = int(time.time()) if now_ts is None else int(now_ts)
    has_ack = route_has_lock_ack(rt_row)
    dest_url = str((rt_row["dest_station_url"] if "dest_station_url" in r_keys else "") or "").strip()
    ack_json = str((rt_row["lock_ack_json"] if "lock_ack_json" in r_keys else "") or "").strip()
    is_acked_bridge = bool(dest_url and ack_json)

    up_expired = bool(tip >= RUNE_BLOCK and tip >= up_cltv)
    down_expired = bool(tip >= RUNE_BLOCK and tip >= eff_down)
    block_expired = bool(up_expired or down_expired)
    eff_mode = (
        "TIMEOUT"
        if (is_acked_bridge or block_expired or st == "DOWNSTREAM_TIMED_OUT")
        else "CANCEL_UNROUTED"
    )

    if st == "CANCELLED":
        return True, "", eff_mode
    if st == "DOWNSTREAM_TIMED_OUT":
        if (not has_ack) or block_expired or bool(rcid):
            return True, "", eff_mode
        return (
            False,
            f"Locked payment with an active lock receipt cannot be cancelled until Bitcoin block {eff_down} (current block {tip})",
            eff_mode,
        )
    if st == "UPSTREAM_LOCKED":
        if has_ack:
            if block_expired:
                return True, "", eff_mode
            return (
                False,
                f"Locked payment with an active lock receipt cannot be cancelled until Bitcoin block {eff_down} (current block {tip})",
                eff_mode,
            )
        if dest_url or rcid:
            rem_hold = unpulled_route_hold_remaining_sec(rt_row, tip, cur_ts)
            if block_expired or rem_hold == 0:
                return True, "", eff_mode
            return False, f"Recipient pickup window is still active ({rem_hold}s remaining)", eff_mode
        if block_expired:
            return True, "", eff_mode
        return (
            False,
            f"Locked payment cannot be cancelled until Bitcoin block {eff_down} (current block {tip})",
            eff_mode,
        )
    if st == "DOWNSTREAM_LOCKED":
        if block_expired:
            return True, "", eff_mode
        return (
            False,
            f"Locked payment cannot be cancelled until Bitcoin block {eff_down} (current block {tip})",
            eff_mode,
        )
    return False, "Locked payment is still active with the recipient until its timeout block", eff_mode


def is_pocket_htlc_refund_ready(rt_row, btc_tip, now_ts):
    """Returns True when an unclaimed POCKET-sourced locked payment is eligible for sender refund."""
    if not rt_row or str(rt_row["source_type"]).upper() != "POCKET":
        return False
    ready, _, _ = evaluate_outbound_htlc_cancel_readiness(
        rt_row, btc_tip, now_ts, allow_already_cancelled=False
    )
    return ready


# === 4. PEER URLS, VAULT-BINDING PROOFS, ANNOUNCEMENTS, CONNECTORS & BEACONS ===
def normalize_peer_station_url(raw_url, allow_loopback_http=False):
    clean = str(raw_url or "").strip().rstrip("/")
    if not clean or len(clean) > 160 or any(ord(c) <= 32 or ord(c) >= 127 for c in clean):
        raise ValueError("Station URL must be a valid https:// address")
    parts = urllib.parse.urlsplit(clean)
    scheme = parts.scheme.lower()
    host_low = (parts.hostname or "").lower()
    if not host_low or "%" in host_low or ".." in host_low:
        raise ValueError("Station URL hostname is invalid")
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError("Station URL cannot contain login credentials, ?query, or #fragment parameters")
    try:
        port_v = parts.port
    except ValueError:
        raise ValueError("Invalid port number in Station URL")
    if port_v is not None and not (1 <= port_v <= 65535):
        raise ValueError("Station URL port must be between 1 and 65535")

    is_loop = is_loopback_peer(host_low)
    if is_loop and not allow_loopback_http:
        raise ValueError("Localhost Station URLs require local peer testing to be enabled (ALLOW_LOOPBACK_PEERS=true)")
    if scheme == "http":
        if not (is_loop and allow_loopback_http):
            raise ValueError("Public Station URLs must start with https://")
    elif scheme != "https":
        raise ValueError("Station URL must start with https://")

    if is_restricted_ip_address(host_low, allow_private=False, allow_loopback=allow_loopback_http):
        raise ValueError("Station URL cannot point to a private or non-public network IP address")
    if not is_loop and "." not in host_low and parse_ip_literal(host_low) is None:
        raise ValueError("Public Station URL must use a valid domain name")

    clean_path = (parts.path or "").rstrip("/")
    if clean_path.endswith("/station/v1"):
        clean_path = clean_path[: -len("/station/v1")]
    if ".." in clean_path.split("/"):
        raise ValueError("Station URL path cannot contain '..'")
    def_port = 443 if scheme == "https" else 80
    port_s = f":{port_v}" if (port_v is not None and port_v != def_port) else ""
    host_fmt = f"[{host_low}]" if ":" in host_low else host_low
    return f"{scheme}://{host_fmt}{port_s}{clean_path}"


def compute_por_empty_root_hash(vault_address, root_ts):
    clean_v = normalize_p2tr_address(vault_address, "Vault address")
    msg = f"{PROTOCOL_TAG_V}|EMPTY|{clean_v}|{int(root_ts)}".encode("ascii")
    return tagged_hash(POR_ROOT_DOMAIN_TAG, msg).hex()


def compute_por_root_digest(vault_address, root_hex, total_liabilities_nah, leaf_count, root_ts):
    clean_v = normalize_p2tr_address(vault_address, "Vault address")
    r_hex = parse_strict_hex(root_hex, 32, "Balance proof root").hex()
    msg = (
        f"nah_por_root_{PROTOCOL_TAG_V}|{clean_v}|{r_hex}|"
        f"{int(total_liabilities_nah)}|{int(leaf_count)}|{int(root_ts)}"
    )
    return tagged_hash(POR_ROOT_DOMAIN_TAG, msg.encode("ascii"))


def verify_por_timestamp_fresh(root_ts, now_ts=None, max_age_sec=PEER_ANNOUNCE_TTL_SEC):
    try:
        ts = parse_strict_int(root_ts, "Balance proof timestamp", 1, 10_000_000_000)
    except ValueError:
        return False
    cur = int(time.time()) if now_ts is None else int(now_ts)
    return (cur - int(max_age_sec)) <= ts <= (cur + AUTH_MAX_FUTURE_SKEW_SEC)


def _vault_bind_digest(norm_url, station_pubkey_hex, vault_address, por_root_hex, por_root_ts):
    msg = (
        f"nah_vault_bind_{PROTOCOL_TAG_V}|{norm_url}|{station_pubkey_hex}|"
        f"{vault_address}|{por_root_hex}|{int(por_root_ts)}"
    )
    return tagged_hash(VAULT_BIND_DOMAIN_TAG, msg.encode("utf-8"))


def sign_vault_bind_proof(
    public_url, station_pubkey32, vault_priv32, por_root_hex, por_root_ts, allow_loopback_http=False
):
    norm_u = (
        normalize_peer_station_url(public_url, allow_loopback_http=allow_loopback_http)
        if str(public_url or "").strip() else ""
    )
    st_pk_hex = (
        bytes(station_pubkey32).hex()
        if isinstance(station_pubkey32, (bytes, bytearray, memoryview))
        else parse_strict_hex(station_pubkey32, 32, "Station account key").hex()
    )
    v_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(vault_priv32))
    r_hex = parse_strict_hex(por_root_hex, 32, "Balance proof root").hex()
    digest = _vault_bind_digest(norm_u, st_pk_hex, v_addr, r_hex, int(por_root_ts))
    return schnorr_sign(digest, vault_priv32).hex()


def verify_vault_bind_proof(
    public_url, station_pubkey, vault_address, por_root_hex, por_root_ts,
    vault_bind_sig_hex, allow_loopback_http=False,
):
    try:
        norm_u = (
            normalize_peer_station_url(public_url, allow_loopback_http=allow_loopback_http)
            if str(public_url or "").strip() else ""
        )
        st_pk_hex = (
            bytes(station_pubkey).hex()
            if isinstance(station_pubkey, (bytes, bytearray, memoryview))
            else parse_strict_hex(station_pubkey, 32, "Station account key").hex()
        )
        v_addr = normalize_p2tr_address(vault_address, "Vault address")
        v_pk32 = decode_p2tr_address(v_addr)
        r_hex = parse_strict_hex(por_root_hex, 32, "Balance proof root").hex()
        ts = parse_strict_int(por_root_ts, "Proof timestamp", 1, 10_000_000_000)
        sig64 = parse_strict_hex(vault_bind_sig_hex, 64, "Vault ownership signature")
        return schnorr_verify(_vault_bind_digest(norm_u, st_pk_hex, v_addr, r_hex, ts), v_pk32, sig64)
    except ValueError:
        return False


def normalize_bond_utxo_hints(raw_hints, max_hints=MAX_BOND_UTXO_HINTS):
    if not isinstance(raw_hints, (list, tuple)):
        return []
    cap = max(1, min(64, int(max_hints)))
    out = []
    for item in raw_hints:
        tl, vi = extract_utxo_txid_vout(item)
        if tl and vi >= 0:
            op = f"{tl}:{vi}"
            if op not in out:
                out.append(op)
                if len(out) >= cap:
                    break
    return out


def _peer_announce_digest(
    norm_u, ch_pk_hex, v_addr, send_ppm, dual_sats, exit_sats, free_nah, usable_sats, ts, hints
):
    msg = (
        f"nah_peer_ann_{PROTOCOL_TAG_V}|{norm_u}|{ch_pk_hex}|{v_addr}|"
        f"{int(send_ppm)}|{int(dual_sats)}|{int(exit_sats)}|"
        f"{int(free_nah)}|{int(usable_sats)}|{int(ts)}|{','.join(hints)}"
    )
    return tagged_hash(PEER_ANNOUNCE_DOMAIN_TAG, msg.encode("utf-8"))


def sign_peer_announcement(
    station_url, channel_priv32, vault_priv32, send_fee_ppm, l1_exit_fee_sats,
    free_unallocated_nahs, usable_sats=0, dual_open_fee_sats=DEFAULT_DUAL_OPEN_FEE_SATS,
    timestamp=None, bond_utxo_hints=(), allow_loopback_http=False,
):
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    ch_pk32 = xonly_pubkey_from_priv(channel_priv32)
    v_pk32 = xonly_pubkey_from_priv(vault_priv32)
    if ch_pk32 == v_pk32:
        raise ValueError("Station account key and Vault key must be distinct")
    v_addr = encode_bech32m_p2tr(v_pk32)
    ch_addr = encode_bech32m_p2tr(ch_pk32)
    s_ppm = parse_strict_int(send_fee_ppm, "Payment fee rate (nah per million)", 0, MAX_SEND_FEE_PPM)
    d_sats = validate_ceremony_fee_sats(dual_open_fee_sats, "Account opening fee", MAX_DUAL_OPEN_FEE_SATS)
    e_sats = validate_ceremony_fee_sats(l1_exit_fee_sats, "Withdrawal fee", MAX_L1_EXIT_FEE_SATS)
    free_n = parse_strict_int(free_unallocated_nahs, "Free Vault nah", 0, MAX_CIRCULATING_NAHS)
    u_sats = parse_strict_int(usable_sats, "Usable BTC sats", 0, MAX_SATS_SUPPLY)
    ts = int(time.time()) if timestamp is None else int(timestamp)
    hints = normalize_bond_utxo_hints(bond_utxo_hints)

    digest = _peer_announce_digest(norm_u, ch_pk32.hex(), v_addr, s_ppm, d_sats, e_sats, free_n, u_sats, ts, hints)
    return {
        "station_url": norm_u,
        "channel_pubkey_hex": ch_pk32.hex(),
        "channel_station_address": ch_addr,
        "vault_address": v_addr,
        "send_fee_ppm": s_ppm,
        "dual_open_fee_sats": d_sats,
        "l1_exit_fee_sats": e_sats,
        "free_unallocated_nahs": free_n,
        "usable_sats": u_sats,
        "bond_utxo_hints": hints,
        "timestamp": ts,
        "channel_sig_hex": schnorr_sign(digest, channel_priv32).hex(),
        "vault_sig_hex": schnorr_sign(digest, vault_priv32).hex(),
    }


def verify_peer_announcement(body, now_ts=None, allow_loopback_http=False):
    if not isinstance(body, dict):
        raise ValueError("Peer Station announcement must be a JSON object")
    norm_u = normalize_peer_station_url(body.get("station_url"), allow_loopback_http=allow_loopback_http)
    ch_pk32 = parse_strict_hex(body.get("channel_pubkey_hex"), 32, "Peer Station account key")
    ch_addr = encode_bech32m_p2tr(ch_pk32)
    v_addr = validate_distinct_user_p2tr(
        body.get("vault_address"), (BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, ch_addr), field_name="Peer Vault address"
    )
    v_pk32 = decode_p2tr_address(v_addr)
    s_ppm = parse_strict_int(body.get("send_fee_ppm"), "Peer payment fee rate (nah per million)", 0, MAX_SEND_FEE_PPM)
    d_sats = validate_ceremony_fee_sats(body.get("dual_open_fee_sats", 330), "Peer account open fee", MAX_DUAL_OPEN_FEE_SATS)
    e_sats = validate_ceremony_fee_sats(body.get("l1_exit_fee_sats"), "Peer withdrawal fee", MAX_L1_EXIT_FEE_SATS)
    free_n = parse_strict_int(body.get("free_unallocated_nahs", 0), "Peer free nah", 0, MAX_CIRCULATING_NAHS)
    u_sats = parse_strict_int(body.get("usable_sats", 0), "Peer BTC sats", 0, MAX_SATS_SUPPLY)
    ts = parse_strict_int(body.get("timestamp"), "Announcement timestamp", 1, 10_000_000_000)

    cur_ts = int(time.time()) if now_ts is None else int(now_ts)
    if ts < (cur_ts - PEER_ANNOUNCE_TTL_SEC) or ts > (cur_ts + AUTH_MAX_FUTURE_SKEW_SEC):
        raise ValueError("Peer Station announcement timestamp has expired")

    hints = normalize_bond_utxo_hints(body.get("bond_utxo_hints") or ())
    ch_sig = parse_strict_hex(body.get("channel_sig_hex"), 64, "Peer account signature")
    v_sig = parse_strict_hex(body.get("vault_sig_hex"), 64, "Peer Vault signature")
    digest = _peer_announce_digest(norm_u, ch_pk32.hex(), v_addr, s_ppm, d_sats, e_sats, free_n, u_sats, ts, hints)
    if not schnorr_verify(digest, ch_pk32, ch_sig) or not schnorr_verify(digest, v_pk32, v_sig):
        raise ValueError("Peer Station dual-key announcement signature failed verification")
    return {
        "station_url": norm_u,
        "channel_pubkey_hex": ch_pk32.hex(),
        "channel_station_address": ch_addr,
        "vault_address": v_addr,
        "send_fee_ppm": s_ppm,
        "dual_open_fee_sats": d_sats,
        "l1_exit_fee_sats": e_sats,
        "free_unallocated_nahs": free_n,
        "usable_sats": u_sats,
        "bond_utxo_hints": hints,
        "timestamp": ts,
    }


def validate_peer_info_payload(
    info, confirmed_bond_nahs, confirmed_bond_sats,
    min_bond_nahs=DEFAULT_MIN_PEER_BOND_NAHS,
    min_bond_sats=DEFAULT_MIN_PEER_BOND_SATS,
    forbidden_addrs=(), now_ts=None, expected_station_url="",
    allow_loopback_http=False,
):
    """Cross-verifies a peer Station's /info health, URL match, Vault ownership proof & 3-conf bond."""
    if not isinstance(info, dict):
        raise ValueError("Peer Station status response is invalid")
    for flag_k, plain_reason in _PEER_HEALTH_REASONS:
        if not bool(info.get(flag_k, False)):
            raise ValueError(plain_reason)

    exp_u = (
        normalize_peer_station_url(expected_station_url, allow_loopback_http=allow_loopback_http)
        if expected_station_url else ""
    )
    raw_pub = str(info.get("public_url") or "").strip()
    rep_u = normalize_peer_station_url(raw_pub, allow_loopback_http=allow_loopback_http) if raw_pub else ""
    if exp_u and rep_u != exp_u:
        raise ValueError("Peer Station reported public URL does not match probed URL")

    ch_pk32 = parse_strict_hex(info.get("channel_station_pubkey"), 32, "Peer Station account key")
    ch_addr = encode_bech32m_p2tr(ch_pk32)
    blocked = {BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, ch_addr} | {
        str(a).strip().lower() for a in (forbidden_addrs or ()) if str(a).strip()
    }
    if ch_addr in {str(a).strip().lower() for a in (forbidden_addrs or ())}:
        raise ValueError("Peer Station shares an account key with this Station")
    v_addr = validate_distinct_user_p2tr(info.get("vault_address"), blocked, field_name="Peer Vault address")

    por = info.get("por_root") if isinstance(info.get("por_root"), dict) else info
    r_hex = parse_strict_hex(por.get("por_root_hex"), 32, "Peer balance proof root").hex()
    tot_liab = parse_strict_int(por.get("por_total_liabilities_nah"), "Peer user Pocket balances", 0, MAX_CIRCULATING_NAHS)
    leaf_cnt = parse_strict_int(por.get("por_leaf_count"), "Peer account count", 0, 50_000_000)
    r_ts = parse_strict_int(por.get("por_root_ts"), "Peer proof timestamp", 1, 10_000_000_000)
    r_sig = parse_strict_hex(por.get("por_sig_hex"), 64, "Peer proof signature")

    if not verify_por_timestamp_fresh(r_ts, now_ts=now_ts, max_age_sec=PEER_ANNOUNCE_TTL_SEC):
        raise ValueError("Peer Station balance proof timestamp is stale")
    if not schnorr_verify(compute_por_root_digest(v_addr, r_hex, tot_liab, leaf_cnt, r_ts), ch_pk32, r_sig):
        raise ValueError("Peer Station balance proof signature failed verification")

    v_bind_sig = por.get("vault_bind_sig_hex") or info.get("vault_bind_sig_hex") or ""
    if not verify_vault_bind_proof(
        rep_u, ch_pk32, v_addr, r_hex, r_ts, v_bind_sig, allow_loopback_http=allow_loopback_http
    ):
        raise ValueError("Peer Station failed to prove ownership of its Bitcoin Vault address")

    bond_n, bond_s = int(confirmed_bond_nahs), int(confirmed_bond_sats)
    if bond_n < max(int(min_bond_nahs), tot_liab) or bond_s < int(min_bond_sats):
        raise ValueError("Peer Station confirmed Bitcoin Vault bond is below required backing or directory floor")

    fs = info.get("fee_schedule") if isinstance(info.get("fee_schedule"), dict) else info
    s_ppm = parse_strict_int(fs.get("send_fee_ppm"), "Peer payment fee rate (nah per million)", 0, MAX_SEND_FEE_PPM)
    d_sats = validate_ceremony_fee_sats(fs.get("dual_open_fee_sats", 330), "Peer account open fee", MAX_DUAL_OPEN_FEE_SATS)
    e_sats = validate_ceremony_fee_sats(fs.get("l1_exit_fee_sats"), "Peer withdrawal fee", MAX_L1_EXIT_FEE_SATS)
    rep_free = parse_strict_int(info.get("free_unallocated_nahs", 0), "Peer free nah", 0, MAX_CIRCULATING_NAHS)
    eff_free = min(rep_free, max(0, bond_n - tot_liab))

    return {
        "channel_pubkey_hex": ch_pk32.hex(),
        "channel_station_address": ch_addr,
        "vault_address": v_addr,
        "send_fee_ppm": s_ppm,
        "dual_open_fee_sats": d_sats,
        "l1_exit_fee_sats": e_sats,
        "free_unallocated_nahs": eff_free,
    }


def score_station_candidate(cand, min_bond_nahs, min_bond_sats, required_amount_nah=0):
    if not isinstance(cand, dict):
        return {"eligible": False, "score": 0.0}
    for req_flag in ("indexer_synced", "safety_guard_healthy", "startup_vault_synced", "workers_healthy"):
        if req_flag in cand and not bool(cand[req_flag]):
            return {"eligible": False, "score": 0.0}
    if not bool(cand.get("proof_of_reserves_solvent", True)):
        return {"eligible": False, "score": 0.0}
    if int(cand.get("fail_count", 0)) >= PEER_MAX_CONSEC_FAILS:
        return {"eligible": False, "score": 0.0}

    bond_n = int(cand.get("confirmed_bond_nahs", 0))
    bond_s = int(cand.get("confirmed_bond_sats", 0))
    free_n = int(cand.get("free_unallocated_nahs", 0))
    if bond_n < int(min_bond_nahs) or bond_s < int(min_bond_sats) or free_n < max(0, int(required_amount_nah)):
        return {"eligible": False, "score": 0.0}

    ppm = max(0, int(cand.get("send_fee_ppm", 1)))
    lat = max(1.0, float(cand.get("latency_ms", 50.0)))
    bond_score = min(40.0, math.log10(max(10, bond_n)) * 4.0)
    free_score = min(30.0, math.log10(max(10, free_n + 10)) * 3.0)
    fee_score = 35.0 / (1.0 + ppm / 10.0)
    lat_score = 15.0 / (1.0 + lat / 100.0)
    return {"eligible": True, "score": round(bond_score + free_score + fee_score + lat_score, 4)}


def _bridge_quote_digest(b_addr, src_u, dst_u, ppm, min_amt, max_amt, ts, exp):
    msg = (
        f"nah_bridge_quote_{PROTOCOL_TAG_V}|{b_addr}|{src_u}|{dst_u}|"
        f"{int(ppm)}|{int(min_amt)}|{int(max_amt)}|{int(ts)}|{int(exp)}"
    )
    return tagged_hash(BRIDGE_QUOTE_DOMAIN_TAG, msg.encode("utf-8"))


def sign_bridge_quote(
    bridge_priv32, source_station_url, dest_station_url, fee_ppm,
    min_amount_nah, max_amount_nah, ttl_sec=1_800, timestamp=None, allow_loopback_http=False,
):
    b_pk32 = xonly_pubkey_from_priv(bridge_priv32)
    b_addr = encode_bech32m_p2tr(b_pk32)
    src_u = normalize_peer_station_url(source_station_url, allow_loopback_http=allow_loopback_http)
    dst_u = normalize_peer_station_url(dest_station_url, allow_loopback_http=allow_loopback_http)
    if src_u == dst_u:
        raise ValueError("Connector source and destination Station URLs must be different")
    ppm = parse_strict_int(fee_ppm, "Connector fee rate (nah per million)", 0, MAX_SEND_FEE_PPM)
    min_a = parse_strict_int(min_amount_nah, "Minimum connector payment", 1, MAX_CIRCULATING_NAHS)
    max_a = parse_strict_int(max_amount_nah, "Maximum connector payment", min_a, MAX_CIRCULATING_NAHS)
    ts = int(time.time()) if timestamp is None else int(timestamp)
    exp = ts + parse_strict_int(ttl_sec, "Connector quote lifetime", 30, BRIDGE_QUOTE_MAX_TTL_SEC)
    sig_hex = schnorr_sign(
        _bridge_quote_digest(b_addr, src_u, dst_u, ppm, min_a, max_a, ts, exp), bridge_priv32
    ).hex()
    return {
        "bridge_address": b_addr,
        "bridge_pubkey_hex": b_pk32.hex(),
        "source_station_url": src_u,
        "dest_station_url": dst_u,
        "fee_ppm": ppm,
        "min_amount_nah": min_a,
        "max_amount_nah": max_a,
        "timestamp": ts,
        "expires_at": exp,
        "schnorr_sig_hex": sig_hex,
    }


def verify_bridge_quote(body, now_ts=None, allow_loopback_http=False):
    if not isinstance(body, dict):
        raise ValueError("Connector quote must be a JSON object")
    b_pk32 = parse_strict_hex(body.get("bridge_pubkey_hex"), 32, "Connector public key")
    b_addr = encode_bech32m_p2tr(b_pk32)
    if body.get("bridge_address") and normalize_p2tr_address(body["bridge_address"], "Connector address") != b_addr:
        raise ValueError("Connector address does not match connector public key")
    src_u = normalize_peer_station_url(body.get("source_station_url"), allow_loopback_http=allow_loopback_http)
    dst_u = normalize_peer_station_url(body.get("dest_station_url"), allow_loopback_http=allow_loopback_http)
    if src_u == dst_u:
        raise ValueError("Connector source and destination Station URLs must be different")

    ppm = parse_strict_int(body.get("fee_ppm"), "Connector fee rate (nah per million)", 0, MAX_SEND_FEE_PPM)
    min_a = parse_strict_int(body.get("min_amount_nah"), "Minimum connector payment", 1, MAX_CIRCULATING_NAHS)
    max_a = parse_strict_int(body.get("max_amount_nah"), "Maximum connector payment", min_a, MAX_CIRCULATING_NAHS)
    ts = parse_strict_int(body.get("timestamp"), "Quote timestamp", 1, 10_000_000_000)
    exp = parse_strict_int(body.get("expires_at"), "Quote expiry", 1, 10_000_000_000)

    cur_ts = int(time.time()) if now_ts is None else int(now_ts)
    if ts > (cur_ts + AUTH_MAX_FUTURE_SKEW_SEC) or exp <= cur_ts or (exp - ts) > BRIDGE_QUOTE_MAX_TTL_SEC:
        raise ValueError("Connector quote timestamp or expiry window is invalid")
    sig64 = parse_strict_hex(body.get("schnorr_sig_hex"), 64, "Connector quote signature")
    digest = _bridge_quote_digest(b_addr, src_u, dst_u, ppm, min_a, max_a, ts, exp)
    if not schnorr_verify(digest, b_pk32, sig64):
        raise ValueError("Connector quote signature failed verification")
    return {
        "bridge_address": b_addr,
        "bridge_pubkey_hex": b_pk32.hex(),
        "source_station_url": src_u,
        "dest_station_url": dst_u,
        "fee_ppm": ppm,
        "min_amount_nah": min_a,
        "max_amount_nah": max_a,
        "timestamp": ts,
        "expires_at": exp,
        "schnorr_sig_hex": sig64.hex(),
    }


def evaluate_bridge_quote_window(
    min_amount_nah, max_amount_nah, quote_cap_nah, fee_ppm, room_dict,
    min_channel_htlc_nah=DEFAULT_MIN_CHANNEL_HTLC_NAH, requested_deliver_nah=0,
):
    min_a = max(1, int(min_amount_nah))
    max_a = min(int(max_amount_nah), int(quote_cap_nah))
    ppm = max(0, int(fee_ppm))
    req = max(0, int(requested_deliver_nah))

    ch_room = max(0, int(room_dict.get("channel_room_nah", 0)))
    pk_room = max(0, int(room_dict.get("pocket_room_nah", 0)))
    pk_min = max(1, int(room_dict.get("pocket_min_credit_nah", 1)))

    max_ch_deliv = max_send_for_budget(ch_room, ppm, 0, min_a, max_a) if ch_room >= int(min_channel_htlc_nah) else 0
    max_pk_deliv = max_send_for_budget(pk_room, ppm, 0, max(min_a, pk_min), max_a) if pk_room >= pk_min else 0

    ch_ok = bool(
        max_ch_deliv >= min_a
        and (req == 0 or (min_a <= req <= max_ch_deliv and (req + compute_operator_fee_nah(req, ppm)) >= int(min_channel_htlc_nah)))
    )
    pk_ok = bool(
        max_pk_deliv >= min_a
        and (req == 0 or (min_a <= req <= max_pk_deliv and (req + compute_operator_fee_nah(req, ppm)) >= pk_min))
    )
    best_max = max(max_ch_deliv if ch_ok else 0, max_pk_deliv if pk_ok else 0)
    return {
        "eligible": bool((ch_ok or pk_ok) and best_max >= max(min_a, req)),
        "channel_ok": ch_ok,
        "pocket_ok": pk_ok,
        "max_deliver_nah": best_max,
    }


def build_l1_beacon_opret_spk(station_url, allow_loopback_http=False):
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    data = L1_BEACON_MAGIC + norm_u.encode("ascii")
    if len(data) > 80:
        raise ValueError("Station public URL exceeds the 76-character Bitcoin directory limit")
    push = bytes([len(data)]) if len(data) <= 75 else bytes([0x4C, len(data)])
    return b"\x6a" + push + data


def extract_l1_beacon_station_url(spk_bytes, allow_loopback_http=False):
    b = bytes(spk_bytes or b"")
    if len(b) < 7 or b[0] != 0x6A:
        return ""
    op = b[1]
    if op <= 75:
        dlen, pos = op, 2
    elif op == 0x4C and len(b) >= 3:
        dlen, pos = b[2], 3
    else:
        return ""
    if (pos + dlen) != len(b) or dlen > 80:
        return ""
    payload = b[pos:]
    if not payload.startswith(L1_BEACON_MAGIC):
        return ""
    try:
        raw_u = payload[len(L1_BEACON_MAGIC) :].decode("ascii")
        return normalize_peer_station_url(raw_u, allow_loopback_http=allow_loopback_http)
    except (UnicodeDecodeError, ValueError):
        return ""


# === 5. EXPLORER/DB NORMALIZATION, CANDIDATE JSON & /INFO FORMATTER ===
def extract_utxo_txid_vout(item):
    if isinstance(item, (list, tuple)) and len(item) >= 2:
        tl = str(item[0] or "").strip().lower()
        vi = safe_nonneg_int(item[1])
        return (tl, int(vi)) if (is_hex64(tl) and vi is not None and vi <= 65535) else ("", -1)
    if isinstance(item, str):
        parts = item.strip().split(":")
        if len(parts) >= 2:
            tl = parts[0].strip().lower()
            vi = safe_nonneg_int(parts[1])
            return (tl, int(vi)) if (is_hex64(tl) and vi is not None and vi <= 65535) else ("", -1)
        return ("", -1)
    if isinstance(item, dict):
        for op_k in ("outpoint", "satpoint"):
            if item.get(op_k):
                tl, vi = extract_utxo_txid_vout(str(item[op_k]))
                if tl and vi >= 0:
                    return tl, vi
        tl = str(item.get("txid") or item.get("tx_hash") or "").strip().lower()
        raw_v = (
            item.get("vout") if item.get("vout") is not None
            else (item.get("output_index") if item.get("output_index") is not None else item.get("n"))
        )
        vi = safe_nonneg_int(raw_v)
        return (tl, int(vi)) if (is_hex64(tl) and vi is not None and vi <= 65535) else ("", -1)
    return ("", -1)


def compute_refund_vtx_id(funding_address, funding_outpoint):
    """Derives a deterministic refund record ID scoped to both the 2-of-2 deposit address and coin."""
    clean_addr = normalize_p2tr_address(funding_address, "2-of-2 deposit address")
    tx_low, vo_i = extract_utxo_txid_vout(funding_outpoint)
    if not tx_low or vo_i < 0:
        raise ValueError("Invalid deposit coin reference (expected transaction_id:output_number)")
    return sha256(f"refund|{clean_addr}|{tx_low}:{vo_i}".encode("ascii")).hex()[:32]


def _is_nah_rune_tag(val):
    if val is None:
        return False
    s = str(val).strip()
    if s == _NAH_RUNE_ID_STR:
        return True
    cleaned = "".join(ch for ch in s.upper() if "A" <= ch <= "Z")
    return cleaned == _NAH_RUNE_CLEAN


def extract_nah_amount(obj):
    if not isinstance(obj, dict):
        return safe_nonneg_int(obj)
    for rk in ("rune_id", "rune"):
        if obj.get(rk) is not None and not _is_nah_rune_tag(obj[rk]):
            return 0
    for k in ("nah_amount", "amount_nah", "nah"):
        if obj.get(k) is not None:
            v = safe_nonneg_int(obj[k])
            if v is not None:
                return min(MAX_CIRCULATING_NAHS, int(v))
    if (obj.get("rune_id") is not None or obj.get("rune") is not None) and obj.get("amount") is not None:
        v = safe_nonneg_int(obj["amount"])
        return min(MAX_CIRCULATING_NAHS, int(v)) if v is not None else 0

    runes = obj.get("runes")
    if isinstance(runes, dict):
        tot = 0
        for rk, rv in runes.items():
            if _is_nah_rune_tag(rk):
                v = safe_nonneg_int(rv.get("amount") if isinstance(rv, dict) else rv)
                if v is not None:
                    tot += int(v)
        return min(MAX_CIRCULATING_NAHS, tot)
    if isinstance(runes, list):
        tot = 0
        for ent in runes:
            if isinstance(ent, dict) and (_is_nah_rune_tag(ent.get("rune_id")) or _is_nah_rune_tag(ent.get("rune"))):
                v = safe_nonneg_int(ent.get("amount") if ent.get("amount") is not None else ent.get("nah_amount"))
                if v is not None:
                    tot += int(v)
        return min(MAX_CIRCULATING_NAHS, tot)
    return 0


def extract_node_tip_height(obj):
    if not isinstance(obj, dict):
        v = safe_nonneg_int(obj)
        return int(v) if v is not None else 0
    keys = (
        "synced_height", "synced_block", "tip_height", "block_height",
        "height", "nah_tip", "btc_tip", "best_block_height",
        "last_indexed_block", "sync_height", "blocks", "chain_tip",
    )
    for k in keys:
        v = safe_nonneg_int(obj.get(k))
        if v is not None and v > 0:
            return int(v)
    for sub_k in ("status", "data", "result", "indexer", "chain"):
        sub = obj.get(sub_k)
        if isinstance(sub, dict):
            for k in keys:
                v = safe_nonneg_int(sub.get(k))
                if v is not None and v > 0:
                    return int(v)
    return 0


def normalize_nah_core_address(addr):
    return addr.strip().lower() if (isinstance(addr, str) and decode_p2tr_address(addr) is not None) else ""


def parse_package_broadcast_result(raw_json_str, expected_tx_count=2):
    try:
        obj = json.loads(str(raw_json_str or "").strip())
    except ValueError:
        return ("UNKNOWN", sanitize_log_str(raw_json_str, 120))
    if not isinstance(obj, dict):
        return ("UNKNOWN", "Invalid priority fee-bump response")
    msg = str(obj.get("package_msg") or obj.get("status") or "").strip().lower()
    tx_res = obj.get("tx-results") if isinstance(obj.get("tx-results"), dict) else {}
    errs = [
        str(v.get("error")) for v in tx_res.values()
        if isinstance(v, dict) and v.get("error")
    ]
    if not errs and (msg in ("success", "accepted", "ok") or (tx_res and len(tx_res) >= int(expected_tx_count))):
        return ("ACCEPTED", "")
    err_s = "; ".join(errs) if errs else str(obj.get("error") or obj.get("package_msg") or "")
    return ("REJECTED" if err_s else "UNKNOWN"), sanitize_log_str(err_s, 140)


def pack_vault_input_meta(row):
    keys = row.keys() if hasattr(row, "keys") else ()
    tx_l = str(row["txid"]).strip().lower()
    vo_i = int(row["vout"])
    op = str(row["outpoint"]).strip().lower() if ("outpoint" in keys and row["outpoint"]) else f"{tx_l}:{vo_i}"
    return {
        "outpoint": op,
        "txid": tx_l,
        "vout": vo_i,
        "nah_amount": int(row["nah_amount"]),
        "sats_value": int(row["sats_value"]),
        "mempool_depth": int(row["mempool_depth"]) if "mempool_depth" in keys else 0,
        "trusted_internal": int(row["trusted_internal"]) if "trusted_internal" in keys else 1,
        "confirmed_l1": int(row["confirmed_l1"]) if "confirmed_l1" in keys else 1,
        "origin_id": str(row["origin_id"] or "") if "origin_id" in keys else "",
    }


def pack_sat_input_meta(row):
    keys = row.keys() if hasattr(row, "keys") else ()
    tx_l = str(row["txid"]).strip().lower()
    vo_i = int(row["vout"])
    op = str(row["outpoint"]).strip().lower() if ("outpoint" in keys and row["outpoint"]) else f"{tx_l}:{vo_i}"
    return {
        "outpoint": op,
        "txid": tx_l,
        "vout": vo_i,
        "sats_value": int(row["sats_value"]),
        "confirmed_l1": int(row["confirmed_l1"]) if "confirmed_l1" in keys else 1,
        "origin_id": str(row["origin_id"] or "") if "origin_id" in keys else "",
    }


def project_channel_fields(row, fields=PUBLIC_CHANNEL_FIELDS):
    return {k: row[k] for k in fields if k in row.keys()}


def parse_packed_sat_ops(raw_str):
    out = []
    for tok in str(raw_str or "").split(","):
        parts = tok.strip().split(":")
        if len(parts) >= 2 and is_hex64(parts[0]):
            vo = safe_nonneg_int(parts[1])
            sats = safe_nonneg_int(parts[2]) if len(parts) >= 3 else INTERNAL_CARRIER_SATS
            if vo is not None and sats is not None and sats > 0:
                out.append((parts[0].lower(), int(vo), int(sats)))
    return out


def parse_change_candidates_json(raw_json):
    if not raw_json:
        return []
    try:
        arr = json.loads(raw_json)
    except ValueError:
        return []
    if not isinstance(arr, list):
        return []
    return [
        {**it, "txid": str(it["txid"]).lower()}
        for it in arr
        if isinstance(it, dict) and is_hex64(it.get("txid"))
    ]


def append_change_candidate_json(existing_json, entry_dict):
    tx_l = str(entry_dict["txid"]).strip().lower()
    items = [c for c in parse_change_candidates_json(existing_json) if c["txid"] != tx_l]
    rec = {
        "txid": tx_l,
        "vault_nah_out": entry_dict.get("vault_nah_out"),
        "vault_sat_out": entry_dict.get("vault_sat_out"),
    }
    if entry_dict.get("station_fee_sats") is not None:
        rec["station_fee_sats"] = max(0, int(entry_dict["station_fee_sats"]))
    items.append(rec)
    return json.dumps(items[-MAX_CHANGE_CANDIDATES:], separators=(",", ":"))


def parse_refund_candidates_json(raw_json):
    if not raw_json:
        return []
    try:
        obj = json.loads(raw_json)
    except ValueError:
        return []
    arr = obj.get("refund_candidates") if isinstance(obj, dict) else (obj if isinstance(obj, list) else [])
    if not isinstance(arr, list):
        return []
    return [
        {"txid": str(it["txid"]).lower(), "fee_sats": int(it.get("fee_sats", 0))}
        for it in arr
        if isinstance(it, dict) and is_hex64(it.get("txid"))
    ]


def append_refund_candidate_json(existing_json, ref_txid, fee_sats, funding_address=""):
    tx_l = str(ref_txid).strip().lower()
    prev_addr = ""
    if existing_json:
        try:
            prev_obj = json.loads(existing_json)
            if isinstance(prev_obj, dict) and isinstance(prev_obj.get("funding_address"), str):
                prev_addr = prev_obj["funding_address"].strip().lower()
        except ValueError:
            prev_addr = ""
    eff_addr = str(funding_address or prev_addr or "").strip().lower()
    items = [c for c in parse_refund_candidates_json(existing_json) if c["txid"] != tx_l]
    items.append({"txid": tx_l, "fee_sats": int(fee_sats)})
    payload = {"refund_candidates": items[-MAX_CHANGE_CANDIDATES:]}
    if eff_addr:
        payload["funding_address"] = eff_addr
    return json.dumps(payload, separators=(",", ":"))


def parse_peers_page_params(query_params):
    q = query_params if isinstance(query_params, dict) else {}
    lim = (
        parse_strict_int(q["limit"], "Page limit", 1, MAX_PEERS_PAGE_LIMIT)
        if q.get("limit") not in (None, "") else DEFAULT_PEERS_PAGE_LIMIT
    )
    off = (
        parse_strict_int(q["offset"], "Page offset", 0, 1_000_000)
        if q.get("offset") not in (None, "") else 0
    )
    return lim, off


def parse_peers_filter_amount_nah(query_params):
    q = query_params if isinstance(query_params, dict) else {}
    raw = q.get("amount_nah") if q.get("amount_nah") not in (None, "") else q.get("min_free_nahs")
    return parse_strict_int(raw, "Minimum free nah", 0, MAX_CIRCULATING_NAHS) if raw not in (None, "") else 0


def parse_sat_hints_query(raw_hints_csv):
    if not raw_hints_csv:
        return []
    parts = [p.strip() for p in str(raw_hints_csv).split(",") if p.strip()]
    return normalize_bond_utxo_hints(parts, max_hints=32)


def resolve_live_station_health(
    db_status, db_note, solvent, indexer_synced, guard_ok, startup_ok, workers_ok, deficit_nah=0
):
    if not solvent:
        return (
            "RESERVE_DEFICIT",
            f"URGENT: Deposit at least {max(1, int(deficit_nah)):,} nah to the Station Vault immediately to restore 1-for-1 Pocket backing.",
        )
    if not startup_ok:
        return ("STARTING_UP", "Station is finishing its initial Bitcoin sync — ready in a few seconds.")
    if not indexer_synced:
        return ("SYNCING_EXPLORER", "Station is catching up with the latest Bitcoin block.")
    if not guard_ok or not workers_ok:
        return ("WATCHER_REFRESHING", "Station background Bitcoin safety watcher is refreshing.")
    return str(db_status), str(db_note)


def format_station_info_payload(
    cfg, now_ts, channel_pubkey32, vault_address, cold_address,
    indexer_synced, guard_ok, stats, fee_snap=None, loop_health=None,
    por_tree=None, vault_bind_sig_hex="",
):
    lh = loop_health or {}
    startup_ok = bool(lh.get("startup_vault_synced", True))
    workers_ok = bool(lh.get("workers_healthy", True))
    ops = stats.get("ops_30d") or {}

    eff_v = int(stats["eff_vault"])
    tot_l = int(stats["tot_liab"])
    solvent = bool(eff_v >= tot_l)
    st_code, st_note = resolve_live_station_health(
        ops.get("status", "HEALTHY"), ops.get("status_note", "Station is healthy and harvesting hands-off."),
        solvent, indexer_synced, guard_ok, startup_ok, workers_ok,
        deficit_nah=max(0, tot_l - eff_v),
    )

    por = dict(por_tree or {})
    v_bind = str(vault_bind_sig_hex or por.get("vault_bind_sig_hex") or "")
    if v_bind:
        por["vault_bind_sig_hex"] = v_bind
    surge_bps = int(ops.get("sponsored_surge_bps", SURGE_BASE_BPS))

    return {
        "station_version": STATION_VERSION,
        "server_unix_time": int(now_ts),
        "status": st_code,
        "status_note": st_note,
        "public_url": cfg.public_url,
        "announced_beacon_url": str(ops.get("announced_beacon_url") or ""),
        "cold_wallet_url": cfg.cold_wallet_url,
        "channel_station_pubkey": bytes(channel_pubkey32).hex(),
        "channel_station_address": encode_bech32m_p2tr(channel_pubkey32),
        "vault_address": vault_address,
        "cold_address": cold_address,
        "proof_of_reserves_solvent": solvent,
        "indexer_synced": bool(indexer_synced),
        "safety_guard_healthy": bool(guard_ok),
        "startup_vault_synced": startup_ok,
        "workers_healthy": workers_ok,
        "vault_nahs": eff_v,
        "pocket_liabilities_nahs": tot_l,
        "free_unallocated_nahs": max(0, eff_v - tot_l),
        "channel_station_nahs": int(stats["ch_st_nahs"]),
        "usable_sats": int(stats["usable_sats"]),
        "trusted_mempool_sats": int(stats.get("trusted_mempool_sats", 0)),
        "accreted_carrier_sats": int(stats.get("accreted_carrier_sats", 0)),
        "confirmed_bond_sats": int(stats["confirmed_bond_sats"]),
        "confirmed_vault_packets": int(stats["vault_count"]),
        "confirmed_sat_utxos": int(stats["sat_count"]),
        "active_channels": int(stats["active_ch"]),
        "active_pockets": int(ops.get("active_pockets", 0)),
        "effective_new_pocket_floor_nah": ops.get("effective_new_pocket_floor_nah"),
        "verified_peer_stations": int(ops.get("verified_peer_stations", 0)),
        "active_bridge_quotes": int(ops.get("active_bridge_quotes", 0)),
        "restore_hold_active": bool(ops.get("restore_hold_active", False)),
        "restore_hold_until": int(ops.get("restore_hold_until", 0)),
        "por_lease_headroom": ops.get("por_lease_headroom", {}),
        "earned_operator_fees_30d_nah": int(ops.get("earned_operator_fees_30d_nah", 0)),
        "earned_ceremony_sats_30d": int(ops.get("earned_ceremony_sats_30d", 0)),
        "lifetime_earned_fee_nah": int(ops.get("lifetime_earned_fee_nah", 0)),
        "lifetime_earned_fee_sats": int(ops.get("lifetime_earned_fee_sats", 0)),
        "total_cold_swept_nahs": int(ops.get("total_cold_swept_nahs", 0)),
        "total_cold_swept_sats": int(ops.get("total_cold_swept_sats", 0)),
        "bond_utxo_hints": list(stats.get("bond_utxo_hints") or ()),
        "por_root": por,
        "por_root_hex": str(por.get("por_root_hex") or ""),
        "por_root_ts": int(por.get("por_root_ts", 0)),
        "vault_bind_sig_hex": v_bind,
        "fee_schedule": cfg.fee_schedule_dict(surge_bps=surge_bps),
        "treasury_policy": cfg.treasury_policy_dict(),
        "feerates_sat_vb": dict(fee_snap or {}),
    }


__all__ = [
    "BoundedLRUBuckets", "MAX_CHANGE_CANDIDATES", "MuSigSessionPool",
    "PEER_MAX_CONSEC_FAILS", "SURGE_DECAY_HALF_LIFE_SEC", "SURGE_MAX_BPS",
    "SURGE_RATCHET_STEP_BPS", "ScopedNonceReplayRing",
    "append_change_candidate_json", "append_refund_candidate_json",
    "build_l1_beacon_opret_spk", "check_rate_limit",
    "compute_cold_sweep_surplus", "compute_dynamic_pocket_floor_nah",
    "compute_fee_summary", "compute_full_sweep_send_terms",
    "compute_grandfathered_send_fee_nah", "compute_htlc_cancel_settlement",
    "compute_operator_fee_nah", "compute_outbound_channel_htlc_min_delta",
    "compute_pocket_escrow_slice", "compute_pocket_grandfather_after_credit",
    "compute_pocket_grandfather_after_debit", "compute_por_empty_root_hash",
    "compute_por_lease_headroom_nah", "compute_por_root_digest",
    "compute_refund_vtx_id", "compute_required_vault_sat_change",
    "compute_sponsored_exit_quote", "compute_sponsored_fee_nah",
    "compute_station_auth_digest", "decay_sponsored_surge_bps",
    "decode_nah_payment_uri", "effective_channel_close_fee_sats",
    "effective_channel_fee_ppm", "encode_nah_payment_uri",
    "enforce_channel_nah_cap", "enforce_payment_nah_cap",
    "evaluate_bridge_quote_window", "evaluate_outbound_htlc_cancel_readiness",
    "extract_l1_beacon_station_url", "extract_nah_amount",
    "extract_node_tip_height", "extract_utxo_txid_vout",
    "format_station_info_payload", "is_inbound_grant_reclaim_eligible",
    "is_loopback_peer", "is_pocket_htlc_refund_ready",
    "is_restricted_ip_address", "max_send_for_budget",
    "normalize_bond_utxo_hints", "normalize_nah_core_address",
    "normalize_peer_station_url", "normalize_rate_limit_ip",
    "pack_sat_input_meta", "pack_vault_input_meta",
    "parse_change_candidates_json", "parse_ip_literal", "parse_opt_bool_flag",
    "parse_package_broadcast_result", "parse_packed_sat_ops",
    "parse_peers_filter_amount_nah", "parse_peers_page_params",
    "parse_refund_candidates_json", "parse_sat_hints_query",
    "parse_strict_json", "project_channel_fields",
    "ratchet_sponsored_surge_bps", "resolve_carrier_peel_threshold_sats",
    "resolve_effective_pocket_exit_sats", "resolve_live_station_health",
    "resolve_pocket_send_fees", "route_has_lock_ack", "safe_nonneg_int",
    "safe_pos_float", "sanitize_log_str", "score_station_candidate",
    "sign_bridge_quote", "sign_htlc_invoice", "sign_htlc_lock_ack",
    "sign_payment_receipt", "sign_peer_announcement", "sign_vault_bind_proof",
    "unpulled_route_hold_remaining_sec", "validate_ceremony_fee_sats",
    "validate_inbound_htlc_cltv", "validate_lock_ack_cltv_lead",
    "validate_outbound_htlc_cltv", "validate_peer_info_payload",
    "validate_stateless_pocket_fee_range", "verify_bridge_quote",
    "verify_htlc_lock_ack", "verify_htlc_target_auth",
    "verify_payment_receipt", "verify_peer_announcement",
    "verify_por_timestamp_fresh", "verify_recipient_htlc_invoice_payload",
    "verify_schnorr_auth_payload", "verify_user_auth_address",
    "verify_vault_bind_proof",
]


if __name__ == "__main__":
    print(f"nah_back_rules.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
