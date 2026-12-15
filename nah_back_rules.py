#!/usr/bin/env python3
"""
nah_back_rules.py (v8.0 — StationConfig, Fee Math, Policy Rules, Auth & Verifiers)
Stateless configuration, economic, authentication, and network-validation rules
for the nah Micro-Bank Station (Rune 946855:118 — NAH•SOVEREIGN•DIAMOND):
  1. Sanitizers, IPv6 /64 rate-limit buckets, endpoint normalizers, and
     two-block StationConfig / nah_station.env parser, renderer & hot-reload
     differ.
  2. Flat sub-sat micro-payment fee schedules, 2-nah full-sweep dust absorption,
     carrier-accretion peel thresholds, bond-safe zero-BTC withdrawal surge
     pricing, PoR lease headroom, Cold sweep surplus, and idle grant reclaim.
  3. Schnorr wallet auth, payment receipts, locked-payment invoices, lock
     receipts, nah: QR URI decoding, CLTV timelock gates, and Pocket/2-of-2
     HTLC transition & refund readiness rules.
  4. Peer URLs, Vault-bound PoR root envelopes, dual-key peer announcements,
     capital-weighted peer scoring, connector quotes, and L1 NAH1 beacons.
  5. Explorer/DB JSON normalizers, candidate lists, Vault reserve status
     evaluators, and canonical /station/v1/info payload formatting.
Requires File 1 (nah_back_keys).
"""

import collections
import ipaddress
import json
import math
import os
import threading
import time
import urllib.parse

import nah_back_keys as _keys
from nah_back_keys import (
    AUTH_MAX_FUTURE_SKEW_SEC, AUTH_MAX_PAST_SKEW_SEC, BEACON_ADDRESS,
    BRIDGE_MIN_CLTV_GAP, BRIDGE_PICKUP_TTL_SECONDS, BRIDGE_QUOTE_DOMAIN_TAG,
    BRIDGE_QUOTE_MAX_TTL_SEC, CARRIER_PEEL_LOW_RESERVE_SATS,
    CARRIER_PEEL_STEADY_SATS, DEFAULT_COLD_ADDRESS, DEFAULT_COLD_WALLET_URL,
    DEFAULT_DUAL_OPEN_FEE_SATS, DEFAULT_ENV_FILE, DEFAULT_EXPLORER_API,
    DEFAULT_HTLC_HOLD_FEE_NAH, DEFAULT_MAX_ACTIVE_POCKETS,
    DEFAULT_MAX_BRIDGE_JAM_FEE_NAH, DEFAULT_MAX_POCKET_NAHS,
    DEFAULT_MIN_NAH_SWEEP_GAS_SATS, DEFAULT_MIN_PEER_BOND_NAHS,
    DEFAULT_MIN_PEER_BOND_SATS, DEFAULT_MIN_POCKET_BALANCE_NAH,
    DEFAULT_MIN_TRANSFER_NAH, DEFAULT_PEERS_PAGE_LIMIT, DEFAULT_SEED_PEERS,
    DEFAULT_TARGET_SAT_UTXOS, EXTERNAL_CARRIER_SATS, HTLC_CHANNEL_MIN_CLTV_GAP,
    HTLC_INVOICE_DOMAIN_TAG, HTLC_LOCK_ACK_DOMAIN_TAG,
    HTLC_POCKET_MIN_CLTV_GAP, INBOUND_HTLC_CLTV_DELTA, INTERNAL_CARRIER_SATS,
    INVOICE_MAX_TTL_SEC, L1_BEACON_MAGIC, LOCAL_LOCK_ACK_MAX_CLTV_DELTA,
    LOCK_ACK_MIN_CLTV_LEAD_BLOCKS, MAX_BOND_UTXO_HINTS, MAX_CIRCULATING_NAHS,
    MAX_DUAL_OPEN_FEE_SATS, MAX_FEERATE_SAT_VB, MAX_HTLC_HOLD_FEE_NAH,
    MAX_L1_EXIT_FEE_SATS, MAX_OP_RETURN_RELAY_BYTES, MAX_OUTBOUND_CLTV_DELTA,
    MAX_PEERS_PAGE_LIMIT, MAX_SAFE_FEE_SATS, MAX_SATS_SUPPLY, MAX_SEND_FEE_PPM,
    MAX_SPLIT_PACKETS, MAX_SPONSORED_NAH_PER_KSAT,
    MAX_USER_SAT_INPUTS_PER_WITHDRAW, MIN_CLOSE_FEE_SATS,
    MIN_RELAY_FEERATE_SAT_VB, MIN_WITHDRAW_FEE_SATS, MuSigSessionPool,
    OFFCHAIN_SETTLE_CLTV_BUFFER, OUTBOUND_HTLC_CLTV_DELTA,
    PAYMENT_RECEIPT_DOMAIN_TAG, PEER_ANNOUNCE_DOMAIN_TAG,
    PEER_ANNOUNCE_TTL_SEC, POR_ROOT_DOMAIN_TAG, PROTOCOL_TAG_V,
    PUBLIC_CHANNEL_FIELDS, RUNE_BLOCK, RUNE_TX, STATION_AUTH_DOMAIN_TAG,
    STATION_VERSION, SURGE_BASE_BPS, ScopedNonceReplayRing,
    VAULT_BIND_DOMAIN_TAG, VAULT_EMERGENCY_SATS,
    allocate_runestone_nah_outputs, assert_not_symlink, coerce_bytes32,
    confirmed_depth, decode_p2tr_address, encode_bech32m_p2tr,
    extract_opreturn_pushdata, is_hex64, lru_put_bounded,
    normalize_p2tr_address, parse_strict_hex, parse_strict_int,
    push_opreturn_data, resolve_safe_path, schnorr_sign, schnorr_verify,
    sha256, tagged_hash, unix_ts, validate_distinct_user_p2tr,
    xonly_pubkey_from_priv,
)

# ==============================================================================
# IMMUTABLE CONFIG, POLICY & DIRECTORY CONSTANTS
# ==============================================================================
DEFAULT_STATION_HOST = "127.0.0.1"
DEFAULT_STATION_PORT = 8090
DEFAULT_MAX_HTTP_WORKERS = 32
DEFAULT_STATION_DB_PATH = "nah_station.sqlite"
DEFAULT_STATION_KEY_PATH = "nah_station.key"
DEFAULT_PROXY_IP_HEADER = "CF-Connecting-IP"
DEFAULT_FALLBACK_MEMPOOL_API = "https://mempool.space/api"

PEER_MAX_CONSEC_FAILS = 3
SURGE_RATCHET_STEP_BPS = 1_500
SURGE_MAX_BPS = 100_000
SURGE_DECAY_HALF_LIFE_SEC = 300
MAX_CHANGE_CANDIDATES = 16

_MAX_EPOCH_OR_NONCE = 10_000_000_000
_DISABLED_TOKENS = frozenset(("", "none", "off", "false", "disabled", "0"))
_BENCHMARK_NET = ipaddress.IPv4Network("198.18.0.0/15")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_NAH_RUNE_ID_STR = f"{RUNE_BLOCK}:{RUNE_TX}"
_NAH_RUNE_CLEAN = "NAHSOVEREIGNDIAMOND"
_PEER_HEALTH_REASONS = (
    ("proof_of_reserves_solvent", "Peer Station Vault backing is below 1-for-1 user Pocket balances"),
    ("indexer_synced", "Peer Station is not synced to the latest Bitcoin block yet"),
    ("safety_guard_healthy", "Peer Station background Bitcoin watcher is not ready"),
    ("workers_healthy", "Peer Station background service is not ready"),
)
_PUBLIC_INFO_INT_KEYS = (
    "vault_nahs", "pocket_liabilities_nahs", "free_unallocated_nahs",
    "channel_station_nahs", "usable_sats", "trusted_mempool_sats",
    "accreted_carrier_sats", "confirmed_bond_sats",
    "confirmed_vault_packets", "confirmed_sat_utxos", "active_channels",
    "active_pockets", "verified_peer_stations", "active_bridge_quotes",
    "earned_operator_fees_30d_nah", "earned_ceremony_sats_30d",
    "lifetime_earned_fee_nah", "lifetime_earned_fee_sats",
    "total_cold_swept_nahs", "total_cold_swept_sats",
)


def _kdef(attr_name):
    return getattr(_keys, f"DEFAULT_{attr_name.upper()}")


def _rt_get(row, key, default=None):
    keys = row.keys() if hasattr(row, "keys") else ()
    return row[key] if (key in keys and row[key] is not None) else default


def clean_endpoint(raw_val):
    """Strips trailing slashes and maps disabled tokens ('none', 'off', 'false', '0') to ''."""
    s = str(raw_val or "").strip()
    return "" if s.lower() in _DISABLED_TOKENS else s.rstrip("/")


def compact_json(obj, *, sort_keys=False):
    """Serializes obj to compact UTF-8 JSON without whitespace padding."""
    return json.dumps(obj, sort_keys=bool(sort_keys), separators=(",", ":"))


def json_loads_or(raw_json, default=None):
    """Parses raw_json when non-empty and valid UTF-8 JSON, otherwise returns default."""
    if not raw_json:
        return default
    try:
        return json.loads(raw_json)
    except ValueError:
        return default


def cfg_val(cfg, attr, default):
    """Reads attr from cfg with type-preserving fallback to default when cfg or attr is None."""
    val = getattr(cfg, attr, None) if cfg is not None else None
    if val is None:
        return default
    for typ in (bool, int, float, str):
        if isinstance(default, typ):
            return typ(val)
    return val


def cfg_default(cfg, attr):
    """Reads attr from cfg with automatic fallback to nah_back_keys.DEFAULT_<ATTR>."""
    return cfg_val(cfg, attr, _kdef(attr))


def project_row(row, str_keys=(), int_keys=(), **extra):
    """Projects string and integer columns from a dict/sqlite3.Row into a plain dict."""
    return {
        **{k: str(row[k]) for k in str_keys},
        **{k: int(row[k]) for k in int_keys},
        **extra,
    }


def nah_out_meta(vout, nah_amount, sats_value):
    return {"vout": int(vout), "nah_amount": int(nah_amount), "sats_value": int(sats_value)}


def sat_out_meta(vout, sats_value):
    return {"vout": int(vout), "sats_value": int(sats_value)}


def append_unique_urls(dest, candidates, *, exclude_url="", max_total=None, predicate=None):
    """Appends non-empty unique strings from candidates to dest respecting exclude_url, cap & predicate."""
    for u in (candidates or ()):
        if max_total is not None and len(dest) >= int(max_total):
            break
        if u and u != exclude_url and u not in dest and (predicate is None or predicate(u)):
            dest.append(u)
    return dest


def _eff_min_bond_sats(total_vault_bond_sats, min_peer_bond_sats):
    return max(0, int(min_peer_bond_sats)) if total_vault_bond_sats is not None else 0


def vault_bond_sats_ok(total_vault_bond_sats, min_peer_bond_sats, sat_loss=0):
    """Returns True when deducting sat_loss keeps total_vault_bond_sats at or above min_peer_bond_sats."""
    min_bond = _eff_min_bond_sats(total_vault_bond_sats, min_peer_bond_sats)
    return min_bond <= 0 or (int(total_vault_bond_sats) - int(sat_loss)) >= min_bond


def _parse_epoch_int(val, label):
    return parse_strict_int(val, label, 1, _MAX_EPOCH_OR_NONCE)


def _is_ts_within_window(ts_int, now_ts, max_past_sec):
    cur = unix_ts(now_ts)
    return (cur - int(max_past_sec)) <= int(ts_int) <= (cur + AUTH_MAX_FUTURE_SKEW_SEC), cur


def _require_json_dict(obj, label="Request body"):
    if not isinstance(obj, dict):
        raise ValueError(f"{label} must be a JSON object")


def _require_fresh_timestamp(ts_int, now_ts, max_past_sec, err_msg):
    ok_ts, cur_ts = _is_ts_within_window(ts_int, now_ts, max_past_sec)
    if not ok_ts:
        raise ValueError(err_msg)
    return cur_ts


def _parse_fresh_timestamp(raw_ts, label, now_ts, max_past_sec, err_msg):
    ts = _parse_epoch_int(raw_ts, label)
    return ts, _require_fresh_timestamp(ts, now_ts, max_past_sec, err_msg)


def _verify_schnorr_hex(raw_sig_hex, digest32, pubkey32, field_label="Signature"):
    sig64 = parse_strict_hex(raw_sig_hex, 64, field_label)
    return sig64.hex() if schnorr_verify(digest32, bytes(pubkey32), sig64) else ""


def _require_schnorr_sig(raw_sig_hex, digest32, pubkey32, field_label, err_msg):
    sig_hex = _verify_schnorr_hex(raw_sig_hex, digest32, pubkey32, field_label)
    if not sig_hex:
        raise ValueError(err_msg)
    return sig_hex


# === 1. SANITIZERS, RATE BUCKETS, TWO-BLOCK STATIONCONFIG & .ENV PARSER ===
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
    return f if (math.isfinite(f) and f > 0.0) else default


def clamp_feerate(feerate_sat_vb, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, default=None):
    """Clamps a Bitcoin feerate between [max(0.1, min_relay_feerate), MAX_FEERATE_SAT_VB]."""
    raw = safe_pos_float(feerate_sat_vb, default) if default is not None else float(feerate_sat_vb)
    return min(
        MAX_FEERATE_SAT_VB,
        max(MIN_RELAY_FEERATE_SAT_VB, float(min_relay_feerate), float(raw)),
    )


def clamp_carrier_fee_sats(fee_sats):
    """Clamps a satoshi ceremony fee to 0 when below the 330-sat internal carrier floor."""
    f = int(fee_sats or 0)
    return 0 if f < INTERNAL_CARRIER_SATS else f


def parse_opt_hex(val, expected_bytes, field_name):
    """Returns lowercase hex for an optional n-byte field, or '' when None/blank."""
    if val is None or (isinstance(val, str) and not val.strip()):
        return ""
    return parse_strict_hex(val, expected_bytes, field_name).hex()


def parse_opt_p2tr(val, field_name="Wallet address"):
    """Returns normalized bc1p address for an optional field, or '' when None/blank."""
    if val is None or (isinstance(val, str) and not val.strip()):
        return ""
    return normalize_p2tr_address(val, field_name)


def parse_opt_quoted_fee_nah(body):
    """Parses an optional signed_fee_nah integer from a request dict, or None when omitted."""
    if not isinstance(body, dict) or body.get("signed_fee_nah") is None:
        return None
    return parse_strict_int(body.get("signed_fee_nah"), "Quoted fee", 0, MAX_CIRCULATING_NAHS)


def parse_pocket_auth_nonce(body_or_val):
    raw = body_or_val.get("auth_nonce") if isinstance(body_or_val, dict) else body_or_val
    return _parse_epoch_int(raw, "Pocket step number")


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
    _require_json_dict(obj)
    return obj


def parse_ip_literal(host_or_ip):
    if isinstance(host_or_ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip_obj = host_or_ip
    else:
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
    ip_obj = parse_ip_literal(host_or_ip)
    if ip_obj is None:
        return False
    if ip_obj.is_loopback:
        return not bool(allow_loopback)
    if (
        ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_link_local
        or (isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in _CGNAT_NET or ip_obj in _BENCHMARK_NET))
    ):
        return True
    return bool(not allow_private and (ip_obj.is_private or ip_obj.is_reserved))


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
                lru_put_bounded(self._map, k, [now_m, 1], self._max)
                return True
            if ent[1] >= cap:
                return False
            ent[1] += 1
            self._map.move_to_end(k)
            return True


def check_rate_limit(buckets, key, limit_per_min):
    if not buckets.check_and_record(key, limit_per_min):
        raise ValueError("Too many requests — wait a moment and try again")


_BOOT_ATTRS = (
    "station_host", "station_port", "max_http_workers",
    "trust_proxy_headers", "trusted_proxy_ips", "proxy_ip_header",
    "station_db_path", "station_key_path", "nah_core_db",
    "btc_rpc_url", "btc_rpc_cookie", "btc_rpc_user", "btc_rpc_pass",
    "explorer_api", "fallback_mempool_api", "allow_loopback_peers",
)
_ENV_KEY_OVERRIDES = {
    "cold_address": "STATION_COLD_ADDRESS",
    "public_url": "STATION_PUBLIC_URL",
}
_NONE_IF_EMPTY_ATTRS = frozenset((
    "nah_core_db", "btc_rpc_url", "btc_rpc_cookie",
    "explorer_api", "fallback_mempool_api", "seed_peers",
))
_CEREMONY_FEE_SPECS = (
    ("dual_open_fee_sats", _kdef("dual_open_fee_sats"), MAX_DUAL_OPEN_FEE_SATS),
    ("l1_exit_fee_sats", _kdef("l1_exit_fee_sats"), MAX_L1_EXIT_FEE_SATS),
)
_FEERATE_FIELD_SPECS = (
    ("sponsored_max_feerate", _kdef("sponsored_max_feerate")),
    ("min_relay_feerate", MIN_RELAY_FEERATE_SAT_VB),
    ("cold_sweep_max_feerate", _kdef("cold_sweep_max_feerate")),
    ("auto_split_max_feerate", _kdef("auto_split_max_feerate")),
    ("bootstrap_split_max_feerate", _kdef("bootstrap_split_max_feerate")),
)
_HOT_INT_FIELD_SPECS = tuple(
    (attr_k, _kdef(attr_k), min_b, max_b)
    for attr_k, min_b, max_b in (
        ("peer_gossip_interval_sec", 15, 86_400),
        ("max_tracked_peers", 16, 100_000),
        ("max_sticky_peers", 1, 512),
        ("max_tracked_bridges", 16, 100_000),
        ("max_bridges_per_dest", 1, 256),
        ("max_bridges_per_address", 1, 128),
        ("send_fee_ppm", 0, MAX_SEND_FEE_PPM),
        ("htlc_hold_fee_nah", 0, MAX_HTLC_HOLD_FEE_NAH),
        ("max_bridge_jam_fee_nah", 0, MAX_CIRCULATING_NAHS),
        ("sponsored_nah_per_ksat", 0, MAX_SPONSORED_NAH_PER_KSAT),
        ("min_transfer_nah", 1, MAX_CIRCULATING_NAHS),
        ("min_channel_htlc_nah", 1, MAX_CIRCULATING_NAHS),
        ("min_l1_withdraw_nah", 1, MAX_CIRCULATING_NAHS),
        ("min_pocket_balance_nah", 1, MAX_CIRCULATING_NAHS),
        ("max_pocket_nahs", "min_pocket_balance_nah", MAX_CIRCULATING_NAHS),
        ("max_payment_nahs", "min_transfer_nah", MAX_CIRCULATING_NAHS),
        ("max_channel_nahs", "min_transfer_nah", MAX_CIRCULATING_NAHS),
        ("min_inbound_grant_nahs", 1, "max_channel_nahs"),
        ("max_inbound_grant_nahs", "min_inbound_grant_nahs", "max_channel_nahs"),
        ("max_active_pockets", 1, 50_000_000),
        ("max_active_user_channels", 1, 64),
        ("pocket_micro_tx_threshold_nah", 1, MAX_CIRCULATING_NAHS),
        ("pocket_micro_tx_limit_per_min", 1, 10_000),
        ("wallet_tx_limit_per_min", 1, 10_000),
        ("max_transfers_ring_buffer", 1_000, 10_000_000),
        ("prep_lock_seconds", 30, 3_600),
        ("vault_keep_nahs", 0, MAX_CIRCULATING_NAHS),
        ("cold_sweep_min_nahs", 1, MAX_CIRCULATING_NAHS),
        ("vault_keep_sats", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
        ("cold_sweep_min_sats", EXTERNAL_CARRIER_SATS, MAX_SATS_SUPPLY),
        ("min_nah_sweep_gas_sats", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
        ("target_vault_packets", 1, MAX_SPLIT_PACKETS * 4),
        ("target_sat_utxos", 1, MAX_SPLIT_PACKETS * 4),
        ("min_lump_split_nahs", 2, MAX_CIRCULATING_NAHS),
        ("min_economical_sweep_nahs", 1, MAX_CIRCULATING_NAHS),
        ("max_urgent_subfloor_boost_sats", 0, MAX_SAFE_FEE_SATS),
        ("min_por_reserve_bps", 0, 9_000),
        ("min_peer_bond_nahs", 1, MAX_CIRCULATING_NAHS),
        ("min_peer_bond_sats", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
        ("low_free_nahs_alert", 0, MAX_CIRCULATING_NAHS),
        ("low_usable_sats_alert", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
        ("depleted_channel_reclaim_bps", 5_000, 10_000),
        ("depleted_channel_idle_seconds", 600, 365 * 86_400),
        ("zero_volume_grant_idle_seconds", 600, 365 * 86_400),
        ("grant_volume_reclaim_bps", 100, 10_000),
        ("inbound_idle_reclaim_seconds", 600, 365 * 86_400),
    )
)
_TREASURY_POLICY_KEYS = (
    "min_transfer_nah", "min_channel_htlc_nah", "min_l1_withdraw_nah",
    "min_pocket_balance_nah", "max_pocket_nahs", "max_payment_nahs",
    "max_channel_nahs", "min_inbound_grant_nahs", "max_inbound_grant_nahs",
    "max_active_pockets", "max_active_user_channels", "min_por_reserve_bps",
    "min_peer_bond_nahs", "min_peer_bond_sats",
    "target_vault_packets", "target_sat_utxos",
)


def _env_key_for_attr(attr_name):
    return _ENV_KEY_OVERRIDES.get(attr_name, attr_name.upper())


_HOT_RELOAD_FIELDS = (
    "cold_address", "public_url", "cold_wallet_url", "seed_peers",
    *(attr_k for attr_k, *_ in (*_CEREMONY_FEE_SPECS, *_FEERATE_FIELD_SPECS, *_HOT_INT_FIELD_SPECS)),
)
_BOOT_ENV_MAP = tuple((_env_key_for_attr(a), a) for a in _BOOT_ATTRS)
_HOT_RELOAD_ENV_MAP = tuple((_env_key_for_attr(a), a) for a in _HOT_RELOAD_FIELDS)
_ENV_TO_KW_MAP = _BOOT_ENV_MAP + _HOT_RELOAD_ENV_MAP

_ENV_RENDER_SECTIONS = (
    (
        (
            "# --- BLOCK 1: SET ONCE ON DAY 1 (LISTENER, STORAGE & NODE CONNECTION) ---",
            "# Changing listener, database, key, or node connection settings requires restarting nah-station.",
        ),
        _BOOT_ATTRS[:8],
    ),
    (
        ("# Sovereign Node Mode (local Bitcoin Core + nah_core.py v2.2 SQLite) vs. Cloud VM Explorer Mode:",),
        _BOOT_ATTRS[8:15],
    ),
    (
        (
            "# --- BLOCK 2: HOT-RELOADED IDENTITY, APPRECIATION, FEE & TREASURY CONSTANTS ---",
            "# Saving edits below applies automatically within 20 seconds with ZERO restarts.",
            "# Scale nah-denominated bounds down as nah appreciates from 1M nah/sat toward 3 sats/nah.",
        ),
        ("cold_address", "public_url", "cold_wallet_url", "seed_peers", "peer_gossip_interval_sec"),
    ),
    (
        ("# Fee Schedule:",),
        (
            "send_fee_ppm", "dual_open_fee_sats", "l1_exit_fee_sats",
            "htlc_hold_fee_nah", "max_bridge_jam_fee_nah",
            "sponsored_nah_per_ksat", "sponsored_max_feerate", "min_relay_feerate",
        ),
    ),
    (
        ("# Micro-Transaction & Account Bounds:",),
        _TREASURY_POLICY_KEYS[:11] + (
            "pocket_micro_tx_threshold_nah", "pocket_micro_tx_limit_per_min",
            "wallet_tx_limit_per_min", "max_transfers_ring_buffer", "prep_lock_seconds",
        ),
    ),
    (
        ("# Vault Harvest, Splits, Directory Bond & Idle Grant Reclaim:",),
        (
            "vault_keep_nahs", "cold_sweep_min_nahs",
            "vault_keep_sats", "cold_sweep_min_sats", "min_nah_sweep_gas_sats",
            "cold_sweep_max_feerate", "auto_split_max_feerate", "bootstrap_split_max_feerate",
            "target_vault_packets", "target_sat_utxos",
            "min_lump_split_nahs", "min_economical_sweep_nahs", "max_urgent_subfloor_boost_sats",
            "min_por_reserve_bps", "min_peer_bond_nahs", "min_peer_bond_sats",
            "low_free_nahs_alert", "low_usable_sats_alert",
            "depleted_channel_reclaim_bps", "depleted_channel_idle_seconds",
            "zero_volume_grant_idle_seconds", "grant_volume_reclaim_bps",
            "inbound_idle_reclaim_seconds",
        ),
    ),
)


def _kw_str_or(kw, key, default=""):
    return str(kw.get(key, default) or default).strip()


def _split_csv_or_seq(raw_val):
    if isinstance(raw_val, str):
        return [s.strip() for s in raw_val.split(",") if s.strip()]
    return [str(s).strip() for s in (raw_val or ()) if str(s).strip()]


def _parse_feerate(val, field_name, min_rate=MIN_RELAY_FEERATE_SAT_VB, max_rate=MAX_FEERATE_SAT_VB):
    f = safe_pos_float(val, None)
    if f is None or not (float(min_rate) <= f <= float(max_rate)):
        raise ValueError(f"{field_name} must be between {min_rate} and {max_rate} sat/vB")
    return round(float(f), 3)


def parse_env_file(env_path):
    """Parses a KEY=VALUE .env file without shell evaluation."""
    abs_p = resolve_safe_path(env_path)
    if not os.path.exists(abs_p):
        raise ValueError(f"Configuration file not found ({abs_p})")
    with open(abs_p, "r", encoding="utf-8") as f:
        lines = f.readlines()

    env = {}
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export ") and "=" in line:
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, _, v = line.partition("=")
        key = k.strip().upper()
        if not key:
            continue
        val = v.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        elif "#" in val:
            for idx, ch in enumerate(val):
                if ch == "#" and idx > 0 and val[idx - 1].isspace():
                    val = val[:idx].strip()
                    break
        env[key] = val
    return env


class StationConfig:
    """Validated runtime configuration supporting live Block-2 hot-reloads."""

    def __init__(self, **kw):
        self.env_path = _kw_str_or(kw, "env_path")
        self.allow_loopback_peers = parse_opt_bool_flag(
            kw.get("allow_loopback_peers", False), "ALLOW_LOOPBACK_PEERS", allow_str=True
        )

        self.station_host = _kw_str_or(kw, "station_host", DEFAULT_STATION_HOST)
        self.station_port = parse_strict_int(kw.get("station_port", DEFAULT_STATION_PORT), "STATION_PORT", 0, 65535)
        self.max_http_workers = parse_strict_int(
            kw.get("max_http_workers", DEFAULT_MAX_HTTP_WORKERS), "MAX_HTTP_WORKERS", 2, 256
        )
        self.trust_proxy_headers = parse_opt_bool_flag(
            kw.get("trust_proxy_headers", False), "TRUST_PROXY_HEADERS", allow_str=True
        )
        proxy_items = _split_csv_or_seq(kw.get("trusted_proxy_ips", ("127.0.0.1", "::1")))
        proxy_nets = []
        for p_tok in proxy_items:
            try:
                proxy_nets.append(ipaddress.ip_network(p_tok, strict=False))
            except ValueError as exc:
                raise ValueError(f"Invalid TRUSTED_PROXY_IPS entry '{sanitize_log_str(p_tok, 32)}'") from exc
        self.trusted_proxy_ips = tuple(proxy_items)
        self._trusted_proxy_nets = tuple(proxy_nets)
        self.proxy_ip_header = _kw_str_or(kw, "proxy_ip_header", DEFAULT_PROXY_IP_HEADER)

        self.station_db_path = _kw_str_or(kw, "station_db_path", DEFAULT_STATION_DB_PATH)
        self.station_key_path = _kw_str_or(kw, "station_key_path", DEFAULT_STATION_KEY_PATH)
        assert_not_symlink(self.station_db_path)
        assert_not_symlink(self.station_key_path)

        self.nah_core_db = clean_endpoint(kw.get("nah_core_db", ""))
        self.btc_rpc_url = clean_endpoint(kw.get("btc_rpc_url", ""))
        self.btc_rpc_cookie = clean_endpoint(kw.get("btc_rpc_cookie", ""))
        self.btc_rpc_user = _kw_str_or(kw, "btc_rpc_user")
        self.btc_rpc_pass = str(kw.get("btc_rpc_pass", "") or "")
        self.explorer_api = clean_endpoint(kw.get("explorer_api", DEFAULT_EXPLORER_API))
        self.fallback_mempool_api = clean_endpoint(
            kw.get("fallback_mempool_api", DEFAULT_FALLBACK_MEMPOOL_API if self.explorer_api else "")
        )
        if not self.explorer_api and not (self.nah_core_db and self.btc_rpc_url):
            raise ValueError(
                "Configure either local Sovereign Node (NAH_CORE_DB + BTC_RPC_URL) or EXPLORER_API"
            )

        raw_cold = _kw_str_or(kw, "cold_address", DEFAULT_COLD_ADDRESS)
        self.cold_address = (
            DEFAULT_COLD_ADDRESS
            if raw_cold.lower() == DEFAULT_COLD_ADDRESS
            else validate_distinct_user_p2tr(raw_cold, (BEACON_ADDRESS,), field_name="STATION_COLD_ADDRESS")
        )
        self.public_url = normalize_optional_peer_url(
            clean_endpoint(kw.get("public_url", "")),
            allow_loopback_http=self.allow_loopback_peers,
        )
        self.cold_wallet_url = _kw_str_or(kw, "cold_wallet_url", DEFAULT_COLD_WALLET_URL)

        norm_seeds = append_unique_urls(
            [],
            (
                normalize_peer_station_url(s_u, allow_loopback_http=self.allow_loopback_peers)
                for s_u in _split_csv_or_seq(kw.get("seed_peers", DEFAULT_SEED_PEERS))
                if clean_endpoint(s_u)
            ),
            exclude_url=self.public_url,
        )
        self.seed_peers = tuple(norm_seeds)

        for attr_k, def_val, max_sats in _CEREMONY_FEE_SPECS:
            setattr(
                self, attr_k,
                validate_ceremony_fee_sats(kw.get(attr_k, def_val), attr_k.upper(), max_sats),
            )
        for attr_k, def_val in _FEERATE_FIELD_SPECS:
            setattr(self, attr_k, _parse_feerate(kw.get(attr_k, def_val), attr_k.upper()))
        for attr_k, def_val, min_b, max_b in _HOT_INT_FIELD_SPECS:
            lo = getattr(self, min_b) if isinstance(min_b, str) else min_b
            hi = getattr(self, max_b) if isinstance(max_b, str) else max_b
            setattr(
                self, attr_k,
                parse_strict_int(kw.get(attr_k, def_val), attr_k.upper(), lo, hi),
            )

    def relay_feerate_floor(self):
        return clamp_feerate(self.min_relay_feerate)

    @staticmethod
    def protected_vault_sat_floor():
        return VAULT_EMERGENCY_SATS

    def cold_sweep_keep_sats(self):
        return max(VAULT_EMERGENCY_SATS, int(self.vault_keep_sats))

    def effective_min_lump_split_nahs(self):
        return max(int(self.min_lump_split_nahs), int(self.min_l1_withdraw_nah) * 2)

    def effective_dual_open_fee_sats(self):
        return effective_dual_open_fee_sats(self)

    def effective_low_sats_alert(self):
        return max(VAULT_EMERGENCY_SATS, int(self.low_usable_sats_alert))

    def effective_low_nahs_alert(self):
        return max(0, int(self.low_free_nahs_alert))

    def fee_schedule_dict(self, surge_bps=SURGE_BASE_BPS):
        eff_ksat, _ = compute_sponsored_fee_nah(
            1_000, self.sponsored_nah_per_ksat, surge_bps=surge_bps
        )
        return {
            "send_fee_ppm": int(self.send_fee_ppm),
            "dual_open_fee_sats": int(self.effective_dual_open_fee_sats()),
            "l1_exit_fee_sats": int(effective_pocket_exit_fee_sats(self)),
            "htlc_hold_fee_nah": int(self.htlc_hold_fee_nah),
            "max_bridge_jam_fee_nah": int(self.max_bridge_jam_fee_nah),
            "sponsored_nah_per_ksat": int(self.sponsored_nah_per_ksat),
            "effective_sponsored_nah_per_ksat": int(eff_ksat),
            "sponsored_surge_bps": int(surge_bps),
            "sponsored_max_feerate": float(self.sponsored_max_feerate),
            "min_relay_feerate": float(self.relay_feerate_floor()),
        }

    def treasury_policy_dict(self):
        return {k: int(getattr(self, k)) for k in _TREASURY_POLICY_KEYS}

    def reload_from_env_file(self, env_path=""):
        return reload_station_config(
            str(env_path or self.env_path or DEFAULT_ENV_FILE).strip(), self
        )


def resolve_relative_to_env(path_str, env_dir):
    s = str(path_str or "").strip()
    if not clean_endpoint(s) or s == ":memory:":
        return s
    exp = os.path.expanduser(s)
    return exp if os.path.isabs(exp) else os.path.abspath(os.path.join(env_dir, exp))


def resolve_db_and_key_paths(mapping, env_dir, db_key, key_key):
    return (
        resolve_relative_to_env(mapping.get(db_key) or DEFAULT_STATION_DB_PATH, env_dir),
        resolve_relative_to_env(mapping.get(key_key) or DEFAULT_STATION_KEY_PATH, env_dir),
    )


def _parse_env_kwargs(env_path, env_map, default_path=DEFAULT_ENV_FILE):
    abs_env = resolve_safe_path(env_path, default_path)
    raw_map = parse_env_file(abs_env)
    kw = {"env_path": abs_env}
    for env_k, attr_k in env_map:
        if env_k in raw_map:
            kw[attr_k] = raw_map[env_k]
    return abs_env, kw


def load_station_config(env_path=DEFAULT_ENV_FILE):
    abs_env, kw = _parse_env_kwargs(env_path, _ENV_TO_KW_MAP)
    env_dir = os.path.dirname(abs_env) or "."

    kw["station_db_path"], kw["station_key_path"] = resolve_db_and_key_paths(
        kw, env_dir, "station_db_path", "station_key_path"
    )
    for path_attr in ("nah_core_db", "btc_rpc_cookie"):
        if kw.get(path_attr):
            kw[path_attr] = resolve_relative_to_env(kw[path_attr], env_dir)

    return StationConfig(**kw)


def reload_station_config(env_path, prev_cfg):
    """Hot-reloads Block 2 & routing settings from env_path while pinning boot-only listener/DB/node fields."""
    abs_env, hot_kw = _parse_env_kwargs(env_path, _HOT_RELOAD_ENV_MAP, prev_cfg.env_path)
    kw = {attr_k: getattr(prev_cfg, attr_k) for attr_k in _BOOT_ATTRS}
    kw.update(hot_kw)
    kw["env_path"] = abs_env

    new_cfg = StationConfig(**kw)
    changed = [
        _env_key_for_attr(f_name) for f_name in _HOT_RELOAD_FIELDS
        if getattr(new_cfg, f_name) != getattr(prev_cfg, f_name)
    ]
    return new_cfg, changed


def _format_env_attr_line(cfg, attr_name):
    val = getattr(cfg, attr_name)
    if isinstance(val, bool):
        rendered = "true" if val else "false"
    elif isinstance(val, tuple):
        joined = ",".join(val)
        rendered = (joined or "none") if attr_name in _NONE_IF_EMPTY_ATTRS else joined
    elif attr_name in _NONE_IF_EMPTY_ATTRS:
        rendered = val or "none"
    else:
        rendered = val
    return f"{_env_key_for_attr(attr_name)}={rendered}"


def render_station_env_text(cfg):
    """Renders nah_station.env in a clean two-block layout (Boot-Only vs. Hot-Reloaded Appreciation Constants)."""
    lines = [
        "# ==============================================================================",
        f"# nah Micro-Bank Station v{STATION_VERSION} Configuration (nah_station.env)",
        "# Sovereign Node First | Zero-Dependency Pure Python Stdlib",
        "# ==============================================================================",
        "",
    ]
    for comments, attrs in _ENV_RENDER_SECTIONS:
        lines.extend(comments)
        lines.extend(_format_env_attr_line(cfg, a) for a in attrs)
        lines.append("")
    return "\n".join(lines)


# === 2. MICRO-FEE SCHEDULE, FULL-SWEEP DUST ABSORPTION & TREASURY RULES ===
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
    if (usable_sats is not None and int(usable_sats) < prot) or (
        sat_utxo_count is not None and int(sat_utxo_count) < max(1, int(target_sat_utxos))
    ):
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
    min_bond = _eff_min_bond_sats(total_vault_bond_sats, min_peer_bond_sats)
    need_plain = max(0, prot - max(0, u_tot - pk_s))
    need_bond = (
        max(0, min_bond - max(0, int(total_vault_bond_sats) - pk_s))
        if min_bond > 0 else 0
    )
    need_here = max(need_plain, need_bond)
    return max(INTERNAL_CARRIER_SATS, need_here) if need_here > 0 else 0


def check_vault_sat_spend_floors(
    net_drain, usable_sats, protected_sat_floor=VAULT_EMERGENCY_SATS, *,
    picked_sats=0, total_vault_bond_sats=None, min_peer_bond_sats=0,
):
    """Returns (floors_ok, required_vault_sat_change) for a Vault plain-BTC spend of net_drain sats."""
    drain = max(0, int(net_drain))
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    u_tot, pk_s = max(0, int(usable_sats)), max(0, int(picked_sats))
    req_chg = compute_required_vault_sat_change(
        pk_s, u_tot, prot,
        total_vault_bond_sats=total_vault_bond_sats,
        min_peer_bond_sats=min_peer_bond_sats,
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


def compute_pocket_send_fee_nah(amount_nah, current_fee_ppm, bridge_fee_ppm=0):
    amt = max(0, int(amount_nah))
    loc_fee = compute_operator_fee_nah(amt, current_fee_ppm)
    br_fee = compute_operator_fee_nah(amt, bridge_fee_ppm)
    return loc_fee, br_fee, (loc_fee + br_fee)


def effective_min_channel_htlc_nah(cfg=None):
    return max(cfg_default(cfg, "min_transfer_nah"), cfg_default(cfg, "min_channel_htlc_nah"))


def effective_dual_open_fee_sats(cfg=None):
    return clamp_carrier_fee_sats(cfg_default(cfg, "dual_open_fee_sats"))


def effective_pocket_exit_fee_sats(cfg=None):
    return clamp_carrier_fee_sats(cfg_default(cfg, "l1_exit_fee_sats"))


def effective_channel_fee_ppm(ch_row, cfg=None):
    st_ppm = cfg_default(cfg, "send_fee_ppm")
    return min(st_ppm, max(0, int(ch_row["fee_ppm"]))) if ch_row else st_ppm


def effective_channel_close_fee_sats(ch_row, cfg=None):
    st_ex = effective_pocket_exit_fee_sats(cfg)
    return clamp_carrier_fee_sats(min(st_ex, max(0, int(ch_row["close_fee_sats"])))) if ch_row else st_ex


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


def max_send_for_budget(
    budget_nah, current_fee_ppm, bridge_fee_ppm=0,
    min_transfer_nah=DEFAULT_MIN_TRANSFER_NAH, max_payment_nahs=MAX_CIRCULATING_NAHS,
):
    bgt = max(0, int(budget_nah))
    min_tr = max(1, int(min_transfer_nah))
    hi = min(bgt, int(max_payment_nahs))
    if hi < min_tr:
        return 0
    lo, best = min_tr, 0
    while lo <= hi:
        mid = (lo + hi) // 2
        _, _, f = compute_pocket_send_fee_nah(mid, current_fee_ppm, bridge_fee_ppm)
        if (mid + f) <= bgt:
            best, lo = mid, mid + 1
        else:
            hi = mid - 1
    return best


def compute_full_sweep_send_terms(
    balance_nah, current_fee_ppm, bridge_fee_ppm=0,
    min_transfer_nah=DEFAULT_MIN_TRANSFER_NAH, max_payment_nahs=MAX_CIRCULATING_NAHS,
):
    bal = max(0, int(balance_nah))
    best = max_send_for_budget(
        bal, current_fee_ppm, bridge_fee_ppm, min_transfer_nah, max_payment_nahs
    )
    if best > 0:
        _, _, base_f = compute_pocket_send_fee_nah(best, current_fee_ppm, bridge_fee_ppm)
        rem = bal - (best + base_f)
        if 0 <= rem <= 2:
            return {"full_sweep_send_nah": best, "full_sweep_fee_nah": base_f + rem}
    return {"full_sweep_send_nah": 0, "full_sweep_fee_nah": 0}


def validate_stateless_pocket_fee_range(amount_nah, signed_fee_nah, current_fee_ppm, bridge_fee_ppm=0):
    _, _, base_f = compute_pocket_send_fee_nah(amount_nah, current_fee_ppm, bridge_fee_ppm)
    sig_f = int(signed_fee_nah)
    if not (base_f <= sig_f <= base_f + 2):
        raise ValueError(
            f"The Station fee rate changed while you were reviewing this payment "
            f"(quoted fee {sig_f:,} nah, current fee {base_f:,} nah) — refresh your quote and confirm again"
        )


def resolve_pocket_send_fees(
    amount_nah, signed_fee_nah, pocket_balance_nah, current_fee_ppm, bridge_fee_ppm=0
):
    amt, sig_f, bal = int(amount_nah), int(signed_fee_nah), max(0, int(pocket_balance_nah))
    loc_f, br_f, tot_f = compute_pocket_send_fee_nah(amt, current_fee_ppm, bridge_fee_ppm)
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


def decay_sponsored_surge_bps(surge_bps, updated_at, now_ts):
    cur = max(SURGE_BASE_BPS, int(surge_bps or SURGE_BASE_BPS))
    if cur <= SURGE_BASE_BPS:
        return SURGE_BASE_BPS
    dt = max(0, int(now_ts) - int(updated_at or 0))
    if dt <= 0:
        return min(SURGE_MAX_BPS, cur)
    steps = dt / float(SURGE_DECAY_HALF_LIFE_SEC)
    if steps >= 16.0:
        return SURGE_BASE_BPS
    decayed = int((cur - SURGE_BASE_BPS) * (0.5 ** steps))
    return SURGE_BASE_BPS + max(0, min(SURGE_MAX_BPS - SURGE_BASE_BPS, decayed))


def ratchet_sponsored_surge_bps(cur_bps):
    return min(SURGE_MAX_BPS, max(SURGE_BASE_BPS, int(cur_bps or SURGE_BASE_BPS)) + SURGE_RATCHET_STEP_BPS)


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

    floors_ok, req_chg = check_vault_sat_spend_floors(
        net_drain, usable_sats, protected_sat_floor,
        picked_sats=picked_sats,
        total_vault_bond_sats=total_vault_bond_sats,
        min_peer_bond_sats=min_peer_bond_sats,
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
        "amount_nah": amt,
        "operator_fee_nah": op_f,
        "total_nah": amt + op_f,
        "network_fee_sats": m_s,
        "service_fee_sats": st_s,
        "total_sats": m_s + st_s,
        "sponsored_sats_covered": max(0, int(sponsored_sats_covered)),
        "effective_fee_pct": (round((op_f * 100.0) / amt, 6) if amt > 0 else 0.0),
    }


def _enforce_nah_cap(val_nah, cap_nah, label, limit_desc, tail):
    val_i, cap_i = int(val_nah), int(cap_nah)
    if val_i > cap_i:
        raise ValueError(
            f"{label} ({val_i:,} nah) exceeds this Station's {limit_desc} ({cap_i:,} nah) — {tail}"
        )


def enforce_payment_nah_cap(amount_nah, max_payment_nahs, cold_wallet_url, label="Payment"):
    _enforce_nah_cap(
        amount_nah, max_payment_nahs, label, "single-transfer limit",
        f"use direct Bitcoin self-custody ({cold_wallet_url}) for large treasury transfers",
    )


def enforce_channel_nah_cap(total_nah, max_channel_nahs, cold_wallet_url):
    _enforce_nah_cap(
        total_nah, max_channel_nahs, "2-of-2 account total", "account limit",
        f"keep larger savings in direct Bitcoin self-custody ({cold_wallet_url})",
    )


def compute_por_lease_headroom_nah(effective_vault_nah, total_liabilities_nah, min_por_reserve_bps, packet_count=1):
    eff_v, tot_l = max(0, int(effective_vault_nah)), max(0, int(total_liabilities_nah))
    free_n = max(0, eff_v - tot_l)
    bps = max(0, min(9_000, int(min_por_reserve_bps)))
    buf = (tot_l * bps + 9_999) // 10_000
    leasable = max(0, free_n - buf)
    max_single = leasable if max(1, int(packet_count)) <= 1 else max(leasable // 2, (leasable * 3) // 4)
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
    req_nah = max(0, int(total_liabilities_nah)) + max(0, int(pending_holds_nah)) + max(0, int(vault_keep_nahs))
    surplus_nah = max(0, max(0, int(total_vault_nah)) - req_nah)

    prot_sats = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    keep_sats = prot_sats if cold_keep_sats is None else max(prot_sats, int(cold_keep_sats))
    tot_liquid_sats = max(0, int(total_sat_utxos_sats)) + max(0, int(excess_carrier_sats))
    surplus_sats = max(0, tot_liquid_sats - keep_sats)

    min_bond = _eff_min_bond_sats(total_vault_bond_sats, min_peer_bond_sats)
    if min_bond > 0:
        surplus_sats = min(surplus_sats, max(0, int(total_vault_bond_sats) - min_bond))

    min_nah_cost = EXTERNAL_CARRIER_SATS + MIN_CLOSE_FEE_SATS
    has_gas = bool(
        tot_liquid_sats >= max(prot_sats + min_nah_cost, int(min_nah_sweep_gas_sats))
        and vault_bond_sats_ok(total_vault_bond_sats, min_bond, min_nah_cost)
    )
    sweep_nah = surplus_nah if (surplus_nah >= max(1, int(cold_sweep_min_nahs)) and has_gas) else 0
    sweep_sats = surplus_sats if surplus_sats >= max(EXTERNAL_CARRIER_SATS, int(cold_sweep_min_sats)) else 0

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
    jam = (
        min(rem, max(0, int(bridge_fee_nah)), max(0, int(max_jam_fee_nah)))
        if (is_acked_bridge_timeout and can_credit_jam_pocket) else 0
    )
    return {
        "sender_refund_nah": rem - jam,
        "station_hold_fee_nah": st_hold,
        "bridge_jam_fee_nah": jam,
    }


def is_inbound_grant_reclaim_eligible(
    ch_row, now_ts, depleted_bps, depleted_idle_sec,
    zero_vol_idle_sec, inbound_idle_sec, grant_vol_bps, min_reclaim_nahs=0,
):
    grant, st_nah = int(ch_row["inbound_grant_nah"]), int(ch_row["station_nah"])
    if grant <= 0 or st_nah <= 0 or st_nah < int(min_reclaim_nahs) or int(ch_row["htlc_amount_nah"]) > 0:
        return False
    idle = max(0, int(now_ts) - int(ch_row["updated_at"]))
    vol, tot = max(0, int(ch_row["cumulative_volume_nah"])), max(1, int(ch_row["total_nah"]))

    if vol == 0 and idle >= int(zero_vol_idle_sec):
        return True
    if (st_nah * 10_000) >= (tot * int(depleted_bps)) and idle >= int(depleted_idle_sec):
        return True
    return vol < ((grant * int(grant_vol_bps)) // 10_000) and idle >= int(inbound_idle_sec)


# === 3. AUTH, RECEIPTS, INVOICES, LOCK RECEIPTS, QR URIS & HTLC TRANSITIONS ===
def verify_htlc_preimage(payment_hash, preimage_val):
    """Validates a 32-byte payment lock ID & 32-byte preimage and verifies SHA256(preimage) == lock ID."""
    ph_b = coerce_bytes32(payment_hash, "Payment lock ID")
    pre_b = coerce_bytes32(preimage_val, "Payment unlock code")
    if sha256(pre_b) != ph_b:
        raise ValueError("Payment unlock code does not match this locked payment")
    return ph_b.hex(), pre_b


def compute_station_auth_digest(station_pubkey32, message_str):
    pk_b = coerce_bytes32(station_pubkey32, "Station account public key")
    return tagged_hash(STATION_AUTH_DOMAIN_TAG, pk_b, b"|", str(message_str).encode("utf-8"))


def verify_schnorr_auth_payload(pk_user32, body, msg_builder, station_pubkey32, now_ts=None):
    _require_json_dict(body)
    ts, cur_ts = _parse_fresh_timestamp(
        body.get("timestamp"), "Request timestamp", now_ts, AUTH_MAX_PAST_SKEW_SEC,
        "Wallet clock is out of sync with Station time — check your device clock and retry",
    )
    _require_schnorr_sig(
        body.get("auth_sig_hex"),
        compute_station_auth_digest(station_pubkey32, msg_builder(ts)),
        pk_user32, "Wallet signature", "Invalid wallet signature",
    )
    return cur_ts


def verify_user_auth_address(
    raw_addr, forbidden_addrs, body, msg_builder, station_pubkey32,
    now_ts=None, field_name="Wallet address",
):
    """Validates bc1p address & wallet signature in one pass using a (clean_addr, ts) message builder."""
    clean = validate_distinct_user_p2tr(raw_addr, forbidden_addrs, field_name=field_name)
    pk32 = decode_p2tr_address(clean)
    cur_ts = verify_schnorr_auth_payload(
        pk32, body, lambda ts: msg_builder(clean, ts), station_pubkey32, now_ts=now_ts
    )
    return clean, pk32, cur_ts


def verify_htlc_target_auth(pk_user32, body, recip_ch_id, recip_addr, dest_url, msg_builder, station_pubkey32):
    target_leaf = recip_ch_id if recip_ch_id else recip_addr
    target_id = f"{dest_url}|{target_leaf}" if dest_url else target_leaf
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
        pk32 = coerce_bytes32(station_pubkey, "Station account key")
        tid = parse_strict_hex(receipt_dict.get("transfer_id"), 16, "Receipt ID").hex()
        s_a = normalize_p2tr_address(receipt_dict.get("sender_address"), "Sender address")
        r_a = normalize_p2tr_address(receipt_dict.get("recipient_address"), "Recipient address")
        amt = parse_strict_int(receipt_dict.get("amount_nah"), "Amount", 0, MAX_CIRCULATING_NAHS)
        fee = parse_strict_int(receipt_dict.get("operator_fee_nah", 0), "Fee", 0, MAX_CIRCULATING_NAHS)
        rail = str(receipt_dict.get("rail") or "").strip().upper()
        ts = _parse_epoch_int(receipt_dict.get("created_at"), "Timestamp")
        return bool(_verify_schnorr_hex(
            receipt_dict.get("receipt_sig_hex"),
            _payment_receipt_digest(tid, s_a, r_a, amt, fee, rail, ts),
            pk32, "Receipt signature",
        ))
    except ValueError:
        return False


def format_transfer_record(row, station_pubkey_hex=""):
    keys = row.keys() if hasattr(row, "keys") else ()
    out = project_row(
        row,
        ("transfer_id", "rail", "receipt_sig_hex"),
        ("amount_nah", "operator_fee_nah", "station_fee_sats", "created_at"),
        sender_address=str(row["sender"] if "sender" in keys else row["sender_address"]),
        recipient_address=str(row["recipient"] if "recipient" in keys else row["recipient_address"]),
    )
    if station_pubkey_hex:
        out["station_pubkey_hex"] = str(station_pubkey_hex)
    return out


def sign_ephemeral_receipt(
    tid, sender_addr, recipient_addr, amount_nah, operator_fee_nah,
    station_fee_sats, rail, created_at, station_priv32, station_pubkey_hex="",
):
    sig_hex = sign_payment_receipt(
        tid, sender_addr, recipient_addr, amount_nah,
        operator_fee_nah, rail, created_at, station_priv32,
    )
    return format_transfer_record(
        {
            "transfer_id": tid,
            "sender_address": sender_addr,
            "recipient_address": recipient_addr,
            "amount_nah": amount_nah,
            "operator_fee_nah": operator_fee_nah,
            "station_fee_sats": station_fee_sats,
            "rail": rail,
            "receipt_sig_hex": sig_hex,
            "created_at": created_at,
        },
        station_pubkey_hex=station_pubkey_hex,
    )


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
    rcid = parse_opt_hex(recipient_channel_id, 16, "Recipient account ID")
    amt = parse_strict_int(amount_nah, "Payment request amount", 1, MAX_CIRCULATING_NAHS)
    ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
    exp = _parse_epoch_int(invoice_expiry, "Payment request expiry")
    norm_u = normalize_optional_peer_url(station_url, allow_loopback_http=allow_loopback_http)
    return schnorr_sign(_htlc_invoice_digest(rcid, amt, ph, exp, norm_u), recipient_priv32).hex()


def verify_recipient_htlc_invoice_payload(
    body, recipient_channel_id, amount_nah, payment_hash_hex, recipient_pubkey_hex,
    now_ts=None, station_url="", local_station_url="", allow_loopback_http=False,
):
    if not isinstance(body, dict):
        raise ValueError("Payment request details are missing")
    cur_ts = unix_ts(now_ts)
    exp = _parse_epoch_int(body.get("invoice_expiry"), "Payment request expiry")
    if exp <= cur_ts:
        raise ValueError("Recipient payment request has expired — ask for a fresh QR or payment request")
    if exp > (cur_ts + INVOICE_MAX_TTL_SEC):
        raise ValueError("Recipient payment request expiry exceeds the 24-hour safety limit")

    sig64 = parse_strict_hex(body.get("invoice_sig_hex"), 64, "Recipient payment request signature")
    pk32 = parse_strict_hex(recipient_pubkey_hex, 32, "Recipient public key")
    rcid = str(recipient_channel_id or "").strip().lower()
    ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
    amt = parse_strict_int(amount_nah, "Payment amount", 1, MAX_CIRCULATING_NAHS)

    norm_u = normalize_optional_peer_url(station_url, allow_loopback_http=allow_loopback_http)
    if schnorr_verify(_htlc_invoice_digest(rcid, amt, ph, exp, norm_u), pk32, sig64):
        return True
    loc_u = normalize_optional_peer_url(local_station_url, allow_loopback_http=allow_loopback_http)
    if not norm_u and loc_u and schnorr_verify(_htlc_invoice_digest(rcid, amt, ph, exp, loc_u), pk32, sig64):
        return True
    raise ValueError("Recipient payment request signature does not match amount or destination")


def _pack_lock_ack_fields(
    station_url, payment_hash_hex, sender_address, recipient_address,
    deliver_nah, cltv_expiry, ts, allow_loopback_http,
):
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
    s_a = normalize_p2tr_address(sender_address, "Sender address")
    r_a = normalize_p2tr_address(recipient_address, "Recipient address")
    amt = parse_strict_int(deliver_nah, "Delivered nah amount", 1, MAX_CIRCULATING_NAHS)
    cltv = parse_strict_int(cltv_expiry, "Locked-payment timeout block", RUNE_BLOCK, 10_000_000)
    ts_i = _parse_epoch_int(ts, "Lock receipt timestamp")
    msg = f"nah_lock_ack_{PROTOCOL_TAG_V}|{norm_u}|{ph}|{s_a}|{r_a}|{amt}|{cltv}|{ts_i}"
    return {
        "station_url": norm_u,
        "payment_hash_hex": ph,
        "sender_address": s_a,
        "recipient_address": r_a,
        "deliver_nah": amt,
        "cltv_expiry": cltv,
        "timestamp": ts_i,
    }, tagged_hash(HTLC_LOCK_ACK_DOMAIN_TAG, msg.encode("utf-8"))


def sign_htlc_lock_ack(
    station_url, payment_hash_hex, sender_address, recipient_address,
    deliver_nah, cltv_expiry, station_priv32, timestamp=None, allow_loopback_http=False,
):
    fields, digest = _pack_lock_ack_fields(
        station_url, payment_hash_hex, sender_address, recipient_address,
        deliver_nah, cltv_expiry, unix_ts(timestamp), allow_loopback_http,
    )
    return {**fields, "lock_ack_sig_hex": schnorr_sign(digest, station_priv32).hex()}


def verify_htlc_lock_ack(ack_dict, dest_station_pubkey32, now_ts=None, allow_loopback_http=False):
    _require_json_dict(ack_dict, "Destination payment lock receipt")
    fields, digest = _pack_lock_ack_fields(
        ack_dict.get("station_url"), ack_dict.get("payment_hash_hex"),
        ack_dict.get("sender_address"), ack_dict.get("recipient_address"),
        ack_dict.get("deliver_nah"), ack_dict.get("cltv_expiry"),
        ack_dict.get("timestamp"), allow_loopback_http,
    )
    _require_fresh_timestamp(
        fields["timestamp"], now_ts, PEER_ANNOUNCE_TTL_SEC,
        "Destination payment lock receipt timestamp has expired",
    )
    sig_hex = _require_schnorr_sig(
        ack_dict.get("lock_ack_sig_hex"), digest, dest_station_pubkey32,
        "Destination lock receipt signature",
        "Destination payment lock receipt signature failed verification",
    )
    return {**fields, "lock_ack_sig_hex": sig_hex}


def decode_nah_payment_uri(
    raw_uri, forbidden_addrs=(), verify_sig=True, now_ts=None,
    allow_loopback_http=False, local_station_url="",
):
    s = str(raw_uri or "").strip()
    if len(s) > 1_024 or not s.lower().startswith("nah:"):
        raise ValueError("QR code must start with nah: followed by a bc1p address")
    addr_part, _, qs = s[4:].lstrip("/").partition("?")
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

    def _q_hex(key, n_bytes, label):
        return parse_strict_hex(q[key], n_bytes, label).hex() if key in q else ""

    amt = parse_strict_int(q["amount"], "QR amount", 1, MAX_CIRCULATING_NAHS) if "amount" in q else 0
    rcid = _q_hex("rcid", 16, "QR recipient account ID")
    st_u = normalize_peer_station_url(q["station"], allow_loopback_http=allow_loopback_http) if "station" in q else ""
    rail = sanitize_log_str(q.get("rail", ""), 32).upper()
    ph = _q_hex("ph", 32, "QR payment lock ID")
    exp = _parse_epoch_int(q["exp"], "QR expiry") if "exp" in q else 0
    sig = _q_hex("sig", 64, "QR signature")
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


def route_upstream_cltv_gap(source_type, has_channel_target=False):
    """Returns the required upstream CLTV block gap for a Pocket or 2-of-2 locked-payment hop."""
    is_ch = bool(has_channel_target) or str(source_type or "").strip().upper() == "CHANNEL"
    return HTLC_CHANNEL_MIN_CLTV_GAP if is_ch else HTLC_POCKET_MIN_CLTV_GAP


def resolve_connector_down_cltv(min_cltv, max_cltv, req_cltv):
    if min_cltv > max_cltv:
        raise ValueError(
            "Destination lock receipt timeout block does not leave enough safety margin before upstream timeout"
        )
    if req_cltv > 0:
        if not (min_cltv <= req_cltv <= max_cltv):
            raise ValueError(
                f"Connector timeout block ({req_cltv}) must be between block {min_cltv} and block {max_cltv}"
            )
        return req_cltv
    return max_cltv


def _require_cltv_window(cltv_val, btc_tip, field_name, min_delta, max_delta, err_fn):
    tip = int(btc_tip or 0)
    if tip < RUNE_BLOCK:
        raise ValueError("Station is catching up with Bitcoin — try again in a few seconds")
    cltv = parse_strict_int(cltv_val, field_name, RUNE_BLOCK, 10_000_000)
    if cltv < (tip + int(min_delta)) or (max_delta is not None and cltv > (tip + int(max_delta))):
        raise ValueError(err_fn(cltv, tip))
    return cltv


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
    min_d = max(1, int(min_delta_blocks))
    eff_max_d = min(int(max_delta_blocks), LOCAL_LOCK_ACK_MAX_CLTV_DELTA) if emit_lock_ack else int(max_delta_blocks)
    max_d = max(int(min_delta_blocks), eff_max_d)
    return _require_cltv_window(
        cltv_expiry, btc_tip, "Locked-payment timeout block", min_d, max_d,
        lambda cltv, tip: f"Locked-payment timeout block ({cltv}) must be between block {tip + min_d} and block {tip + max_d}",
    )


def validate_inbound_htlc_cltv(cltv_expiry, btc_tip, is_route_pull=False):
    min_lead = LOCK_ACK_MIN_CLTV_LEAD_BLOCKS if is_route_pull else INBOUND_HTLC_CLTV_DELTA
    return _require_cltv_window(
        cltv_expiry, btc_tip, "Incoming locked-payment timeout block", min_lead, MAX_OUTBOUND_CLTV_DELTA,
        lambda cltv, tip: f"Incoming locked-payment timeout block ({cltv}) must be at least {min_lead} blocks ahead of current block {tip}",
    )


def validate_lock_ack_cltv_lead(ack_cltv_expiry, btc_tip):
    return _require_cltv_window(
        ack_cltv_expiry, btc_tip, "Lock receipt timeout block", LOCK_ACK_MIN_CLTV_LEAD_BLOCKS, None,
        lambda cltv, tip: f"Destination lock receipt timeout block ({cltv}) is too close to current Bitcoin block ({tip})",
    )


def route_has_lock_ack(rt_row):
    """Returns True when a locked-payment route has issued or recorded a destination lock receipt."""
    if not rt_row:
        return False
    return bool(
        int(_rt_get(rt_row, "lock_ack_issued", 0))
        or str(_rt_get(rt_row, "lock_ack_json", "")).strip()
    )


def effective_route_downstream_cltv(rt_row, upstream_cltv_override=None):
    """Returns a route's active downstream CLTV deadline, falling back to upstream CLTV when unset."""
    up_cltv = (
        int(rt_row["upstream_cltv"])
        if upstream_cltv_override is None else int(upstream_cltv_override)
    )
    raw_down = int(_rt_get(rt_row, "downstream_cltv", 0))
    return raw_down if raw_down > 0 else up_cltv


def is_acked_bridge_timeout_route(rt_row, resolution=None):
    """Returns True when a cross-Station route holds a destination lock_ack (and timed out if resolution is given)."""
    if not rt_row or not (
        str(_rt_get(rt_row, "dest_station_url", "")).strip()
        and str(_rt_get(rt_row, "lock_ack_json", "")).strip()
    ):
        return False
    if resolution is None:
        return True
    st = str(_rt_get(rt_row, "route_status", "")).strip().upper()
    return str(resolution).strip().upper() == "TIMEOUT" or st == "DOWNSTREAM_TIMED_OUT"


def unpulled_route_hold_remaining_sec(rt_row, btc_tip, now_ts):
    if not route_has_lock_ack(rt_row):
        return max(0, (int(rt_row["created_at"]) + BRIDGE_PICKUP_TTL_SECONDS) - int(now_ts))
    tip = int(btc_tip or 0)
    if tip < RUNE_BLOCK:
        return 3_600
    eff_down = effective_route_downstream_cltv(rt_row)
    return 0 if tip >= eff_down else (eff_down - tip) * 600


def evaluate_outbound_htlc_cancel_readiness(
    rt_row, btc_tip, now_ts, upstream_cltv_override=None,
    has_active_downstream_htlc=False, allow_already_cancelled=False,
):
    """Evaluates outbound locked-payment refund/timeout eligibility identically across Pocket and 2-of-2 rails."""
    if not rt_row:
        return False, "Locked payment record was not found", "TIMEOUT"
    pre_s = str(_rt_get(rt_row, "preimage_hex", "")).strip()
    st = str(_rt_get(rt_row, "route_status", "")).strip().upper()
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
    rcid = str(_rt_get(rt_row, "recipient_channel_id", "")).strip()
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
    eff_down = effective_route_downstream_cltv(rt_row, upstream_cltv_override=up_cltv)
    tip, cur_ts = int(btc_tip or 0), unix_ts(now_ts)
    has_ack = route_has_lock_ack(rt_row)
    dest_url = str(_rt_get(rt_row, "dest_station_url", "")).strip()

    block_expired = bool(tip >= RUNE_BLOCK and (tip >= up_cltv or tip >= eff_down))
    eff_mode = (
        "TIMEOUT"
        if (is_acked_bridge_timeout_route(rt_row) or block_expired or st == "DOWNSTREAM_TIMED_OUT")
        else "CANCEL_UNROUTED"
    )

    if st == "CANCELLED":
        return True, "", eff_mode
    if st not in ("DOWNSTREAM_TIMED_OUT", "UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED"):
        return False, "Locked payment is still active with the recipient until its timeout block", eff_mode
    if block_expired or (st == "DOWNSTREAM_TIMED_OUT" and (not has_ack or bool(rcid))):
        return True, "", eff_mode
    if st == "UPSTREAM_LOCKED" and not has_ack and (dest_url or rcid):
        rem_hold = unpulled_route_hold_remaining_sec(rt_row, tip, cur_ts)
        if rem_hold == 0:
            return True, "", eff_mode
        return False, f"Recipient pickup window is still active ({rem_hold}s remaining)", eff_mode

    prefix = (
        "Locked payment with an active lock receipt"
        if (has_ack and st in ("DOWNSTREAM_TIMED_OUT", "UPSTREAM_LOCKED"))
        else "Locked payment"
    )
    return (
        False,
        f"{prefix} cannot be cancelled until Bitcoin block {eff_down} (current block {tip})",
        eff_mode,
    )


def is_pocket_htlc_refund_ready(rt_row, btc_tip, now_ts):
    """Returns True when an unclaimed POCKET-sourced locked payment is eligible for sender refund."""
    if not rt_row or str(rt_row["source_type"]).upper() != "POCKET":
        return False
    return evaluate_outbound_htlc_cancel_readiness(
        rt_row, btc_tip, now_ts, allow_already_cancelled=False
    )[0]


def plan_channel_pocket_refill(ch_snap, amount_nah, inbound_reserved_nah):
    """Validates and computes updated (user_nah, station_nah) for a 0-fee Pocket -> 2-of-2 refill."""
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
    """Validates 2-of-2 locked-payment claim or refund transitions with anti-jamming & lock-receipt symmetry."""
    res = str(resolution or "TIMEOUT").strip().upper()
    if rt_row is None:
        raise ValueError("Locked payment record was not found")

    h_dir = str(ch_snap["htlc_direction"] or "").strip().upper()
    h_amt = int(ch_snap["htlc_amount_nah"])
    h_hash = str(ch_snap["htlc_hash_hex"]).strip().lower()
    h_cltv = int(ch_snap["htlc_cltv_expiry"])
    u_nah, st_nah = int(ch_snap["user_nah"]), int(ch_snap["station_nah"])
    tip, rcid = int(btc_tip or 0), str(rt_row["recipient_channel_id"] or "").strip()

    if res == "SETTLE":
        raw_pre = pre_bytes if pre_bytes is not None else rt_row["preimage_hex"]
        if not raw_pre:
            raise ValueError("Payment unlock code does not match this locked payment")
        _, eff_pre_b = verify_htlc_preimage(h_hash, raw_pre)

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

    cur_ts = unix_ts(now_ts)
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
        ref_u = int(compute_htlc_cancel_settlement(
            h_amt, int(rt_row["bridge_fee_nah"]),
            is_acked_bridge_timeout=is_acked_bridge_timeout_route(rt_row, eff_res_mode),
            hold_fee_nah=hold_fee_nah, max_jam_fee_nah=max_jam_fee_nah,
            can_credit_jam_pocket=can_credit_jam_pocket,
        )["sender_refund_nah"])
        return (u_nah + ref_u), (st_nah + (h_amt - ref_u)), ""

    if route_has_lock_ack(rt_row) and (tip < RUNE_BLOCK or tip < h_cltv):
        raise ValueError(
            "Locked payment with an active lock receipt cannot be released before its timeout block"
        )
    return u_nah, (st_nah + h_amt), ""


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


def normalize_optional_peer_url(raw_url, allow_loopback_http=False):
    s = str(raw_url or "").strip()
    return normalize_peer_station_url(s, allow_loopback_http=allow_loopback_http) if s else ""


def _validate_peer_vault_address(raw_vault_addr, ch_addr, extra_forbidden=()):
    return validate_distinct_user_p2tr(
        raw_vault_addr,
        (BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, ch_addr, *extra_forbidden),
        field_name="Peer Vault address",
    )


def compute_por_empty_root_hash(vault_address, root_ts):
    clean_v = normalize_p2tr_address(vault_address, "Vault address")
    return tagged_hash(
        POR_ROOT_DOMAIN_TAG, f"{PROTOCOL_TAG_V}|EMPTY|{clean_v}|{int(root_ts)}".encode("ascii")
    ).hex()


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
        ts = _parse_epoch_int(root_ts, "Balance proof timestamp")
    except ValueError:
        return False
    return _is_ts_within_window(ts, now_ts, max_age_sec)[0]


def _prepare_vault_bind_digest(
    public_url, station_pubkey, vault_address, por_root_hex, por_root_ts, allow_loopback_http
):
    norm_u = normalize_optional_peer_url(public_url, allow_loopback_http=allow_loopback_http)
    st_pk_hex = coerce_bytes32(station_pubkey, "Station account key").hex()
    v_addr = normalize_p2tr_address(vault_address, "Vault address")
    r_hex = parse_strict_hex(por_root_hex, 32, "Balance proof root").hex()
    ts = _parse_epoch_int(por_root_ts, "Proof timestamp")
    msg = f"nah_vault_bind_{PROTOCOL_TAG_V}|{norm_u}|{st_pk_hex}|{v_addr}|{r_hex}|{ts}"
    return tagged_hash(VAULT_BIND_DOMAIN_TAG, msg.encode("utf-8")), v_addr


def sign_vault_bind_proof(
    public_url, station_pubkey32, vault_priv32, por_root_hex, por_root_ts, allow_loopback_http=False
):
    v_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(vault_priv32))
    digest, _ = _prepare_vault_bind_digest(
        public_url, station_pubkey32, v_addr, por_root_hex, por_root_ts, allow_loopback_http
    )
    return schnorr_sign(digest, vault_priv32).hex()


def verify_vault_bind_proof(
    public_url, station_pubkey, vault_address, por_root_hex, por_root_ts,
    vault_bind_sig_hex, allow_loopback_http=False,
):
    try:
        digest, v_addr = _prepare_vault_bind_digest(
            public_url, station_pubkey, vault_address, por_root_hex, por_root_ts, allow_loopback_http
        )
        return bool(_verify_schnorr_hex(
            vault_bind_sig_hex, digest, decode_p2tr_address(v_addr), "Vault ownership signature"
        ))
    except ValueError:
        return False


def verify_por_root_envelope(
    por_dict, station_pubkey, vault_address, *,
    require_vault_bind=False, public_url="",
    allow_loopback_http=False, now_ts=None,
    max_age_sec=PEER_ANNOUNCE_TTL_SEC, label_prefix="",
):
    """Validates PoR root fields, freshness, account-key Schnorr signature & optional Vault-key binding."""
    clean_lp = str(label_prefix or "").strip()
    pref = f"{clean_lp} " if clean_lp else ""
    if not isinstance(por_dict, dict):
        raise ValueError(f"{pref}balance proof root is missing")
    st_pk32 = coerce_bytes32(station_pubkey, "Station account key")
    clean_v = normalize_p2tr_address(vault_address, "Vault address")

    r_hex = parse_strict_hex(por_dict.get("por_root_hex"), 32, f"{pref}balance proof root").hex()
    tot_liab = parse_strict_int(
        por_dict.get("por_total_liabilities_nah"),
        f"{pref}user Pocket balances", 0, MAX_CIRCULATING_NAHS,
    )
    leaf_cnt = parse_strict_int(por_dict.get("por_leaf_count"), f"{pref}account count", 0, 50_000_000)
    r_ts, _ = _parse_fresh_timestamp(
        por_dict.get("por_root_ts"), f"{pref}proof timestamp",
        now_ts, max_age_sec, f"{pref}balance proof timestamp is stale",
    )
    _require_schnorr_sig(
        por_dict.get("por_sig_hex"),
        compute_por_root_digest(clean_v, r_hex, tot_liab, leaf_cnt, r_ts),
        st_pk32, f"{pref}proof signature",
        f"{pref}balance proof signature failed verification",
    )
    if require_vault_bind and not verify_vault_bind_proof(
        public_url, st_pk32, clean_v, r_hex, r_ts,
        str(por_dict.get("vault_bind_sig_hex") or "").strip(),
        allow_loopback_http=allow_loopback_http,
    ):
        raise ValueError(f"{pref}failed to prove ownership of its Bitcoin Vault address")
    return r_hex, tot_liab, leaf_cnt, r_ts


def normalize_bond_utxo_hints(raw_hints, max_hints=MAX_BOND_UTXO_HINTS):
    if not isinstance(raw_hints, (list, tuple)):
        return []
    cap = max(1, min(64, int(max_hints)))
    return append_unique_urls(
        [],
        (
            f"{tl}:{vi}"
            for item in raw_hints
            for tl, vi in (extract_utxo_txid_vout(item),)
            if tl and vi >= 0
        ),
        max_total=cap,
    )


def meets_peer_directory_bond(
    confirmed_bond_nahs, confirmed_bond_sats, total_liabilities_nah=0,
    min_bond_nahs=DEFAULT_MIN_PEER_BOND_NAHS, min_bond_sats=DEFAULT_MIN_PEER_BOND_SATS,
):
    """Returns True when confirmed Vault nah and BTC sats cover liabilities and directory bond floors."""
    return (
        int(confirmed_bond_nahs) >= max(int(min_bond_nahs), int(total_liabilities_nah))
        and int(confirmed_bond_sats) >= int(min_bond_sats)
    )


def _parse_peer_fee_triplet(send_fee_ppm, dual_open_fee_sats, l1_exit_fee_sats, prefix=""):
    clean_p = str(prefix or "").strip()
    p = f"{clean_p} " if clean_p else ""
    return (
        parse_strict_int(
            send_fee_ppm, f"{p}payment fee rate (nah per million)".capitalize(), 0, MAX_SEND_FEE_PPM
        ),
        validate_ceremony_fee_sats(
            dual_open_fee_sats, f"{p}account opening fee".capitalize(), MAX_DUAL_OPEN_FEE_SATS
        ),
        validate_ceremony_fee_sats(
            l1_exit_fee_sats, f"{p}withdrawal fee".capitalize(), MAX_L1_EXIT_FEE_SATS
        ),
    )


def _pack_peer_announcement_fields(
    station_url, ch_pk32, vault_address, send_fee_ppm, dual_open_fee_sats,
    l1_exit_fee_sats, free_unallocated_nahs, usable_sats, ts, bond_utxo_hints,
    allow_loopback_http,
):
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    ch_addr = encode_bech32m_p2tr(ch_pk32)
    v_addr = _validate_peer_vault_address(vault_address, ch_addr)
    v_pk32 = decode_p2tr_address(v_addr)
    s_ppm, d_sats, e_sats = _parse_peer_fee_triplet(
        send_fee_ppm, dual_open_fee_sats, l1_exit_fee_sats
    )
    free_n = parse_strict_int(free_unallocated_nahs, "Free Vault nah", 0, MAX_CIRCULATING_NAHS)
    u_sats = parse_strict_int(usable_sats, "Usable BTC sats", 0, MAX_SATS_SUPPLY)
    ts_i = _parse_epoch_int(ts, "Announcement timestamp")
    hints = normalize_bond_utxo_hints(bond_utxo_hints)
    msg = (
        f"nah_peer_ann_{PROTOCOL_TAG_V}|{norm_u}|{ch_pk32.hex()}|{v_addr}|"
        f"{s_ppm}|{d_sats}|{e_sats}|{free_n}|{u_sats}|{ts_i}|{','.join(hints)}"
    )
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
        "timestamp": ts_i,
    }, v_pk32, tagged_hash(PEER_ANNOUNCE_DOMAIN_TAG, msg.encode("utf-8"))


def sign_peer_announcement(
    station_url, channel_priv32, vault_priv32, send_fee_ppm, l1_exit_fee_sats,
    free_unallocated_nahs, usable_sats=0, dual_open_fee_sats=DEFAULT_DUAL_OPEN_FEE_SATS,
    timestamp=None, bond_utxo_hints=(), allow_loopback_http=False,
):
    ch_pk32 = xonly_pubkey_from_priv(channel_priv32)
    v_pk32 = xonly_pubkey_from_priv(vault_priv32)
    if ch_pk32 == v_pk32:
        raise ValueError("Station account key and Vault key must be distinct")
    fields, _, digest = _pack_peer_announcement_fields(
        station_url, ch_pk32, encode_bech32m_p2tr(v_pk32), send_fee_ppm,
        dual_open_fee_sats, l1_exit_fee_sats, free_unallocated_nahs,
        usable_sats, unix_ts(timestamp), bond_utxo_hints, allow_loopback_http,
    )
    return {
        **fields,
        "channel_sig_hex": schnorr_sign(digest, channel_priv32).hex(),
        "vault_sig_hex": schnorr_sign(digest, vault_priv32).hex(),
    }


def verify_peer_announcement(body, now_ts=None, allow_loopback_http=False):
    _require_json_dict(body, "Peer Station announcement")
    ch_pk32 = parse_strict_hex(body.get("channel_pubkey_hex"), 32, "Peer Station account key")
    fields, v_pk32, digest = _pack_peer_announcement_fields(
        body.get("station_url"), ch_pk32, body.get("vault_address"),
        body.get("send_fee_ppm"), body.get("dual_open_fee_sats", 330),
        body.get("l1_exit_fee_sats"), body.get("free_unallocated_nahs", 0),
        body.get("usable_sats", 0), body.get("timestamp"),
        (body.get("bond_utxo_hints") or ()), allow_loopback_http,
    )
    _require_fresh_timestamp(
        fields["timestamp"], now_ts, PEER_ANNOUNCE_TTL_SEC,
        "Peer Station announcement timestamp has expired",
    )
    err_msg = "Peer Station dual-key announcement signature failed verification"
    _require_schnorr_sig(body.get("channel_sig_hex"), digest, ch_pk32, "Peer account signature", err_msg)
    _require_schnorr_sig(body.get("vault_sig_hex"), digest, v_pk32, "Peer Vault signature", err_msg)
    return fields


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

    exp_u = normalize_optional_peer_url(expected_station_url, allow_loopback_http=allow_loopback_http)
    rep_u = normalize_optional_peer_url(info.get("public_url"), allow_loopback_http=allow_loopback_http)
    if exp_u and rep_u != exp_u:
        raise ValueError("Peer Station reported public URL does not match probed URL")

    ch_pk32 = parse_strict_hex(info.get("channel_station_pubkey"), 32, "Peer Station account key")
    ch_addr = encode_bech32m_p2tr(ch_pk32)
    forbidden_set = {str(a).strip().lower() for a in (forbidden_addrs or ()) if str(a).strip()}
    if ch_addr in forbidden_set:
        raise ValueError("Peer Station shares an account key with this Station")
    v_addr = _validate_peer_vault_address(info.get("vault_address"), ch_addr, forbidden_set)

    _, tot_liab, _, _ = verify_por_root_envelope(
        info.get("por_root"), ch_pk32, v_addr,
        require_vault_bind=True, public_url=rep_u,
        allow_loopback_http=allow_loopback_http, now_ts=now_ts,
        max_age_sec=PEER_ANNOUNCE_TTL_SEC, label_prefix="Peer Station",
    )

    bond_n, bond_s = int(confirmed_bond_nahs), int(confirmed_bond_sats)
    if not meets_peer_directory_bond(bond_n, bond_s, tot_liab, min_bond_nahs, min_bond_sats):
        raise ValueError("Peer Station confirmed Bitcoin Vault bond is below required backing or directory floor")

    fs = info.get("fee_schedule")
    if not isinstance(fs, dict):
        raise ValueError("Peer Station fee schedule is missing")
    s_ppm, d_sats, e_sats = _parse_peer_fee_triplet(
        fs.get("send_fee_ppm"), fs.get("dual_open_fee_sats", 330),
        fs.get("l1_exit_fee_sats"), prefix="Peer",
    )
    rep_free = parse_strict_int(info.get("free_unallocated_nahs", 0), "Peer free nah", 0, MAX_CIRCULATING_NAHS)

    return {
        "channel_pubkey_hex": ch_pk32.hex(),
        "channel_station_address": ch_addr,
        "vault_address": v_addr,
        "send_fee_ppm": s_ppm,
        "dual_open_fee_sats": d_sats,
        "l1_exit_fee_sats": e_sats,
        "free_unallocated_nahs": min(rep_free, max(0, bond_n - tot_liab)),
    }


def score_station_candidate(cand, min_bond_nahs, min_bond_sats, required_amount_nah=0):
    """Capital-weighted directory ranker (up to 70/120 points from confirmed Vault nah bond + free liquidity)."""
    if not isinstance(cand, dict):
        return {"eligible": False, "score": 0.0}
    for req_flag in ("indexer_synced", "safety_guard_healthy", "workers_healthy"):
        if req_flag in cand and not bool(cand[req_flag]):
            return {"eligible": False, "score": 0.0}
    if not bool(cand.get("proof_of_reserves_solvent", True)) or int(cand.get("fail_count", 0)) >= PEER_MAX_CONSEC_FAILS:
        return {"eligible": False, "score": 0.0}

    bond_n = int(cand.get("confirmed_bond_nahs", 0))
    bond_s = int(cand.get("confirmed_bond_sats", 0))
    free_n = int(cand.get("free_unallocated_nahs", 0))
    if not meets_peer_directory_bond(bond_n, bond_s, 0, min_bond_nahs, min_bond_sats) or free_n < max(0, int(required_amount_nah)):
        return {"eligible": False, "score": 0.0}

    ppm, lat = max(0, int(cand.get("send_fee_ppm", 1))), max(1.0, float(cand.get("latency_ms", 50.0)))
    bond_score = min(40.0, math.log10(max(10, bond_n)) * 4.0)
    free_score = min(30.0, math.log10(max(10, free_n + 10)) * 3.0)
    fee_score = 35.0 / (1.0 + ppm / 10.0)
    lat_score = 15.0 / (1.0 + lat / 100.0)
    return {"eligible": True, "score": round(bond_score + free_score + fee_score + lat_score, 4)}


def _pack_bridge_quote_fields(
    b_pk32, source_station_url, dest_station_url, fee_ppm,
    min_amount_nah, max_amount_nah, ts, exp, allow_loopback_http,
):
    b_addr = encode_bech32m_p2tr(b_pk32)
    src_u = normalize_peer_station_url(source_station_url, allow_loopback_http=allow_loopback_http)
    dst_u = normalize_peer_station_url(dest_station_url, allow_loopback_http=allow_loopback_http)
    if src_u == dst_u:
        raise ValueError("Connector source and destination Station URLs must be different")
    ppm = parse_strict_int(fee_ppm, "Connector fee rate (nah per million)", 0, MAX_SEND_FEE_PPM)
    min_a = parse_strict_int(min_amount_nah, "Minimum connector payment", 1, MAX_CIRCULATING_NAHS)
    max_a = parse_strict_int(max_amount_nah, "Maximum connector payment", min_a, MAX_CIRCULATING_NAHS)
    ts_i = _parse_epoch_int(ts, "Quote timestamp")
    exp_i = _parse_epoch_int(exp, "Quote expiry")
    msg = (
        f"nah_bridge_quote_{PROTOCOL_TAG_V}|{b_addr}|{src_u}|{dst_u}|"
        f"{ppm}|{min_a}|{max_a}|{ts_i}|{exp_i}"
    )
    return {
        "bridge_address": b_addr,
        "bridge_pubkey_hex": b_pk32.hex(),
        "source_station_url": src_u,
        "dest_station_url": dst_u,
        "fee_ppm": ppm,
        "min_amount_nah": min_a,
        "max_amount_nah": max_a,
        "timestamp": ts_i,
        "expires_at": exp_i,
    }, tagged_hash(BRIDGE_QUOTE_DOMAIN_TAG, msg.encode("utf-8"))


def sign_bridge_quote(
    bridge_priv32, source_station_url, dest_station_url, fee_ppm,
    min_amount_nah, max_amount_nah, ttl_sec=1_800, timestamp=None, allow_loopback_http=False,
):
    b_pk32 = xonly_pubkey_from_priv(bridge_priv32)
    ts = unix_ts(timestamp)
    exp = ts + parse_strict_int(ttl_sec, "Connector quote lifetime", 30, BRIDGE_QUOTE_MAX_TTL_SEC)
    fields, digest = _pack_bridge_quote_fields(
        b_pk32, source_station_url, dest_station_url, fee_ppm,
        min_amount_nah, max_amount_nah, ts, exp, allow_loopback_http,
    )
    return {**fields, "schnorr_sig_hex": schnorr_sign(digest, bridge_priv32).hex()}


def verify_bridge_quote(body, now_ts=None, allow_loopback_http=False):
    _require_json_dict(body, "Connector quote")
    b_pk32 = parse_strict_hex(body.get("bridge_pubkey_hex"), 32, "Connector public key")
    fields, digest = _pack_bridge_quote_fields(
        b_pk32, body.get("source_station_url"), body.get("dest_station_url"),
        body.get("fee_ppm"), body.get("min_amount_nah"), body.get("max_amount_nah"),
        body.get("timestamp"), body.get("expires_at"), allow_loopback_http,
    )
    if body.get("bridge_address") and normalize_p2tr_address(body["bridge_address"], "Connector address") != fields["bridge_address"]:
        raise ValueError("Connector address does not match connector public key")

    cur_ts = unix_ts(now_ts)
    if (
        fields["timestamp"] > (cur_ts + AUTH_MAX_FUTURE_SKEW_SEC)
        or fields["expires_at"] <= cur_ts
        or (fields["expires_at"] - fields["timestamp"]) > BRIDGE_QUOTE_MAX_TTL_SEC
    ):
        raise ValueError("Connector quote timestamp or expiry window is invalid")
    sig_hex = _require_schnorr_sig(
        body.get("schnorr_sig_hex"), digest, b_pk32,
        "Connector quote signature",
        "Connector quote signature failed verification",
    )
    return {**fields, "schnorr_sig_hex": sig_hex}


def evaluate_bridge_quote_window(
    min_amount_nah, max_amount_nah, quote_cap_nah, fee_ppm, room_dict,
    min_channel_htlc_nah=None, requested_deliver_nah=0,
):
    eff_min_ch = (
        effective_min_channel_htlc_nah()
        if min_channel_htlc_nah is None else int(min_channel_htlc_nah)
    )
    min_a = max(1, int(min_amount_nah))
    max_a = min(int(max_amount_nah), int(quote_cap_nah))
    ppm, req = max(0, int(fee_ppm)), max(0, int(requested_deliver_nah))

    ch_room = max(0, int(room_dict.get("channel_room_nah", 0)))
    pk_room = max(0, int(room_dict.get("pocket_room_nah", 0)))
    pk_min = max(1, int(room_dict.get("pocket_min_credit_nah", 1)))

    max_ch_deliv = max_send_for_budget(ch_room, ppm, 0, min_a, max_a) if ch_room >= eff_min_ch else 0
    max_pk_deliv = max_send_for_budget(pk_room, ppm, 0, max(min_a, pk_min), max_a) if pk_room >= pk_min else 0

    req_gross = req + compute_operator_fee_nah(req, ppm) if req > 0 else 0
    ch_ok = bool(max_ch_deliv >= min_a and (req == 0 or (min_a <= req <= max_ch_deliv and req_gross >= eff_min_ch)))
    pk_ok = bool(max_pk_deliv >= min_a and (req == 0 or (min_a <= req <= max_pk_deliv and req_gross >= pk_min)))
    best_max = max(max_ch_deliv if ch_ok else 0, max_pk_deliv if pk_ok else 0)
    return {
        "eligible": bool((ch_ok or pk_ok) and best_max >= max(min_a, req)),
        "channel_ok": ch_ok,
        "pocket_ok": pk_ok,
        "max_deliver_nah": best_max,
    }


def build_l1_beacon_opret_spk(station_url, allow_loopback_http=False):
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    return push_opreturn_data(
        L1_BEACON_MAGIC + norm_u.encode("ascii"),
        prefix=b"\x6a", max_total_bytes=MAX_OP_RETURN_RELAY_BYTES,
        err_msg="Station public URL exceeds the 76-character Bitcoin directory limit",
    )


def extract_l1_beacon_station_url(spk_bytes, allow_loopback_http=False):
    payload = extract_opreturn_pushdata(
        spk_bytes, prefix=b"\x6a", single_push=True, max_payload_bytes=80
    )
    if not payload or not payload.startswith(L1_BEACON_MAGIC):
        return ""
    try:
        raw_u = payload[len(L1_BEACON_MAGIC) :].decode("ascii")
        return normalize_peer_station_url(raw_u, allow_loopback_http=allow_loopback_http)
    except (UnicodeDecodeError, ValueError):
        return ""


# === 5. EXPLORER/DB NORMALIZATION, CANDIDATE JSON & /INFO FORMATTER ===
def resolve_utxo_confs(utxo_dict, eff_tip, fallback_bh=0, default_confirmed_confs=0):
    """Resolves (block_height, confirmations) for a UTXO, tx-status, or outspend dict."""
    is_conf = bool(_rt_get(utxo_dict, "confirmed", False))
    bh = int(_rt_get(utxo_dict, "block_height", 0) or fallback_bh or 0)
    if is_conf and bh > 0:
        confs = confirmed_depth(bh, eff_tip)
    else:
        confs = int(_rt_get(utxo_dict, "confirmations", 0) or 0)
        if is_conf and confs <= 0:
            confs = int(default_confirmed_confs)
    return bh, confs


def _extract_vout_idx(obj):
    for k in ("vout", "output_index", "n"):
        if obj.get(k) is not None:
            return safe_nonneg_int(obj.get(k))
    return None


def _valid_txid_vout(raw_txid, raw_vout):
    tl = str(raw_txid or "").strip().lower()
    vi = safe_nonneg_int(raw_vout)
    return (tl, int(vi)) if (is_hex64(tl) and vi is not None and vi <= 65535) else ("", -1)


def extract_utxo_txid_vout(item):
    if isinstance(item, (list, tuple)) and len(item) >= 2:
        return _valid_txid_vout(item[0], item[1])
    if isinstance(item, str):
        parts = item.strip().split(":")
        return _valid_txid_vout(parts[0], parts[1]) if len(parts) >= 2 else ("", -1)
    if isinstance(item, dict):
        for op_k in ("outpoint", "satpoint"):
            if item.get(op_k):
                tl, vi = extract_utxo_txid_vout(str(item[op_k]))
                if tl and vi >= 0:
                    return tl, vi
        return _valid_txid_vout(item.get("txid") or item.get("tx_hash"), _extract_vout_idx(item))
    return ("", -1)


def parse_user_outpoint_list(
    raw_list, max_inputs=MAX_USER_SAT_INPUTS_PER_WITHDRAW, item_label="wallet coin"
):
    """Validates a non-empty deduplicated list of user coin references -> [(txid_low, vout_int), ...]."""
    cap = max(1, int(max_inputs))
    if not isinstance(raw_list, (list, tuple)) or not (1 <= len(raw_list) <= cap):
        raise ValueError(f"Select 1 to {cap} {item_label}s")
    pairs, seen = [], set()
    for item in raw_list:
        tx_low, vo_i = extract_utxo_txid_vout(item)
        if not tx_low or vo_i < 0:
            raise ValueError(f"Invalid {item_label} format (expected transaction_id:output_number)")
        op = f"{tx_low}:{vo_i}"
        if op in seen:
            raise ValueError(f"Duplicate {item_label} selected ({op})")
        seen.add(op)
        pairs.append((tx_low, vo_i))
    return pairs


def match_vout_entry(outs_list, vo_i):
    """Finds output vo_i by explicit index field ('vout'/'n'/'output_index') before positional fallback."""
    if not isinstance(outs_list, list):
        return None
    want, any_explicit = int(vo_i), False
    for o in outs_list:
        if not isinstance(o, dict):
            continue
        idx_i = _extract_vout_idx(o)
        if idx_i is None and ":" in str(o.get("outpoint") or ""):
            _, parsed_vi = extract_utxo_txid_vout(o["outpoint"])
            if parsed_vi >= 0:
                idx_i = parsed_vi
        if idx_i is not None:
            any_explicit = True
            if int(idx_i) == want:
                return o
    if any_explicit:
        return None
    return outs_list[want] if (0 <= want < len(outs_list)) else None


def extract_json_block_height(obj, btc_tip=0):
    """Extracts confirmed block height across Esplora, Bitcoin Core RPC, and nah-core JSON objects."""
    if not isinstance(obj, dict):
        return 0
    st_sub = obj.get("status") if isinstance(obj.get("status"), dict) else {}
    is_conf = st_sub.get("confirmed") if "confirmed" in st_sub else obj.get("confirmed")
    if is_conf is False:
        return 0
    for candidate in (
        obj.get("_resolved_bh"),
        st_sub.get("block_height"),
        obj.get("block_height"),
        obj.get("created_height"),
        obj.get("height"),
    ):
        bh = safe_nonneg_int(candidate)
        if bh is not None and bh > 0:
            return int(bh)
    confs = safe_nonneg_int(obj.get("confirmations"))
    if confs is not None and confs > 0 and int(btc_tip) >= RUNE_BLOCK:
        return max(1, int(btc_tip) - int(confs) + 1)
    return 0


def allocate_capped_runestone_outputs(
    outputs, known_input_nah, exact_input_nah=True, taint_open_when_zero=True
):
    """Resolves known-input Runestone allocations plus open-input tainting when external inputs are unknown."""
    outs, cap_n = list(outputs or ()), max(0, int(known_input_nah))
    rs_known = allocate_runestone_nah_outputs(outs, input_nah=cap_n)
    exact = bool(exact_input_nah)
    if exact:
        open_vouts, multi_open, tainted_vouts = set(), False, set(rs_known["non_nah_vouts"])
    else:
        rs_open = allocate_runestone_nah_outputs(outs, input_nah=None)
        open_vouts = set(rs_open["open_vouts"])
        multi_open = len(open_vouts) > 1
        tainted_vouts = (
            set(rs_known["non_nah_vouts"])
            | set(rs_open["non_nah_vouts"])
            | {vo for vo, a in rs_open["alloc"].items() if int(a) > 0}
            | (open_vouts if (cap_n > 0 or taint_open_when_zero) else set())
        )

    eff_alloc = {}
    if cap_n > 0 and rs_known["status"] != "CENOTAPH":
        for vo, amt in rs_known["alloc"].items():
            if vo not in rs_known["non_nah_vouts"] and not (not exact and multi_open and vo in open_vouts) and int(amt) > 0:
                eff_alloc[int(vo)] = int(amt)

    return {
        "status": rs_known["status"],
        "alloc": eff_alloc,
        "non_nah_vouts": set(rs_known["non_nah_vouts"]),
        "tainted_vouts": tainted_vouts,
    }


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
    return s == _NAH_RUNE_ID_STR or "".join(ch for ch in s.upper() if "A" <= ch <= "Z") == _NAH_RUNE_CLEAN


def extract_nah_amount(obj):
    if not isinstance(obj, dict):
        return safe_nonneg_int(obj)
    for rk in ("rune_id", "rune"):
        if obj.get(rk) is not None and not _is_nah_rune_tag(obj[rk]):
            return 0
    has_rune_tag = (obj.get("rune_id") is not None or obj.get("rune") is not None)
    for k in ("nah_amount", "amount_nah", "nah") + (("amount",) if has_rune_tag else ()):
        v = safe_nonneg_int(obj.get(k))
        if v is not None:
            return min(MAX_CIRCULATING_NAHS, int(v))
    if has_rune_tag and obj.get("amount") is not None:
        return 0

    runes, tot = obj.get("runes"), 0
    if isinstance(runes, dict):
        for rk, rv in runes.items():
            if _is_nah_rune_tag(rk):
                tot += safe_nonneg_int(rv.get("amount") if isinstance(rv, dict) else rv) or 0
    elif isinstance(runes, list):
        for ent in runes:
            if isinstance(ent, dict) and (_is_nah_rune_tag(ent.get("rune_id")) or _is_nah_rune_tag(ent.get("rune"))):
                raw_a = ent.get("amount") if ent.get("amount") is not None else ent.get("nah_amount")
                tot += safe_nonneg_int(raw_a) or 0
    return min(MAX_CIRCULATING_NAHS, tot)


def extract_node_tip_height(obj):
    if not isinstance(obj, dict):
        return int(v) if (v := safe_nonneg_int(obj)) is not None else 0
    keys = (
        "synced_height", "synced_block", "tip_height", "block_height",
        "height", "nah_tip", "btc_tip", "best_block_height",
        "last_indexed_block", "sync_height", "blocks", "chain_tip",
    )
    dicts = [obj] + [
        obj[sub_k] for sub_k in ("status", "data", "result", "indexer", "chain")
        if isinstance(obj.get(sub_k), dict)
    ]
    for d in dicts:
        for k in keys:
            v = safe_nonneg_int(d.get(k))
            if v is not None and v > 0:
                return int(v)
    return 0


def normalize_nah_core_address(addr):
    return addr.strip().lower() if (isinstance(addr, str) and decode_p2tr_address(addr) is not None) else ""


def parse_package_broadcast_result(raw_json_str, expected_tx_count=2):
    obj = json_loads_or(str(raw_json_str or "").strip(), None)
    if obj is None:
        return ("UNKNOWN", sanitize_log_str(raw_json_str, 120))
    if not isinstance(obj, dict):
        return ("UNKNOWN", "Invalid priority fee-bump response")
    msg = str(obj.get("package_msg") or obj.get("status") or "").strip().lower()
    tx_res = obj.get("tx-results") if isinstance(obj.get("tx-results"), dict) else {}
    errs = [str(v.get("error")) for v in tx_res.values() if isinstance(v, dict) and v.get("error")]
    if not errs and (msg in ("success", "accepted", "ok") or (tx_res and len(tx_res) >= int(expected_tx_count))):
        return ("ACCEPTED", "")
    err_s = "; ".join(errs) if errs else str(obj.get("error") or obj.get("package_msg") or "")
    return ("REJECTED" if err_s else "UNKNOWN"), sanitize_log_str(err_s, 140)


def pack_sat_input_meta(row):
    tx_l, vo_i = str(row["txid"]).strip().lower(), int(row["vout"])
    raw_op = str(_rt_get(row, "outpoint", "")).strip().lower()
    return {
        "outpoint": (raw_op if raw_op else f"{tx_l}:{vo_i}"),
        "txid": tx_l,
        "vout": vo_i,
        "sats_value": int(row["sats_value"]),
        "confirmed_l1": int(_rt_get(row, "confirmed_l1", 1)),
        "origin_id": str(_rt_get(row, "origin_id", "")),
    }


def pack_vault_input_meta(row):
    return {
        **pack_sat_input_meta(row),
        "nah_amount": int(row["nah_amount"]),
        "mempool_depth": int(_rt_get(row, "mempool_depth", 0)),
        "trusted_internal": int(_rt_get(row, "trusted_internal", 1)),
    }


def unpack_treasury_meta_json(raw_json):
    """Unpacks (nah_input_metas, sat_input_metas) from a vault_txs.parent_meta_json payload."""
    pm = json_loads_or(raw_json, None)
    if not isinstance(pm, dict):
        return [], []
    nah_metas = [it for it in (pm.get("nah_inputs") or ()) if isinstance(it, dict)]
    if isinstance(pm.get("lump"), dict):
        nah_metas.append(pm["lump"])
    return nah_metas, [it for it in (pm.get("sats") or ()) if isinstance(it, dict)]


def project_channel_fields(row, fields=PUBLIC_CHANNEL_FIELDS):
    return {k: row[k] for k in fields if k in row.keys()}


def format_wallet_htlc_route(row, *, inbound=False):
    out = project_row(
        row,
        ("route_id", "payment_hash_hex", "recipient_channel_id", "dest_station_url", "route_status"),
        ("amount_nah", "created_at"),
        lock_ack_issued=route_has_lock_ack(row),
    )
    if inbound:
        out["sender_address"] = str(row["sender_address"])
        out["cltv_expiry"] = effective_route_downstream_cltv(row)
        if row["forward_envelope_json"]:
            out["forward_envelope"] = json_loads_or(row["forward_envelope_json"], {})
    else:
        out["recipient_address"] = str(row["recipient_address"])
        out["operator_fee_nah"] = int(row["fee_nah"])
        out["upstream_cltv"] = int(row["upstream_cltv"])
        out["downstream_cltv"] = int(row["downstream_cltv"])
    return out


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


def _filter_txid_candidate_list(arr):
    if not isinstance(arr, list):
        return []
    return [
        {**it, "txid": str(it["txid"]).lower()}
        for it in arr
        if isinstance(it, dict) and is_hex64(it.get("txid"))
    ]


def _dedup_tail_candidates(existing_items, new_entry):
    tx_l = str(new_entry["txid"]).strip().lower()
    items = [c for c in existing_items if c["txid"] != tx_l]
    items.append({**new_entry, "txid": tx_l})
    return items[-MAX_CHANGE_CANDIDATES:]


def parse_change_candidates_json(raw_json):
    return _filter_txid_candidate_list(json_loads_or(raw_json, None))


def append_change_candidate_json(existing_json, entry_dict):
    rec = {
        "txid": str(entry_dict["txid"]).strip().lower(),
        "vault_nah_out": entry_dict.get("vault_nah_out"),
        "vault_sat_out": entry_dict.get("vault_sat_out"),
    }
    if entry_dict.get("station_fee_sats") is not None:
        rec["station_fee_sats"] = max(0, int(entry_dict["station_fee_sats"]))
    return compact_json(_dedup_tail_candidates(parse_change_candidates_json(existing_json), rec))


def parse_refund_candidates_json(raw_json):
    obj = json_loads_or(raw_json, None)
    arr = obj.get("refund_candidates") if isinstance(obj, dict) else obj
    return [
        {"txid": it["txid"], "fee_sats": int(it.get("fee_sats", 0))}
        for it in _filter_txid_candidate_list(arr)
    ]


def append_refund_candidate_json(existing_json, ref_txid, fee_sats, funding_address=""):
    prev_obj = json_loads_or(existing_json, None)
    prev_addr = (
        prev_obj["funding_address"].strip().lower()
        if (isinstance(prev_obj, dict) and isinstance(prev_obj.get("funding_address"), str))
        else ""
    )
    eff_addr = str(funding_address or prev_addr or "").strip().lower()
    items = _dedup_tail_candidates(
        parse_refund_candidates_json(existing_json),
        {"txid": str(ref_txid).strip().lower(), "fee_sats": int(fee_sats)},
    )
    payload = {"refund_candidates": items}
    if eff_addr:
        payload["funding_address"] = eff_addr
    return compact_json(payload)


def _opt_query_int(query_params, key, label, min_val, max_val, default):
    q = query_params if isinstance(query_params, dict) else {}
    raw = q.get(key)
    return parse_strict_int(raw, label, min_val, max_val) if raw not in (None, "") else int(default)


def parse_peers_page_params(query_params):
    return (
        _opt_query_int(query_params, "limit", "Page limit", 1, MAX_PEERS_PAGE_LIMIT, DEFAULT_PEERS_PAGE_LIMIT),
        _opt_query_int(query_params, "offset", "Page offset", 0, 1_000_000, 0),
    )


def parse_peers_filter_amount_nah(query_params):
    return _opt_query_int(query_params, "amount_nah", "Minimum free nah", 0, MAX_CIRCULATING_NAHS, 0)


def parse_sat_hints_query(raw_hints_csv):
    if not raw_hints_csv:
        return []
    return normalize_bond_utxo_hints([p.strip() for p in str(raw_hints_csv).split(",") if p.strip()], max_hints=32)


def format_reserve_deficit_note(deficit_nah):
    return (
        f"URGENT: Deposit at least {max(1, int(deficit_nah)):,} nah to the Station Vault immediately "
        f"to restore 100% 1-for-1 user Pocket backing."
    )


def evaluate_vault_reserve_status(
    eff_v, tot_l, u_sats, mem_sats, cfg=None, had_activity_fn=None
):
    """Evaluates Vault backing, BTC fee-reserve & Day-1 onboarding status -> (status_code, status_note)."""
    eff_v_i, tot_l_i = int(eff_v), int(tot_l)
    if eff_v_i < tot_l_i:
        return ("RESERVE_DEFICIT", format_reserve_deficit_note(tot_l_i - eff_v_i))

    u_i, m_i = int(u_sats), int(mem_sats)
    low_sats = max(VAULT_EMERGENCY_SATS, cfg_default(cfg, "low_usable_sats_alert"))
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

    free_n = eff_v_i - tot_l_i
    low_nah = max(0, cfg_default(cfg, "low_free_nahs_alert"))
    if low_nah > 0 and free_n < low_nah:
        if eff_v_i == 0 and not had_act():
            return (
                "LOW_FREE_NAH",
                f"Plain-BTC fee reserve is ready ({u_i + m_i:,} sats) — send working nah liquidity (at least {low_nah:,} nah) to your Vault address to finish initial funding.",
            )
        return (
            "LOW_FREE_NAH",
            f"Free unallocated Vault nah ({free_n:,} nah) is below warning threshold ({low_nah:,} nah).",
        )

    if u_i < low_sats:
        return (
            "WARMING_UP",
            f"Vault maintenance transaction confirming on Bitcoin ({u_i:,} confirmed + {m_i:,} confirming plain sats) — full fee reserve activates at 3 confirmations (no deposit needed).",
        )
    return ("HEALTHY", "Station is healthy and harvesting hands-off.")


def resolve_station_operational_status(
    eff_vault_nah, total_liabilities_nah, indexer_synced,
    guard_ok, workers_ok, db_status="HEALTHY", db_note="",
):
    """Resolves (solvent, status_code, status_note) identically across /info and /healthz."""
    eff_v, tot_l = int(eff_vault_nah), int(total_liabilities_nah)
    solvent = bool(eff_v >= tot_l)
    if not solvent:
        st_code = "RESERVE_DEFICIT"
        st_note = (
            str(db_note)
            if (db_status == "RESERVE_DEFICIT" and db_note)
            else format_reserve_deficit_note(tot_l - eff_v)
        )
    elif not indexer_synced:
        st_code, st_note = "SYNCING_EXPLORER", "Station is catching up with the latest Bitcoin block."
    elif not guard_ok or not workers_ok:
        st_code, st_note = "WATCHER_REFRESHING", "Station background Bitcoin safety watcher is refreshing."
    else:
        st_code = str(db_status or "HEALTHY")
        st_note = str(db_note or "Station is healthy and harvesting hands-off.")
    return solvent, st_code, st_note


def format_station_info_payload(
    cfg, now_ts, channel_pubkey32, vault_address, cold_address,
    indexer_synced, guard_ok, stats, fee_snap=None, loop_health=None,
    por_tree=None,
):
    """Formats canonical /station/v1/info directly from unified query_dashboard_stats() metrics."""
    workers_ok = bool((loop_health or {}).get("workers_healthy", True))
    solvent, st_code, st_note = resolve_station_operational_status(
        stats["vault_nahs"], stats["pocket_liabilities_nahs"],
        indexer_synced, guard_ok, workers_ok,
        db_status=stats.get("status", "HEALTHY"),
        db_note=stats.get("status_note", ""),
    )

    surge_bps = int(stats.get("sponsored_surge_bps", SURGE_BASE_BPS))
    sync_mode = str(getattr(cfg, "sync_mode", "") or "")

    payload = {
        "station_version": STATION_VERSION,
        "server_unix_time": int(now_ts),
        "status": st_code,
        "status_note": st_note,
        "public_url": cfg.public_url,
        "announced_beacon_url": str(stats.get("announced_beacon_url") or ""),
        "cold_wallet_url": cfg.cold_wallet_url,
        "channel_station_pubkey": bytes(channel_pubkey32).hex(),
        "channel_station_address": encode_bech32m_p2tr(channel_pubkey32),
        "vault_address": vault_address,
        "cold_address": cold_address,
        "proof_of_reserves_solvent": solvent,
        "indexer_synced": bool(indexer_synced),
        "safety_guard_healthy": bool(guard_ok),
        "workers_healthy": workers_ok,
        **{k: int(stats.get(k, 0)) for k in _PUBLIC_INFO_INT_KEYS},
        "effective_new_pocket_floor_nah": stats.get("effective_new_pocket_floor_nah"),
        "por_lease_headroom": stats.get("por_lease_headroom", {}),
        "bond_utxo_hints": list(stats.get("bond_utxo_hints") or ()),
        "por_root": dict(por_tree or {}),
        "fee_schedule": cfg.fee_schedule_dict(surge_bps=surge_bps),
        "treasury_policy": cfg.treasury_policy_dict(),
        "feerates_sat_vb": dict(fee_snap or {}),
    }
    if sync_mode:
        payload["sync_mode"] = sync_mode
    return payload


__all__ = [
    "BoundedLRUBuckets", "DEFAULT_FALLBACK_MEMPOOL_API",
    "DEFAULT_MAX_HTTP_WORKERS", "DEFAULT_PROXY_IP_HEADER",
    "DEFAULT_STATION_DB_PATH", "DEFAULT_STATION_HOST",
    "DEFAULT_STATION_KEY_PATH", "DEFAULT_STATION_PORT",
    "MAX_CHANGE_CANDIDATES", "MuSigSessionPool", "PEER_MAX_CONSEC_FAILS",
    "SURGE_DECAY_HALF_LIFE_SEC", "SURGE_MAX_BPS", "SURGE_RATCHET_STEP_BPS",
    "ScopedNonceReplayRing", "StationConfig",
    "allocate_capped_runestone_outputs", "append_change_candidate_json",
    "append_refund_candidate_json", "append_unique_urls",
    "build_l1_beacon_opret_spk", "cfg_default", "cfg_val", "check_rate_limit",
    "check_vault_sat_spend_floors", "clamp_carrier_fee_sats", "clamp_feerate",
    "clean_endpoint", "compact_json", "compute_cold_sweep_surplus",
    "compute_dynamic_pocket_floor_nah", "compute_fee_summary",
    "compute_full_sweep_send_terms", "compute_htlc_cancel_settlement",
    "compute_operator_fee_nah", "compute_outbound_channel_htlc_min_delta",
    "compute_pocket_send_fee_nah", "compute_por_empty_root_hash",
    "compute_por_lease_headroom_nah", "compute_por_root_digest",
    "compute_refund_vtx_id", "compute_required_vault_sat_change",
    "compute_sponsored_exit_quote", "compute_sponsored_fee_nah",
    "compute_station_auth_digest", "decay_sponsored_surge_bps",
    "decode_nah_payment_uri", "effective_channel_close_fee_sats",
    "effective_channel_fee_ppm", "effective_dual_open_fee_sats",
    "effective_min_channel_htlc_nah", "effective_pocket_exit_fee_sats",
    "effective_route_downstream_cltv", "enforce_channel_nah_cap",
    "enforce_payment_nah_cap", "evaluate_bridge_quote_window",
    "evaluate_outbound_htlc_cancel_readiness",
    "evaluate_vault_reserve_status", "extract_json_block_height",
    "extract_l1_beacon_station_url", "extract_nah_amount",
    "extract_node_tip_height", "extract_utxo_txid_vout",
    "format_reserve_deficit_note", "format_station_info_payload",
    "format_transfer_record", "format_wallet_htlc_route",
    "is_acked_bridge_timeout_route", "is_inbound_grant_reclaim_eligible",
    "is_loopback_peer", "is_pocket_htlc_refund_ready",
    "is_restricted_ip_address", "json_loads_or", "load_station_config",
    "lru_put_bounded", "match_vout_entry", "max_send_for_budget",
    "meets_peer_directory_bond", "nah_out_meta", "normalize_bond_utxo_hints",
    "normalize_nah_core_address", "normalize_optional_peer_url",
    "normalize_peer_station_url", "normalize_rate_limit_ip",
    "pack_sat_input_meta", "pack_vault_input_meta",
    "parse_change_candidates_json", "parse_env_file", "parse_ip_literal",
    "parse_opt_bool_flag", "parse_opt_hex", "parse_opt_p2tr",
    "parse_opt_quoted_fee_nah", "parse_package_broadcast_result",
    "parse_packed_sat_ops", "parse_peers_filter_amount_nah",
    "parse_peers_page_params", "parse_pocket_auth_nonce",
    "parse_refund_candidates_json", "parse_sat_hints_query",
    "parse_strict_json", "parse_user_outpoint_list",
    "plan_channel_pocket_refill", "plan_htlc_collapse_transition",
    "project_channel_fields", "project_row", "ratchet_sponsored_surge_bps",
    "reload_station_config", "render_station_env_text",
    "resolve_carrier_peel_threshold_sats", "resolve_connector_down_cltv",
    "resolve_db_and_key_paths", "resolve_pocket_send_fees",
    "resolve_relative_to_env", "resolve_station_operational_status",
    "resolve_utxo_confs", "route_has_lock_ack", "route_upstream_cltv_gap",
    "safe_nonneg_int", "safe_pos_float", "sanitize_log_str", "sat_out_meta",
    "score_station_candidate", "sign_bridge_quote", "sign_ephemeral_receipt",
    "sign_htlc_invoice", "sign_htlc_lock_ack", "sign_payment_receipt",
    "sign_peer_announcement", "sign_vault_bind_proof", "unix_ts",
    "unpack_treasury_meta_json", "unpulled_route_hold_remaining_sec",
    "validate_ceremony_fee_sats", "validate_inbound_htlc_cltv",
    "validate_lock_ack_cltv_lead", "validate_outbound_htlc_cltv",
    "validate_peer_info_payload", "validate_stateless_pocket_fee_range",
    "vault_bond_sats_ok", "verify_bridge_quote", "verify_htlc_lock_ack",
    "verify_htlc_preimage", "verify_htlc_target_auth",
    "verify_payment_receipt", "verify_peer_announcement",
    "verify_por_root_envelope", "verify_por_timestamp_fresh",
    "verify_recipient_htlc_invoice_payload", "verify_schnorr_auth_payload",
    "verify_user_auth_address", "verify_vault_bind_proof",
]


if __name__ == "__main__":
    print(f"nah_back_rules.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
