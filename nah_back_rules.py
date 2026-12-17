#!/usr/bin/env python3
"""nah_back_rules.py (v8.0 — Policy Defaults, StationConfig, Fee/CLTV Math, URI & Mesh Rules)
Stateless config/.env hot-reload, fee/surge/sweep/CLTV/pocket/bridge rules, QR URIs & mesh policy."""

import collections
import ipaddress
import json
import math
import os
import threading
import time
import urllib.parse

from nah_back_keys import (
    AUTH_MAX_FUTURE_SKEW_SEC, BEACON_ADDRESS, BRIDGE_MIN_CLTV_GAP,
    BRIDGE_PICKUP_TTL_SECONDS, BRIDGE_POCKET_ACK_SAFETY_BLOCKS,
    BRIDGE_QUOTE_DOMAIN_TAG, BRIDGE_QUOTE_MAX_TTL_SEC,
    BRIDGE_SAFE_FORWARD_SECONDS, CARRIER_PEEL_LOW_RESERVE_SATS,
    CARRIER_PEEL_STEADY_SATS, DEFAULT_COLD_ADDRESS, EXTERNAL_CARRIER_SATS,
    HTLC_CHANNEL_MIN_CLTV_GAP, HTLC_POCKET_MIN_CLTV_GAP,
    INBOUND_HTLC_CLTV_DELTA, INTERNAL_CARRIER_SATS,
    LOCAL_LOCK_ACK_MAX_CLTV_DELTA, LOCK_ACK_MIN_CLTV_LEAD_BLOCKS,
    MAX_CIRCULATING_NAHS, MAX_DUAL_OPEN_FEE_SATS, MAX_EPOCH_OR_NONCE,
    MAX_FEERATE_SAT_VB, MAX_HTLC_HOLD_FEE_NAH, MAX_L1_EXIT_FEE_SATS,
    MAX_OUTBOUND_CLTV_DELTA, MAX_PEERS_PAGE_LIMIT, MAX_SAFE_FEE_SATS,
    MAX_SATS_SUPPLY, MAX_SEND_FEE_PPM, MAX_SPLIT_PACKETS,
    MAX_SPONSORED_NAH_PER_KSAT, MIN_CLOSE_FEE_SATS,
    MIN_RELAY_FEERATE_SAT_VB, MIN_WITHDRAW_FEE_SATS,
    OFFCHAIN_SETTLE_CLTV_BUFFER, OUTBOUND_HTLC_CLTV_DELTA,
    PEER_ANNOUNCE_DOMAIN_TAG, PEER_ANNOUNCE_TTL_SEC, RUNE_BLOCK,
    STATION_VERSION, SURGE_BASE_BPS, VAULT_EMERGENCY_SATS,
    allocate_runestone_nah_outputs, append_unique_urls, assert_not_symlink,
    clean_hex64, compact_json, confirmed_depth, decode_p2tr_address,
    encode_bech32m_p2tr, extract_utxo_txid_vout, is_hex64, json_loads_or,
    lru_put_bounded, normalize_bond_utxo_hints, normalize_optional_peer_url,
    normalize_p2tr_address, normalize_peer_station_url, outpoint_dict,
    parse_epoch_int, parse_ip_literal, parse_opt_hex, parse_strict_hex,
    parse_strict_int, project_row, require_fresh_timestamp,
    require_json_dict, require_schnorr_sig, resolve_safe_path,
    safe_nonneg_int, safe_pos_float, sanitize_log_str, schnorr_sign, sha256,
    tagged_protocol_digest, unix_ts, validate_distinct_user_p2tr,
    verify_htlc_preimage, verify_por_root_envelope,
    verify_recipient_htlc_invoice_payload, xonly_pubkey_from_priv,
)

# ==============================================================================
# CONFIGURABLE DEFAULTS, TREASURY BOUNDS, RETENTION & DIRECTORY CONSTANTS
# ==============================================================================
HTTP_SCHEME = "http://"
HTTPS_SCHEME = "https://"

DEFAULT_ENV_FILE = "nah_station.env"
DEFAULT_STATION_HOST = "127.0.0.1"
DEFAULT_STATION_PORT = 8090
DEFAULT_MAX_HTTP_WORKERS = 32
DEFAULT_STATION_DB_PATH = "nah_station.sqlite"
DEFAULT_STATION_KEY_PATH = "nah_station.key"
DEFAULT_PROXY_IP_HEADER = "CF-Connecting-IP"

DEFAULT_NAH_CORE_DB = "nah_core_pruned.sqlite"
DEFAULT_BTC_RPC_URL = f"{HTTP_SCHEME}127.0.0.1:8332"
DEFAULT_EXPLORER_API = f"{HTTPS_SCHEME}api.nahkahmotors.com"
DEFAULT_FALLBACK_MEMPOOL_API = f"{HTTPS_SCHEME}mempool.space/api"
DEFAULT_COLD_WALLET_URL = f"{HTTPS_SCHEME}nahkahmotors.com"
DEFAULT_SEED_PEERS = (f"{HTTPS_SCHEME}station.nahkahmotors.com",)

DEFAULT_SEND_FEE_PPM = 1
DEFAULT_DUAL_OPEN_FEE_SATS = 330
DEFAULT_L1_EXIT_FEE_SATS = 330
DEFAULT_HTLC_HOLD_FEE_NAH = 1
DEFAULT_MAX_BRIDGE_JAM_FEE_NAH = 100_000
DEFAULT_SPONSORED_NAH_PER_KSAT = 0
DEFAULT_SPONSORED_MAX_FEERATE = 25.0

DEFAULT_MIN_TRANSFER_NAH = 100
DEFAULT_MIN_CHANNEL_HTLC_NAH = 10_000
DEFAULT_MIN_L1_WITHDRAW_NAH = 100_000
DEFAULT_MIN_POCKET_BALANCE_NAH = 100_000
DEFAULT_MAX_POCKET_NAHS = 100_000_000_000
DEFAULT_MAX_PAYMENT_NAHS = 100_000_000_000
DEFAULT_MAX_CHANNEL_NAHS = 1_000_000_000_000
DEFAULT_MIN_INBOUND_GRANT_NAHS = 10_000_000
DEFAULT_MAX_INBOUND_GRANT_NAHS = 100_000_000_000
DEFAULT_MAX_ACTIVE_POCKETS = 100_000
DEFAULT_MAX_ACTIVE_USER_CHANNELS = 8

DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH = 10_000
DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN = 20
DEFAULT_WALLET_TX_LIMIT_PER_MIN = 60
DEFAULT_MAX_TRANSFERS_RING_BUFFER = 100_000
DEFAULT_PREP_LOCK_SECONDS = 120

DEFAULT_VAULT_KEEP_SATS = 100_000
DEFAULT_COLD_SWEEP_MIN_SATS = 25_000
DEFAULT_MIN_NAH_SWEEP_GAS_SATS = 60_000
DEFAULT_VAULT_KEEP_NAHS = 100_000_000_000
DEFAULT_COLD_SWEEP_MIN_NAHS = 1_000_000_000
DEFAULT_COLD_SWEEP_MAX_FEERATE = 5.0
DEFAULT_AUTO_SPLIT_MAX_FEERATE = 5.0
DEFAULT_BOOTSTRAP_SPLIT_MAX_FEERATE = 15.0

DEFAULT_MIN_POR_RESERVE_BPS = 1_000
DEFAULT_TARGET_VAULT_PACKETS = 6
DEFAULT_TARGET_SAT_UTXOS = 4
DEFAULT_MIN_LUMP_SPLIT_NAHS = 100_000_000
DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS = 1_000_000_000
DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS = 5_000
DEFAULT_LOW_FREE_NAHS_ALERT = 100_000_000
DEFAULT_LOW_USABLE_SATS_ALERT = 50_000

DEFAULT_DEPLETED_CHANNEL_RECLAIM_BPS = 9_000
DEFAULT_DEPLETED_CHANNEL_IDLE_SECONDS = 7 * 86_400
DEFAULT_ZERO_VOLUME_GRANT_IDLE_SECONDS = 3 * 86_400
DEFAULT_GRANT_VOLUME_RECLAIM_BPS = 2_500
DEFAULT_INBOUND_IDLE_RECLAIM_SECONDS = 14 * 86_400

DEFAULT_MIN_PEER_BOND_NAHS = 100_000_000
DEFAULT_MIN_PEER_BOND_SATS = 50_000
DEFAULT_PEER_GOSSIP_INTERVAL_SEC = 120
DEFAULT_MAX_TRACKED_PEERS = 25_000
DEFAULT_MAX_STICKY_PEERS = 32
DEFAULT_PEERS_PAGE_LIMIT = 100
DEFAULT_MAX_TRACKED_BRIDGES = 5_000
DEFAULT_MAX_BRIDGES_PER_DEST = 16
DEFAULT_MAX_BRIDGES_PER_ADDRESS = 8

HTTP_GET_BASE_LIMIT_PER_MIN = 360
HTTP_POST_BASE_LIMIT_PER_MIN = 180
MAX_SPENT_DEPOSIT_REGISTER_CONFS = 1_008

PRESIGNED_TTL_SECONDS = 900
EVICTION_PENALTY_SECONDS = 900
EXPIRED_PREP_COOLDOWN_SECONDS = 300
CANCEL_WITHDRAW_COOLDOWN_SECONDS = 30
CANCEL_DUAL_OPEN_COOLDOWN_SECONDS = 30
SINGLE_OPEN_MISSING_TTL_SECONDS = 1_800
REORG_WATCH_WINDOW_SECONDS = 7_200
BLACKLIST_RECHECK_INTERVAL_SECONDS = 3_600
BLACKLIST_CHECK_BATCH_LIMIT = 64
ABANDONED_BLACKLIST_PRUNE_SECONDS = 7 * 86_400
MICRO_RECEIPT_RETENTION_SECONDS = 7 * 86_400
TERMINAL_RETENTION_SECONDS = 30 * 86_400

PEER_MAX_CONSEC_FAILS = 3
PEER_MIN_REANNOUNCE_SECONDS = 60
PEER_STALE_MAX_AGE_SECONDS = 3 * 86_400
MAX_GOSSIP_PROBES_PER_CYCLE = 8
SURGE_RATCHET_STEP_BPS = 1_500
SURGE_MAX_BPS = 100_000
SURGE_DECAY_HALF_LIFE_SEC = 300
MAX_CHANGE_CANDIDATES = 16

_DISABLED_TOKENS = frozenset(("", "none", "off", "false", "disabled", "0"))
_BOOL_TRUE = frozenset(("1", "true", "yes", "on"))
_BOOL_FALSE = frozenset(("0", "false", "no", "off", ""))
_PEER_HEALTH_REASONS = (
    ("proof_of_reserves_solvent", "Peer Station Vault backing is below 1-for-1 user Pocket balances"),
    ("indexer_synced", "Peer Station is not synced to the latest Bitcoin block yet"),
    ("safety_guard_healthy", "Peer Station background Bitcoin watcher is not ready"),
    ("workers_healthy", "Peer Station background service is not ready"),
)
_PEER_ROW_STR_KEYS = ("station_url", "channel_pubkey_hex", "channel_station_address", "vault_address")
_PEER_ROW_INT_KEYS = (
    "send_fee_ppm", "dual_open_fee_sats", "l1_exit_fee_sats", "free_unallocated_nahs",
    "confirmed_bond_nahs", "confirmed_bond_sats", "fail_count", "verified_at",
)
_BRIDGE_QUOTE_STR_KEYS = (
    "bridge_id", "bridge_address", "bridge_pubkey_hex",
    "source_station_url", "dest_station_url", "schnorr_sig_hex",
)
_BRIDGE_QUOTE_INT_KEYS = ("fee_ppm", "min_amount_nah", "max_amount_nah", "timestamp", "expires_at")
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


def _rt_get(row, key, default=None):
    keys = row.keys() if hasattr(row, "keys") else row
    return row[key] if (key in keys and row[key] is not None) else default


def _parse_block_height_int(val, label):
    return parse_strict_int(val, label, RUNE_BLOCK, 10_000_000)


def _route_is_settled(rt_row):
    return bool(
        str(_rt_get(rt_row, "preimage_hex", "")).strip()
        or str(_rt_get(rt_row, "route_status", "")).strip().upper() == "SETTLED"
    )


# === 1. SANITIZERS, ENDPOINT VALIDATORS, RATE BUCKETS & STATIONCONFIG ===
def clean_endpoint(raw_val):
    s = str(raw_val or "").strip()
    return "" if s.lower() in _DISABLED_TOKENS else s.rstrip("/")


def lock_expiry_cutoffs(now_ts, dual_lock_sec=DEFAULT_PREP_LOCK_SECONDS):
    ts = int(now_ts)
    return ts, ts - int(dual_lock_sec), ts - PRESIGNED_TTL_SECONDS


def clamp_feerate(feerate_sat_vb, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, default=None):
    raw = safe_pos_float(feerate_sat_vb, default) if default is not None else float(feerate_sat_vb)
    return min(
        MAX_FEERATE_SAT_VB,
        max(MIN_RELAY_FEERATE_SAT_VB, float(min_relay_feerate), float(raw)),
    )


def clamp_carrier_fee_sats(fee_sats):
    f = int(fee_sats or 0)
    return 0 if f < INTERNAL_CARRIER_SATS else f


def parse_opt_quoted_fee_nah(body):
    if not isinstance(body, dict) or body.get("signed_fee_nah") is None:
        return None
    return parse_strict_int(body.get("signed_fee_nah"), "Quoted fee", 0, MAX_CIRCULATING_NAHS)


def parse_pocket_auth_nonce(body_or_val):
    raw = body_or_val.get("auth_nonce") if isinstance(body_or_val, dict) else body_or_val
    return parse_epoch_int(raw, "Pocket step number")


def parse_opt_bool_flag(val, field_name="Option", allow_str=False):
    if val is None:
        return False
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if allow_str or low in ("true", "false", "1", "0", ""):
            if low in _BOOL_TRUE:
                return True
            if low in _BOOL_FALSE:
                return False
    raise ValueError(f"{field_name} must be true or false")


def _reject_json_constant(tok):
    raise ValueError(f"Invalid number in request ({sanitize_log_str(tok, 16)})")


def parse_strict_json(raw_bytes_or_str):
    if isinstance(raw_bytes_or_str, (bytes, bytearray, memoryview)):
        try:
            txt = bytes(raw_bytes_or_str).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Request body must be valid UTF-8 JSON") from exc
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
        raise ValueError(f"Invalid request format: {sanitize_log_str(exc, 80)}") from exc
    return require_json_dict(obj)


def normalize_rate_limit_ip(raw_ip):
    """Collapses IPv6 addresses to /64 prefixes so subnet rotation cannot evade rate limits."""
    ip_obj = parse_ip_literal(raw_ip)
    if ip_obj is None:
        return sanitize_log_str(raw_ip, 64).lower() or "unknown"
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj.exploded
    net64 = ipaddress.IPv6Network((ip_obj, 64), strict=False)
    return f"{net64.network_address.compressed}/64"


def resolve_client_ip(raw_peer_ip, headers, cfg):
    """Resolves client IP from a trusted proxy allowlist when enabled."""
    peer_s = str(raw_peer_ip or "127.0.0.1").strip()
    if not getattr(cfg, "trust_proxy_headers", False):
        return peer_s
    peer_obj = parse_ip_literal(peer_s)
    if peer_obj is None or not any(peer_obj in net for net in getattr(cfg, "_trusted_proxy_nets", ())):
        return peer_s

    hdr_name = str(getattr(cfg, "proxy_ip_header", DEFAULT_PROXY_IP_HEADER) or DEFAULT_PROXY_IP_HEADER)
    raw_fwd = (headers.get(hdr_name) or headers.get("X-Forwarded-For") or "") if headers else ""
    if raw_fwd:
        first_hop = raw_fwd.split(",", 1)[0].strip()
        if parse_ip_literal(first_hop) is not None:
            return first_hop
    return peer_s


def parse_http_query_dict(query_str):
    if not query_str:
        return {}
    pairs = urllib.parse.parse_qsl(query_str, keep_blank_values=False, max_num_fields=32)
    return {str(k).strip(): str(v).strip() for k, v in pairs if str(k).strip()}


def compute_http_ip_rate_limit(cfg=None, *, is_post=False):
    """Scales per-IP HTTP rate ceilings live with WALLET_TX_LIMIT_PER_MIN while preserving defaults."""
    w_lim = max(1, int(cfg_or_default(cfg).wallet_tx_limit_per_min))
    if is_post:
        return max(HTTP_POST_BASE_LIMIT_PER_MIN, w_lim * 3)
    return max(HTTP_GET_BASE_LIMIT_PER_MIN, w_lim * 6)


class BoundedLRUBuckets:
    """Thread-safe 60-second sliding token bucket map with bounded LRU memory."""

    def __init__(self, max_keys=16_384, window_sec=60.0):
        self._max = max(64, int(max_keys))
        self._win = max(1.0, float(window_sec))
        self._lock = threading.Lock()
        self._map = collections.OrderedDict()

    def check_and_record(self, key, limit_per_min):
        cap, k, now_m = max(1, int(limit_per_min)), str(key or "anon"), time.monotonic()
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


class ConfigHolderMixin:
    """Thread-safe runtime StationConfig holder shared by node, guard & bank coordinators."""

    def _init_config_holder(self, cfg=None):
        self._cfg_lock = threading.RLock()
        self._cfg = cfg

    @property
    def cfg(self):
        with self._cfg_lock:
            return self._cfg

    @cfg.setter
    def cfg(self, new_cfg):
        with self._cfg_lock:
            self._cfg = new_cfg

    def _get_cfg(self):
        with self._cfg_lock:
            return cfg_or_default(self._cfg)

    def update_config(self, new_cfg):
        with self._cfg_lock:
            self._cfg = new_cfg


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

_HOT_CONFIG_SECTIONS = (
    (
        (
            "# --- BLOCK 2: HOT-RELOADED IDENTITY, APPRECIATION, FEE & TREASURY CONSTANTS ---",
            "# Saving edits below applies automatically within 20 seconds with ZERO restarts.",
            "# Scale nah-denominated bounds down as nah appreciates against sat (1M nahs/sat -> 3 sats/nah).",
        ),
        (
            ("cold_address", "custom", DEFAULT_COLD_ADDRESS),
            ("public_url", "custom", ""),
            ("cold_wallet_url", "custom", DEFAULT_COLD_WALLET_URL),
            ("seed_peers", "custom", DEFAULT_SEED_PEERS),
            ("peer_gossip_interval_sec", "int", DEFAULT_PEER_GOSSIP_INTERVAL_SEC, 15, 86_400),
        ),
    ),
    (
        ("# Fee Schedule:",),
        (
            ("send_fee_ppm", "int", DEFAULT_SEND_FEE_PPM, 0, MAX_SEND_FEE_PPM),
            ("dual_open_fee_sats", "ceremony_fee", DEFAULT_DUAL_OPEN_FEE_SATS, MAX_DUAL_OPEN_FEE_SATS),
            ("l1_exit_fee_sats", "ceremony_fee", DEFAULT_L1_EXIT_FEE_SATS, MAX_L1_EXIT_FEE_SATS),
            ("htlc_hold_fee_nah", "int", DEFAULT_HTLC_HOLD_FEE_NAH, 0, MAX_HTLC_HOLD_FEE_NAH),
            ("max_bridge_jam_fee_nah", "int", DEFAULT_MAX_BRIDGE_JAM_FEE_NAH, 0, MAX_CIRCULATING_NAHS),
            ("sponsored_nah_per_ksat", "int", DEFAULT_SPONSORED_NAH_PER_KSAT, 0, MAX_SPONSORED_NAH_PER_KSAT),
            ("sponsored_max_feerate", "feerate", DEFAULT_SPONSORED_MAX_FEERATE),
            ("min_relay_feerate", "feerate", MIN_RELAY_FEERATE_SAT_VB),
        ),
    ),
    (
        ("# Micro-Transaction & Account Bounds:",),
        (
            ("min_transfer_nah", "int", DEFAULT_MIN_TRANSFER_NAH, 1, MAX_CIRCULATING_NAHS, True),
            ("min_channel_htlc_nah", "int", DEFAULT_MIN_CHANNEL_HTLC_NAH, 1, MAX_CIRCULATING_NAHS, True),
            ("min_l1_withdraw_nah", "int", DEFAULT_MIN_L1_WITHDRAW_NAH, 1, MAX_CIRCULATING_NAHS, True),
            ("min_pocket_balance_nah", "int", DEFAULT_MIN_POCKET_BALANCE_NAH, 1, MAX_CIRCULATING_NAHS, True),
            ("max_pocket_nahs", "int", DEFAULT_MAX_POCKET_NAHS, "min_pocket_balance_nah", MAX_CIRCULATING_NAHS, True),
            ("max_payment_nahs", "int", DEFAULT_MAX_PAYMENT_NAHS, "min_transfer_nah", MAX_CIRCULATING_NAHS, True),
            ("max_channel_nahs", "int", DEFAULT_MAX_CHANNEL_NAHS, "min_transfer_nah", MAX_CIRCULATING_NAHS, True),
            ("min_inbound_grant_nahs", "int", DEFAULT_MIN_INBOUND_GRANT_NAHS, 1, "max_channel_nahs", True),
            ("max_inbound_grant_nahs", "int", DEFAULT_MAX_INBOUND_GRANT_NAHS, "min_inbound_grant_nahs", "max_channel_nahs", True),
            ("max_active_pockets", "int", DEFAULT_MAX_ACTIVE_POCKETS, 1, 50_000_000, True),
            ("max_active_user_channels", "int", DEFAULT_MAX_ACTIVE_USER_CHANNELS, 1, 64, True),
            ("pocket_micro_tx_threshold_nah", "int", DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH, 1, MAX_CIRCULATING_NAHS),
            ("pocket_micro_tx_limit_per_min", "int", DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN, 1, 10_000),
            ("wallet_tx_limit_per_min", "int", DEFAULT_WALLET_TX_LIMIT_PER_MIN, 1, 10_000),
            ("max_transfers_ring_buffer", "int", DEFAULT_MAX_TRANSFERS_RING_BUFFER, 1_000, 10_000_000),
            ("prep_lock_seconds", "int", DEFAULT_PREP_LOCK_SECONDS, 30, 3_600),
        ),
    ),
    (
        ("# Vault Harvest, Splits, Directory Bond & Idle Grant Reclaim:",),
        (
            ("vault_keep_nahs", "int", DEFAULT_VAULT_KEEP_NAHS, 0, MAX_CIRCULATING_NAHS),
            ("cold_sweep_min_nahs", "int", DEFAULT_COLD_SWEEP_MIN_NAHS, 1, MAX_CIRCULATING_NAHS),
            ("vault_keep_sats", "int", DEFAULT_VAULT_KEEP_SATS, VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
            ("cold_sweep_min_sats", "int", DEFAULT_COLD_SWEEP_MIN_SATS, EXTERNAL_CARRIER_SATS, MAX_SATS_SUPPLY),
            ("min_nah_sweep_gas_sats", "int", DEFAULT_MIN_NAH_SWEEP_GAS_SATS, VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
            ("cold_sweep_max_feerate", "feerate", DEFAULT_COLD_SWEEP_MAX_FEERATE),
            ("auto_split_max_feerate", "feerate", DEFAULT_AUTO_SPLIT_MAX_FEERATE),
            ("bootstrap_split_max_feerate", "feerate", DEFAULT_BOOTSTRAP_SPLIT_MAX_FEERATE),
            ("target_vault_packets", "int", DEFAULT_TARGET_VAULT_PACKETS, 1, MAX_SPLIT_PACKETS * 4, True),
            ("target_sat_utxos", "int", DEFAULT_TARGET_SAT_UTXOS, 1, MAX_SPLIT_PACKETS * 4, True),
            ("min_lump_split_nahs", "int", DEFAULT_MIN_LUMP_SPLIT_NAHS, 2, MAX_CIRCULATING_NAHS),
            ("min_economical_sweep_nahs", "int", DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS, 1, MAX_CIRCULATING_NAHS),
            ("max_urgent_subfloor_boost_sats", "int", DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, 0, MAX_SAFE_FEE_SATS),
            ("min_por_reserve_bps", "int", DEFAULT_MIN_POR_RESERVE_BPS, 0, 9_000, True),
            ("min_peer_bond_nahs", "int", DEFAULT_MIN_PEER_BOND_NAHS, 1, MAX_CIRCULATING_NAHS, True),
            ("min_peer_bond_sats", "int", DEFAULT_MIN_PEER_BOND_SATS, VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY, True),
            ("low_free_nahs_alert", "int", DEFAULT_LOW_FREE_NAHS_ALERT, 0, MAX_CIRCULATING_NAHS),
            ("low_usable_sats_alert", "int", DEFAULT_LOW_USABLE_SATS_ALERT, VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
            ("depleted_channel_reclaim_bps", "int", DEFAULT_DEPLETED_CHANNEL_RECLAIM_BPS, 5_000, 10_000),
            ("depleted_channel_idle_seconds", "int", DEFAULT_DEPLETED_CHANNEL_IDLE_SECONDS, 600, 365 * 86_400),
            ("zero_volume_grant_idle_seconds", "int", DEFAULT_ZERO_VOLUME_GRANT_IDLE_SECONDS, 600, 365 * 86_400),
            ("grant_volume_reclaim_bps", "int", DEFAULT_GRANT_VOLUME_RECLAIM_BPS, 100, 10_000),
            ("inbound_idle_reclaim_seconds", "int", DEFAULT_INBOUND_IDLE_RECLAIM_SECONDS, 600, 365 * 86_400),
        ),
    ),
    (
        (),
        (
            ("max_tracked_peers", "int", DEFAULT_MAX_TRACKED_PEERS, 16, 100_000),
            ("max_sticky_peers", "int", DEFAULT_MAX_STICKY_PEERS, 1, 512),
            ("max_tracked_bridges", "int", DEFAULT_MAX_TRACKED_BRIDGES, 16, 100_000),
            ("max_bridges_per_dest", "int", DEFAULT_MAX_BRIDGES_PER_DEST, 1, 256),
            ("max_bridges_per_address", "int", DEFAULT_MAX_BRIDGES_PER_ADDRESS, 1, 128),
        ),
    ),
)

_ALL_HOT_SPECS = tuple(spec for _, specs in _HOT_CONFIG_SECTIONS for spec in specs)
_HOT_RELOAD_FIELDS = tuple(spec[0] for spec in _ALL_HOT_SPECS)
_TREASURY_POLICY_KEYS = tuple(spec[0] for spec in _ALL_HOT_SPECS if len(spec) >= 6 and spec[5])


def _env_key_for_attr(attr_name):
    return _ENV_KEY_OVERRIDES.get(attr_name, attr_name.upper())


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
    *((comments, tuple(s[0] for s in specs)) for comments, specs in _HOT_CONFIG_SECTIONS if comments),
)


def _kw_str_or(kw, key, default=""):
    val = kw.get(key, default)
    return str(default if val is None else val).strip()


def _split_csv_or_seq(raw_val):
    items = raw_val.split(",") if isinstance(raw_val, str) else (raw_val or ())
    return [str(s).strip() for s in items if str(s).strip()]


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
    env = {}
    with open(abs_p, "r", encoding="utf-8") as f:
        for raw_line in f:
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
                cut = next(
                    (idx for idx, ch in enumerate(val) if ch == "#" and idx > 0 and val[idx - 1].isspace()),
                    None,
                )
                if cut is not None:
                    val = val[:cut].strip()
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

        raw_cold = _kw_str_or(kw, "cold_address", DEFAULT_COLD_ADDRESS) or DEFAULT_COLD_ADDRESS
        self.cold_address = (
            DEFAULT_COLD_ADDRESS
            if raw_cold.lower() == DEFAULT_COLD_ADDRESS
            else validate_distinct_user_p2tr(raw_cold, (BEACON_ADDRESS,), field_name="STATION_COLD_ADDRESS")
        )
        self.public_url = normalize_optional_peer_url(
            clean_endpoint(kw.get("public_url", "")),
            allow_loopback_http=self.allow_loopback_peers,
        )
        self.cold_wallet_url = _kw_str_or(kw, "cold_wallet_url", DEFAULT_COLD_WALLET_URL) or DEFAULT_COLD_WALLET_URL
        self.seed_peers = tuple(append_unique_urls(
            [],
            (
                normalize_peer_station_url(s_u, allow_loopback_http=self.allow_loopback_peers)
                for s_u in _split_csv_or_seq(kw.get("seed_peers", DEFAULT_SEED_PEERS))
                if clean_endpoint(s_u)
            ),
            exclude_url=self.public_url,
        ))

        for spec in _ALL_HOT_SPECS:
            attr_k, kind, def_val = spec[0], spec[1], spec[2]
            if kind == "custom":
                continue
            raw_v, label = kw.get(attr_k, def_val), _env_key_for_attr(attr_k)
            if kind == "ceremony_fee":
                val = validate_ceremony_fee_sats(raw_v, label, spec[3])
            elif kind == "feerate":
                val = _parse_feerate(raw_v, label)
            else:
                lo = getattr(self, spec[3]) if isinstance(spec[3], str) else spec[3]
                hi = getattr(self, spec[4]) if isinstance(spec[4], str) else spec[4]
                val = parse_strict_int(raw_v, label, lo, hi)
            setattr(self, attr_k, val)

    def effective_min_lump_split_nahs(self):
        return max(int(self.min_lump_split_nahs), int(self.min_l1_withdraw_nah) * 2)

    def fee_schedule_dict(self, surge_bps=SURGE_BASE_BPS):
        eff_ksat, _ = compute_sponsored_fee_nah(
            1_000, self.sponsored_nah_per_ksat, surge_bps=surge_bps
        )
        return {
            "send_fee_ppm": int(self.send_fee_ppm),
            "dual_open_fee_sats": int(self.dual_open_fee_sats),
            "l1_exit_fee_sats": int(self.l1_exit_fee_sats),
            "htlc_hold_fee_nah": int(self.htlc_hold_fee_nah),
            "max_bridge_jam_fee_nah": int(self.max_bridge_jam_fee_nah),
            "sponsored_nah_per_ksat": int(self.sponsored_nah_per_ksat),
            "effective_sponsored_nah_per_ksat": int(eff_ksat),
            "sponsored_surge_bps": int(surge_bps),
            "sponsored_max_feerate": float(self.sponsored_max_feerate),
            "min_relay_feerate": float(self.min_relay_feerate),
        }

    def treasury_policy_dict(self):
        return {k: int(getattr(self, k)) for k in _TREASURY_POLICY_KEYS}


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
    return abs_env, {
        "env_path": abs_env,
        **{attr_k: raw_map[env_k] for env_k, attr_k in env_map if env_k in raw_map},
    }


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
    """Hot-reloads Block 2 & routing settings from env_path while pinning boot-only fields."""
    abs_env, hot_kw = _parse_env_kwargs(env_path, _HOT_RELOAD_ENV_MAP, prev_cfg.env_path)
    kw = {
        **{attr_k: getattr(prev_cfg, attr_k) for attr_k in _BOOT_ATTRS},
        **hot_kw,
        "env_path": abs_env,
    }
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


def render_systemd_service_text(env_path, script_path, py_bin, run_user):
    abs_env = resolve_safe_path(env_path, DEFAULT_ENV_FILE)
    work_dir = os.path.dirname(abs_env) or os.getcwd()
    return "\n".join([
        "[Unit]",
        f"Description=nah Micro-Bank Station v{STATION_VERSION} (Sovereign-First)",
        "After=network-online.target bitcoind.service nah-core.service",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        f"User={run_user}",
        f"WorkingDirectory={work_dir}",
        f"ExecStart={py_bin} {script_path} --env {abs_env}",
        "Restart=always",
        "RestartSec=5",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "LimitNOFILE=65535",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ])


# === 2. MICRO-FEE SCHEDULE, POCKET BOUNDS, FULL-SWEEP & TREASURY RULES ===
def validate_ceremony_fee_sats(val, field_name="Service fee", max_sats=MAX_L1_EXIT_FEE_SATS):
    fee = parse_strict_int(val, field_name, 0, int(max_sats))
    if 0 < fee < INTERNAL_CARRIER_SATS:
        raise ValueError(f"{field_name} must be 0 or at least {INTERNAL_CARRIER_SATS} sats")
    return fee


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
    pk_s = max(0, int(picked_sats))
    if pk_s <= 0:
        return 0
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    u_tot = max(0, int(usable_sats))
    min_bond = _eff_min_bond_sats(total_vault_bond_sats, min_peer_bond_sats)
    need_plain = max(0, prot - max(0, u_tot - pk_s))
    need_bond = max(0, min_bond - max(0, int(total_vault_bond_sats) - pk_s)) if min_bond > 0 else 0
    need_here = max(need_plain, need_bond)
    return max(INTERNAL_CARRIER_SATS, need_here) if need_here > 0 else 0


def check_vault_sat_spend_floors(
    net_drain, usable_sats, protected_sat_floor=VAULT_EMERGENCY_SATS, *,
    picked_sats=0, total_vault_bond_sats=None, min_peer_bond_sats=0,
):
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
    c = cfg_or_default(cfg)
    return max(int(c.min_transfer_nah), int(c.min_channel_htlc_nah))


def effective_channel_fee_ppm(ch_row, cfg=None):
    st_ppm = int(cfg_or_default(cfg).send_fee_ppm)
    return min(st_ppm, max(0, int(ch_row["fee_ppm"]))) if ch_row else st_ppm


def effective_channel_close_fee_sats(ch_row, cfg=None):
    st_ex = int(cfg_or_default(cfg).l1_exit_fee_sats)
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


def validate_pocket_balance_transition(
    old_bal, new_bal, cfg=None, *,
    min_inbound_htlc_nah=0, new_pocket_floor_nah=DEFAULT_MIN_POCKET_BALANCE_NAH,
    allow_over_cap=False, enforce_floor=True,
):
    """Enforces Pocket caps, dynamic new-Pocket floors & sub-floor inbound HTLC guards."""
    c = cfg_or_default(cfg)
    ob, nb = int(old_bal), int(new_bal)
    if nb < 0:
        raise ValueError("Not enough nah in your Pocket to cover this transfer")
    if nb > MAX_CIRCULATING_NAHS:
        raise ValueError("Pocket balance cannot exceed total circulating nah supply")

    min_fl, max_cap = int(c.min_pocket_balance_nah), int(c.max_pocket_nahs)
    if not allow_over_cap and nb > ob and nb > max_cap:
        raise ValueError(f"Pocket balance cannot exceed {max_cap:,} nah")
    if not enforce_floor:
        return True

    if nb == 0:
        min_in = int(min_inbound_htlc_nah or 0)
        if ob > 0 and 0 < min_in < min_fl:
            raise ValueError(
                f"Remaining Pocket balance cannot drop to zero while a small incoming payment "
                f"below required floor ({min_in:,} nah) is waiting to be claimed"
            )
        return True

    if ob == 0:
        if new_pocket_floor_nah is None:
            raise ValueError("Station active Pocket slots are full — open a 2-of-2 account instead")
        req_fl = max(min_fl, int(new_pocket_floor_nah))
        if nb < req_fl:
            raise ValueError(f"Amount ({nb:,} nah) is below the minimum new-Pocket balance ({req_fl:,} nah)")
        return True

    if nb < min_fl:
        raise ValueError(
            f"Remaining Pocket balance ({nb:,} nah) cannot be between 1 and {min_fl - 1:,} nah — "
            f"keep at least {min_fl:,} nah or send your full balance"
        )
    return True


def max_send_for_budget(
    budget_nah, current_fee_ppm, bridge_fee_ppm=0,
    min_transfer_nah=DEFAULT_MIN_TRANSFER_NAH, max_payment_nahs=MAX_CIRCULATING_NAHS,
):
    bgt, min_tr = max(0, int(budget_nah)), max(1, int(min_transfer_nah))
    hi = min(bgt, int(max_payment_nahs))
    if hi < min_tr:
        return 0
    lo, best = min_tr, 0
    while lo <= hi:
        mid = (lo + hi) // 2
        if (mid + compute_pocket_send_fee_nah(mid, current_fee_ppm, bridge_fee_ppm)[2]) <= bgt:
            best, lo = mid, mid + 1
        else:
            hi = mid - 1
    return best


def compute_full_sweep_send_terms(
    balance_nah, current_fee_ppm, bridge_fee_ppm=0,
    min_transfer_nah=DEFAULT_MIN_TRANSFER_NAH, max_payment_nahs=MAX_CIRCULATING_NAHS,
):
    bal = max(0, int(balance_nah))
    best = max_send_for_budget(bal, current_fee_ppm, bridge_fee_ppm, min_transfer_nah, max_payment_nahs)
    if best > 0:
        base_f = compute_pocket_send_fee_nah(best, current_fee_ppm, bridge_fee_ppm)[2]
        rem = bal - (best + base_f)
        if 0 <= rem <= 2:
            return {"full_sweep_send_nah": best, "full_sweep_fee_nah": base_f + rem}
    return {"full_sweep_send_nah": 0, "full_sweep_fee_nah": 0}


def compute_pocket_spendable_bounds(
    pocket_row_or_bal, min_inbound_htlc_nah=0, cfg=None, *,
    current_fee_ppm=None, bridge_fee_ppm=0,
):
    c = cfg_or_default(cfg)
    cur_ppm = int(c.send_fee_ppm if current_fee_ppm is None else current_fee_ppm)
    min_fl, min_tr, max_pay = int(c.min_pocket_balance_nah), int(c.min_transfer_nah), int(c.max_payment_nahs)

    p_bal = (
        max(0, int(pocket_row_or_bal or 0))
        if (pocket_row_or_bal is None or isinstance(pocket_row_or_bal, int))
        else max(0, int(pocket_row_or_bal["nah_balance"]))
    )
    sub_hold = bool(0 < int(min_inbound_htlc_nah or 0) < min_fl)

    if p_bal < min_tr:
        max_send = part_max = fs_send = fs_fee = 0
    else:
        part_max = max_send_for_budget(
            max(0, p_bal - min_fl), cur_ppm, bridge_fee_ppm, min_tr, max_pay
        )
        if sub_hold:
            fs_send, fs_fee, max_send = 0, 0, part_max
        else:
            sw = compute_full_sweep_send_terms(
                p_bal, cur_ppm, bridge_fee_ppm, min_tr, max_pay
            )
            fs_send, fs_fee = int(sw["full_sweep_send_nah"]), int(sw["full_sweep_fee_nah"])
            max_send = max(part_max, fs_send)

    return {
        "pocket_nahs": p_bal,
        "send_fee_ppm": cur_ppm,
        "exit_fee_sats": int(c.l1_exit_fee_sats),
        "max_spendable_send_nah": max_send,
        "max_partial_send_nah": part_max,
        "full_sweep_send_nah": fs_send,
        "full_sweep_fee_nah": fs_fee,
        "sub_floor_inbound_htlc_hold": sub_hold,
    }


def validate_stateless_pocket_fee_range(amount_nah, signed_fee_nah, current_fee_ppm, bridge_fee_ppm=0):
    base_f = compute_pocket_send_fee_nah(amount_nah, current_fee_ppm, bridge_fee_ppm)[2]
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


def resolve_deposit_owner_and_other_inputs(dep_info):
    owner_tx = dep_info.get("owner_input_txid") or dep_info["input0_txid"]
    owner_vo = dep_info["owner_input_vout"] if dep_info.get("owner_input_txid") else dep_info["input0_vout"]
    owner_op = f"{str(owner_tx).lower()}:{int(owner_vo)}"
    other_ins = [
        (in_tx, in_vo) for in_tx, in_vo, _ in (dep_info.get("inputs") or ())
        if f"{str(in_tx).lower()}:{int(in_vo)}" != owner_op
    ]
    return owner_op, other_ins


def assert_deposit_lock_not_conflicting(lk_row, in_op, clean_dep, now_ts):
    if lk_row is not None and int(lk_row["locked_until"]) > int(now_ts):
        if (
            lk_row["user_address"] == clean_dep
            and (lk_row["channel_id"] != "" or lk_row["withdrawal_id"] != "")
        ) or (lk_row["user_address"] != clean_dep and int(lk_row["verified_owner"]) == 1):
            raise ValueError(
                f"Deposit input coin {in_op} is already locked by an active account open or withdrawal"
            )


# === 3. QR URIS, CLTV GATES & HTLC / BRIDGE STATE TRANSITION RULES ===
def bridge_pickup_deadlines(created_at):
    ts = int(created_at)
    return {
        "pickup_expires_at": ts + BRIDGE_PICKUP_TTL_SECONDS,
        "safe_forward_deadline": ts + BRIDGE_SAFE_FORWARD_SECONDS,
    }


def resolve_settled_route_transfer_id(rt_row, payment_hash_hex):
    rid = str(rt_row["route_id"] or "")
    if is_hex64(rid + rid):
        return rid
    return sha256(f"htlc|{str(payment_hash_hex).lower()}".encode("ascii")).hex()[:32]


def _opt_query_int(query_params, key, label, min_val, max_val, default):
    q = query_params if isinstance(query_params, dict) else {}
    raw = q.get(key)
    return parse_strict_int(raw, label, min_val, max_val) if raw not in (None, "") else int(default)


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
        kl, vs = k.strip().lower(), v.strip()
        if not kl or (not vs and kl != "memo"):
            raise ValueError("QR payment link contains an empty parameter")
        if kl in q:
            raise ValueError(f"Duplicate QR parameter '{sanitize_log_str(kl, 16)}'")
        q[kl] = vs

    amt = _opt_query_int(q, "amount", "QR amount", 1, MAX_CIRCULATING_NAHS, 0)
    rcid = parse_opt_hex(q.get("rcid"), 16, "QR recipient account ID")
    st_u = normalize_optional_peer_url(q.get("station", ""), allow_loopback_http=allow_loopback_http)
    rail = sanitize_log_str(q.get("rail", ""), 32).upper()
    ph = parse_opt_hex(q.get("ph"), 32, "QR payment lock ID")
    exp = _opt_query_int(q, "exp", "QR expiry", 1, MAX_EPOCH_OR_NONCE, 0)
    sig = parse_opt_hex(q.get("sig"), 64, "QR signature")
    memo = sanitize_log_str(q.get("memo", ""), 80)

    inv_ok = False
    if verify_sig and (ph or sig or exp > 0):
        if not (ph and sig and exp > 0 and amt > 0):
            raise ValueError("Locked-payment QR code is missing amount, lock ID, expiry, or signature")
        verify_recipient_htlc_invoice_payload(
            {"invoice_expiry": exp, "invoice_sig_hex": sig},
            rcid, amt, ph, decode_p2tr_address(clean_r),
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
    cltv = _parse_block_height_int(cltv_val, field_name)
    if cltv < (tip + int(min_delta)) or (max_delta is not None and cltv > (tip + int(max_delta))):
        raise ValueError(err_fn(cltv, tip))
    return cltv


def compute_outbound_channel_htlc_min_delta(upstream_gap_blocks, emit_lock_ack=False):
    gap = max(0, int(upstream_gap_blocks))
    base = gap + INBOUND_HTLC_CLTV_DELTA
    return max(base, gap + BRIDGE_MIN_CLTV_GAP + LOCK_ACK_MIN_CLTV_LEAD_BLOCKS) if emit_lock_ack else base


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
    return bool(rt_row and str(_rt_get(rt_row, "lock_ack_json", "")).strip())


def effective_route_downstream_cltv(rt_row, upstream_cltv_override=None):
    up_cltv = int(rt_row["upstream_cltv"]) if upstream_cltv_override is None else int(upstream_cltv_override)
    raw_down = int(_rt_get(rt_row, "downstream_cltv", 0))
    return raw_down if raw_down > 0 else up_cltv


def is_acked_bridge_timeout_route(rt_row, resolution=None):
    if not rt_row or not (
        str(_rt_get(rt_row, "dest_station_url", "")).strip() and route_has_lock_ack(rt_row)
    ):
        return False
    if resolution is None:
        return True
    st = str(_rt_get(rt_row, "route_status", "")).strip().upper()
    return str(resolution).strip().upper() == "TIMEOUT" or st == "DOWNSTREAM_TIMED_OUT"


def is_route_jam_already_backed(rt_row):
    src_u = str(_rt_get(rt_row, "source_type", "")).strip().upper()
    st_u = str(_rt_get(rt_row, "route_status", "")).strip().upper()
    rcid = str(_rt_get(rt_row, "recipient_channel_id", "")).strip()
    return bool(
        (src_u == "POCKET" and st_u in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED", "DOWNSTREAM_TIMED_OUT"))
        or (src_u == "CHANNEL" and rcid == "" and st_u in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED"))
    )


def resolve_route_settlement_rail(rt_row, from_onchain=False):
    if _rt_get(rt_row, "dest_station_url", ""):
        return "BRIDGE_HTLC_CLAIM"
    has_ch_recip = bool(_rt_get(rt_row, "recipient_channel_id", "") or from_onchain)
    if str(_rt_get(rt_row, "source_type", "")).upper() == "POCKET":
        return "POCKET_TO_HTLC_CHANNEL" if has_ch_recip else "POCKET_TO_HTLC_POCKET"
    return "HTLC_CHANNEL_TO_CHANNEL" if has_ch_recip else "HTLC_CHANNEL_TO_POCKET"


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
    """Evaluates outbound locked-payment refund/timeout eligibility across Pocket and 2-of-2 rails."""
    if not rt_row:
        return False, "Locked payment record was not found", "TIMEOUT"
    st = str(_rt_get(rt_row, "route_status", "")).strip().upper()
    if _route_is_settled(rt_row):
        return False, "Locked payment was already claimed by the recipient and cannot be cancelled", "TIMEOUT"
    if st == "CANCELLED" and not allow_already_cancelled:
        return False, "Locked payment was already cancelled", "CANCEL_UNROUTED"
    if has_active_downstream_htlc:
        return False, "Locked payment is still active on the recipient's 2-of-2 account until its timeout block", "TIMEOUT"
    rcid = str(_rt_get(rt_row, "recipient_channel_id", "")).strip()
    if st == "DOWNSTREAM_LOCKED" and rcid:
        return (
            False,
            "Locked payment is committed to the recipient's 2-of-2 account until Bitcoin timeout recovery completes",
            "TIMEOUT",
        )

    up_cltv = int(rt_row["upstream_cltv"]) if upstream_cltv_override is None else int(upstream_cltv_override)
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
        return (True, "", eff_mode) if rem_hold == 0 else (
            False, f"Recipient pickup window is still active ({rem_hold}s remaining)", eff_mode
        )

    prefix = (
        "Locked payment with an active lock receipt"
        if (has_ack and st in ("DOWNSTREAM_TIMED_OUT", "UPSTREAM_LOCKED"))
        else "Locked payment"
    )
    return False, f"{prefix} cannot be cancelled until Bitcoin block {eff_down} (current block {tip})", eff_mode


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

        return (u_nah, st_nah + h_amt, eff_pre_b.hex()) if h_dir == "USER_TO_STATION" else (u_nah + h_amt, st_nah, eff_pre_b.hex())

    if _route_is_settled(rt_row):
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
        raise ValueError("Locked payment with an active lock receipt cannot be released before its timeout block")
    return u_nah, (st_nah + h_amt), ""


def validate_bridge_lock_ack_for_route(rt_row, ph_hex, clean_bridge_addr, ack_info, down_req=0):
    """Validates a destination lock receipt against a cross-Station route & computes downstream CLTV."""
    if rt_row is None or not rt_row["dest_station_url"]:
        raise ValueError("No matching cross-Station locked payment found for this payment lock ID")
    if rt_row["recipient_address"] != clean_bridge_addr:
        raise ValueError("Cross-Station locked payment is assigned to a different connector address")
    if _route_is_settled(rt_row):
        raise ValueError("Cross-Station locked payment was already claimed")
    if rt_row["route_status"] in ("CANCELLED", "DOWNSTREAM_TIMED_OUT"):
        raise ValueError("Cross-Station locked payment already expired and can no longer accept a lock receipt")
    if ack_info["payment_hash_hex"] != ph_hex:
        raise ValueError("Payment lock receipt lock ID does not match this cross-Station payment")
    if ack_info["station_url"] != rt_row["dest_station_url"]:
        raise ValueError("Payment lock receipt Station URL does not match destination Station")
    if ack_info["sender_address"] != clean_bridge_addr:
        raise ValueError(
            "Payment lock receipt must be funded on the destination Station by the assigned connector address"
        )
    rt_created = int(_rt_get(rt_row, "created_at", 0) or 0)
    if rt_created > 0 and int(ack_info["timestamp"]) < (rt_created - AUTH_MAX_FUTURE_SKEW_SEC):
        raise ValueError("Payment lock receipt timestamp predates this cross-Station payment")

    env = json_loads_or(rt_row["forward_envelope_json"], None)
    if not isinstance(env, dict):
        raise ValueError("Cross-Station forwarding details are missing on this route")
    if env.get("final_recipient_address") and ack_info["recipient_address"] != env["final_recipient_address"]:
        raise ValueError("Payment lock receipt recipient address does not match final recipient")
    if int(env.get("final_deliver_nah", 0)) > 0 and int(ack_info["deliver_nah"]) != int(env["final_deliver_nah"]):
        raise ValueError("Payment lock receipt amount does not match final payment amount")
    max_env_cltv = int(env.get("max_downstream_cltv", 0))
    if max_env_cltv > 0 and int(ack_info["cltv_expiry"]) > max_env_cltv:
        raise ValueError("Destination lock receipt timeout block exceeds maximum safe timeout window")

    if rt_row["lock_ack_json"]:
        prev_ack = json_loads_or(rt_row["lock_ack_json"], {})
        if isinstance(prev_ack, dict) and prev_ack.get("lock_ack_sig_hex") == ack_info["lock_ack_sig_hex"]:
            return int(rt_row["downstream_cltv"]), str(rt_row["route_status"]), True
        raise ValueError("A payment lock receipt was already recorded for this cross-Station payment")

    min_down = int(ack_info["cltv_expiry"]) + BRIDGE_MIN_CLTV_GAP
    up_cltv, req_down, cur_down = int(rt_row["upstream_cltv"]), int(down_req or 0), int(rt_row["downstream_cltv"])

    if rt_row["recipient_channel_id"]:
        max_pull = up_cltv - route_upstream_cltv_gap(rt_row["source_type"])
        if cur_down > 0:
            max_pull = min(max_pull, cur_down)
        if rt_row["route_status"] == "DOWNSTREAM_LOCKED":
            resolve_connector_down_cltv(min_down, max_pull, 0)
            if cur_down < min_down:
                raise ValueError("2-of-2 account timeout block is too close to destination lock receipt timeout block")
            return cur_down, "DOWNSTREAM_LOCKED", False
        return resolve_connector_down_cltv(min_down, max_pull, req_down), "UPSTREAM_LOCKED", False

    eff_gap = HTLC_CHANNEL_MIN_CLTV_GAP if rt_row["source_type"] == "CHANNEL" else BRIDGE_POCKET_ACK_SAFETY_BLOCKS
    base_down = cur_down if cur_down > 0 else (up_cltv - eff_gap)
    return resolve_connector_down_cltv(min_down, base_down, req_down), "DOWNSTREAM_LOCKED", False


def validate_inbound_route_pull_target(
    ch_row, rt_row, down_cltv, *, orig_target_available=True
):
    cid = ch_row["channel_id"]
    if rt_row["recipient_address"] != ch_row["user_address"]:
        raise ValueError("Incoming locked payment belongs to a different recipient wallet")
    rcid = str(rt_row["recipient_channel_id"] or "")
    has_dest = bool(str(rt_row["dest_station_url"] or "").strip())
    if rcid == cid:
        if rt_row["route_status"] != "UPSTREAM_LOCKED":
            raise ValueError(f"Incoming locked payment is already {rt_row['route_status']}")
    elif rcid == "" and has_dest:
        if rt_row["route_status"] not in ("UPSTREAM_LOCKED", "DOWNSTREAM_LOCKED"):
            raise ValueError(f"Cross-Station locked payment is {rt_row['route_status']}")
    elif rcid != "" and (has_dest or not orig_target_available):
        if rt_row["route_status"] != "UPSTREAM_LOCKED":
            raise ValueError(f"Incoming locked payment is already {rt_row['route_status']}")
    else:
        raise ValueError("Incoming locked payment is assigned to a different account or Pocket")

    max_cltv = int(rt_row["upstream_cltv"]) - route_upstream_cltv_gap(rt_row["source_type"])
    if int(rt_row["downstream_cltv"]) > 0 and not route_has_lock_ack(rt_row):
        max_cltv = min(max_cltv, int(rt_row["downstream_cltv"]))
    if int(down_cltv) > max_cltv:
        raise ValueError(f"Incoming locked-payment timeout block ({int(down_cltv)}) cannot exceed block {max_cltv}")
    if rt_row["lock_ack_json"]:
        ack = json_loads_or(rt_row["lock_ack_json"], {})
        min_ack_cltv = int(ack["cltv_expiry"]) + (BRIDGE_MIN_CLTV_GAP if has_dest else 0)
        if int(down_cltv) < min_ack_cltv:
            raise ValueError(
                f"Incoming locked-payment timeout block ({int(down_cltv)}) must be at least block {min_ack_cltv}"
            )


# === 4. PEER ANNOUNCEMENTS, MESH SCORING, CONNECTORS & GOSSIP POLICY ===
def _validate_peer_vault_address(raw_vault_addr, ch_addr, extra_forbidden=()):
    return validate_distinct_user_p2tr(
        raw_vault_addr,
        (BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, ch_addr, *extra_forbidden),
        field_name="Peer Vault address",
    )


def peer_filter_sql_params(cfg, now_ts):
    c = cfg_or_default(cfg)
    return (
        PEER_MAX_CONSEC_FAILS,
        int(c.min_peer_bond_nahs),
        int(c.min_peer_bond_sats),
        int(now_ts) - PEER_STALE_MAX_AGE_SECONDS,
    )


def meets_peer_directory_bond(
    confirmed_bond_nahs, confirmed_bond_sats, total_liabilities_nah=0,
    min_bond_nahs=DEFAULT_MIN_PEER_BOND_NAHS, min_bond_sats=DEFAULT_MIN_PEER_BOND_SATS,
):
    return (
        int(confirmed_bond_nahs) >= max(int(min_bond_nahs), int(total_liabilities_nah))
        and int(confirmed_bond_sats) >= int(min_bond_sats)
    )


def validate_peer_announce_rate_and_order(existing_rows, ann_ts, now_ts):
    ts, a_ts = int(now_ts), int(ann_ts)
    for r in (existing_rows or ()):
        last_ann = int(r["last_announce_ts"])
        if last_ann > 0 and (ts - last_ann) < PEER_MIN_REANNOUNCE_SECONDS and int(r["fail_count"]) == 0:
            raise ValueError("Peer Station announcement rate limit active — wait 60 seconds before re-announcing")
        if a_ts <= last_ann:
            raise ValueError("A newer announcement is already recorded for this peer Station")
    return True


def resolve_peer_conflict_policy(conflict_rows, ann_ts, now_ts, *, is_signed_announce=False):
    if not conflict_rows:
        return True, 0
    ts, a_ts = int(now_ts), int(ann_ts)
    if is_signed_announce:
        if a_ts <= max(int(r["last_announce_ts"]) for r in conflict_rows):
            raise ValueError("A newer announcement is already active for this Station Vault or account key")
    else:
        stale_cut = ts - PEER_STALE_MAX_AGE_SECONDS
        if not all(
            int(r["fail_count"]) >= PEER_MAX_CONSEC_FAILS or int(r["verified_at"]) < stale_cut
            for r in conflict_rows
        ):
            return False, 0
    return True, max(int(r["is_sticky"]) for r in conflict_rows)


def resolve_peer_sticky_and_announce_ts(
    existing_row, url, cfg, inherited_sticky, ann_ts, sticky_cnt
):
    c = cfg_or_default(cfg)
    in_seeds = url in set(c.seed_peers or ())
    if existing_row is not None:
        sticky = 1 if (int(existing_row["is_sticky"]) or in_seeds or inherited_sticky) else 0
        eff_ann_ts = max(int(existing_row["last_announce_ts"]), int(ann_ts))
    else:
        sticky = 1 if (in_seeds or inherited_sticky or int(sticky_cnt) < min(4, int(c.max_sticky_peers))) else 0
        eff_ann_ts = int(ann_ts)
    return sticky, eff_ann_ts


def _parse_peer_fee_triplet(send_fee_ppm, dual_open_fee_sats, l1_exit_fee_sats, prefix=""):
    clean_p = str(prefix or "").strip()

    def _lbl(base):
        return f"{clean_p} {base}" if clean_p else (base[0].upper() + base[1:])

    return (
        parse_strict_int(send_fee_ppm, _lbl("payment fee rate (nah per million)"), 0, MAX_SEND_FEE_PPM),
        validate_ceremony_fee_sats(dual_open_fee_sats, _lbl("account opening fee"), MAX_DUAL_OPEN_FEE_SATS),
        validate_ceremony_fee_sats(l1_exit_fee_sats, _lbl("withdrawal fee"), MAX_L1_EXIT_FEE_SATS),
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
    ts_i = parse_epoch_int(ts, "Announcement timestamp")
    hints = normalize_bond_utxo_hints(bond_utxo_hints)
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
    }, v_pk32, tagged_protocol_digest(
        PEER_ANNOUNCE_DOMAIN_TAG, "peer_ann",
        norm_u, ch_pk32.hex(), v_addr, s_ppm, d_sats, e_sats,
        free_n, u_sats, ts_i, ",".join(hints),
    )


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
    require_json_dict(body, "Peer Station announcement")
    ch_pk32 = parse_strict_hex(body.get("channel_pubkey_hex"), 32, "Peer Station account key")
    fields, v_pk32, digest = _pack_peer_announcement_fields(
        body.get("station_url"), ch_pk32, body.get("vault_address"),
        body.get("send_fee_ppm"), body.get("dual_open_fee_sats", DEFAULT_DUAL_OPEN_FEE_SATS),
        body.get("l1_exit_fee_sats"), body.get("free_unallocated_nahs", 0),
        body.get("usable_sats", 0), body.get("timestamp"),
        (body.get("bond_utxo_hints") or ()), allow_loopback_http,
    )
    require_fresh_timestamp(
        fields["timestamp"], now_ts, PEER_ANNOUNCE_TTL_SEC,
        "Peer Station announcement timestamp has expired",
    )
    err_msg = "Peer Station dual-key announcement signature failed verification"
    require_schnorr_sig(body.get("channel_sig_hex"), digest, ch_pk32, "Peer account signature", err_msg)
    require_schnorr_sig(body.get("vault_sig_hex"), digest, v_pk32, "Peer Vault signature", err_msg)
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
        fs.get("send_fee_ppm"), fs.get("dual_open_fee_sats", DEFAULT_DUAL_OPEN_FEE_SATS),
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


def score_station_candidate(
    cand, min_bond_nahs, min_bond_sats, required_amount_nah=0, now_ts=None
):
    """Neighborhood-bank directory ranker (120 pts: Price 40, Proximity 35, Availability 35, Bond 10)."""
    if not isinstance(cand, dict):
        return {"eligible": False, "score": 0.0}
    for req_flag in ("indexer_synced", "safety_guard_healthy", "workers_healthy"):
        if req_flag in cand and not bool(cand[req_flag]):
            return {"eligible": False, "score": 0.0}
    fails = max(0, int(cand.get("fail_count", 0)))
    if not bool(cand.get("proof_of_reserves_solvent", True)) or fails >= PEER_MAX_CONSEC_FAILS:
        return {"eligible": False, "score": 0.0}

    bond_n = int(cand.get("confirmed_bond_nahs", 0))
    bond_s = int(cand.get("confirmed_bond_sats", 0))
    free_n = int(cand.get("free_unallocated_nahs", 0))
    req_amt = max(0, int(required_amount_nah))
    if not meets_peer_directory_bond(bond_n, bond_s, 0, min_bond_nahs, min_bond_sats) or free_n < req_amt:
        return {"eligible": False, "score": 0.0}

    ppm = max(0, int(cand.get("send_fee_ppm", DEFAULT_SEND_FEE_PPM)))
    open_sats = max(0, int(cand.get("dual_open_fee_sats", DEFAULT_DUAL_OPEN_FEE_SATS)))
    exit_sats = max(0, int(cand.get("l1_exit_fee_sats", DEFAULT_L1_EXIT_FEE_SATS)))
    avg_ceremony_sats = 0.5 * (open_sats + exit_sats)
    excess_sats = max(0.0, avg_ceremony_sats - float(INTERNAL_CARRIER_SATS))
    price_score = (28.0 / (1.0 + ppm / 5.0)) + (12.0 / (1.0 + excess_sats / 670.0))

    lat = max(0.5, float(cand.get("latency_ms", 50.0)))
    proximity_score = 35.0 / (1.0 + lat / 40.0)

    rel_score = 16.0 if fails == 0 else (8.0 if fails == 1 else 2.0)
    ver_at = int(cand.get("verified_at", 0) or 0)
    if ver_at > 0:
        age_sec = max(0, unix_ts(now_ts) - ver_at)
        fresh_score = 4.0 / (1.0 + age_sec / 3_600.0)
    else:
        fresh_score = 4.0
    ref_room = max(1, int(min_bond_nahs), req_amt * 4)
    room_ratio = (float(free_n) / float(ref_room)) if free_n > 0 else 0.0
    room_score = 15.0 * (room_ratio / (room_ratio + 1.0)) if room_ratio > 0.0 else 0.0
    availability_score = rel_score + fresh_score + room_score

    min_bn = max(1, int(min_bond_nahs))
    bond_mult = max(1.0, float(bond_n) / float(min_bn))
    bond_score = min(10.0, 5.0 + 5.0 * math.log10(bond_mult))

    total_score = price_score + proximity_score + availability_score + bond_score
    return {"eligible": True, "score": round(total_score, 4)}


def build_self_peer_candidate_dict(
    cfg, now_ts, ch_pubkey32, ch_station_addr, vault_addr,
    eff_v, tot_l, trusted_n, bond_s, free_n, synced, guard_ok, workers_ok,
):
    c = cfg_or_default(cfg)
    if not c.public_url:
        return None
    pk_b = bytes(ch_pubkey32)
    return {
        "station_url": c.public_url,
        "channel_pubkey_hex": pk_b.hex(),
        "channel_station_address": (ch_station_addr or encode_bech32m_p2tr(pk_b)),
        "vault_address": vault_addr,
        "send_fee_ppm": int(c.send_fee_ppm),
        "dual_open_fee_sats": int(c.dual_open_fee_sats),
        "l1_exit_fee_sats": int(c.l1_exit_fee_sats),
        "free_unallocated_nahs": int(free_n),
        "confirmed_bond_nahs": int(trusted_n),
        "confirmed_bond_sats": int(bond_s),
        "proof_of_reserves_solvent": bool(int(eff_v) >= int(tot_l)),
        "indexer_synced": bool(synced),
        "safety_guard_healthy": bool(guard_ok),
        "workers_healthy": bool(workers_ok),
        "latency_ms": 1.0,
        "fail_count": 0,
        "verified_at": int(now_ts),
    }


def rank_and_paginate_peer_candidates(
    peer_rows, cfg, self_candidate=None,
    limit=DEFAULT_PEERS_PAGE_LIMIT, offset=0, required_amount_nah=0,
    now_ts=None,
):
    c = cfg_or_default(cfg)
    min_bn, min_bs = int(c.min_peer_bond_nahs), int(c.min_peer_bond_sats)
    req_amt = max(0, int(required_amount_nah))
    ranked, seen_urls = [], set()

    def _try_rank(cand, is_self):
        sc = score_station_candidate(cand, min_bn, min_bs, req_amt, now_ts=now_ts)
        if sc["eligible"]:
            seen_urls.add(cand["station_url"])
            item = {**cand, "is_self": is_self, "score": sc["score"]}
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
                    proof_of_reserves_solvent=bool(int(r["por_solvent"])),
                    latency_ms=float(r["latency_ms"]),
                ),
                False,
            )

    ranked.sort(
        key=lambda x: (
            -float(x["score"]),
            int(x["send_fee_ppm"]),
            float(x["latency_ms"]),
            x["station_url"],
        )
    )
    off, lim = max(0, int(offset)), max(1, int(limit))
    return ranked[off : off + lim], len(ranked)


def filter_crawled_peer_items(raw_peers, cfg, pub_u, forbidden_addrs, limit=100):
    """Pre-filters a crawled /station/v1/peers page for valid bonded URLs & distinct keys."""
    c = cfg_or_default(cfg)
    allow_loop = bool(c.allow_loopback_peers)
    min_bn, min_bs = int(c.min_peer_bond_nahs), int(c.min_peer_bond_sats)
    forbidden = {str(a).strip().lower() for a in (forbidden_addrs or ()) if str(a).strip()}

    parsed_cands, seen_urls = [], set()
    for item in (raw_peers or ())[: max(1, int(limit))]:
        if not isinstance(item, dict) or item.get("proof_of_reserves_solvent") is False:
            continue
        rep_bn = safe_nonneg_int(item.get("confirmed_bond_nahs"))
        rep_bs = safe_nonneg_int(item.get("confirmed_bond_sats"))
        if (rep_bn is not None and rep_bn < min_bn) or (rep_bs is not None and rep_bs < min_bs):
            continue
        try:
            cand_u = normalize_peer_station_url(item.get("station_url"), allow_loopback_http=allow_loop)
        except ValueError:
            continue
        if not cand_u or cand_u == pub_u or cand_u in seen_urls:
            continue
        raw_v = str(item.get("vault_address") or "").strip().lower()
        raw_pk = clean_hex64(item.get("channel_pubkey_hex"))
        if decode_p2tr_address(raw_v) is None or raw_v in forbidden or not raw_pk:
            continue
        seen_urls.add(cand_u)
        parsed_cands.append((cand_u, raw_v, raw_pk))
    return parsed_cands


def compute_adaptive_gossip_cycle_limit(
    is_sovereign, tracked_cnt, interval_sec,
    target_window_sec=2 * 86_400, max_adaptive=24, discovery_reserve=4,
):
    if not is_sovereign or int(tracked_cnt) <= 0:
        return MAX_GOSSIP_PROBES_PER_CYCLE
    cycles = max(1.0, float(target_window_sec) / max(15.0, float(interval_sec)))
    req_refresh = int(math.ceil(int(tracked_cnt) / cycles))
    return min(
        int(max_adaptive),
        max(MAX_GOSSIP_PROBES_PER_CYCLE, req_refresh + int(discovery_reserve)),
    )


def plan_gossip_probe_queue(
    failed_discovery_until, now_ts, cycle_limit, pub_u,
    refresh_db_urls, unbootstrapped_seeds, unseen_discovery, tracked_cnt,
    *, discovery_reserve=4, failed_cooldown_sec=1_800, max_cooldown_retries=2,
):
    """Schedules a starvation-proof mesh probe queue across seeds, tracked refreshes & new discoveries."""
    ts, cap = int(now_ts), max(1, int(cycle_limit))
    max_future = ts + int(failed_cooldown_sec) + 60
    for u in [k for k, until_ts in failed_discovery_until.items() if int(until_ts) <= ts or int(until_ts) > max_future]:
        failed_discovery_until.pop(u, None)

    fresh_seeds = [u for u in unbootstrapped_seeds if u not in failed_discovery_until]
    fresh_discovery = [u for u in unseen_discovery if u not in failed_discovery_until]
    untracked_set = set(unbootstrapped_seeds) | set(unseen_discovery)
    cooldown_retries = [u for u in failed_discovery_until if u in untracked_set and u != pub_u]

    probe_queue = []
    append_unique_urls(probe_queue, fresh_seeds, exclude_url=pub_u, max_total=min(cap, 2))
    refresh_cap = (
        max(min(cap, MAX_GOSSIP_PROBES_PER_CYCLE // 2), cap - int(discovery_reserve))
        if fresh_discovery else cap
    )
    append_unique_urls(probe_queue, refresh_db_urls, exclude_url=pub_u, max_total=refresh_cap)
    for batch in (fresh_discovery, refresh_db_urls, fresh_seeds):
        append_unique_urls(probe_queue, batch, exclude_url=pub_u, max_total=cap)
    if len(probe_queue) < cap and cooldown_retries:
        retry_cap = cap if int(tracked_cnt) == 0 else min(cap, len(probe_queue) + int(max_cooldown_retries))
        append_unique_urls(probe_queue, cooldown_retries, exclude_url=pub_u, max_total=retry_cap)
    return probe_queue


def compute_bridge_id(bridge_address, source_station_url, dest_station_url):
    return sha256(
        f"bridge|{bridge_address}|{source_station_url}|{dest_station_url}".encode("ascii")
    ).hex()[:32]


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
    ts_i = parse_epoch_int(ts, "Quote timestamp")
    exp_i = parse_epoch_int(exp, "Quote expiry")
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
    }, tagged_protocol_digest(
        BRIDGE_QUOTE_DOMAIN_TAG, "bridge_quote",
        b_addr, src_u, dst_u, ppm, min_a, max_a, ts_i, exp_i,
    )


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
    require_json_dict(body, "Connector quote")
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
    sig_hex = require_schnorr_sig(
        body.get("schnorr_sig_hex"), digest, b_pk32,
        "Connector quote signature",
        "Connector quote signature failed verification",
    )
    return {**fields, "schnorr_sig_hex": sig_hex}


def compute_bridge_room_limits(
    pocket_bal, total_held_nah, best_cid, best_ch_room,
    has_any_active_channel, new_pocket_floor_nah, cfg=None, free_vault_nah=None,
):
    c = cfg_or_default(cfg)
    p_bal = max(0, int(pocket_bal))
    max_cap = int(c.max_pocket_nahs)
    rem_cap = max(0, max_cap - max(0, int(total_held_nah)))
    if p_bal == 0:
        rem_cap, pk_min = (
            (0, max_cap + 1)
            if new_pocket_floor_nah is None
            else (rem_cap, max(1, int(new_pocket_floor_nah)))
        )
    else:
        pk_min = 1
    if free_vault_nah is not None:
        rem_cap = min(rem_cap, max(0, int(free_vault_nah)))
    if rem_cap < pk_min:
        rem_cap = 0
    return {
        "has_skin_in_game": bool(p_bal > 0 or has_any_active_channel),
        "best_bridge_channel_id": str(best_cid or ""),
        "channel_room_nah": max(0, int(best_ch_room)),
        "pocket_room_nah": rem_cap,
        "pocket_min_credit_nah": pk_min,
    }


def evaluate_bridge_quote_window(
    min_amount_nah, max_amount_nah, quote_cap_nah, fee_ppm, room_dict,
    min_channel_htlc_nah=None, requested_deliver_nah=0,
):
    eff_min_ch = effective_min_channel_htlc_nah() if min_channel_htlc_nah is None else int(min_channel_htlc_nah)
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


def filter_and_rank_bridge_rows(
    rows, now_ts, cfg, amount_nah, limit, is_dest_verified_fn, room_for_addr_fn
):
    """Filters active connector rows against verified destinations & live room windows."""
    c, ts = cfg_or_default(cfg), int(now_ts)
    min_ch_fl = effective_min_channel_htlc_nah(c)
    req_amt, cap = max(0, int(amount_nah)), max(1, int(limit))
    verified_dests, room_by_addr, out = {}, {}, []

    for r in (rows or ()):
        if int(r["expires_at"]) <= ts:
            continue
        d_url = r["dest_station_url"]
        if d_url not in verified_dests:
            verified_dests[d_url] = bool(is_dest_verified_fn(d_url))
        if not verified_dests[d_url]:
            continue

        b_addr = r["bridge_address"]
        rm = room_by_addr.get(b_addr)
        if rm is None:
            rm = room_for_addr_fn(b_addr)
            room_by_addr[b_addr] = rm

        win = evaluate_bridge_quote_window(
            r["min_amount_nah"], r["max_amount_nah"], r["max_amount_nah"],
            r["fee_ppm"], rm, min_channel_htlc_nah=min_ch_fl, requested_deliver_nah=req_amt,
        )
        if not win["eligible"]:
            continue

        out.append(project_row(
            r, _BRIDGE_QUOTE_STR_KEYS, _BRIDGE_QUOTE_INT_KEYS,
            available_nah=int(win["max_deliver_nah"]),
            best_bridge_channel_id=(rm["best_bridge_channel_id"] if win["channel_ok"] else ""),
        ))
        if len(out) >= cap:
            break

    out.sort(key=lambda x: (int(x["fee_ppm"]), -int(x["available_nah"]), x["bridge_id"]))
    return out


# === 5. METADATA PACKERS, CANDIDATE JSON, QUERY PARAMS, /INFO & CLI FORMATTERS ===
def resolve_utxo_confs(utxo_dict, eff_tip, fallback_bh=0, default_confirmed_confs=0):
    is_conf = bool(_rt_get(utxo_dict, "confirmed", False))
    bh = int(_rt_get(utxo_dict, "block_height", 0) or fallback_bh or 0)
    if is_conf and bh > 0:
        confs = confirmed_depth(bh, eff_tip)
    else:
        confs = int(_rt_get(utxo_dict, "confirmations", 0) or 0)
        if is_conf and confs <= 0:
            confs = int(default_confirmed_confs)
    return bh, confs


def confirmed_utxo_confs(utxo_dict, eff_tip, default_confirmed_confs=0):
    if not isinstance(utxo_dict, dict) or not utxo_dict.get("confirmed"):
        return 0
    return resolve_utxo_confs(
        utxo_dict, eff_tip, default_confirmed_confs=default_confirmed_confs
    )[1]


def allocate_capped_runestone_outputs(
    outputs, known_input_nah, exact_input_nah=True, taint_open_when_zero=True
):
    outs, cap_n, exact = list(outputs or ()), max(0, int(known_input_nah)), bool(exact_input_nah)
    rs_known = allocate_runestone_nah_outputs(outs, input_nah=cap_n)
    if exact:
        open_vouts, multi_open, tainted_vouts = set(), False, set()
    else:
        rs_open = allocate_runestone_nah_outputs(outs, input_nah=None)
        open_vouts = set(rs_open["open_vouts"])
        multi_open = len(open_vouts) > 1
        tainted_vouts = (
            {vo for vo, a in rs_open["alloc"].items() if int(a) > 0}
            | (open_vouts if (cap_n > 0 or taint_open_when_zero) else set())
        )

    eff_alloc = {}
    if cap_n > 0 and rs_known["status"] != "CENOTAPH":
        for vo, amt in rs_known["alloc"].items():
            if not (not exact and multi_open and vo in open_vouts) and int(amt) > 0:
                eff_alloc[int(vo)] = int(amt)

    return {
        "status": rs_known["status"],
        "alloc": eff_alloc,
        "tainted_vouts": tainted_vouts,
    }


def compute_refund_vtx_id(funding_address, funding_outpoint):
    clean_addr = normalize_p2tr_address(funding_address, "2-of-2 deposit address")
    tx_low, vo_i = extract_utxo_txid_vout(funding_outpoint)
    if not tx_low or vo_i < 0:
        raise ValueError("Invalid deposit coin reference (expected transaction_id:output_number)")
    return sha256(f"refund|{clean_addr}|{tx_low}:{vo_i}".encode("ascii")).hex()[:32]


def pack_invalid_funding_blacklist_reason(vault_items=()):
    ops = normalize_bond_utxo_hints(list(vault_items or ()), max_hints=64)
    return f"INVALID_FUNDING|{','.join(ops)}" if ops else "INVALID_FUNDING"


def unpack_invalid_funding_blacklist_reason(raw_reason):
    head, sep, tail = str(raw_reason or "").strip().partition("|")
    is_inv = (head.strip().upper() == "INVALID_FUNDING")
    ops = (
        normalize_bond_utxo_hints([t for t in tail.split(",") if t.strip()], max_hints=64)
        if (is_inv and sep and tail.strip()) else []
    )
    return is_inv, ops


def pack_sat_input_meta(row):
    base = outpoint_dict(
        row["txid"], row["vout"],
        sats_value=int(row["sats_value"]),
        confirmed_l1=int(_rt_get(row, "confirmed_l1", 1)),
        origin_id=str(_rt_get(row, "origin_id", "")),
    )
    raw_op = str(_rt_get(row, "outpoint", "")).strip().lower()
    if raw_op:
        base["outpoint"] = raw_op
    return base


def pack_vault_input_meta(row):
    return {
        **pack_sat_input_meta(row),
        "nah_amount": int(row["nah_amount"]),
        "mempool_depth": int(_rt_get(row, "mempool_depth", 0)),
        "trusted_internal": int(_rt_get(row, "trusted_internal", 1)),
    }


def unpack_treasury_meta_json(raw_json):
    pm = json_loads_or(raw_json, None)
    if not isinstance(pm, dict):
        return [], []
    return (
        [it for it in (pm.get("nah_inputs") or ()) if isinstance(it, dict)],
        [it for it in (pm.get("sats") or ()) if isinstance(it, dict)],
    )


def format_wallet_htlc_route(row, *, inbound=False):
    has_ack = route_has_lock_ack(row)
    out = project_row(
        row,
        ("route_id", "payment_hash_hex", "recipient_channel_id", "dest_station_url", "route_status"),
        ("amount_nah", "created_at"),
        lock_ack_issued=has_ack,
    )
    if not has_ack and (out["dest_station_url"] or out["recipient_channel_id"]):
        out.update(bridge_pickup_deadlines(out["created_at"]))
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


def parse_change_candidates_json(raw_json):
    arr = json_loads_or(raw_json, None)
    if not isinstance(arr, list):
        return []
    return [
        {**it, "txid": str(it["txid"]).lower()}
        for it in arr
        if isinstance(it, dict) and is_hex64(it.get("txid"))
    ]


def change_candidates_by_txid(raw_json):
    return {c["txid"]: c for c in parse_change_candidates_json(raw_json)}


def _append_candidate_entry_json(existing_json, new_entry):
    tx_l = str(new_entry["txid"]).strip().lower()
    items = [c for c in parse_change_candidates_json(existing_json) if c["txid"] != tx_l]
    items.append({**new_entry, "txid": tx_l})
    return compact_json(items[-MAX_CHANGE_CANDIDATES:])


def append_change_candidate_json(existing_json, entry_dict):
    rec = {
        "txid": entry_dict["txid"],
        "vault_nah_out": entry_dict.get("vault_nah_out"),
        "vault_sat_out": entry_dict.get("vault_sat_out"),
    }
    if entry_dict.get("station_fee_sats") is not None:
        rec["station_fee_sats"] = max(0, int(entry_dict["station_fee_sats"]))
    return _append_candidate_entry_json(existing_json, rec)


def parse_refund_candidates_json(raw_json):
    return [
        {"txid": it["txid"], "fee_sats": int(it.get("fee_sats", 0))}
        for it in parse_change_candidates_json(raw_json)
    ]


def append_refund_candidate_json(existing_json, ref_txid, fee_sats):
    return _append_candidate_entry_json(
        existing_json, {"txid": ref_txid, "fee_sats": int(fee_sats)}
    )


def parse_peers_page_params(query_params):
    return (
        _opt_query_int(query_params, "limit", "Page limit", 1, MAX_PEERS_PAGE_LIMIT, DEFAULT_PEERS_PAGE_LIMIT),
        _opt_query_int(query_params, "offset", "Page offset", 0, 1_000_000, 0),
    )


def parse_peers_filter_amount_nah(query_params):
    return _opt_query_int(query_params, "amount_nah", "Minimum free nah", 0, MAX_CIRCULATING_NAHS, 0)


def parse_sat_hints_query(raw_hints_csv):
    return normalize_bond_utxo_hints(_split_csv_or_seq(raw_hints_csv), max_hints=32) if raw_hints_csv else []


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

    c = cfg_or_default(cfg)
    u_i, m_i = int(u_sats), int(mem_sats)
    low_sats = int(c.low_usable_sats_alert)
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


def resolve_station_operational_status(
    eff_vault_nah, total_liabilities_nah, indexer_synced,
    guard_ok, workers_ok, db_status="HEALTHY", db_note="",
):
    eff_v, tot_l = int(eff_vault_nah), int(total_liabilities_nah)
    solvent = bool(eff_v >= tot_l)
    if not solvent:
        st_code = "RESERVE_DEFICIT"
        st_note = str(db_note) if (db_status == "RESERVE_DEFICIT" and db_note) else format_reserve_deficit_note(tot_l - eff_v)
    elif not indexer_synced:
        st_code, st_note = "SYNCING_EXPLORER", "Station is catching up with the latest Bitcoin block."
    elif not guard_ok or not workers_ok:
        st_code, st_note = "WATCHER_REFRESHING", "Station background Bitcoin safety watcher is refreshing."
    else:
        st_code = str(db_status or "HEALTHY")
        st_note = str(db_note or "Station is healthy and harvesting hands-off.")
    return solvent, st_code, st_note


def _status_health_flags(solvent, synced, guard_ok, workers_ok):
    return {
        "proof_of_reserves_solvent": bool(solvent),
        "indexer_synced": bool(synced),
        "safety_guard_healthy": bool(guard_ok),
        "workers_healthy": bool(workers_ok),
    }


def format_station_info_payload(
    cfg, now_ts, channel_pubkey32, vault_address, indexer_synced,
    guard_ok, stats, fee_snap=None, loop_health=None, por_tree=None,
):
    c = cfg_or_default(cfg)
    workers_ok = bool((loop_health or {}).get("workers_healthy", True))
    solvent, st_code, st_note = resolve_station_operational_status(
        stats["vault_nahs"], stats["pocket_liabilities_nahs"],
        indexer_synced, guard_ok, workers_ok,
        db_status=stats.get("status", "HEALTHY"),
        db_note=stats.get("status_note", ""),
    )
    surge_bps = int(stats.get("sponsored_surge_bps", SURGE_BASE_BPS))

    return {
        "station_version": STATION_VERSION,
        "server_unix_time": int(now_ts),
        "status": st_code,
        "status_note": st_note,
        "public_url": c.public_url,
        "announced_beacon_url": str(stats.get("announced_beacon_url") or ""),
        "cold_wallet_url": c.cold_wallet_url,
        "channel_station_pubkey": bytes(channel_pubkey32).hex(),
        "channel_station_address": encode_bech32m_p2tr(channel_pubkey32),
        "vault_address": vault_address,
        "cold_address": c.cold_address,
        **_status_health_flags(solvent, indexer_synced, guard_ok, workers_ok),
        **{k: int(stats.get(k, 0)) for k in _PUBLIC_INFO_INT_KEYS},
        "effective_new_pocket_floor_nah": stats.get("effective_new_pocket_floor_nah"),
        "por_lease_headroom": stats.get("por_lease_headroom", {}),
        "bond_utxo_hints": list(stats.get("bond_utxo_hints") or ()),
        "por_root": dict(por_tree or {}),
        "fee_schedule": c.fee_schedule_dict(surge_bps=surge_bps),
        "treasury_policy": c.treasury_policy_dict(),
        "feerates_sat_vb": dict(fee_snap or {}),
    }


def format_healthz_payload(
    now_ts, sync_st, guard_snap, worker_snap, eff_v, tot_l, db_st, db_note
):
    synced = bool(sync_st["synced"])
    g_ok = bool(guard_snap["safety_guard_healthy"])
    w_ok = bool(worker_snap["workers_healthy"])
    solvent, st_code, st_note = resolve_station_operational_status(
        eff_v, tot_l, synced, g_ok, w_ok, db_status=db_st, db_note=db_note
    )
    return {
        "ok": bool(solvent and synced and g_ok and w_ok),
        "station_version": STATION_VERSION,
        "server_unix_time": int(now_ts),
        "status": st_code,
        "status_note": st_note,
        **_status_health_flags(solvent, synced, g_ok, w_ok),
        "sync_mode": sync_st["sync_mode"],
        "synced_tip": int(sync_st["effective_tip"]),
        "guard": guard_snap,
        "worker": worker_snap,
    }


def pack_cli_status_report(cfg, ident, now_ts, sync_st, fee_snap, stats):
    c = cfg_or_default(cfg)
    return {
        "station_version": STATION_VERSION,
        "server_unix_time": int(now_ts),
        "sync_mode": sync_st["sync_mode"],
        "indexer_synced": bool(sync_st["synced"]),
        "btc_tip": int(sync_st["btc_tip"]),
        "nah_tip": int(sync_st["nah_tip"]),
        "public_url": c.public_url,
        "vault_address": ident["vault_address"],
        "channel_station_pubkey": ident["channel_station_pubkey"],
        "cold_address": c.cold_address,
        "proof_of_reserves_solvent": int(stats["vault_nahs"]) >= int(stats["pocket_liabilities_nahs"]),
        "feerates_sat_vb": fee_snap,
        **stats,
    }


def format_station_status_text(rep):
    lines = [
        f"=== nah Micro-Bank Station v{rep['station_version']} Status ===",
        f"Health Status      : {rep['status']} ({rep['status_note']})",
        f"Sync Mode          : {rep['sync_mode']} (BTC {rep['btc_tip']} | nah {rep['nah_tip']} | synced={rep['indexer_synced']})",
        f"Vault Address      : {rep['vault_address']}",
        f"Cold Sweep Address : {rep['cold_address']}",
    ]
    if rep["public_url"]:
        b_lbl = "ANNOUNCED ON L1" if rep["announced_beacon_url"] == rep["public_url"] else "WAITING FOR BOND/HTTPS CHECK"
        lines.append(f"Public URL         : {rep['public_url']} ({b_lbl})")
    lines.extend([
        f"1-for-1 Backing    : {rep['vault_nahs']:,} Vault nah >= {rep['pocket_liabilities_nahs']:,} Pocket nah (Free: {rep['free_unallocated_nahs']:,} nah)",
        f"BTC Fee Reserve    : {rep['usable_sats']:,} confirmed sats (+ {rep['trusted_mempool_sats']:,} confirming | {rep['accreted_carrier_sats']:,} accreted)",
        f"Accounts & Peers   : {rep['active_pockets']:,} Pockets | {rep['active_channels']:,} 2-of-2 Accounts | {rep['verified_peer_stations']:,} Verified Peers",
        f"Lifetime Harvest   : {rep['lifetime_earned_fee_nah']:,} nah + {rep['lifetime_earned_fee_sats']:,} sats",
        f"Total Cold Swept   : {rep['total_cold_swept_nahs']:,} nah + {rep['total_cold_swept_sats']:,} sats",
    ])
    return "\n".join(lines) + "\n"


def format_setup_wizard_summary(detected_mode, abs_env, key_path, ident, cfg):
    c = cfg_or_default(cfg)
    lines = [
        f"Station Mode       : {detected_mode}",
        f"Config Saved (0600): {abs_env}",
        f"Master Key (0600)  : {key_path}  <-- COPY THIS 64-CHAR FILE OFFLINE ONCE ON DAY 1",
        f"Hot Vault Address  : {ident['vault_address']}",
        f"2-of-2 Account Key : {ident['channel_station_pubkey']}",
        f"Cold Sweep Target  : {c.cold_address}",
    ]
    if c.public_url:
        lines.append(f"Public URL (Auto-Beacon): {c.public_url}")
    lines.append(
        f"\nDay-1 Funding: Send at least {int(c.low_usable_sats_alert):,} plain BTC sats + "
        f"at least {max(int(c.min_peer_bond_nahs), int(c.low_free_nahs_alert)):,} nah "
        f"to Hot Vault Address {ident['vault_address']}"
    )
    return "\n".join(lines) + "\n"


DEFAULT_CFG = StationConfig(station_db_path=":memory:", station_key_path="")


def cfg_or_default(cfg=None):
    return DEFAULT_CFG if cfg is None else cfg


if __name__ == "__main__":
    print(f"nah_back_rules.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
