#!/usr/bin/env python3
"""
nah_back_station.py (v8.0 — Sovereign Setup, Hot-Reload Config, CLI & HTTP Server)
Entrypoint, configuration manager, operator CLI, and bounded HTTP/1.1 server for
the nah Micro-Bank Station (Rune 946855:118 — NAH•SOVEREIGN•DIAMOND):
  1. Two-block StationConfig & nah_station.env parser/renderer with zero-restart
     20-second hot-reloading for appreciation, fee, and treasury constants.
  2. Sovereign-first --setup wizard: auto-detects local Bitcoin Core + nah_core
     v2.2 SQLite (nah_core_pruned.sqlite) vs. Cloud VM Explorer mode, generates
     0600 nah_station.key + nah_station.env, and prints Day-1 funding instructions.
  3. Non-blocking --status [--json], --print-systemd, and --withdraw-all Cold
     Wallet evacuation tools.
  4. DoS-hardened HTTP/1.1 server with bounded worker pool, strict body caps,
     trusted-proxy IP extraction, IPv6 /64 rate limits, and CORS support.
Requires Files 1..13.
"""

import argparse
import concurrent.futures
import getpass
import http.server
import ipaddress
import json
import os
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.parse

from nah_back_keys import (
    BEACON_ADDRESS, DEFAULT_AUTO_SPLIT_MAX_FEERATE,
    DEFAULT_BOOTSTRAP_SPLIT_MAX_FEERATE, DEFAULT_BTC_RPC_URL,
    DEFAULT_COLD_ADDRESS, DEFAULT_COLD_SWEEP_MAX_FEERATE,
    DEFAULT_COLD_SWEEP_MIN_NAHS, DEFAULT_COLD_SWEEP_MIN_SATS,
    DEFAULT_COLD_WALLET_URL, DEFAULT_DEPLETED_CHANNEL_IDLE_SECONDS,
    DEFAULT_DEPLETED_CHANNEL_RECLAIM_BPS, DEFAULT_DUAL_OPEN_FEE_SATS,
    DEFAULT_ENV_FILE, DEFAULT_EXPLORER_API, DEFAULT_GRANT_VOLUME_RECLAIM_BPS,
    DEFAULT_HTLC_HOLD_FEE_NAH, DEFAULT_INBOUND_IDLE_RECLAIM_SECONDS,
    DEFAULT_L1_EXIT_FEE_SATS, DEFAULT_LOW_FREE_NAHS_ALERT,
    DEFAULT_LOW_USABLE_SATS_ALERT, DEFAULT_MAX_ACTIVE_POCKETS,
    DEFAULT_MAX_ACTIVE_USER_CHANNELS, DEFAULT_MAX_BRIDGES_PER_ADDRESS,
    DEFAULT_MAX_BRIDGES_PER_DEST, DEFAULT_MAX_BRIDGE_JAM_FEE_NAH,
    DEFAULT_MAX_CHANNEL_NAHS, DEFAULT_MAX_INBOUND_GRANT_NAHS,
    DEFAULT_MAX_PAYMENT_NAHS, DEFAULT_MAX_POCKET_NAHS,
    DEFAULT_MAX_STICKY_PEERS, DEFAULT_MAX_TRACKED_BRIDGES,
    DEFAULT_MAX_TRACKED_PEERS, DEFAULT_MAX_TRANSFERS_RING_BUFFER,
    DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, DEFAULT_MIN_CHANNEL_HTLC_NAH,
    DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS, DEFAULT_MIN_INBOUND_GRANT_NAHS,
    DEFAULT_MIN_L1_WITHDRAW_NAH, DEFAULT_MIN_LUMP_SPLIT_NAHS,
    DEFAULT_MIN_NAH_SWEEP_GAS_SATS, DEFAULT_MIN_PEER_BOND_NAHS,
    DEFAULT_MIN_PEER_BOND_SATS, DEFAULT_MIN_POCKET_BALANCE_NAH,
    DEFAULT_MIN_POR_RESERVE_BPS, DEFAULT_MIN_TRANSFER_NAH,
    DEFAULT_NAH_CORE_DB, DEFAULT_PEER_GOSSIP_INTERVAL_SEC,
    DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN,
    DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH, DEFAULT_PREP_LOCK_SECONDS,
    DEFAULT_SEED_PEERS, DEFAULT_SEND_FEE_PPM, DEFAULT_SPONSORED_MAX_FEERATE,
    DEFAULT_SPONSORED_NAH_PER_KSAT, DEFAULT_TARGET_SAT_UTXOS,
    DEFAULT_TARGET_VAULT_PACKETS, DEFAULT_VAULT_KEEP_NAHS,
    DEFAULT_VAULT_KEEP_SATS, DEFAULT_WALLET_TX_LIMIT_PER_MIN,
    DEFAULT_ZERO_VOLUME_GRANT_IDLE_SECONDS, EXTERNAL_CARRIER_SATS,
    INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS,
    MAX_CONSENSUS_TX_HEX_BYTES, MAX_DUAL_OPEN_FEE_SATS, MAX_FEERATE_SAT_VB,
    MAX_HTLC_HOLD_FEE_NAH, MAX_L1_EXIT_FEE_SATS, MAX_SAFE_FEE_SATS,
    MAX_SATS_SUPPLY, MAX_SEND_FEE_PPM, MAX_SPLIT_PACKETS,
    MAX_SPONSORED_NAH_PER_KSAT, MIN_RELAY_FEERATE_SAT_VB, STATION_VERSION,
    SURGE_BASE_BPS, TERMINAL_CHANNEL_STATUSES_SQL, VAULT_EMERGENCY_SATS,
    assert_not_symlink, atomic_write_0600, decode_p2tr_address,
    normalize_p2tr_address, parse_strict_int, read_station_identity,
    validate_distinct_user_p2tr,
)
from nah_back_rules import (
    BoundedLRUBuckets, compute_sponsored_fee_nah,
    effective_pocket_exit_fee_sats, normalize_peer_station_url,
    normalize_rate_limit_ip, parse_ip_literal, parse_opt_bool_flag,
    parse_strict_json, safe_pos_float, sanitize_log_str,
    validate_ceremony_fee_sats,
)
from nah_back_vault import plan_evacuation_sweep_batch
from nah_back_storage import StationDB
from nah_back_sync import DEFAULT_FALLBACK_MEMPOOL_API
from nah_back_network import StationNodeClient
from nah_back_bank import StationBank

# ==============================================================================
# IMMUTABLE HTTP LISTENER & BODY GUARD CONSTANTS
# ==============================================================================
DEFAULT_STATION_HOST = "127.0.0.1"
DEFAULT_STATION_PORT = 8090
DEFAULT_MAX_HTTP_WORKERS = 32
DEFAULT_STATION_DB_PATH = "nah_station.sqlite"
DEFAULT_STATION_KEY_PATH = "nah_station.key"
DEFAULT_PROXY_IP_HEADER = "CF-Connecting-IP"

HTTP_SOCKET_TIMEOUT_SEC = 12.0
MAX_JSON_BODY_BYTES = 65_536
MAX_RAW_TX_JSON_BODY_BYTES = MAX_CONSENSUS_TX_HEX_BYTES + 32_768
HTTP_GET_LIMIT_PER_MIN = 360
HTTP_POST_LIMIT_PER_MIN = 180

_RAW_TX_POST_PATHS = frozenset((
    "/station/v1/pocket/deposit",
    "/station/v1/channel/open/confirm",
))

_BOOT_ONLY_FIELDS = (
    "station_host", "station_port", "max_http_workers",
    "trust_proxy_headers", "trusted_proxy_ips", "proxy_ip_header",
    "station_db_path", "station_key_path",
    "nah_core_db", "btc_rpc_url", "btc_rpc_cookie",
    "btc_rpc_user", "btc_rpc_pass",
    "explorer_api", "fallback_mempool_api", "allow_loopback_peers",
)

_HOT_RELOAD_FIELDS = (
    "cold_address", "public_url", "cold_wallet_url", "seed_peers",
    "peer_gossip_interval_sec", "max_tracked_peers", "max_sticky_peers",
    "max_tracked_bridges", "max_bridges_per_dest", "max_bridges_per_address",
    "send_fee_ppm", "dual_open_fee_sats", "l1_exit_fee_sats",
    "htlc_hold_fee_nah", "max_bridge_jam_fee_nah",
    "sponsored_nah_per_ksat", "sponsored_max_feerate", "min_relay_feerate",
    "min_transfer_nah", "min_channel_htlc_nah", "min_l1_withdraw_nah",
    "min_pocket_balance_nah", "max_pocket_nahs", "max_payment_nahs",
    "max_channel_nahs", "min_inbound_grant_nahs", "max_inbound_grant_nahs",
    "max_active_pockets", "max_active_user_channels",
    "pocket_micro_tx_threshold_nah", "pocket_micro_tx_limit_per_min",
    "wallet_tx_limit_per_min", "max_transfers_ring_buffer", "prep_lock_seconds",
    "vault_keep_nahs", "cold_sweep_min_nahs", "vault_keep_sats",
    "cold_sweep_min_sats", "min_nah_sweep_gas_sats",
    "cold_sweep_max_feerate", "auto_split_max_feerate",
    "bootstrap_split_max_feerate", "target_vault_packets", "target_sat_utxos",
    "min_lump_split_nahs", "min_economical_sweep_nahs",
    "max_urgent_subfloor_boost_sats", "min_por_reserve_bps",
    "min_peer_bond_nahs", "min_peer_bond_sats",
    "low_free_nahs_alert", "low_usable_sats_alert",
    "depleted_channel_reclaim_bps", "depleted_channel_idle_seconds",
    "zero_volume_grant_idle_seconds", "grant_volume_reclaim_bps",
    "inbound_idle_reclaim_seconds",
)


# === 1. .ENV PARSER, STATION CONFIG & HOT-RELOAD MERGER ===
def _clean_opt_endpoint(val):
    s = str(val or "").strip()
    return "" if s.lower() in ("", "none", "off", "false", "disabled") else s


def _parse_feerate(val, field_name, min_rate=MIN_RELAY_FEERATE_SAT_VB, max_rate=MAX_FEERATE_SAT_VB):
    f = safe_pos_float(val, None)
    if f is None or f < float(min_rate) or f > float(max_rate):
        raise ValueError(f"{field_name} must be between {min_rate} and {max_rate} sat/vB")
    return round(float(f), 3)


def parse_env_file(env_path):
    """Parses a KEY=VALUE .env file without shell evaluation."""
    abs_p = os.path.abspath(os.path.expanduser(str(env_path or "").strip()))
    assert_not_symlink(abs_p)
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
            # Strip trailing inline comment preceded by whitespace
            for idx, ch in enumerate(val):
                if ch == "#" and idx > 0 and val[idx - 1].isspace():
                    val = val[:idx].strip()
                    break
        env[key] = val
    return env


class StationConfig:
    """Validated runtime configuration supporting live Block-2 hot-reloads."""

    def __init__(self, **kw):
        self.env_path = str(kw.get("env_path", "") or "").strip()
        self.allow_loopback_peers = parse_opt_bool_flag(
            kw.get("allow_loopback_peers", False), "ALLOW_LOOPBACK_PEERS", allow_str=True
        )

        # Boot-only listener, proxy, storage & node connection fields
        self.station_host = str(kw.get("station_host", DEFAULT_STATION_HOST) or DEFAULT_STATION_HOST).strip()
        self.station_port = parse_strict_int(kw.get("station_port", DEFAULT_STATION_PORT), "STATION_PORT", 0, 65535)
        self.max_http_workers = parse_strict_int(
            kw.get("max_http_workers", DEFAULT_MAX_HTTP_WORKERS), "MAX_HTTP_WORKERS", 2, 256
        )
        self.trust_proxy_headers = parse_opt_bool_flag(
            kw.get("trust_proxy_headers", False), "TRUST_PROXY_HEADERS", allow_str=True
        )
        raw_proxies = kw.get("trusted_proxy_ips", ("127.0.0.1", "::1"))
        if isinstance(raw_proxies, str):
            proxy_items = [p.strip() for p in raw_proxies.split(",") if p.strip()]
        else:
            proxy_items = [str(p).strip() for p in (raw_proxies or ()) if str(p).strip()]
        for p_tok in proxy_items:
            try:
                ipaddress.ip_network(p_tok, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid TRUSTED_PROXY_IPS entry '{sanitize_log_str(p_tok, 32)}'") from exc
        self.trusted_proxy_ips = tuple(proxy_items)
        self.proxy_ip_header = str(kw.get("proxy_ip_header", DEFAULT_PROXY_IP_HEADER) or DEFAULT_PROXY_IP_HEADER).strip()

        self.station_db_path = str(kw.get("station_db_path", DEFAULT_STATION_DB_PATH) or DEFAULT_STATION_DB_PATH).strip()
        self.station_key_path = str(kw.get("station_key_path", DEFAULT_STATION_KEY_PATH) or DEFAULT_STATION_KEY_PATH).strip()
        if self.station_db_path != ":memory:":
            assert_not_symlink(self.station_db_path)
        assert_not_symlink(self.station_key_path)

        self.nah_core_db = _clean_opt_endpoint(kw.get("nah_core_db", ""))
        self.btc_rpc_url = _clean_opt_endpoint(kw.get("btc_rpc_url", ""))
        self.btc_rpc_cookie = _clean_opt_endpoint(kw.get("btc_rpc_cookie", ""))
        self.btc_rpc_user = str(kw.get("btc_rpc_user", "") or "").strip()
        self.btc_rpc_pass = str(kw.get("btc_rpc_pass", "") or "")
        self.explorer_api = _clean_opt_endpoint(kw.get("explorer_api", DEFAULT_EXPLORER_API))
        self.fallback_mempool_api = _clean_opt_endpoint(
            kw.get("fallback_mempool_api", DEFAULT_FALLBACK_MEMPOOL_API if self.explorer_api else "")
        )
        if not self.explorer_api and not (self.nah_core_db and self.btc_rpc_url):
            raise ValueError(
                "Configure either local Sovereign Node (NAH_CORE_DB + BTC_RPC_URL) or EXPLORER_API"
            )

        # Hot-reloadable identity & peer routing
        raw_cold = str(kw.get("cold_address", DEFAULT_COLD_ADDRESS) or DEFAULT_COLD_ADDRESS).strip()
        self.cold_address = (
            DEFAULT_COLD_ADDRESS
            if raw_cold.lower() == DEFAULT_COLD_ADDRESS
            else validate_distinct_user_p2tr(raw_cold, (BEACON_ADDRESS,), field_name="STATION_COLD_ADDRESS")
        )
        raw_pub = _clean_opt_endpoint(kw.get("public_url", ""))
        self.public_url = (
            normalize_peer_station_url(raw_pub, allow_loopback_http=self.allow_loopback_peers)
            if raw_pub else ""
        )
        self.cold_wallet_url = str(kw.get("cold_wallet_url", DEFAULT_COLD_WALLET_URL) or DEFAULT_COLD_WALLET_URL).strip()

        raw_seeds = kw.get("seed_peers", DEFAULT_SEED_PEERS)
        if isinstance(raw_seeds, str):
            seed_tokens = [
                s.strip() for s in raw_seeds.split(",")
                if _clean_opt_endpoint(s)
            ]
        else:
            seed_tokens = [str(s).strip() for s in (raw_seeds or ()) if _clean_opt_endpoint(s)]
        norm_seeds = []
        for s_u in seed_tokens:
            nu = normalize_peer_station_url(s_u, allow_loopback_http=self.allow_loopback_peers)
            if nu != self.public_url and nu not in norm_seeds:
                norm_seeds.append(nu)
        self.seed_peers = tuple(norm_seeds)

        self.peer_gossip_interval_sec = parse_strict_int(
            kw.get("peer_gossip_interval_sec", DEFAULT_PEER_GOSSIP_INTERVAL_SEC),
            "PEER_GOSSIP_INTERVAL_SEC", 15, 86_400,
        )
        self.max_tracked_peers = parse_strict_int(
            kw.get("max_tracked_peers", DEFAULT_MAX_TRACKED_PEERS), "MAX_TRACKED_PEERS", 16, 100_000
        )
        self.max_sticky_peers = parse_strict_int(
            kw.get("max_sticky_peers", DEFAULT_MAX_STICKY_PEERS), "MAX_STICKY_PEERS", 1, 512
        )
        self.max_tracked_bridges = parse_strict_int(
            kw.get("max_tracked_bridges", DEFAULT_MAX_TRACKED_BRIDGES), "MAX_TRACKED_BRIDGES", 16, 100_000
        )
        self.max_bridges_per_dest = parse_strict_int(
            kw.get("max_bridges_per_dest", DEFAULT_MAX_BRIDGES_PER_DEST), "MAX_BRIDGES_PER_DEST", 1, 256
        )
        self.max_bridges_per_address = parse_strict_int(
            kw.get("max_bridges_per_address", DEFAULT_MAX_BRIDGES_PER_ADDRESS), "MAX_BRIDGES_PER_ADDRESS", 1, 128
        )

        # Hot-reloadable fee schedule
        self.send_fee_ppm = parse_strict_int(
            kw.get("send_fee_ppm", DEFAULT_SEND_FEE_PPM), "SEND_FEE_PPM", 0, MAX_SEND_FEE_PPM
        )
        self.dual_open_fee_sats = validate_ceremony_fee_sats(
            kw.get("dual_open_fee_sats", DEFAULT_DUAL_OPEN_FEE_SATS), "DUAL_OPEN_FEE_SATS", MAX_DUAL_OPEN_FEE_SATS
        )
        self.l1_exit_fee_sats = validate_ceremony_fee_sats(
            kw.get("l1_exit_fee_sats", DEFAULT_L1_EXIT_FEE_SATS), "L1_EXIT_FEE_SATS", MAX_L1_EXIT_FEE_SATS
        )
        self.htlc_hold_fee_nah = parse_strict_int(
            kw.get("htlc_hold_fee_nah", DEFAULT_HTLC_HOLD_FEE_NAH), "HTLC_HOLD_FEE_NAH", 0, MAX_HTLC_HOLD_FEE_NAH
        )
        self.max_bridge_jam_fee_nah = parse_strict_int(
            kw.get("max_bridge_jam_fee_nah", DEFAULT_MAX_BRIDGE_JAM_FEE_NAH),
            "MAX_BRIDGE_JAM_FEE_NAH", 0, MAX_CIRCULATING_NAHS,
        )
        self.sponsored_nah_per_ksat = parse_strict_int(
            kw.get("sponsored_nah_per_ksat", DEFAULT_SPONSORED_NAH_PER_KSAT),
            "SPONSORED_NAH_PER_KSAT", 0, MAX_SPONSORED_NAH_PER_KSAT,
        )
        self.sponsored_max_feerate = _parse_feerate(
            kw.get("sponsored_max_feerate", DEFAULT_SPONSORED_MAX_FEERATE), "SPONSORED_MAX_FEERATE"
        )
        self.min_relay_feerate = _parse_feerate(
            kw.get("min_relay_feerate", MIN_RELAY_FEERATE_SAT_VB), "MIN_RELAY_FEERATE"
        )

        # Hot-reloadable appreciation & account bounds
        self.min_transfer_nah = parse_strict_int(
            kw.get("min_transfer_nah", DEFAULT_MIN_TRANSFER_NAH), "MIN_TRANSFER_NAH", 1, MAX_CIRCULATING_NAHS
        )
        self.min_channel_htlc_nah = parse_strict_int(
            kw.get("min_channel_htlc_nah", DEFAULT_MIN_CHANNEL_HTLC_NAH),
            "MIN_CHANNEL_HTLC_NAH", 1, MAX_CIRCULATING_NAHS,
        )
        self.min_l1_withdraw_nah = parse_strict_int(
            kw.get("min_l1_withdraw_nah", DEFAULT_MIN_L1_WITHDRAW_NAH),
            "MIN_L1_WITHDRAW_NAH", 1, MAX_CIRCULATING_NAHS,
        )
        self.min_pocket_balance_nah = parse_strict_int(
            kw.get("min_pocket_balance_nah", DEFAULT_MIN_POCKET_BALANCE_NAH),
            "MIN_POCKET_BALANCE_NAH", 1, MAX_CIRCULATING_NAHS,
        )
        self.max_pocket_nahs = parse_strict_int(
            kw.get("max_pocket_nahs", DEFAULT_MAX_POCKET_NAHS),
            "MAX_POCKET_NAHS", self.min_pocket_balance_nah, MAX_CIRCULATING_NAHS,
        )
        self.max_payment_nahs = parse_strict_int(
            kw.get("max_payment_nahs", DEFAULT_MAX_PAYMENT_NAHS),
            "MAX_PAYMENT_NAHS", self.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        self.max_channel_nahs = parse_strict_int(
            kw.get("max_channel_nahs", DEFAULT_MAX_CHANNEL_NAHS),
            "MAX_CHANNEL_NAHS", self.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        self.min_inbound_grant_nahs = parse_strict_int(
            kw.get("min_inbound_grant_nahs", DEFAULT_MIN_INBOUND_GRANT_NAHS),
            "MIN_INBOUND_GRANT_NAHS", 1, self.max_channel_nahs,
        )
        self.max_inbound_grant_nahs = parse_strict_int(
            kw.get("max_inbound_grant_nahs", DEFAULT_MAX_INBOUND_GRANT_NAHS),
            "MAX_INBOUND_GRANT_NAHS", self.min_inbound_grant_nahs, self.max_channel_nahs,
        )
        self.max_active_pockets = parse_strict_int(
            kw.get("max_active_pockets", DEFAULT_MAX_ACTIVE_POCKETS), "MAX_ACTIVE_POCKETS", 1, 50_000_000
        )
        self.max_active_user_channels = parse_strict_int(
            kw.get("max_active_user_channels", DEFAULT_MAX_ACTIVE_USER_CHANNELS),
            "MAX_ACTIVE_USER_CHANNELS", 1, 64,
        )
        self.pocket_micro_tx_threshold_nah = parse_strict_int(
            kw.get("pocket_micro_tx_threshold_nah", DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH),
            "POCKET_MICRO_TX_THRESHOLD_NAH", 1, MAX_CIRCULATING_NAHS,
        )
        self.pocket_micro_tx_limit_per_min = parse_strict_int(
            kw.get("pocket_micro_tx_limit_per_min", DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN),
            "POCKET_MICRO_TX_LIMIT_PER_MIN", 1, 10_000,
        )
        self.wallet_tx_limit_per_min = parse_strict_int(
            kw.get("wallet_tx_limit_per_min", DEFAULT_WALLET_TX_LIMIT_PER_MIN),
            "WALLET_TX_LIMIT_PER_MIN", 1, 10_000,
        )
        self.max_transfers_ring_buffer = parse_strict_int(
            kw.get("max_transfers_ring_buffer", DEFAULT_MAX_TRANSFERS_RING_BUFFER),
            "MAX_TRANSFERS_RING_BUFFER", 1_000, 10_000_000,
        )
        self.prep_lock_seconds = parse_strict_int(
            kw.get("prep_lock_seconds", DEFAULT_PREP_LOCK_SECONDS), "PREP_LOCK_SECONDS", 30, 3_600
        )

        # Hot-reloadable Vault harvest, split & idle reclaim policy
        self.vault_keep_nahs = parse_strict_int(
            kw.get("vault_keep_nahs", DEFAULT_VAULT_KEEP_NAHS), "VAULT_KEEP_NAHS", 0, MAX_CIRCULATING_NAHS
        )
        self.cold_sweep_min_nahs = parse_strict_int(
            kw.get("cold_sweep_min_nahs", DEFAULT_COLD_SWEEP_MIN_NAHS),
            "COLD_SWEEP_MIN_NAHS", 1, MAX_CIRCULATING_NAHS,
        )
        self.vault_keep_sats = parse_strict_int(
            kw.get("vault_keep_sats", DEFAULT_VAULT_KEEP_SATS),
            "VAULT_KEEP_SATS", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY,
        )
        self.cold_sweep_min_sats = parse_strict_int(
            kw.get("cold_sweep_min_sats", DEFAULT_COLD_SWEEP_MIN_SATS),
            "COLD_SWEEP_MIN_SATS", EXTERNAL_CARRIER_SATS, MAX_SATS_SUPPLY,
        )
        self.min_nah_sweep_gas_sats = parse_strict_int(
            kw.get("min_nah_sweep_gas_sats", DEFAULT_MIN_NAH_SWEEP_GAS_SATS),
            "MIN_NAH_SWEEP_GAS_SATS", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY,
        )
        self.cold_sweep_max_feerate = _parse_feerate(
            kw.get("cold_sweep_max_feerate", DEFAULT_COLD_SWEEP_MAX_FEERATE), "COLD_SWEEP_MAX_FEERATE"
        )
        self.auto_split_max_feerate = _parse_feerate(
            kw.get("auto_split_max_feerate", DEFAULT_AUTO_SPLIT_MAX_FEERATE), "AUTO_SPLIT_MAX_FEERATE"
        )
        self.bootstrap_split_max_feerate = _parse_feerate(
            kw.get("bootstrap_split_max_feerate", DEFAULT_BOOTSTRAP_SPLIT_MAX_FEERATE),
            "BOOTSTRAP_SPLIT_MAX_FEERATE",
        )
        self.target_vault_packets = parse_strict_int(
            kw.get("target_vault_packets", DEFAULT_TARGET_VAULT_PACKETS),
            "TARGET_VAULT_PACKETS", 1, MAX_SPLIT_PACKETS * 4,
        )
        self.target_sat_utxos = parse_strict_int(
            kw.get("target_sat_utxos", DEFAULT_TARGET_SAT_UTXOS),
            "TARGET_SAT_UTXOS", 1, MAX_SPLIT_PACKETS * 4,
        )
        self.min_lump_split_nahs = parse_strict_int(
            kw.get("min_lump_split_nahs", DEFAULT_MIN_LUMP_SPLIT_NAHS),
            "MIN_LUMP_SPLIT_NAHS", 2, MAX_CIRCULATING_NAHS,
        )
        self.min_economical_sweep_nahs = parse_strict_int(
            kw.get("min_economical_sweep_nahs", DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS),
            "MIN_ECONOMICAL_SWEEP_NAHS", 1, MAX_CIRCULATING_NAHS,
        )
        self.max_urgent_subfloor_boost_sats = parse_strict_int(
            kw.get("max_urgent_subfloor_boost_sats", DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS),
            "MAX_URGENT_SUBFLOOR_BOOST_SATS", 0, MAX_SAFE_FEE_SATS,
        )
        self.min_por_reserve_bps = parse_strict_int(
            kw.get("min_por_reserve_bps", DEFAULT_MIN_POR_RESERVE_BPS), "MIN_POR_RESERVE_BPS", 0, 9_000
        )
        self.min_peer_bond_nahs = parse_strict_int(
            kw.get("min_peer_bond_nahs", DEFAULT_MIN_PEER_BOND_NAHS),
            "MIN_PEER_BOND_NAHS", 1, MAX_CIRCULATING_NAHS,
        )
        self.min_peer_bond_sats = parse_strict_int(
            kw.get("min_peer_bond_sats", DEFAULT_MIN_PEER_BOND_SATS),
            "MIN_PEER_BOND_SATS", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY,
        )
        self.low_free_nahs_alert = parse_strict_int(
            kw.get("low_free_nahs_alert", DEFAULT_LOW_FREE_NAHS_ALERT),
            "LOW_FREE_NAHS_ALERT", 0, MAX_CIRCULATING_NAHS,
        )
        self.low_usable_sats_alert = parse_strict_int(
            kw.get("low_usable_sats_alert", DEFAULT_LOW_USABLE_SATS_ALERT),
            "LOW_USABLE_SATS_ALERT", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY,
        )
        self.depleted_channel_reclaim_bps = parse_strict_int(
            kw.get("depleted_channel_reclaim_bps", DEFAULT_DEPLETED_CHANNEL_RECLAIM_BPS),
            "DEPLETED_CHANNEL_RECLAIM_BPS", 5_000, 10_000,
        )
        self.depleted_channel_idle_seconds = parse_strict_int(
            kw.get("depleted_channel_idle_seconds", DEFAULT_DEPLETED_CHANNEL_IDLE_SECONDS),
            "DEPLETED_CHANNEL_IDLE_SECONDS", 600, 365 * 86_400,
        )
        self.zero_volume_grant_idle_seconds = parse_strict_int(
            kw.get("zero_volume_grant_idle_seconds", DEFAULT_ZERO_VOLUME_GRANT_IDLE_SECONDS),
            "ZERO_VOLUME_GRANT_IDLE_SECONDS", 600, 365 * 86_400,
        )
        self.grant_volume_reclaim_bps = parse_strict_int(
            kw.get("grant_volume_reclaim_bps", DEFAULT_GRANT_VOLUME_RECLAIM_BPS),
            "GRANT_VOLUME_RECLAIM_BPS", 100, 10_000,
        )
        self.inbound_idle_reclaim_seconds = parse_strict_int(
            kw.get("inbound_idle_reclaim_seconds", DEFAULT_INBOUND_IDLE_RECLAIM_SECONDS),
            "INBOUND_IDLE_RECLAIM_SECONDS", 600, 365 * 86_400,
        )

    def relay_feerate_floor(self):
        return max(MIN_RELAY_FEERATE_SAT_VB, float(self.min_relay_feerate))

    @staticmethod
    def protected_vault_sat_floor():
        return VAULT_EMERGENCY_SATS

    def cold_sweep_keep_sats(self):
        return max(VAULT_EMERGENCY_SATS, int(self.vault_keep_sats))

    def effective_min_lump_split_nahs(self):
        return max(int(self.min_lump_split_nahs), int(self.min_l1_withdraw_nah) * 2)

    def effective_dual_open_fee_sats(self):
        return 0 if int(self.dual_open_fee_sats) < INTERNAL_CARRIER_SATS else int(self.dual_open_fee_sats)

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
        return {
            "min_transfer_nah": int(self.min_transfer_nah),
            "min_channel_htlc_nah": int(self.min_channel_htlc_nah),
            "min_l1_withdraw_nah": int(self.min_l1_withdraw_nah),
            "min_pocket_balance_nah": int(self.min_pocket_balance_nah),
            "max_pocket_nahs": int(self.max_pocket_nahs),
            "max_payment_nahs": int(self.max_payment_nahs),
            "max_channel_nahs": int(self.max_channel_nahs),
            "min_inbound_grant_nahs": int(self.min_inbound_grant_nahs),
            "max_inbound_grant_nahs": int(self.max_inbound_grant_nahs),
            "max_active_pockets": int(self.max_active_pockets),
            "max_active_user_channels": int(self.max_active_user_channels),
            "min_por_reserve_bps": int(self.min_por_reserve_bps),
            "min_peer_bond_nahs": int(self.min_peer_bond_nahs),
            "min_peer_bond_sats": int(self.min_peer_bond_sats),
            "target_vault_packets": int(self.target_vault_packets),
            "target_sat_utxos": int(self.target_sat_utxos),
        }

    def reload_from_env_file(self, env_path=""):
        target_p = str(env_path or self.env_path or DEFAULT_ENV_FILE).strip()
        return reload_station_config(target_p, self)


_ENV_TO_KW_MAP = (
    ("STATION_HOST", "station_host"),
    ("STATION_PORT", "station_port"),
    ("MAX_HTTP_WORKERS", "max_http_workers"),
    ("TRUST_PROXY_HEADERS", "trust_proxy_headers"),
    ("TRUSTED_PROXY_IPS", "trusted_proxy_ips"),
    ("PROXY_IP_HEADER", "proxy_ip_header"),
    ("STATION_DB_PATH", "station_db_path"),
    ("STATION_KEY_PATH", "station_key_path"),
    ("NAH_CORE_DB", "nah_core_db"),
    ("BTC_RPC_URL", "btc_rpc_url"),
    ("BTC_RPC_COOKIE", "btc_rpc_cookie"),
    ("BTC_RPC_USER", "btc_rpc_user"),
    ("BTC_RPC_PASS", "btc_rpc_pass"),
    ("EXPLORER_API", "explorer_api"),
    ("FALLBACK_MEMPOOL_API", "fallback_mempool_api"),
    ("ALLOW_LOOPBACK_PEERS", "allow_loopback_peers"),
    ("STATION_COLD_ADDRESS", "cold_address"),
    ("STATION_PUBLIC_URL", "public_url"),
    ("COLD_WALLET_URL", "cold_wallet_url"),
    ("SEED_PEERS", "seed_peers"),
    ("PEER_GOSSIP_INTERVAL_SEC", "peer_gossip_interval_sec"),
    ("MAX_TRACKED_PEERS", "max_tracked_peers"),
    ("MAX_STICKY_PEERS", "max_sticky_peers"),
    ("MAX_TRACKED_BRIDGES", "max_tracked_bridges"),
    ("MAX_BRIDGES_PER_DEST", "max_bridges_per_dest"),
    ("MAX_BRIDGES_PER_ADDRESS", "max_bridges_per_address"),
    ("SEND_FEE_PPM", "send_fee_ppm"),
    ("DUAL_OPEN_FEE_SATS", "dual_open_fee_sats"),
    ("L1_EXIT_FEE_SATS", "l1_exit_fee_sats"),
    ("HTLC_HOLD_FEE_NAH", "htlc_hold_fee_nah"),
    ("MAX_BRIDGE_JAM_FEE_NAH", "max_bridge_jam_fee_nah"),
    ("SPONSORED_NAH_PER_KSAT", "sponsored_nah_per_ksat"),
    ("SPONSORED_MAX_FEERATE", "sponsored_max_feerate"),
    ("MIN_RELAY_FEERATE", "min_relay_feerate"),
    ("MIN_TRANSFER_NAH", "min_transfer_nah"),
    ("MIN_CHANNEL_HTLC_NAH", "min_channel_htlc_nah"),
    ("MIN_L1_WITHDRAW_NAH", "min_l1_withdraw_nah"),
    ("MIN_POCKET_BALANCE_NAH", "min_pocket_balance_nah"),
    ("MAX_POCKET_NAHS", "max_pocket_nahs"),
    ("MAX_PAYMENT_NAHS", "max_payment_nahs"),
    ("MAX_CHANNEL_NAHS", "max_channel_nahs"),
    ("MIN_INBOUND_GRANT_NAHS", "min_inbound_grant_nahs"),
    ("MAX_INBOUND_GRANT_NAHS", "max_inbound_grant_nahs"),
    ("MAX_ACTIVE_POCKETS", "max_active_pockets"),
    ("MAX_ACTIVE_USER_CHANNELS", "max_active_user_channels"),
    ("POCKET_MICRO_TX_THRESHOLD_NAH", "pocket_micro_tx_threshold_nah"),
    ("POCKET_MICRO_TX_LIMIT_PER_MIN", "pocket_micro_tx_limit_per_min"),
    ("WALLET_TX_LIMIT_PER_MIN", "wallet_tx_limit_per_min"),
    ("MAX_TRANSFERS_RING_BUFFER", "max_transfers_ring_buffer"),
    ("PREP_LOCK_SECONDS", "prep_lock_seconds"),
    ("VAULT_KEEP_NAHS", "vault_keep_nahs"),
    ("COLD_SWEEP_MIN_NAHS", "cold_sweep_min_nahs"),
    ("VAULT_KEEP_SATS", "vault_keep_sats"),
    ("COLD_SWEEP_MIN_SATS", "cold_sweep_min_sats"),
    ("MIN_NAH_SWEEP_GAS_SATS", "min_nah_sweep_gas_sats"),
    ("COLD_SWEEP_MAX_FEERATE", "cold_sweep_max_feerate"),
    ("AUTO_SPLIT_MAX_FEERATE", "auto_split_max_feerate"),
    ("BOOTSTRAP_SPLIT_MAX_FEERATE", "bootstrap_split_max_feerate"),
    ("TARGET_VAULT_PACKETS", "target_vault_packets"),
    ("TARGET_SAT_UTXOS", "target_sat_utxos"),
    ("MIN_LUMP_SPLIT_NAHS", "min_lump_split_nahs"),
    ("MIN_ECONOMICAL_SWEEP_NAHS", "min_economical_sweep_nahs"),
    ("MAX_URGENT_SUBFLOOR_BOOST_SATS", "max_urgent_subfloor_boost_sats"),
    ("MIN_POR_RESERVE_BPS", "min_por_reserve_bps"),
    ("MIN_PEER_BOND_NAHS", "min_peer_bond_nahs"),
    ("MIN_PEER_BOND_SATS", "min_peer_bond_sats"),
    ("LOW_FREE_NAHS_ALERT", "low_free_nahs_alert"),
    ("LOW_USABLE_SATS_ALERT", "low_usable_sats_alert"),
    ("DEPLETED_CHANNEL_RECLAIM_BPS", "depleted_channel_reclaim_bps"),
    ("DEPLETED_CHANNEL_IDLE_SECONDS", "depleted_channel_idle_seconds"),
    ("ZERO_VOLUME_GRANT_IDLE_SECONDS", "zero_volume_grant_idle_seconds"),
    ("GRANT_VOLUME_RECLAIM_BPS", "grant_volume_reclaim_bps"),
    ("INBOUND_IDLE_RECLAIM_SECONDS", "inbound_idle_reclaim_seconds"),
)


def _resolve_relative_to_env(path_str, env_dir):
    s = str(path_str or "").strip()
    if not s or s == ":memory:" or s.lower() in ("none", "off", "false", "disabled"):
        return s
    exp = os.path.expanduser(s)
    if os.path.isabs(exp):
        return exp
    return os.path.abspath(os.path.join(env_dir, exp))


def load_station_config(env_path=DEFAULT_ENV_FILE):
    abs_env = os.path.abspath(os.path.expanduser(str(env_path or DEFAULT_ENV_FILE).strip()))
    env_dir = os.path.dirname(abs_env) or "."
    raw_map = parse_env_file(abs_env)

    kw = {"env_path": abs_env}
    for env_k, attr_k in _ENV_TO_KW_MAP:
        if env_k in raw_map:
            kw[attr_k] = raw_map[env_k]

    for path_attr in ("station_db_path", "station_key_path", "nah_core_db", "btc_rpc_cookie"):
        if path_attr in kw and kw[path_attr]:
            kw[path_attr] = _resolve_relative_to_env(kw[path_attr], env_dir)
        elif path_attr == "station_db_path":
            kw[path_attr] = _resolve_relative_to_env(DEFAULT_STATION_DB_PATH, env_dir)
        elif path_attr == "station_key_path":
            kw[path_attr] = _resolve_relative_to_env(DEFAULT_STATION_KEY_PATH, env_dir)

    return StationConfig(**kw)


def reload_station_config(env_path, prev_cfg):
    """Hot-reloads Block 2 & routing settings from env_path while pinning boot-only listener/DB/node fields."""
    abs_env = os.path.abspath(os.path.expanduser(str(env_path or prev_cfg.env_path).strip()))
    raw_map = parse_env_file(abs_env)

    kw = {"env_path": abs_env}
    for b_field in _BOOT_ONLY_FIELDS:
        kw[b_field] = getattr(prev_cfg, b_field)

    boot_set = set(_BOOT_ONLY_FIELDS)
    for env_k, attr_k in _ENV_TO_KW_MAP:
        if attr_k in boot_set:
            continue
        if env_k in raw_map:
            kw[attr_k] = raw_map[env_k]

    new_cfg = StationConfig(**kw)
    changed = [
        f_name.upper() for f_name in _HOT_RELOAD_FIELDS
        if getattr(new_cfg, f_name) != getattr(prev_cfg, f_name)
    ]
    return new_cfg, changed


def render_station_env_text(cfg):
    """Renders nah_station.env in a clean two-block layout (Boot-Only vs. Hot-Reloaded Appreciation Constants)."""
    nah_db_v = cfg.nah_core_db if cfg.nah_core_db else "none"
    rpc_url_v = cfg.btc_rpc_url if cfg.btc_rpc_url else "none"
    rpc_ck_v = cfg.btc_rpc_cookie if cfg.btc_rpc_cookie else "none"
    exp_v = cfg.explorer_api if cfg.explorer_api else "none"
    mem_v = cfg.fallback_mempool_api if cfg.fallback_mempool_api else "none"
    seeds_v = ",".join(cfg.seed_peers) if cfg.seed_peers else "none"
    proxies_v = ",".join(cfg.trusted_proxy_ips)

    lines = [
        f"# ==============================================================================",
        f"# nah Micro-Bank Station v{STATION_VERSION} Configuration (nah_station.env)",
        f"# Sovereign Node First | Zero-Dependency Pure Python Stdlib",
        f"# ==============================================================================",
        "",
        "# --- BLOCK 1: SET ONCE ON DAY 1 (LISTENER, STORAGE & NODE CONNECTION) ---",
        "# Changing listener, database, key, or node connection settings requires restarting nah-station.",
        f"STATION_HOST={cfg.station_host}",
        f"STATION_PORT={cfg.station_port}",
        f"MAX_HTTP_WORKERS={cfg.max_http_workers}",
        f"TRUST_PROXY_HEADERS={'true' if cfg.trust_proxy_headers else 'false'}",
        f"TRUSTED_PROXY_IPS={proxies_v}",
        f"PROXY_IP_HEADER={cfg.proxy_ip_header}",
        f"STATION_DB_PATH={cfg.station_db_path}",
        f"STATION_KEY_PATH={cfg.station_key_path}",
        "",
        "# Sovereign Node Mode (local Bitcoin Core + nah_core.py v2.2 SQLite) vs. Cloud VM Explorer Mode:",
        f"NAH_CORE_DB={nah_db_v}",
        f"BTC_RPC_URL={rpc_url_v}",
        f"BTC_RPC_COOKIE={rpc_ck_v}",
        f"BTC_RPC_USER={cfg.btc_rpc_user}",
        f"BTC_RPC_PASS={cfg.btc_rpc_pass}",
        f"EXPLORER_API={exp_v}",
        f"FALLBACK_MEMPOOL_API={mem_v}",
        "",
        "# --- BLOCK 2: HOT-RELOADED IDENTITY, APPRECIATION, FEE & TREASURY CONSTANTS ---",
        "# Saving edits below applies automatically within 20 seconds with ZERO restarts.",
        "# Scale nah-denominated bounds down as nah appreciates from 1M nah/sat toward 3 sats/nah.",
        f"STATION_COLD_ADDRESS={cfg.cold_address}",
        f"STATION_PUBLIC_URL={cfg.public_url}",
        f"COLD_WALLET_URL={cfg.cold_wallet_url}",
        f"SEED_PEERS={seeds_v}",
        f"PEER_GOSSIP_INTERVAL_SEC={cfg.peer_gossip_interval_sec}",
        "",
        "# Fee Schedule:",
        f"SEND_FEE_PPM={cfg.send_fee_ppm}",
        f"DUAL_OPEN_FEE_SATS={cfg.dual_open_fee_sats}",
        f"L1_EXIT_FEE_SATS={cfg.l1_exit_fee_sats}",
        f"HTLC_HOLD_FEE_NAH={cfg.htlc_hold_fee_nah}",
        f"MAX_BRIDGE_JAM_FEE_NAH={cfg.max_bridge_jam_fee_nah}",
        f"SPONSORED_NAH_PER_KSAT={cfg.sponsored_nah_per_ksat}",
        f"SPONSORED_MAX_FEERATE={cfg.sponsored_max_feerate}",
        f"MIN_RELAY_FEERATE={cfg.min_relay_feerate}",
        "",
        "# Micro-Transaction & Account Bounds:",
        f"MIN_TRANSFER_NAH={cfg.min_transfer_nah}",
        f"MIN_CHANNEL_HTLC_NAH={cfg.min_channel_htlc_nah}",
        f"MIN_L1_WITHDRAW_NAH={cfg.min_l1_withdraw_nah}",
        f"MIN_POCKET_BALANCE_NAH={cfg.min_pocket_balance_nah}",
        f"MAX_POCKET_NAHS={cfg.max_pocket_nahs}",
        f"MAX_PAYMENT_NAHS={cfg.max_payment_nahs}",
        f"MAX_CHANNEL_NAHS={cfg.max_channel_nahs}",
        f"MIN_INBOUND_GRANT_NAHS={cfg.min_inbound_grant_nahs}",
        f"MAX_INBOUND_GRANT_NAHS={cfg.max_inbound_grant_nahs}",
        f"MAX_ACTIVE_POCKETS={cfg.max_active_pockets}",
        f"MAX_ACTIVE_USER_CHANNELS={cfg.max_active_user_channels}",
        f"POCKET_MICRO_TX_THRESHOLD_NAH={cfg.pocket_micro_tx_threshold_nah}",
        f"POCKET_MICRO_TX_LIMIT_PER_MIN={cfg.pocket_micro_tx_limit_per_min}",
        f"WALLET_TX_LIMIT_PER_MIN={cfg.wallet_tx_limit_per_min}",
        f"MAX_TRANSFERS_RING_BUFFER={cfg.max_transfers_ring_buffer}",
        f"PREP_LOCK_SECONDS={cfg.prep_lock_seconds}",
        "",
        "# Vault Harvest, Splits, Directory Bond & Idle Grant Reclaim:",
        f"VAULT_KEEP_NAHS={cfg.vault_keep_nahs}",
        f"COLD_SWEEP_MIN_NAHS={cfg.cold_sweep_min_nahs}",
        f"VAULT_KEEP_SATS={cfg.vault_keep_sats}",
        f"COLD_SWEEP_MIN_SATS={cfg.cold_sweep_min_sats}",
        f"MIN_NAH_SWEEP_GAS_SATS={cfg.min_nah_sweep_gas_sats}",
        f"COLD_SWEEP_MAX_FEERATE={cfg.cold_sweep_max_feerate}",
        f"AUTO_SPLIT_MAX_FEERATE={cfg.auto_split_max_feerate}",
        f"BOOTSTRAP_SPLIT_MAX_FEERATE={cfg.bootstrap_split_max_feerate}",
        f"TARGET_VAULT_PACKETS={cfg.target_vault_packets}",
        f"TARGET_SAT_UTXOS={cfg.target_sat_utxos}",
        f"MIN_LUMP_SPLIT_NAHS={cfg.min_lump_split_nahs}",
        f"MIN_ECONOMICAL_SWEEP_NAHS={cfg.min_economical_sweep_nahs}",
        f"MAX_URGENT_SUBFLOOR_BOOST_SATS={cfg.max_urgent_subfloor_boost_sats}",
        f"MIN_POR_RESERVE_BPS={cfg.min_por_reserve_bps}",
        f"MIN_PEER_BOND_NAHS={cfg.min_peer_bond_nahs}",
        f"MIN_PEER_BOND_SATS={cfg.min_peer_bond_sats}",
        f"LOW_FREE_NAHS_ALERT={cfg.low_free_nahs_alert}",
        f"LOW_USABLE_SATS_ALERT={cfg.low_usable_sats_alert}",
        f"DEPLETED_CHANNEL_RECLAIM_BPS={cfg.depleted_channel_reclaim_bps}",
        f"DEPLETED_CHANNEL_IDLE_SECONDS={cfg.depleted_channel_idle_seconds}",
        f"ZERO_VOLUME_GRANT_IDLE_SECONDS={cfg.zero_volume_grant_idle_seconds}",
        f"GRANT_VOLUME_RECLAIM_BPS={cfg.grant_volume_reclaim_bps}",
        f"INBOUND_IDLE_RECLAIM_SECONDS={cfg.inbound_idle_reclaim_seconds}",
        "",
    ]
    return "\n".join(lines)


# === 2. SOVEREIGN NODE AUTO-DETECTION & OPERATOR CLI WORKFLOWS ===
def _probe_tcp_port(host, port, timeout=0.35):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def detect_local_sovereign_node(base_dir=".", probe_rpc_port=True):
    """Auto-detects local Bitcoin Core + nah_core.py v2.2 SQLite vs. Cloud VM Explorer mode."""
    abs_base = os.path.abspath(os.path.expanduser(str(base_dir or ".")))
    nah_db_candidates = [
        os.getenv("NAH_DB_PATH", ""),
        os.path.join(abs_base, DEFAULT_NAH_CORE_DB),
        "/opt/nah-core/nah_core_pruned.sqlite",
        os.path.expanduser("~/nah-core/nah_core_pruned.sqlite"),
        os.path.join(abs_base, "nah_core.sqlite"),
        "/opt/nah-core/nah_core.sqlite",
    ]
    found_nah_db = ""
    for cand in nah_db_candidates:
        c = str(cand or "").strip()
        if c and os.path.isfile(c) and not os.path.islink(c):
            found_nah_db = os.path.abspath(c)
            break

    # Also detect nah_core.py script alongside base_dir or /opt/nah-core when DB is about to sync
    if not found_nah_db:
        for script_dir in (abs_base, "/opt/nah-core", os.path.expanduser("~/nah-core")):
            sp = os.path.join(script_dir, "nah_core.py")
            if os.path.isfile(sp) and not os.path.islink(sp):
                found_nah_db = os.path.join(os.path.abspath(script_dir), DEFAULT_NAH_CORE_DB)
                break

    cookie_candidates = [
        os.getenv("BTC_RPC_COOKIE", ""),
        os.path.expanduser("~/.bitcoin/.cookie"),
        "/var/lib/bitcoind/.cookie",
        "/data/bitcoin/.cookie",
        os.path.expanduser("~/umbrel/app-data/bitcoin/data/bitcoin/.cookie"),
    ]
    found_cookie = ""
    for ck in cookie_candidates:
        c = str(ck or "").strip()
        if c and os.path.isfile(c) and not os.path.islink(c):
            found_cookie = os.path.abspath(c)
            break

    rpc_alive = bool(found_cookie) or (bool(probe_rpc_port) and _probe_tcp_port("127.0.0.1", 8332))
    if found_nah_db and rpc_alive:
        return {
            "mode": "SOVEREIGN_NODE",
            "nah_core_db": found_nah_db,
            "btc_rpc_url": os.getenv("BTC_RPC_URL", DEFAULT_BTC_RPC_URL).strip() or DEFAULT_BTC_RPC_URL,
            "btc_rpc_cookie": found_cookie or os.path.expanduser("~/.bitcoin/.cookie"),
            "explorer_api": "",
            "fallback_mempool_api": "",
        }

    return {
        "mode": "CLOUD_EXPLORER",
        "nah_core_db": "",
        "btc_rpc_url": "",
        "btc_rpc_cookie": "",
        "explorer_api": DEFAULT_EXPLORER_API,
        "fallback_mempool_api": DEFAULT_FALLBACK_MEMPOOL_API,
    }


def run_setup_wizard(
    env_path=DEFAULT_ENV_FILE, *, cold_address="", public_url="",
    non_interactive=False, probe_rpc_port=True, out_stream=None,
):
    """Day-1 Sovereign-first setup wizard generating 0600 nah_station.key + nah_station.env."""
    out = out_stream if out_stream is not None else sys.stdout
    abs_env = os.path.abspath(os.path.expanduser(str(env_path or DEFAULT_ENV_FILE).strip()))
    assert_not_symlink(abs_env)
    env_dir = os.path.dirname(abs_env) or "."
    os.makedirs(env_dir, mode=0o700, exist_ok=True)

    existing_map = parse_env_file(abs_env) if os.path.exists(abs_env) else {}
    key_path = _resolve_relative_to_env(
        existing_map.get("STATION_KEY_PATH") or DEFAULT_STATION_KEY_PATH, env_dir
    )
    db_path = _resolve_relative_to_env(
        existing_map.get("STATION_DB_PATH") or DEFAULT_STATION_DB_PATH, env_dir
    )

    ident = read_station_identity(key_path, auto_init=True)
    detected = detect_local_sovereign_node(base_dir=env_dir, probe_rpc_port=probe_rpc_port)

    eff_cold = str(cold_address or existing_map.get("STATION_COLD_ADDRESS") or "").strip()
    eff_pub = str(public_url or existing_map.get("STATION_PUBLIC_URL") or "").strip()

    if not non_interactive and sys.stdin is not None and sys.stdin.isatty():
        out.write(f"\n=== nah Micro-Bank Station v{STATION_VERSION} Day-1 Setup ===\n")
        out.write(f"Detected Sync Mode : {detected['mode']}\n")
        if not eff_cold or eff_cold == DEFAULT_COLD_ADDRESS:
            eff_cold = input(
                f"Enter your offline Cold Wallet bc1p address (from {DEFAULT_COLD_WALLET_URL}): "
            ).strip()
        if not eff_pub:
            eff_pub = input(
                "Optional public HTTPS URL (e.g. https://station.yourdomain.com, or Enter for private): "
            ).strip()

    if not eff_cold or eff_cold.lower() == DEFAULT_COLD_ADDRESS:
        raise ValueError(
            f"A personal bc1p STATION_COLD_ADDRESS (e.g. generated offline at {DEFAULT_COLD_WALLET_URL}) is required"
        )

    clean_cold = validate_distinct_user_p2tr(
        eff_cold,
        (BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, ident["vault_address"], ident["channel_station_address"]),
        field_name="STATION_COLD_ADDRESS",
    )
    norm_pub = normalize_peer_station_url(eff_pub, allow_loopback_http=False) if eff_pub else ""

    cfg = StationConfig(
        env_path=abs_env,
        station_db_path=db_path,
        station_key_path=key_path,
        nah_core_db=existing_map.get("NAH_CORE_DB") or detected["nah_core_db"],
        btc_rpc_url=existing_map.get("BTC_RPC_URL") or detected["btc_rpc_url"],
        btc_rpc_cookie=existing_map.get("BTC_RPC_COOKIE") or detected["btc_rpc_cookie"],
        explorer_api=existing_map.get("EXPLORER_API", detected["explorer_api"]),
        fallback_mempool_api=existing_map.get("FALLBACK_MEMPOOL_API", detected["fallback_mempool_api"]),
        trust_proxy_headers=(True if norm_pub else False),
        cold_address=clean_cold,
        public_url=norm_pub,
    )
    atomic_write_0600(abs_env, render_station_env_text(cfg).encode("utf-8"), strict_chmod=True)

    out.write(f"Station Mode       : {detected['mode']}\n")
    out.write(f"Config Saved (0600): {abs_env}\n")
    out.write(f"Master Key (0600)  : {key_path}  <-- COPY THIS 64-CHAR FILE OFFLINE ONCE ON DAY 1\n")
    out.write(f"Hot Vault Address  : {ident['vault_address']}\n")
    out.write(f"2-of-2 Account Key : {ident['channel_station_pubkey']}\n")
    out.write(f"Cold Sweep Target  : {cfg.cold_address}\n")
    if cfg.public_url:
        out.write(f"Public URL (Auto-Beacon): {cfg.public_url}\n")
    out.write(
        f"\nDay-1 Funding: Send at least {cfg.effective_low_sats_alert():,} plain BTC sats + "
        f"at least {max(cfg.min_peer_bond_nahs, cfg.effective_low_nahs_alert()):,} nah "
        f"to Hot Vault Address {ident['vault_address']}\n"
    )
    return {
        "mode": detected["mode"],
        "env_path": abs_env,
        "key_path": key_path,
        "vault_address": ident["vault_address"],
        "channel_station_pubkey": ident["channel_station_pubkey"],
        "cold_address": cfg.cold_address,
        "public_url": cfg.public_url,
    }


def render_systemd_unit(env_path=DEFAULT_ENV_FILE):
    abs_env = os.path.abspath(os.path.expanduser(str(env_path or DEFAULT_ENV_FILE).strip()))
    work_dir = os.path.dirname(abs_env) or os.getcwd()
    script_p = os.path.abspath(__file__)
    py_bin = sys.executable or "/usr/bin/python3"
    run_user = getpass.getuser() or "root"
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
        f"ExecStart={py_bin} {script_p} --env {abs_env}",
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


def collect_station_status_report(cfg):
    """Reads live Station Vault backing, node sync & harvest metrics without blocking a running daemon."""
    ident = read_station_identity(cfg.station_key_path, auto_init=False)
    now_ts = int(time.time())
    node = StationNodeClient(cfg)
    try:
        sync_st = node.get_sync_state()
        fee_snap = node.get_fee_estimates()
    finally:
        node.close()

    if cfg.station_db_path != ":memory:" and os.path.exists(cfg.station_db_path):
        db = StationDB(cfg.station_db_path, read_only=True, cfg=cfg)
    else:
        db = StationDB(":memory:", cfg=cfg)
    try:
        with db.read_cursor() as rcur:
            stats = db.query_dashboard_stats(
                rcur, now_ts, cfg=cfg, vault_address=ident["vault_address"]
            )
    finally:
        db.close()

    solvent = int(stats["vault_nahs"]) >= int(stats["pocket_liabilities_nahs"])
    return {
        "station_version": STATION_VERSION,
        "server_unix_time": now_ts,
        "sync_mode": sync_st["sync_mode"],
        "indexer_synced": bool(sync_st["synced"]),
        "btc_tip": int(sync_st["btc_tip"]),
        "nah_tip": int(sync_st["nah_tip"]),
        "public_url": cfg.public_url,
        "vault_address": ident["vault_address"],
        "channel_station_pubkey": ident["channel_station_pubkey"],
        "cold_address": cfg.cold_address,
        "proof_of_reserves_solvent": solvent,
        "feerates_sat_vb": fee_snap,
        **stats,
    }


def print_station_status(cfg, as_json=False, out_stream=None):
    out = out_stream if out_stream is not None else sys.stdout
    rep = collect_station_status_report(cfg)
    if as_json:
        out.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
        return rep

    out.write(f"=== nah Micro-Bank Station v{rep['station_version']} Status ===\n")
    out.write(f"Health Status      : {rep['status']} ({rep['status_note']})\n")
    out.write(f"Sync Mode          : {rep['sync_mode']} (BTC {rep['btc_tip']} | nah {rep['nah_tip']} | synced={rep['indexer_synced']})\n")
    out.write(f"Vault Address      : {rep['vault_address']}\n")
    out.write(f"Cold Sweep Address : {rep['cold_address']}\n")
    if rep["public_url"]:
        b_lbl = "ANNOUNCED ON L1" if rep["announced_beacon_url"] == rep["public_url"] else "WAITING FOR BOND/HTTPS CHECK"
        out.write(f"Public URL         : {rep['public_url']} ({b_lbl})\n")
    out.write(f"1-for-1 Backing    : {rep['vault_nahs']:,} Vault nah >= {rep['pocket_liabilities_nahs']:,} Pocket nah (Free: {rep['free_unallocated_nahs']:,} nah)\n")
    out.write(f"BTC Fee Reserve    : {rep['usable_sats']:,} confirmed sats (+ {rep['trusted_mempool_sats']:,} confirming | {rep['accreted_carrier_sats']:,} accreted)\n")
    out.write(f"Accounts & Peers   : {rep['active_pockets']:,} Pockets | {rep['active_channels']:,} 2-of-2 Accounts | {rep['verified_peer_stations']:,} Verified Peers\n")
    out.write(f"Lifetime Harvest   : {rep['lifetime_earned_fee_nah']:,} nah + {rep['lifetime_earned_fee_sats']:,} sats\n")
    out.write(f"Total Cold Swept   : {rep['total_cold_swept_nahs']:,} nah + {rep['total_cold_swept_sats']:,} sats\n")
    return rep


def run_withdraw_all_evacuation(cfg, assume_yes=False, out_stream=None):
    """Sweeps all operator surplus Vault nah & BTC sats to STATION_COLD_ADDRESS (daemon must be stopped)."""
    out = out_stream if out_stream is not None else sys.stdout
    if not cfg.cold_address or cfg.cold_address == DEFAULT_COLD_ADDRESS:
        raise ValueError("Set a personal STATION_COLD_ADDRESS in nah_station.env before running --withdraw-all")
    cold_pk32 = decode_p2tr_address(cfg.cold_address)

    bank = StationBank(cfg, start_daemons=False, quiet=True)
    try:
        bank.node.require_synced_tip()
        bank.worker.sync_vault_and_prune(now_ts=int(time.time()))

        with bank.db.read_cursor() as rcur:
            open_ch = int(rcur.execute(
                f"SELECT COUNT(*) FROM channels WHERE status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} "
                f"AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL')"
            ).fetchone()[0])
            tot_liab = bank.db.total_pocket_liabilities(rcur)

        keep_sats = VAULT_EMERGENCY_SATS if open_ch > 0 else 0
        if not assume_yes and sys.stdin is not None and sys.stdin.isatty():
            ans = input(
                f"Evacuate all surplus Vault funds above {tot_liab:,} user Pocket nah "
                f"(and {keep_sats:,} guard sats for {open_ch} open 2-of-2 accounts) "
                f"to {cfg.cold_address}? [y/N]: "
            ).strip().lower()
            if ans not in ("y", "yes"):
                out.write("Evacuation cancelled.\n")
                return {"batches": 0, "swept_nah": 0, "swept_sats": 0}

        fees = bank.node.get_fee_estimates()
        rate = float(fees["half_hour_sat_vb"])
        batches, tot_nah, tot_sats = 0, 0, 0

        for _ in range(32):
            now_ts = int(time.time())
            with bank.db.read_cursor() as rcur:
                conf_v, conf_s, live_liab, _ = bank.db.query_confirmed_sweepable_utxos(
                    rcur, now_ts, dual_lock_sec=cfg.prep_lock_seconds
                )
            plan, meta_j = plan_evacuation_sweep_batch(
                conf_v, conf_s, live_liab, keep_sats, rate,
                bank._vault_priv32, cold_pk32,
                min_relay_feerate=cfg.relay_feerate_floor(),
            )
            if plan is None:
                break
            vid = secrets.token_hex(16)
            with bank.db.write_tx() as cur:
                bank.db.commit_vault_tx_db(
                    cur, vid, "EVACUATION_SWEEP", plan, meta_j,
                    now_ts, dual_lock_sec=cfg.prep_lock_seconds,
                )
            b_res = bank.node.broadcast_raw_tx(plan["raw_hex"])
            if not b_res["accepted"]:
                with bank.db.write_tx() as cur:
                    v_row = cur.execute("SELECT * FROM vault_txs WHERE vtx_id = ?", (vid,)).fetchone()
                    if v_row is not None:
                        bank.db.revert_vault_tx_db(
                            cur, v_row, int(time.time()),
                            unspent_ops_set=set(plan["spent_outpoints"]),
                        )
                raise ValueError(f"Evacuation batch rejected by Bitcoin network: {b_res['error']}")

            batches += 1
            tot_nah += int(plan["swept_nah"])
            tot_sats += int(plan["swept_sats"]) + int(plan["cold_nah_carrier_sats"])
            out.write(
                f"[Batch {batches}] Broadcast {plan['txid']} "
                f"(+{int(plan['swept_nah']):,} nah, +{int(plan['swept_sats']):,} sats)\n"
            )

        out.write(
            f"Evacuation complete: {batches} tx(s), {tot_nah:,} nah + {tot_sats:,} sats sent to {cfg.cold_address}\n"
        )
        return {"batches": batches, "swept_nah": tot_nah, "swept_sats": tot_sats}
    finally:
        bank.close()


# === 3. BOUNDED, DOS-HARDENED HTTP/1.1 SERVER & JSON ROUTER ===
class _PayloadTooLargeError(ValueError):
    """Raised when an HTTP POST body exceeds the endpoint's strict byte limit."""


def _parse_query_dict(query_str):
    if not query_str:
        return {}
    pairs = urllib.parse.parse_qsl(query_str, keep_blank_values=False, max_num_fields=32)
    return {str(k).strip(): str(v).strip() for k, v in pairs if str(k).strip()}


def _resolve_client_ip(raw_peer_ip, headers, cfg):
    peer_s = str(raw_peer_ip or "127.0.0.1").strip()
    if not getattr(cfg, "trust_proxy_headers", False):
        return peer_s
    peer_obj = parse_ip_literal(peer_s)
    if peer_obj is None:
        return peer_s

    trusted = False
    for net_s in (getattr(cfg, "trusted_proxy_ips", ()) or ()):
        try:
            net = ipaddress.ip_network(net_s, strict=False)
            if peer_obj in net:
                trusted = True
                break
        except ValueError:
            continue
    if not trusted:
        return peer_s

    hdr_name = str(getattr(cfg, "proxy_ip_header", DEFAULT_PROXY_IP_HEADER) or DEFAULT_PROXY_IP_HEADER)
    raw_fwd = headers.get(hdr_name) or headers.get("X-Forwarded-For") or ""
    if raw_fwd:
        first_hop = raw_fwd.split(",", 1)[0].strip()
        if parse_ip_literal(first_hop) is not None:
            return first_hop
    return peer_s


class StationRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"nah-station/{STATION_VERSION}"
    sys_version = ""

    def log_message(self, fmt, *args):
        if getattr(self.server, "quiet", False):
            return
        msg = sanitize_log_str(fmt % args if args else fmt, 180)
        sys.stderr.write(f"[nah-http] {msg}\n")

    def _send_json(self, status_code, payload_dict):
        body = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
        self.close_connection = True
        self.send_response(int(status_code))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.close_connection = True
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
        self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("Connection", "close")
        self.end_headers()

    def _check_http_ip_rate(self, is_post):
        bank = self.server.bank
        client_ip = _resolve_client_ip(
            self.client_address[0] if self.client_address else "127.0.0.1",
            self.headers, bank.cfg,
        )
        norm_ip = normalize_rate_limit_ip(client_ip)
        buckets = self.server.post_ip_buckets if is_post else self.server.get_ip_buckets
        lim = HTTP_POST_LIMIT_PER_MIN if is_post else HTTP_GET_LIMIT_PER_MIN
        if not buckets.check_and_record(norm_ip, lim):
            raise ValueError("Too many requests — wait a moment and try again")
        return client_ip

    def _read_bounded_json_body(self, clean_path):
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("Chunked Transfer-Encoding is not supported — provide Content-Length")
        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            raise ValueError("Content-Length header is required")
        max_b = MAX_RAW_TX_JSON_BODY_BYTES if clean_path in _RAW_TX_POST_PATHS else MAX_JSON_BODY_BYTES
        cl = parse_strict_int(raw_cl, "Content-Length", 0, 10_000_000)
        if cl > max_b:
            raise _PayloadTooLargeError(f"Request body exceeds {max_b:,}-byte limit")
        raw = self.rfile.read(cl) if cl > 0 else b"{}"
        if len(raw) != cl:
            raise ValueError("Incomplete request body")
        return parse_strict_json(raw)

    def do_GET(self):
        try:
            self._check_http_ip_rate(is_post=False)
            parts = urllib.parse.urlsplit(self.path)
            path = parts.path.rstrip("/") or "/"
            query = _parse_query_dict(parts.query)
            bank = self.server.bank

            if path in ("/station/v1/info", "/info", "/"):
                self._send_json(200, bank.get_station_info())
                return
            if path in ("/station/v1/healthz", "/healthz"):
                hz = bank.get_healthz()
                self._send_json(200 if hz.get("ok") else 503, hz)
                return
            if path == "/station/v1/peers":
                self._send_json(200, bank.list_peers(query))
                return
            if path == "/station/v1/bridges":
                self._send_json(200, bank.list_bridges(query))
                return
            if path == "/station/v1/quote":
                self._send_json(200, bank.quote_operation(query))
                return
            if path.startswith("/station/v1/state"):
                addr = urllib.parse.unquote(path[len("/station/v1/state") :].lstrip("/")) or query.get("address", "")
                self._send_json(200, bank.get_wallet_state(addr, query))
                return
            if path.startswith("/station/v1/coins"):
                addr = urllib.parse.unquote(path[len("/station/v1/coins") :].lstrip("/")) or query.get("address", "")
                self._send_json(200, bank.get_wallet_coins(addr, query))
                return
            if path.startswith("/station/v1/por/proof"):
                addr = urllib.parse.unquote(path[len("/station/v1/por/proof") :].lstrip("/")) or query.get("address", "")
                self._send_json(200, bank.get_por_proof(addr))
                return
            if path.startswith("/station/v1/receipt"):
                tid = urllib.parse.unquote(path[len("/station/v1/receipt") :].lstrip("/")) or query.get("transfer_id", "")
                self._send_json(200, bank.get_transfer_receipt(tid))
                return

            self._send_json(404, {"error": "Endpoint not found"})
        except ValueError as exc:
            msg = str(exc)
            code = 429 if "Too many requests" in msg else (404 if msg == "Transfer receipt was not found" else 400)
            self._send_json(code, {"error": msg})
        except Exception as exc:
            self.log_message("GET error: %s", sanitize_log_str(exc, 140))
            self._send_json(500, {"error": "Internal Station error"})

    def do_POST(self):
        try:
            client_ip = self._check_http_ip_rate(is_post=True)
            path = urllib.parse.urlsplit(self.path).path.rstrip("/")
            body = self._read_bounded_json_body(path)
            bank = self.server.bank

            routes = {
                "/station/v1/quote": bank.quote_operation,
                "/station/v1/pocket/send": bank.send_pocket_payment,
                "/station/v1/pocket/deposit": bank.register_pocket_deposit,
                "/station/v1/pocket/htlc/offer": bank.offer_pocket_htlc,
                "/station/v1/pocket/htlc/claim": bank.claim_pocket_htlc,
                "/station/v1/pocket/htlc/refund": bank.refund_pocket_htlc,
                "/station/v1/pocket/withdraw/prepare": bank.prepare_pocket_withdrawal,
                "/station/v1/pocket/withdraw/confirm": bank.confirm_pocket_withdrawal,
                "/station/v1/pocket/withdraw/cancel": bank.cancel_pocket_withdrawal,
                "/station/v1/pocket/withdraw/sponsored": bank.execute_sponsored_withdrawal,
                "/station/v1/channel/open/prepare": bank.prepare_channel_open,
                "/station/v1/channel/open/confirm": bank.confirm_channel_open,
                "/station/v1/channel/open/cancel": bank.cancel_channel_open,
                "/station/v1/channel/session": bank.create_channel_session,
                "/station/v1/channel/preview": bank.preview_channel_step,
                "/station/v1/channel/pay": bank.pay_from_channel_to_pocket,
                "/station/v1/channel/refill": bank.refill_channel_from_pocket,
                "/station/v1/channel/htlc/offer": bank.offer_channel_htlc,
                "/station/v1/channel/htlc/pull": bank.pull_inbound_channel_htlc,
                "/station/v1/channel/htlc/collapse": bank.collapse_channel_htlc,
                "/station/v1/channel/close/prepare": bank.prepare_cooperative_close,
                "/station/v1/channel/close/confirm": bank.confirm_cooperative_close,
                "/station/v1/channel/refund/prepare": bank.prepare_channel_refund,
                "/station/v1/channel/refund/confirm": bank.confirm_channel_refund,
                "/station/v1/channel/backups": bank.export_channel_backups,
                "/station/v1/bridges/quote": bank.register_bridge_quote,
                "/station/v1/bridges/accept": bank.accept_bridge_htlc,
            }

            if path == "/station/v1/peers/announce":
                self._send_json(200, bank.announce_peer(body, client_ip=client_ip))
                return
            handler_fn = routes.get(path)
            if handler_fn is None:
                self._send_json(404, {"error": "Endpoint not found"})
                return
            self._send_json(200, handler_fn(body))
        except _PayloadTooLargeError as exc:
            self._send_json(413, {"error": str(exc)})
        except ValueError as exc:
            msg = str(exc)
            code = 429 if "Too many requests" in msg else 400
            self._send_json(code, {"error": msg})
        except Exception as exc:
            self.log_message("POST error: %s", sanitize_log_str(exc, 140))
            self._send_json(500, {"error": "Internal Station error"})


class StationHTTPServer(http.server.HTTPServer):
    """Bounded thread-pool HTTP/1.1 server preventing thread-exhaustion & slowloris DoS."""

    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, bank, max_workers=DEFAULT_MAX_HTTP_WORKERS, quiet=False):
        host_str = str(server_address[0] or "")
        if ":" in host_str:
            self.address_family = socket.AF_INET6
        super().__init__(server_address, StationRequestHandler)
        self.bank = bank
        self.quiet = bool(quiet)
        workers = max(2, min(256, int(max_workers)))
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="nah-http"
        )
        self._inflight_sem = threading.Semaphore(workers * 2)
        self.get_ip_buckets = BoundedLRUBuckets()
        self.post_ip_buckets = BoundedLRUBuckets()

    def process_request(self, request, client_address):
        if not self._inflight_sem.acquire(blocking=False):
            self.close_request(request)
            return
        try:
            self._pool.submit(self._handle_pooled_request, request, client_address)
        except RuntimeError:
            self._inflight_sem.release()
            self.close_request(request)

    def _handle_pooled_request(self, request, client_address):
        try:
            request.settimeout(HTTP_SOCKET_TIMEOUT_SEC)
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self._inflight_sem.release()

    def server_close(self):
        try:
            super().server_close()
        finally:
            self._pool.shutdown(wait=True, cancel_futures=True)


# === 4. CLI PARSER & DAEMON RUNNER ===
def build_cli_parser():
    parser = argparse.ArgumentParser(
        prog="nah_back_station.py",
        description=f"nah Micro-Bank Station v{STATION_VERSION} (Sovereign Node First)",
    )
    parser.add_argument("--env", default=DEFAULT_ENV_FILE, help="Path to nah_station.env")
    parser.add_argument("--setup", action="store_true", help="Run Day-1 Sovereign/Cloud setup wizard")
    parser.add_argument("--status", action="store_true", help="Show live Vault backing, sync & harvest status")
    parser.add_argument("--json", action="store_true", help="Format --status output as JSON")
    parser.add_argument("--print-systemd", action="store_true", help="Print systemd service unit file")
    parser.add_argument("--withdraw-all", action="store_true", help="Sweep operator surplus Vault funds to Cold Wallet")
    parser.add_argument("--yes", action="store_true", help="Confirm --withdraw-all without interactive prompt")
    parser.add_argument("--cold-address", default="", help="Cold Wallet bc1p address for --setup")
    parser.add_argument("--public-url", default="", help="Optional public HTTPS URL for --setup")
    parser.add_argument("--non-interactive", action="store_true", help="Run --setup without interactive prompts")
    return parser


def run_station_daemon(cfg):
    bank = StationBank(
        cfg,
        start_daemons=True,
        env_path=cfg.env_path,
        config_loader=reload_station_config,
    )
    httpd = StationHTTPServer(
        (cfg.station_host, cfg.station_port),
        bank,
        max_workers=cfg.max_http_workers,
    )
    stop_once = threading.Event()

    def _on_signal(_signum, _frame):
        if not stop_once.is_set():
            stop_once.set()
            threading.Thread(target=httpd.shutdown, daemon=True).start()

    prev_int = signal.signal(signal.SIGINT, _on_signal)
    prev_term = signal.signal(signal.SIGTERM, _on_signal)
    try:
        sys.stderr.write(
            f"[nah-station] v{STATION_VERSION} listening on http://{cfg.station_host}:{httpd.server_port} "
            f"| mode={bank.node.sync_mode} | vault={bank.vault_address}\n"
        )
        sys.stderr.flush()
        httpd.serve_forever(poll_interval=0.5)
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        httpd.server_close()
        bank.close()


def main(argv=None):
    args = build_cli_parser().parse_args(argv)
    try:
        if args.print_systemd:
            sys.stdout.write(render_systemd_unit(args.env) + "\n")
            return 0
        if args.setup:
            run_setup_wizard(
                args.env,
                cold_address=args.cold_address,
                public_url=args.public_url,
                non_interactive=args.non_interactive,
            )
            return 0

        cfg = load_station_config(args.env)
        if args.status:
            print_station_status(cfg, as_json=args.json)
            return 0
        if args.withdraw_all:
            run_withdraw_all_evacuation(cfg, assume_yes=args.yes)
            return 0

        run_station_daemon(cfg)
        return 0
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1


__all__ = [
    "DEFAULT_MAX_HTTP_WORKERS", "DEFAULT_PROXY_IP_HEADER",
    "DEFAULT_STATION_DB_PATH", "DEFAULT_STATION_HOST",
    "DEFAULT_STATION_KEY_PATH", "DEFAULT_STATION_PORT",
    "StationConfig", "StationHTTPServer", "StationRequestHandler",
    "build_cli_parser", "collect_station_status_report",
    "detect_local_sovereign_node", "load_station_config", "main",
    "parse_env_file", "print_station_status", "reload_station_config",
    "render_station_env_text", "render_systemd_unit", "run_setup_wizard",
    "run_station_daemon", "run_withdraw_all_evacuation",
]


if __name__ == "__main__":
    sys.exit(main())
