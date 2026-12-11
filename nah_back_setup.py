#!/usr/bin/env python3
"""
nah_back_setup.py (v8.0 — Appreciation-Tunable Config, NAHBKP80 Backups & Auditor)
Operator configuration, hands-off first-boot bootstrap, online encrypted
NAHBKP80 backup and offline post-restore safety-latch engine, WAL-direct status
and satoshi-harvest inspector, shared directory-beacon state reader, and
local/remote 1-for-1 Bitcoin Vault backing auditor for the nah Micro-Bank
Station.
Requires Files 1, 2, 4, and 6..9 (keys, rules, vault, recovery, storage, sync, network).
"""

import json
import os
import secrets
import sqlite3
import time
import urllib.parse

try:
    import fcntl
except ImportError:
    fcntl = None

from nah_back_keys import (
    BEACON_ADDRESS, DEFAULT_AUTO_ANNOUNCE_BEACON,
    DEFAULT_AUTO_SPLIT_MAX_FEERATE, DEFAULT_BOOTSTRAP_SPLIT_MAX_FEERATE,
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
    DEFAULT_PEER_GOSSIP_INTERVAL_SEC, DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN,
    DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH, DEFAULT_PREP_LOCK_SECONDS,
    DEFAULT_SEED_PEERS, DEFAULT_SEND_FEE_PPM, DEFAULT_SPONSORED_MAX_FEERATE,
    DEFAULT_SPONSORED_NAH_PER_KSAT, DEFAULT_TARGET_SAT_UTXOS,
    DEFAULT_TARGET_VAULT_PACKETS, DEFAULT_VAULT_KEEP_NAHS,
    DEFAULT_VAULT_KEEP_SATS, DEFAULT_WALLET_TX_LIMIT_PER_MIN,
    DEFAULT_ZERO_VOLUME_GRANT_IDLE_SECONDS, EXTERNAL_CARRIER_SATS,
    INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS, MAX_DUAL_OPEN_FEE_SATS,
    MAX_FEERATE_SAT_VB, MAX_HTLC_HOLD_FEE_NAH, MAX_L1_EXIT_FEE_SATS,
    MAX_SATS_SUPPLY, MAX_SEND_FEE_PPM, MAX_SPONSORED_NAH_PER_KSAT,
    MIN_RELAY_FEERATE_SAT_VB, SEALED_BACKUP_AAD, SQLITE_SCHEMA_VERSION,
    STATION_VERSION, SURGE_BASE_BPS, VAULT_EMERGENCY_SATS, assert_not_symlink,
    atomic_write_0600, derive_master_subkeys, encode_bech32m_p2tr,
    load_existing_autonomous_keys, load_or_init_autonomous_keys,
    normalize_p2tr_address, parse_strict_hex, parse_strict_int,
    read_raw_master_key32, seal_encrypted_blob, unseal_encrypted_blob,
    validate_distinct_user_p2tr, xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    compute_sponsored_fee_nah, is_loopback_peer, normalize_bond_utxo_hints,
    normalize_peer_station_url, parse_opt_bool_flag, parse_strict_json,
    resolve_live_station_health, safe_pos_float, sanitize_log_str,
    validate_ceremony_fee_sats, verify_vault_bind_proof,
)
from nah_back_vault import verify_por_merkle_sum_proof
from nah_back_recovery import StationRecoveryMixin
from nah_back_storage import StationDB, open_readonly_sqlite_conn
from nah_back_sync import validate_indexer_base_url, validate_upstream_base_url
from nah_back_network import BitcoinNahNode, _peer_http_json

# ==============================================================================
# IMMUTABLE HTTP PREFIX, DEFAULT PATHS & BACKUP LIMITS
# ==============================================================================
API_PREFIX = "/station/v1"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DEFAULT_DB_PATH = "nah_station.sqlite"
DEFAULT_KEY_PATH = "nah_station.key"
DEFAULT_FALLBACK_MEMPOOL_API = "https://mempool.space/api"
SECONDARY_FALLBACK_MEMPOOL_API = "https://blockstream.info/api"

MAX_ENV_FILE_BYTES = 262_144
MAX_BACKUP_DB_BYTES = 250 * 1024 * 1024
_SQLITE_HEADER_MAGIC = b"SQLite format 3\x00"
_HEX_BYTES = b"0123456789abcdef"
_DISABLED_TOKENS = frozenset(("none", "off", "false", "disabled"))
_MEMPOOL_SPACE_BASES = frozenset((
    "https://mempool.space",
    "https://mempool.space/api",
    "https://www.mempool.space",
    "https://www.mempool.space/api",
))


# === 1. .ENV PARSER, APPRECIATION-TUNABLE ENV WRITER & LOCK PROBE ===
def format_http_host_port(host, port):
    raw_h = str(host or DEFAULT_HOST).strip()
    if raw_h.startswith("[") and raw_h.endswith("]"):
        raw_h = raw_h[1:-1]
    p_i = int(port)
    return f"[{raw_h}]:{p_i}" if ":" in raw_h else f"{raw_h}:{p_i}"


def _strip_env_value(raw_val):
    s = str(raw_val or "").strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        return s[1:-1].strip()
    if "#" in s:
        for idx, ch in enumerate(s):
            if ch == "#" and (idx == 0 or s[idx - 1].isspace()):
                s = s[:idx].strip()
                break
    return s


def parse_env_file(env_path):
    """Reads a bounded 0600-compatible KEY=VALUE .env file without shell expansion."""
    raw_p = str(env_path or "").strip()
    if not raw_p:
        return {}
    abs_p = os.path.abspath(os.path.expanduser(raw_p))
    assert_not_symlink(abs_p)
    if not os.path.exists(abs_p):
        return {}
    with open(abs_p, "rb") as f:
        data = f.read(MAX_ENV_FILE_BYTES + 1)
    if len(data) > MAX_ENV_FILE_BYTES:
        raise ValueError(f"Configuration file exceeds {MAX_ENV_FILE_BYTES:,}-byte limit")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Configuration file must be valid UTF-8 text")

    out = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export ") and "=" in line:
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, _, v = line.partition("=")
        key_u = k.strip().upper()
        if key_u:
            out[key_u] = _strip_env_value(v)
    return out


def render_default_env_template(overrides=None):
    """Renders an everyday-English nah_station.env template with appreciation-tunable economic constants."""
    ov = {str(k).upper(): str(v) for k, v in (overrides or {}).items()}
    cold_v = ov.get("STATION_COLD_ADDRESS", "")
    pub_v = ov.get("STATION_PUBLIC_URL", "")
    pm_v = ov.get("STATION_PROXY_MODE", "direct" if not pub_v else "cloudflare")
    tlp_v = ov.get("TRUST_LOCAL_PROXY", "true" if (pub_v and pm_v != "direct") else "false")
    tcf_v = ov.get("TRUST_CF_CONNECTING_IP", "true" if (pub_v and pm_v == "cloudflare") else "false")
    exp_v = ov.get("EXPLORER_API", DEFAULT_EXPLORER_API)

    lines = [
        f"# nah Micro-Bank Station v{STATION_VERSION} Configuration",
        "# Edit economic minimums, maximums, and fee rates below anytime as nah appreciates,",
        "# then restart `python3 nah_back_station.py` to apply.",
        "",
        "# --- 1. Network, Cold Savings Wallet & Public HTTPS URL ---",
        f"STATION_HOST={ov.get('STATION_HOST', DEFAULT_HOST)}",
        f"STATION_PORT={ov.get('STATION_PORT', str(DEFAULT_PORT))}",
        f"STATION_DB_PATH={ov.get('STATION_DB_PATH', DEFAULT_DB_PATH)}",
        f"STATION_KEY_PATH={ov.get('STATION_KEY_PATH', DEFAULT_KEY_PATH)}",
        f"STATION_COLD_ADDRESS={cold_v}",
        f"STATION_PUBLIC_URL={pub_v}",
        f"STATION_PROXY_MODE={pm_v}",
        f"TRUST_LOCAL_PROXY={tlp_v}",
        f"TRUST_CF_CONNECTING_IP={tcf_v}",
        "",
        "# --- 2. Bitcoin Timechain & Nah Balance Explorer (set EXPLORER_API=none for local node mode) ---",
        f"EXPLORER_API={exp_v}",
        f"NAH_CORE_DB={ov.get('NAH_CORE_DB', '')}",
        f"BTC_RPC_URL={ov.get('BTC_RPC_URL', '')}",
        f"BTC_RPC_COOKIE={ov.get('BTC_RPC_COOKIE', '')}",
        "",
        "# --- 3. Appreciation-Tunable Fee Schedule & Self-Custody Account Limits ---",
        f"SEND_FEE_PPM={ov.get('SEND_FEE_PPM', str(DEFAULT_SEND_FEE_PPM))}",
        f"DUAL_OPEN_FEE_SATS={ov.get('DUAL_OPEN_FEE_SATS', str(DEFAULT_DUAL_OPEN_FEE_SATS))}",
        f"L1_EXIT_FEE_SATS={ov.get('L1_EXIT_FEE_SATS', str(DEFAULT_L1_EXIT_FEE_SATS))}",
        f"SPONSORED_NAH_PER_KSAT={ov.get('SPONSORED_NAH_PER_KSAT', str(DEFAULT_SPONSORED_NAH_PER_KSAT))}",
        f"MIN_TRANSFER_NAH={ov.get('MIN_TRANSFER_NAH', str(DEFAULT_MIN_TRANSFER_NAH))}",
        f"MIN_CHANNEL_HTLC_NAH={ov.get('MIN_CHANNEL_HTLC_NAH', str(DEFAULT_MIN_CHANNEL_HTLC_NAH))}",
        f"MIN_L1_WITHDRAW_NAH={ov.get('MIN_L1_WITHDRAW_NAH', str(DEFAULT_MIN_L1_WITHDRAW_NAH))}",
        f"MIN_POCKET_BALANCE_NAH={ov.get('MIN_POCKET_BALANCE_NAH', str(DEFAULT_MIN_POCKET_BALANCE_NAH))}",
        f"MAX_POCKET_NAHS={ov.get('MAX_POCKET_NAHS', str(DEFAULT_MAX_POCKET_NAHS))}",
        f"MAX_PAYMENT_NAHS={ov.get('MAX_PAYMENT_NAHS', str(DEFAULT_MAX_PAYMENT_NAHS))}",
        f"MAX_CHANNEL_NAHS={ov.get('MAX_CHANNEL_NAHS', str(DEFAULT_MAX_CHANNEL_NAHS))}",
        f"MIN_INBOUND_GRANT_NAHS={ov.get('MIN_INBOUND_GRANT_NAHS', str(DEFAULT_MIN_INBOUND_GRANT_NAHS))}",
        f"MAX_INBOUND_GRANT_NAHS={ov.get('MAX_INBOUND_GRANT_NAHS', str(DEFAULT_MAX_INBOUND_GRANT_NAHS))}",
        "",
        "# --- 4. Hands-Off Vault Reserves, Automatic Cold Profit Sweeps & Peer Bond ---",
        f"VAULT_KEEP_NAHS={ov.get('VAULT_KEEP_NAHS', str(DEFAULT_VAULT_KEEP_NAHS))}",
        f"COLD_SWEEP_MIN_NAHS={ov.get('COLD_SWEEP_MIN_NAHS', str(DEFAULT_COLD_SWEEP_MIN_NAHS))}",
        f"VAULT_KEEP_SATS={ov.get('VAULT_KEEP_SATS', str(DEFAULT_VAULT_KEEP_SATS))}",
        f"COLD_SWEEP_MIN_SATS={ov.get('COLD_SWEEP_MIN_SATS', str(DEFAULT_COLD_SWEEP_MIN_SATS))}",
        f"TARGET_VAULT_PACKETS={ov.get('TARGET_VAULT_PACKETS', str(DEFAULT_TARGET_VAULT_PACKETS))}",
        f"TARGET_SAT_UTXOS={ov.get('TARGET_SAT_UTXOS', str(DEFAULT_TARGET_SAT_UTXOS))}",
        f"MIN_PEER_BOND_NAHS={ov.get('MIN_PEER_BOND_NAHS', str(DEFAULT_MIN_PEER_BOND_NAHS))}",
        f"MIN_PEER_BOND_SATS={ov.get('MIN_PEER_BOND_SATS', str(DEFAULT_MIN_PEER_BOND_SATS))}",
        f"AUTO_ANNOUNCE_BEACON={ov.get('AUTO_ANNOUNCE_BEACON', 'false')}",
        "",
    ]
    if "ALLOW_LOOPBACK_PEERS" in ov:
        lines.insert(-1, f"ALLOW_LOOPBACK_PEERS={ov['ALLOW_LOOPBACK_PEERS']}")
    return "\n".join(lines)


def _upsert_env_file_0600(env_path, updates_dict):
    """Updates keys in an existing .env file (preserving custom lines & comments) or creates a fresh template."""
    abs_p = os.path.abspath(os.path.expanduser(str(env_path).strip()))
    assert_not_symlink(abs_p)
    ups = {str(k).upper(): str(v) for k, v in (updates_dict or {}).items()}
    if not os.path.exists(abs_p):
        atomic_write_0600(abs_p, render_default_env_template(ups).encode("utf-8"))
        return

    with open(abs_p, "rb") as f:
        raw = f.read(MAX_ENV_FILE_BYTES + 1)
    if len(raw) > MAX_ENV_FILE_BYTES:
        raise ValueError(f"Configuration file exceeds {MAX_ENV_FILE_BYTES:,}-byte limit")
    lines = raw.decode("utf-8").splitlines()

    seen = set()
    out_lines = []
    for raw_line in lines:
        stripped = raw_line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            check_s = stripped[7:].strip() if stripped.startswith("export ") else stripped
            k, _, _ = check_s.partition("=")
            ku = k.strip().upper()
            if ku in ups:
                out_lines.append(f"{ku}={ups[ku]}")
                seen.add(ku)
                continue
        out_lines.append(raw_line)

    for ku, val in ups.items():
        if ku not in seen:
            out_lines.append(f"{ku}={val}")

    text = "\n".join(out_lines).rstrip("\n") + "\n"
    atomic_write_0600(abs_p, text.encode("utf-8"))


def is_station_db_locked(db_path):
    """Returns True when a running StationDB process holds the exclusive .lock file."""
    raw_p = str(db_path or "").strip()
    if not raw_p or raw_p == ":memory:" or fcntl is None:
        return False
    abs_db = os.path.abspath(os.path.expanduser(raw_p))
    lk_p = abs_db + ".lock"
    if not os.path.exists(lk_p):
        return False
    assert_not_symlink(lk_p)
    fd = os.open(lk_p, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    finally:
        os.close(fd)


# === 2. VALIDATED APPRECIATION-TUNABLE STATION CONFIGURATION ===
def _parse_cfg_float(val, field_name, min_val, max_val):
    f = safe_pos_float(val)
    if f is None or f < float(min_val) or f > float(max_val):
        raise ValueError(f"{field_name} must be a number between {min_val} and {max_val}")
    return round(float(f), 4)


def _split_csv_items(raw_val):
    if raw_val is None:
        return []
    if isinstance(raw_val, (list, tuple)):
        return [str(x).strip() for x in raw_val if str(x).strip()]
    s = str(raw_val).strip()
    if not s or s.lower() in _DISABLED_TOKENS:
        return []
    return [p.strip() for p in s.split(",") if p.strip()]


class StationConfig:
    """Validated Station configuration loaded from nah_station.env, OS env & explicit overrides."""

    def __init__(self, env_path=DEFAULT_ENV_FILE, load_env_file=True, use_os_env=True, **overrides):
        raw_env_p = str(env_path or "").strip()
        self.env_path = (
            os.path.abspath(os.path.expanduser(raw_env_p))
            if (load_env_file and raw_env_p) else raw_env_p
        )
        env_dir = os.path.dirname(self.env_path) if (load_env_file and self.env_path) else ""

        file_map = parse_env_file(self.env_path) if (load_env_file and self.env_path) else {}
        os_map = {str(k).upper(): v for k, v in os.environ.items()} if use_os_env else {}
        ov_map_ci = {
            str(k).upper(): v
            for k, v in (overrides or {}).items()
            if v is not None
        }

        def _in_ov_or_os(*names):
            for n in names:
                nu = n.upper()
                if nu in ov_map_ci:
                    return True
                if nu in os_map and str(os_map[nu]).strip() != "":
                    return True
            return False

        def _has(*names):
            for n in names:
                if n.upper() in ov_map_ci:
                    return True
            for n in names:
                nu = n.upper()
                if nu in os_map and str(os_map[nu]).strip() != "":
                    return True
            for n in names:
                nu = n.upper()
                if nu in file_map and str(file_map[nu]).strip() != "":
                    return True
            return False

        def _get(*names, default=None):
            for n in names:
                nu = n.upper()
                if nu in ov_map_ci:
                    return ov_map_ci[nu]
            for n in names:
                nu = n.upper()
                if nu in os_map and str(os_map[nu]).strip() != "":
                    return os_map[nu]
            for n in names:
                nu = n.upper()
                if nu in file_map and str(file_map[nu]).strip() != "":
                    return file_map[nu]
            return default

        def _resolve_file_path(raw_val, *names):
            exp = os.path.expanduser(str(raw_val).strip())
            if not os.path.isabs(exp) and env_dir and not _in_ov_or_os(*names):
                return os.path.abspath(os.path.join(env_dir, exp))
            return os.path.abspath(exp)

        # 1. Bind, storage paths, Cold Savings Wallet & Public HTTPS URL
        self.host = str(_get("STATION_HOST", "host", default=DEFAULT_HOST)).strip() or DEFAULT_HOST
        self.port = parse_strict_int(_get("STATION_PORT", "port", default=DEFAULT_PORT), "Server port", 0, 65535)

        raw_db = str(_get("STATION_DB_PATH", "db_path", default=DEFAULT_DB_PATH)).strip() or DEFAULT_DB_PATH
        self.db_path = (
            ":memory:"
            if raw_db == ":memory:"
            else _resolve_file_path(raw_db, "STATION_DB_PATH", "db_path")
        )
        if self.db_path != ":memory:":
            assert_not_symlink(self.db_path)

        raw_key = str(_get("STATION_KEY_PATH", "key_path", default=DEFAULT_KEY_PATH)).strip() or DEFAULT_KEY_PATH
        self.key_path = _resolve_file_path(raw_key, "STATION_KEY_PATH", "key_path")
        assert_not_symlink(self.key_path)

        self.allow_loopback_peers = parse_opt_bool_flag(
            _get("ALLOW_LOOPBACK_PEERS", "allow_loopback_peers", default=False),
            "Local peer testing option", allow_str=True,
        )

        raw_pub = str(_get("STATION_PUBLIC_URL", "public_url", default="") or "").strip()
        if not raw_pub or raw_pub.lower() in (_DISABLED_TOKENS | {"private", "local"}):
            self.public_url = ""
        else:
            self.public_url = normalize_peer_station_url(
                raw_pub, allow_loopback_http=self.allow_loopback_peers
            )

        raw_pm = str(_get("STATION_PROXY_MODE", "proxy_mode", default="auto") or "auto").strip().lower()
        if raw_pm not in ("auto", "cloudflare", "caddy", "direct"):
            raise ValueError("HTTPS connection mode must be cloudflare, caddy, or direct")
        self.proxy_mode = raw_pm

        if _has("TRUST_LOCAL_PROXY", "trust_local_proxy"):
            self.trust_local_proxy = parse_opt_bool_flag(
                _get("TRUST_LOCAL_PROXY", "trust_local_proxy"),
                "Local reverse-proxy option", allow_str=True,
            )
        elif raw_pm == "direct":
            self.trust_local_proxy = False
        elif raw_pm in ("cloudflare", "caddy"):
            self.trust_local_proxy = True
        else:
            self.trust_local_proxy = bool(self.public_url)

        if _has("TRUST_CF_CONNECTING_IP", "trust_cf_connecting_ip"):
            self.trust_cf_connecting_ip = bool(
                self.trust_local_proxy
                and parse_opt_bool_flag(
                    _get("TRUST_CF_CONNECTING_IP", "trust_cf_connecting_ip"),
                    "Cloudflare client IP option", allow_str=True,
                )
            )
        else:
            self.trust_cf_connecting_ip = bool(self.trust_local_proxy and raw_pm == "cloudflare")

        self.cors_allow_origin = str(_get("CORS_ALLOW_ORIGIN", "cors_allow_origin", default="*")).strip() or "*"

        raw_cold = str(_get("STATION_COLD_ADDRESS", "cold_address", default=DEFAULT_COLD_ADDRESS) or "").strip()
        if not raw_cold or raw_cold.lower() in (_DISABLED_TOKENS | {"later", "skip"}):
            self.cold_address = DEFAULT_COLD_ADDRESS
        elif raw_cold.lower() == DEFAULT_COLD_ADDRESS:
            self.cold_address = DEFAULT_COLD_ADDRESS
        else:
            self.cold_address = validate_distinct_user_p2tr(
                raw_cold, (BEACON_ADDRESS,), field_name="Cold Savings Wallet address"
            )

        self.cold_wallet_url = validate_upstream_base_url(
            _get("COLD_WALLET_URL", "cold_wallet_url", default=DEFAULT_COLD_WALLET_URL)
        )

        # 2. Explorer & Optional Air-Gapped Local Node Upstreams
        raw_exp = str(_get("EXPLORER_API", "explorer_api", default=DEFAULT_EXPLORER_API) or "").strip()
        exp_disabled = bool(not raw_exp or raw_exp.lower() in _DISABLED_TOKENS)
        self.explorer_api = "" if exp_disabled else validate_upstream_base_url(raw_exp)

        raw_nah_db = str(_get("NAH_CORE_DB", "nah_core_db", default="") or "").strip()
        if raw_nah_db and raw_nah_db.lower() not in _DISABLED_TOKENS:
            abs_ndb = _resolve_file_path(raw_nah_db, "NAH_CORE_DB", "nah_core_db")
            assert_not_symlink(abs_ndb)
            self.nah_core_db = abs_ndb
        else:
            self.nah_core_db = ""

        raw_node = str(_get("NODE_API", "node_api", default="") or "").strip()
        if raw_node and raw_node.lower() not in _DISABLED_TOKENS:
            self.node_api = validate_indexer_base_url(raw_node)
        elif self.nah_core_db:
            self.node_api = validate_indexer_base_url(f"sqlite://{self.nah_core_db}")
        elif self.explorer_api:
            self.node_api = validate_indexer_base_url(self.explorer_api)
        else:
            self.node_api = ""

        fb_nodes_raw = _split_csv_items(_get("FALLBACK_NODE_APIS", "fallback_node_apis", default=()))
        self.fallback_node_apis = tuple(validate_indexer_base_url(u) for u in fb_nodes_raw)
        max_quorum = max(1, (1 if self.node_api else 0) + len(self.fallback_node_apis))
        self.indexer_quorum = parse_strict_int(
            _get("INDEXER_QUORUM", "indexer_quorum", default=1),
            "Balance explorer agreement count", 1, max_quorum,
        )

        if _has("MEMPOOL_API", "mempool_api"):
            self.mempool_api = validate_upstream_base_url(
                _get("MEMPOOL_API", "mempool_api", default=""), allow_empty=True
            )
        elif exp_disabled:
            self.mempool_api = ""
        elif self.explorer_api == DEFAULT_EXPLORER_API:
            # Dedicate api.nahkahmotors.com to nah indexing; route plain-BTC Esplora traffic to mempool.space/api
            self.mempool_api = DEFAULT_FALLBACK_MEMPOOL_API
        else:
            self.mempool_api = self.explorer_api

        if _has("FALLBACK_MEMPOOL_API", "fallback_mempool_api"):
            self.fallback_mempool_api = validate_upstream_base_url(
                _get("FALLBACK_MEMPOOL_API", "fallback_mempool_api", default=""), allow_empty=True
            )
        elif exp_disabled:
            self.fallback_mempool_api = ""
        elif self.mempool_api in _MEMPOOL_SPACE_BASES:
            self.fallback_mempool_api = SECONDARY_FALLBACK_MEMPOOL_API
        else:
            self.fallback_mempool_api = (
                DEFAULT_FALLBACK_MEMPOOL_API
                if self.mempool_api != DEFAULT_FALLBACK_MEMPOOL_API else SECONDARY_FALLBACK_MEMPOOL_API
            )

        self.btc_rpc_url = validate_upstream_base_url(
            _get("BTC_RPC_URL", "btc_rpc_url", default=""), allow_empty=True
        )
        self.btc_rpc_user = str(_get("BTC_RPC_USER", "btc_rpc_user", default="") or "").strip()
        self.btc_rpc_pass = str(_get("BTC_RPC_PASS", "btc_rpc_pass", default="") or "")
        raw_ck = str(_get("BTC_RPC_COOKIE", "btc_rpc_cookie", default="") or "").strip()
        if raw_ck and raw_ck.lower() not in _DISABLED_TOKENS:
            abs_ck = _resolve_file_path(raw_ck, "BTC_RPC_COOKIE", "btc_rpc_cookie")
            assert_not_symlink(abs_ck)
            self.btc_rpc_cookie = abs_ck
        else:
            self.btc_rpc_cookie = ""

        self.min_relay_feerate = _parse_cfg_float(
            _get("MIN_RELAY_FEERATE_SAT_VB", "min_relay_feerate", default=MIN_RELAY_FEERATE_SAT_VB),
            "Minimum Bitcoin relay fee rate (sats/vByte)", MIN_RELAY_FEERATE_SAT_VB, MAX_FEERATE_SAT_VB,
        )

        # 3. Appreciation-Tunable Fee Schedule & Self-Custody Account Limits
        self.send_fee_ppm = parse_strict_int(
            _get("SEND_FEE_PPM", "send_fee_ppm", default=DEFAULT_SEND_FEE_PPM),
            "Payment fee rate (nah per million)", 0, MAX_SEND_FEE_PPM,
        )
        self.dual_open_fee_sats = validate_ceremony_fee_sats(
            _get("DUAL_OPEN_FEE_SATS", "dual_open_fee_sats", default=DEFAULT_DUAL_OPEN_FEE_SATS),
            "Account opening service fee", MAX_DUAL_OPEN_FEE_SATS,
        )
        self.l1_exit_fee_sats = validate_ceremony_fee_sats(
            _get("L1_EXIT_FEE_SATS", "l1_exit_fee_sats", default=DEFAULT_L1_EXIT_FEE_SATS),
            "Bitcoin withdrawal service fee", MAX_L1_EXIT_FEE_SATS,
        )
        self.htlc_hold_fee_nah = parse_strict_int(
            _get("HTLC_HOLD_FEE_NAH", "htlc_hold_fee_nah", default=DEFAULT_HTLC_HOLD_FEE_NAH),
            "Expired locked-payment hold fee", 0, MAX_HTLC_HOLD_FEE_NAH,
        )
        self.max_bridge_jam_fee_nah = parse_strict_int(
            _get("MAX_BRIDGE_JAM_FEE_NAH", "max_bridge_jam_fee_nah", default=DEFAULT_MAX_BRIDGE_JAM_FEE_NAH),
            "Maximum connector reimbursement fee", 0, MAX_CIRCULATING_NAHS,
        )
        self.sponsored_nah_per_ksat = parse_strict_int(
            _get("SPONSORED_NAH_PER_KSAT", "sponsored_nah_per_ksat", default=DEFAULT_SPONSORED_NAH_PER_KSAT),
            "Zero-BTC withdrawal nah rate per 1,000 sats", 0, MAX_SPONSORED_NAH_PER_KSAT,
        )
        self.sponsored_max_feerate = _parse_cfg_float(
            _get("SPONSORED_MAX_FEERATE", "sponsored_max_feerate", default=DEFAULT_SPONSORED_MAX_FEERATE),
            "Zero-BTC withdrawal maximum Bitcoin fee rate (sats/vByte)", MIN_RELAY_FEERATE_SAT_VB, MAX_FEERATE_SAT_VB,
        )

        self.min_transfer_nah = parse_strict_int(
            _get("MIN_TRANSFER_NAH", "min_transfer_nah", default=DEFAULT_MIN_TRANSFER_NAH),
            "Minimum payment amount", 1, MAX_CIRCULATING_NAHS,
        )
        self.min_channel_htlc_nah = parse_strict_int(
            _get("MIN_CHANNEL_HTLC_NAH", "min_channel_htlc_nah", default=DEFAULT_MIN_CHANNEL_HTLC_NAH),
            "Minimum 2-of-2 locked-payment amount", self.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        self.min_l1_withdraw_nah = parse_strict_int(
            _get("MIN_L1_WITHDRAW_NAH", "min_l1_withdraw_nah", default=DEFAULT_MIN_L1_WITHDRAW_NAH),
            "Minimum Bitcoin withdrawal amount", 1, MAX_CIRCULATING_NAHS,
        )
        self.min_pocket_balance_nah = parse_strict_int(
            _get("MIN_POCKET_BALANCE_NAH", "min_pocket_balance_nah", default=DEFAULT_MIN_POCKET_BALANCE_NAH),
            "Minimum non-zero Pocket balance", 1, MAX_CIRCULATING_NAHS,
        )
        self.max_pocket_nahs = parse_strict_int(
            _get("MAX_POCKET_NAHS", "max_pocket_nahs", default=DEFAULT_MAX_POCKET_NAHS),
            "Maximum Pocket balance", self.min_pocket_balance_nah, MAX_CIRCULATING_NAHS,
        )
        self.max_payment_nahs = parse_strict_int(
            _get("MAX_PAYMENT_NAHS", "max_payment_nahs", default=DEFAULT_MAX_PAYMENT_NAHS),
            "Maximum single payment amount", self.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        self.max_channel_nahs = parse_strict_int(
            _get("MAX_CHANNEL_NAHS", "max_channel_nahs", default=DEFAULT_MAX_CHANNEL_NAHS),
            "Maximum 2-of-2 account balance", self.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        self.min_inbound_grant_nahs = parse_strict_int(
            _get("MIN_INBOUND_GRANT_NAHS", "min_inbound_grant_nahs", default=DEFAULT_MIN_INBOUND_GRANT_NAHS),
            "Minimum upfront receiving room", 1, self.max_channel_nahs,
        )
        self.max_inbound_grant_nahs = parse_strict_int(
            _get("MAX_INBOUND_GRANT_NAHS", "max_inbound_grant_nahs", default=DEFAULT_MAX_INBOUND_GRANT_NAHS),
            "Maximum upfront receiving room", self.min_inbound_grant_nahs, self.max_channel_nahs,
        )
        self.max_active_pockets = parse_strict_int(
            _get("MAX_ACTIVE_POCKETS", "max_active_pockets", default=DEFAULT_MAX_ACTIVE_POCKETS),
            "Maximum active Pockets", 16, 10_000_000,
        )
        self.max_active_user_channels = parse_strict_int(
            _get("MAX_ACTIVE_USER_CHANNELS", "max_active_user_channels", default=DEFAULT_MAX_ACTIVE_USER_CHANNELS),
            "Maximum active 2-of-2 accounts per wallet", 1, 128,
        )
        self.pocket_micro_tx_threshold_nah = parse_strict_int(
            _get("POCKET_MICRO_TX_THRESHOLD_NAH", "pocket_micro_tx_threshold_nah", default=DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH),
            "Small-payment rate-limit threshold", 1, MAX_CIRCULATING_NAHS,
        )
        self.pocket_micro_tx_limit_per_min = parse_strict_int(
            _get("POCKET_MICRO_TX_LIMIT_PER_MIN", "pocket_micro_tx_limit_per_min", default=DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN),
            "Small payments per minute limit", 1, 10_000,
        )
        self.wallet_tx_limit_per_min = parse_strict_int(
            _get("WALLET_TX_LIMIT_PER_MIN", "wallet_tx_limit_per_min", default=DEFAULT_WALLET_TX_LIMIT_PER_MIN),
            "Wallet actions per minute limit", 1, 10_000,
        )
        self.max_transfers_ring_buffer = parse_strict_int(
            _get("MAX_TRANSFERS_RING_BUFFER", "max_transfers_ring_buffer", default=DEFAULT_MAX_TRANSFERS_RING_BUFFER),
            "Recent transfer receipt history size", 1_000, 10_000_000,
        )
        self.prep_lock_seconds = parse_strict_int(
            _get("PREP_LOCK_SECONDS", "prep_lock_seconds", default=DEFAULT_PREP_LOCK_SECONDS),
            "Prepared transaction lock window (seconds)", 30, 900,
        )

        # 4. Vault Reserves, Automatic Cold Profit Sweeps & Idle Reclaim Rules
        self.vault_keep_sats = parse_strict_int(
            _get("VAULT_KEEP_SATS", "vault_keep_sats", default=DEFAULT_VAULT_KEEP_SATS),
            "Vault BTC profit-sweep keep target (sats)", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY,
        )
        self.cold_sweep_min_sats = parse_strict_int(
            _get("COLD_SWEEP_MIN_SATS", "cold_sweep_min_sats", default=DEFAULT_COLD_SWEEP_MIN_SATS),
            "Minimum BTC profit sweep batch (sats)", EXTERNAL_CARRIER_SATS, MAX_SATS_SUPPLY,
        )
        self.min_nah_sweep_gas_sats = parse_strict_int(
            _get("MIN_NAH_SWEEP_GAS_SATS", "min_nah_sweep_gas_sats", default=DEFAULT_MIN_NAH_SWEEP_GAS_SATS),
            "Minimum Vault BTC sats before sweeping nah", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY,
        )
        self.vault_keep_nahs = parse_strict_int(
            _get("VAULT_KEEP_NAHS", "vault_keep_nahs", default=DEFAULT_VAULT_KEEP_NAHS),
            "Vault free nah working reserve", 0, MAX_CIRCULATING_NAHS,
        )
        self.cold_sweep_min_nahs = parse_strict_int(
            _get("COLD_SWEEP_MIN_NAHS", "cold_sweep_min_nahs", default=DEFAULT_COLD_SWEEP_MIN_NAHS),
            "Minimum nah profit sweep batch", 1, MAX_CIRCULATING_NAHS,
        )
        self.cold_sweep_max_feerate = _parse_cfg_float(
            _get("COLD_SWEEP_MAX_FEERATE", "cold_sweep_max_feerate", default=DEFAULT_COLD_SWEEP_MAX_FEERATE),
            "Maximum Bitcoin fee rate for automatic Cold sweeps (sats/vByte)", MIN_RELAY_FEERATE_SAT_VB, MAX_FEERATE_SAT_VB,
        )
        self.auto_split_max_feerate = _parse_cfg_float(
            _get("AUTO_SPLIT_MAX_FEERATE", "auto_split_max_feerate", default=DEFAULT_AUTO_SPLIT_MAX_FEERATE),
            "Maximum Bitcoin fee rate for Vault coin splits (sats/vByte)", MIN_RELAY_FEERATE_SAT_VB, MAX_FEERATE_SAT_VB,
        )
        self.bootstrap_split_max_feerate = _parse_cfg_float(
            _get("BOOTSTRAP_SPLIT_MAX_FEERATE", "bootstrap_split_max_feerate", default=DEFAULT_BOOTSTRAP_SPLIT_MAX_FEERATE),
            "Maximum Bitcoin fee rate for initial Vault split (sats/vByte)", MIN_RELAY_FEERATE_SAT_VB, MAX_FEERATE_SAT_VB,
        )
        self.min_por_reserve_bps = parse_strict_int(
            _get("MIN_POR_RESERVE_BPS", "min_por_reserve_bps", default=DEFAULT_MIN_POR_RESERVE_BPS),
            "1-for-1 safety reserve buffer (out of 10,000)", 0, 9_000,
        )
        self.target_vault_packets = parse_strict_int(
            _get("TARGET_VAULT_PACKETS", "target_vault_packets", default=DEFAULT_TARGET_VAULT_PACKETS),
            "Target parallel Vault nah coins", 1, 32,
        )
        self.target_sat_utxos = parse_strict_int(
            _get("TARGET_SAT_UTXOS", "target_sat_utxos", default=DEFAULT_TARGET_SAT_UTXOS),
            "Target parallel Vault BTC fee coins", 1, 32,
        )
        self.min_lump_split_nahs = parse_strict_int(
            _get("MIN_LUMP_SPLIT_NAHS", "min_lump_split_nahs", default=DEFAULT_MIN_LUMP_SPLIT_NAHS),
            "Minimum Vault coin size to split", 1, MAX_CIRCULATING_NAHS,
        )
        self.min_economical_sweep_nahs = parse_strict_int(
            _get("MIN_ECONOMICAL_SWEEP_NAHS", "min_economical_sweep_nahs", default=DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS),
            "Minimum economical recovery sweep threshold", 1, MAX_CIRCULATING_NAHS,
        )
        self.max_urgent_subfloor_boost_sats = parse_strict_int(
            _get("MAX_URGENT_SUBFLOOR_BOOST_SATS", "max_urgent_subfloor_boost_sats", default=DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS),
            "Maximum urgent fee boost for small claims (sats)", 0, 500_000,
        )
        self.low_free_nahs_alert = parse_strict_int(
            _get("LOW_FREE_NAHS_ALERT", "low_free_nahs_alert", default=DEFAULT_LOW_FREE_NAHS_ALERT),
            "Low free Vault nah warning threshold", 0, MAX_CIRCULATING_NAHS,
        )
        self.low_usable_sats_alert = parse_strict_int(
            _get("LOW_USABLE_SATS_ALERT", "low_usable_sats_alert", default=DEFAULT_LOW_USABLE_SATS_ALERT),
            "Low Vault BTC fee reserve warning threshold (sats)", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY,
        )

        self.depleted_channel_reclaim_bps = parse_strict_int(
            _get("DEPLETED_CHANNEL_RECLAIM_BPS", "depleted_channel_reclaim_bps", default=DEFAULT_DEPLETED_CHANNEL_RECLAIM_BPS),
            "Depleted account reclaim threshold (out of 10,000)", 1_000, 10_000,
        )
        self.depleted_channel_idle_seconds = parse_strict_int(
            _get("DEPLETED_CHANNEL_IDLE_SECONDS", "depleted_channel_idle_seconds", default=DEFAULT_DEPLETED_CHANNEL_IDLE_SECONDS),
            "Depleted account idle reclaim delay (seconds)", 3_600, 365 * 86_400,
        )
        self.zero_volume_grant_idle_seconds = parse_strict_int(
            _get("ZERO_VOLUME_GRANT_IDLE_SECONDS", "zero_volume_grant_idle_seconds", default=DEFAULT_ZERO_VOLUME_GRANT_IDLE_SECONDS),
            "Unused receiving-room idle reclaim delay (seconds)", 3_600, 365 * 86_400,
        )
        self.grant_volume_reclaim_bps = parse_strict_int(
            _get("GRANT_VOLUME_RECLAIM_BPS", "grant_volume_reclaim_bps", default=DEFAULT_GRANT_VOLUME_RECLAIM_BPS),
            "Receiving-room usage threshold (out of 10,000)", 0, 10_000,
        )
        self.inbound_idle_reclaim_seconds = parse_strict_int(
            _get("INBOUND_IDLE_RECLAIM_SECONDS", "inbound_idle_reclaim_seconds", default=DEFAULT_INBOUND_IDLE_RECLAIM_SECONDS),
            "Low-activity receiving-room reclaim delay (seconds)", 3_600, 365 * 86_400,
        )

        # 5. Peer Station Directory & Cross-Station Connectors
        raw_seeds = _get("SEED_PEERS", "seed_peers", default=DEFAULT_SEED_PEERS)
        parsed_seeds = []
        for su in _split_csv_items(raw_seeds):
            norm_s = normalize_peer_station_url(su, allow_loopback_http=self.allow_loopback_peers)
            if norm_s != self.public_url and norm_s not in parsed_seeds:
                parsed_seeds.append(norm_s)
        self.seed_peers = tuple(parsed_seeds)

        self.auto_announce_beacon = parse_opt_bool_flag(
            _get("AUTO_ANNOUNCE_BEACON", "auto_announce_beacon", default=DEFAULT_AUTO_ANNOUNCE_BEACON),
            "Automatic Bitcoin directory announcement option", allow_str=True,
        )
        self.min_peer_bond_nahs = parse_strict_int(
            _get("MIN_PEER_BOND_NAHS", "min_peer_bond_nahs", default=DEFAULT_MIN_PEER_BOND_NAHS),
            "Minimum peer Station Vault bond (nah)", 1, MAX_CIRCULATING_NAHS,
        )
        self.min_peer_bond_sats = parse_strict_int(
            _get("MIN_PEER_BOND_SATS", "min_peer_bond_sats", default=DEFAULT_MIN_PEER_BOND_SATS),
            "Minimum peer Station Vault bond (sats)", INTERNAL_CARRIER_SATS, MAX_SATS_SUPPLY,
        )
        self.peer_gossip_interval_sec = parse_strict_int(
            _get("PEER_GOSSIP_INTERVAL_SEC", "peer_gossip_interval_sec", default=DEFAULT_PEER_GOSSIP_INTERVAL_SEC),
            "Peer directory refresh interval (seconds)", 15, 86_400,
        )
        self.max_tracked_peers = parse_strict_int(
            _get("MAX_TRACKED_PEERS", "max_tracked_peers", default=DEFAULT_MAX_TRACKED_PEERS),
            "Maximum tracked peer Stations", 32, 250_000,
        )
        self.max_sticky_peers = parse_strict_int(
            _get("MAX_STICKY_PEERS", "max_sticky_peers", default=DEFAULT_MAX_STICKY_PEERS),
            "Maximum sticky peer Stations", 4, 1_024,
        )
        self.max_tracked_bridges = parse_strict_int(
            _get("MAX_TRACKED_BRIDGES", "max_tracked_bridges", default=DEFAULT_MAX_TRACKED_BRIDGES),
            "Maximum tracked cross-Station connectors", 16, 100_000,
        )
        self.max_bridges_per_dest = parse_strict_int(
            _get("MAX_BRIDGES_PER_DEST", "max_bridges_per_dest", default=DEFAULT_MAX_BRIDGES_PER_DEST),
            "Maximum connectors per destination Station", 1, 256,
        )
        self.max_bridges_per_address = parse_strict_int(
            _get("MAX_BRIDGES_PER_ADDRESS", "max_bridges_per_address", default=DEFAULT_MAX_BRIDGES_PER_ADDRESS),
            "Maximum connector quotes per wallet address", 1, 256,
        )

    def relay_feerate_floor(self):
        return max(MIN_RELAY_FEERATE_SAT_VB, float(self.min_relay_feerate))

    def protected_vault_sat_floor(self):
        """Returns the 50,000-sat hard operational floor for splits, fanouts, beacons, boosts & zero-BTC exits."""
        return VAULT_EMERGENCY_SATS

    def cold_sweep_keep_sats(self):
        """Returns the plain-BTC keep target (default 100,000 sats) above which Cold sat profit sweeps trigger."""
        return max(VAULT_EMERGENCY_SATS, int(self.vault_keep_sats))

    def effective_min_lump_split_nahs(self):
        return max(int(self.min_lump_split_nahs), int(self.min_l1_withdraw_nah) * 2)

    def effective_low_sats_alert(self):
        return max(VAULT_EMERGENCY_SATS, int(self.low_usable_sats_alert))

    def effective_low_nahs_alert(self):
        return max(0, int(self.low_free_nahs_alert))

    def fee_schedule_dict(self, surge_bps=SURGE_BASE_BPS):
        s_bps = max(SURGE_BASE_BPS, int(surge_bps or SURGE_BASE_BPS))
        eff_ksat, _ = compute_sponsored_fee_nah(1_000, self.sponsored_nah_per_ksat, surge_bps=s_bps)
        return {
            "send_fee_ppm": int(self.send_fee_ppm),
            "dual_open_fee_sats": int(self.dual_open_fee_sats),
            "l1_exit_fee_sats": int(self.l1_exit_fee_sats),
            "htlc_hold_fee_nah": int(self.htlc_hold_fee_nah),
            "max_bridge_jam_fee_nah": int(self.max_bridge_jam_fee_nah),
            "sponsored_nah_per_ksat": int(self.sponsored_nah_per_ksat),
            "sponsored_surge_bps": s_bps,
            "effective_sponsored_nah_per_ksat": eff_ksat,
            "sponsored_max_feerate": float(self.sponsored_max_feerate),
            "min_transfer_nah": int(self.min_transfer_nah),
            "min_channel_htlc_nah": int(self.min_channel_htlc_nah),
            "min_l1_withdraw_nah": int(self.min_l1_withdraw_nah),
            "min_pocket_balance_nah": int(self.min_pocket_balance_nah),
            "max_pocket_nahs": int(self.max_pocket_nahs),
            "max_payment_nahs": int(self.max_payment_nahs),
            "max_channel_nahs": int(self.max_channel_nahs),
            "min_inbound_grant_nahs": int(self.min_inbound_grant_nahs),
            "max_inbound_grant_nahs": int(self.max_inbound_grant_nahs),
        }

    def treasury_policy_dict(self):
        return {
            "vault_keep_nahs": int(self.vault_keep_nahs),
            "cold_sweep_min_nahs": int(self.cold_sweep_min_nahs),
            "vault_keep_sats": self.cold_sweep_keep_sats(),
            "vault_emergency_sats": self.protected_vault_sat_floor(),
            "cold_sweep_min_sats": int(self.cold_sweep_min_sats),
            "target_vault_packets": int(self.target_vault_packets),
            "target_sat_utxos": int(self.target_sat_utxos),
            "min_por_reserve_bps": int(self.min_por_reserve_bps),
            "min_peer_bond_nahs": int(self.min_peer_bond_nahs),
            "min_peer_bond_sats": int(self.min_peer_bond_sats),
        }


# === 3. HANDS-OFF FIRST-BOOT BOOTSTRAP & 3-STEP OPERATOR SETUP ===
def _derive_station_addresses_from_key(key_path, create_if_missing=False):
    loader = load_or_init_autonomous_keys if create_if_missing else load_existing_autonomous_keys
    ch_priv, v_priv, rev_seed = loader(key_path)
    try:
        ch_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(ch_priv))
        v_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(v_priv))
        return v_addr, ch_addr
    finally:
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)


def ensure_station_bootstrapped(cfg):
    """Auto-initializes 0600 keys, WAL SQLite & nah_station.env on first launch; returns None if already initialized."""
    key_existed = os.path.exists(cfg.key_path)
    db_existed = (cfg.db_path == ":memory:") or os.path.exists(cfg.db_path)
    env_p = str(cfg.env_path or "").strip()

    if env_p and not os.path.exists(os.path.expanduser(env_p)):
        _upsert_env_file_0600(env_p, {})

    v_addr, ch_addr = _derive_station_addresses_from_key(cfg.key_path, create_if_missing=True)
    if cfg.cold_address in (v_addr, ch_addr):
        raise ValueError("Cold Savings Wallet address must be separate from your live Station Vault and account keys")

    if not db_existed and not is_station_db_locked(cfg.db_path):
        db = StationDB(cfg.db_path, cfg=cfg)
        db.close()

    if key_existed and db_existed:
        return None
    return {
        "station_version": STATION_VERSION,
        "env_path": (os.path.abspath(os.path.expanduser(env_p)) if env_p else ""),
        "db_path": cfg.db_path,
        "key_path": cfg.key_path,
        "vault_address": v_addr,
        "channel_station_address": ch_addr,
    }


def setup_station_data(opts=None):
    """Applies 3-step setup settings to nah_station.env (preserving custom edits) & ensures 0600 key + DB exist."""
    o = dict(opts or {})
    env_p = str(o.get("env_path") or DEFAULT_ENV_FILE).strip() or DEFAULT_ENV_FILE
    abs_env = os.path.abspath(os.path.expanduser(env_p))
    assert_not_symlink(abs_env)
    existing_env = parse_env_file(abs_env) if os.path.exists(abs_env) else {}

    updates = {}
    raw_allow_loop = (
        o["allow_loopback_peers"]
        if ("allow_loopback_peers" in o and o["allow_loopback_peers"] is not None)
        else (os.environ.get("ALLOW_LOOPBACK_PEERS") or existing_env.get("ALLOW_LOOPBACK_PEERS") or False)
    )
    allow_loop = parse_opt_bool_flag(raw_allow_loop, "Local peer testing option", allow_str=True)
    if "allow_loopback_peers" in o and o["allow_loopback_peers"] is not None:
        updates["ALLOW_LOOPBACK_PEERS"] = "true" if allow_loop else "false"

    if "cold_address" in o and o["cold_address"] is not None:
        raw_c = str(o["cold_address"]).strip()
        if not raw_c or raw_c.lower() in (_DISABLED_TOKENS | {"later", "skip"}) or raw_c.lower() == DEFAULT_COLD_ADDRESS:
            updates["STATION_COLD_ADDRESS"] = ""
        else:
            updates["STATION_COLD_ADDRESS"] = validate_distinct_user_p2tr(
                raw_c, (BEACON_ADDRESS,), field_name="Cold Savings Wallet address"
            )

    if "public_url" in o and o["public_url"] is not None:
        raw_u = str(o["public_url"]).strip()
        if not raw_u or raw_u.lower() in (_DISABLED_TOKENS | {"private", "local"}):
            updates["STATION_PUBLIC_URL"] = ""
        else:
            updates["STATION_PUBLIC_URL"] = normalize_peer_station_url(raw_u, allow_loopback_http=allow_loop)

    if "proxy_mode" in o and o["proxy_mode"] is not None:
        pm = str(o["proxy_mode"]).strip().lower()
        if pm not in ("cloudflare", "caddy", "direct"):
            raise ValueError("HTTPS connection mode must be cloudflare, caddy, or direct")
        updates["STATION_PROXY_MODE"] = pm
        updates["TRUST_LOCAL_PROXY"] = "false" if pm == "direct" else "true"
        updates["TRUST_CF_CONNECTING_IP"] = "true" if pm == "cloudflare" else "false"
    elif "STATION_PUBLIC_URL" in updates:
        if not updates["STATION_PUBLIC_URL"]:
            updates["STATION_PROXY_MODE"] = "direct"
            updates["TRUST_LOCAL_PROXY"] = "false"
            updates["TRUST_CF_CONNECTING_IP"] = "false"
        elif (
            not existing_env.get("STATION_PUBLIC_URL")
            and existing_env.get("STATION_PROXY_MODE", "direct").strip().lower() == "direct"
        ):
            updates["STATION_PROXY_MODE"] = "cloudflare"
            updates["TRUST_LOCAL_PROXY"] = "true"
            updates["TRUST_CF_CONNECTING_IP"] = "true"

    if "explorer_api" in o and o["explorer_api"] is not None:
        raw_e = str(o["explorer_api"]).strip()
        if not raw_e or raw_e.lower() in _DISABLED_TOKENS:
            updates["EXPLORER_API"] = "none"
        else:
            updates["EXPLORER_API"] = validate_upstream_base_url(raw_e)

    # Validate merged configuration before writing to disk
    preview_cfg = StationConfig(env_path=abs_env, **updates)
    v_addr, ch_addr = _derive_station_addresses_from_key(preview_cfg.key_path, create_if_missing=True)
    if preview_cfg.cold_address in (v_addr, ch_addr):
        raise ValueError(
            "Cold Savings Wallet address must be separate from your live Station Vault and account keys"
        )

    _upsert_env_file_0600(abs_env, updates)
    cfg = StationConfig(env_path=abs_env)

    if cfg.db_path != ":memory:" and not os.path.exists(cfg.db_path) and not is_station_db_locked(cfg.db_path):
        db = StationDB(cfg.db_path, cfg=cfg)
        db.close()

    cold_set = (cfg.cold_address != DEFAULT_COLD_ADDRESS)
    return {
        "station_version": STATION_VERSION,
        "env_path": abs_env,
        "db_path": cfg.db_path,
        "key_path": cfg.key_path,
        "explorer_api": cfg.explorer_api,
        "local_node_configured": bool(cfg.nah_core_db and cfg.btc_rpc_url),
        "public_url": cfg.public_url,
        "vault_address": v_addr,
        "channel_station_address": ch_addr,
        "cold_address": (cfg.cold_address if cold_set else ""),
        "cold_address_configured": cold_set,
    }


# === 4. ONLINE NAHBKP80 ENCRYPTED BACKUP & OFFLINE SAFETY-LATCHED RESTORE ===
def export_sealed_station_backup(key_path, db_path, backup_path, passphrase):
    """Exports an online-safe encrypted Station backup (.nahbkp) of the master key + consistent SQLite snapshot."""
    abs_key = os.path.abspath(os.path.expanduser(str(key_path or "").strip()))
    abs_db = os.path.abspath(os.path.expanduser(str(db_path or "").strip()))
    abs_bkp = os.path.abspath(os.path.expanduser(str(backup_path or "").strip()))
    assert_not_symlink(abs_key)
    assert_not_symlink(abs_db)
    assert_not_symlink(abs_bkp)

    if not os.path.exists(abs_key):
        raise ValueError(f"Station key file not found ({abs_key})")
    if not os.path.exists(abs_db):
        raise ValueError(f"Station database file not found ({abs_db})")

    bkp_dir = os.path.dirname(abs_bkp) or "."
    os.makedirs(bkp_dir, mode=0o700, exist_ok=True)
    snap_tmp = os.path.join(bkp_dir, f".tmp.nahsnap.{os.getpid()}.{secrets.token_hex(6)}")

    master32 = None
    ch_priv = v_priv = rev_seed = None
    pt_buf = None
    try:
        master32 = read_raw_master_key32(abs_key)
        ch_priv, v_priv, rev_seed = derive_master_subkeys(master32)
        v_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(v_priv))
        ch_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(ch_priv))
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)

        # Online-safe SQLite backup snapshot (never blocks or corrupts a running WAL server)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd_tmp = os.open(snap_tmp, flags, 0o600)
        os.close(fd_tmp)

        src_conn = open_readonly_sqlite_conn(abs_db, timeout=10.0)
        try:
            dst_conn = sqlite3.connect(snap_tmp, timeout=10.0)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
        finally:
            src_conn.close()

        db_size = os.path.getsize(snap_tmp)
        if db_size < 100 or db_size > MAX_BACKUP_DB_BYTES:
            raise ValueError("Station database snapshot size is outside safe backup bounds")

        now_ts = int(time.time())
        hdr_bytes = json.dumps({
            "station_version": STATION_VERSION,
            "schema_version": SQLITE_SCHEMA_VERSION,
            "created_at": now_ts,
            "vault_address": v_addr,
            "channel_station_address": ch_addr,
            "db_bytes": db_size,
        }, separators=(",", ":")).encode("utf-8")

        pt_len = 4 + len(hdr_bytes) + 32 + db_size
        pt_buf = bytearray(pt_len)
        pt_buf[:4] = len(hdr_bytes).to_bytes(4, "big")
        off = 4 + len(hdr_bytes)
        pt_buf[4:off] = hdr_bytes
        pt_buf[off : off + 32] = master32
        off += 32

        with open(snap_tmp, "rb") as sf:
            mv = memoryview(pt_buf)[off:]
            pos = 0
            while pos < db_size:
                chunk = sf.read(min(65536, db_size - pos))
                if not chunk:
                    break
                mv[pos : pos + len(chunk)] = chunk
                pos += len(chunk)
        if pos != db_size:
            raise ValueError("Database snapshot read was truncated during backup")

        sealed = seal_encrypted_blob(pt_buf, passphrase, aad=SEALED_BACKUP_AAD)
        atomic_write_0600(abs_bkp, sealed)
        return {
            "station_version": STATION_VERSION,
            "backup_path": abs_bkp,
            "sealed_bytes": len(sealed),
            "created_at": now_ts,
            "vault_address": v_addr,
            "channel_station_address": ch_addr,
        }
    finally:
        zero_wipe_bytes(master32)
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)
        zero_wipe_bytes(pt_buf)
        try:
            if os.path.exists(snap_tmp):
                os.unlink(snap_tmp)
        except OSError:
            pass


def import_unsealed_station_backup(
    backup_path, key_path, db_path, passphrase, overwrite=False, cfg=None
):
    """Restores a .nahbkp backup offline & arms +1,024 replay counter jumps, STALE_BACKUP_HOLD & double-reboot latches."""
    abs_bkp = os.path.abspath(os.path.expanduser(str(backup_path or "").strip()))
    abs_key = os.path.abspath(os.path.expanduser(str(key_path or "").strip()))
    abs_db = os.path.abspath(os.path.expanduser(str(db_path or "").strip()))
    assert_not_symlink(abs_bkp)
    assert_not_symlink(abs_key)
    assert_not_symlink(abs_db)
    for side in (abs_db + "-wal", abs_db + "-shm", abs_db + ".lock"):
        if os.path.exists(side):
            assert_not_symlink(side)

    if not os.path.exists(abs_bkp):
        raise ValueError(f"Backup file not found ({abs_bkp})")
    if is_station_db_locked(abs_db):
        raise ValueError("Stop the running Station server before restoring a backup")
    if not overwrite and (
        os.path.exists(abs_key)
        or os.path.exists(abs_db)
        or os.path.exists(abs_db + "-wal")
    ):
        raise ValueError(
            "Station key or database file already exists — pass --force to replace existing files"
        )

    max_sealed = MAX_BACKUP_DB_BYTES + 1_048_576
    with open(abs_bkp, "rb") as bf:
        sealed = bf.read(max_sealed + 1)
    if len(sealed) > max_sealed:
        raise ValueError("Encrypted backup file exceeds maximum allowed size")

    db_dir = os.path.dirname(abs_db) or "."
    os.makedirs(db_dir, mode=0o700, exist_ok=True)
    tmp_db = os.path.join(db_dir, f".tmp.nahrest.{os.getpid()}.{secrets.token_hex(6)}")

    pt_buf = None
    master32 = bytearray(32)
    key_line = bytearray(65)
    ch_priv = v_priv = rev_seed = None
    try:
        pt_buf = unseal_encrypted_blob(
            sealed, passphrase, aad=SEALED_BACKUP_AAD, max_plaintext_bytes=max_sealed
        )
        if len(pt_buf) < 140:
            raise ValueError("Decrypted backup payload is truncated")

        hdr_len = int.from_bytes(pt_buf[:4], "big")
        if hdr_len < 20 or hdr_len > 16_384 or (4 + hdr_len + 32 + 100) > len(pt_buf):
            raise ValueError("Decrypted backup header is malformed")
        hdr = parse_strict_json(bytes(pt_buf[4 : 4 + hdr_len]))
        if int(hdr.get("schema_version", 0)) != SQLITE_SCHEMA_VERSION:
            raise ValueError(
                f"Backup format ({hdr.get('schema_version')}) does not match Station v{STATION_VERSION} ({SQLITE_SCHEMA_VERSION})"
            )

        k_off = 4 + hdr_len
        master32[:] = pt_buf[k_off : k_off + 32]
        if master32 == b"\x00" * 32:
            raise ValueError("Restored master key is invalid")
        ch_priv, v_priv, rev_seed = derive_master_subkeys(master32)
        v_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(v_priv))
        ch_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(ch_priv))
        if hdr.get("vault_address") != v_addr or hdr.get("channel_station_address") != ch_addr:
            raise ValueError("Backup key verification failed — derived addresses do not match backup header")

        db_off = k_off + 32
        db_len = len(pt_buf) - db_off
        if db_len != int(hdr.get("db_bytes", -1)) or bytes(pt_buf[db_off : db_off + 16]) != _SQLITE_HEADER_MAGIC:
            raise ValueError("Restored Station database inside backup is damaged")

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd_db = os.open(tmp_db, flags, 0o600)
        try:
            mv_db = memoryview(pt_buf)[db_off:]
            w_off = 0
            while w_off < len(mv_db):
                w_off += os.write(fd_db, mv_db[w_off:])
            os.fsync(fd_db)
        finally:
            os.close(fd_db)

        now_ts = int(time.time())
        rconn = sqlite3.connect(tmp_db, timeout=10.0, isolation_level=None)
        try:
            rconn.row_factory = sqlite3.Row
            qc = rconn.execute("PRAGMA quick_check").fetchone()
            if qc is None or str(qc[0]).strip().lower() != "ok":
                raise ValueError("Restored Station database failed safety check")
            uv = int(rconn.execute("PRAGMA user_version").fetchone()[0])
            if uv != SQLITE_SCHEMA_VERSION:
                raise ValueError("Restored Station database version does not match backup header")

            rconn.execute("BEGIN IMMEDIATE")
            cur = rconn.cursor()
            try:
                guard_res = StationRecoveryMixin.apply_snapshot_recovery_guards_db(cur, now_ts, cfg=cfg)
                # Latch clean_shutdown = 2 so StationDB preserves boot_snapshot_detected across double-reboots
                cur.execute("UPDATE station_metrics SET clean_shutdown = 2 WHERE id = 1")
                rconn.execute("COMMIT")
            except BaseException:
                rconn.execute("ROLLBACK")
                raise
            finally:
                cur.close()
            rconn.execute("PRAGMA journal_mode = DELETE")
        finally:
            rconn.close()

        for i, b_val in enumerate(master32):
            key_line[2 * i] = _HEX_BYTES[b_val >> 4]
            key_line[2 * i + 1] = _HEX_BYTES[b_val & 0x0F]
        key_line[64] = 0x0A
        atomic_write_0600(abs_key, key_line)

        for side in (abs_db + "-wal", abs_db + "-shm"):
            if os.path.exists(side):
                os.unlink(side)
        os.replace(tmp_db, abs_db)
        try:
            os.chmod(abs_db, 0o600)
        except OSError:
            pass

        return {
            "station_version": STATION_VERSION,
            "backup_created_at": int(hdr.get("created_at", 0)),
            "key_path": abs_key,
            "db_path": abs_db,
            "vault_address": v_addr,
            "channel_station_address": ch_addr,
            **guard_res,
        }
    finally:
        zero_wipe_bytes(pt_buf)
        zero_wipe_bytes(master32)
        zero_wipe_bytes(key_line)
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)
        try:
            if os.path.exists(tmp_db):
                os.unlink(tmp_db)
        except OSError:
            pass


# === 5. WAL-DIRECT --STATUS INSPECTOR, BEACON READER & 1-FOR-1 VAULT AUDITOR ===
def read_existing_beacon_announcement(cfg):
    """Returns a pre-announced beacon summary dict from WAL SQLite if cfg.public_url is already latched, else None."""
    if not cfg.public_url or cfg.db_path == ":memory:" or not os.path.exists(cfg.db_path):
        return None
    norm_u = normalize_peer_station_url(
        cfg.public_url, allow_loopback_http=bool(cfg.allow_loopback_peers)
    )
    ro_db = StationDB(cfg.db_path, read_only=True, cfg=cfg)
    try:
        with ro_db.read_cursor() as rcur:
            if ro_db.get_announced_beacon_url_ro(rcur) != norm_u:
                return None
            prev_vtx = rcur.execute(
                "SELECT txid, fee_sats FROM vault_txs "
                "WHERE tx_kind = 'BEACON_ANNOUNCE' AND status != 'REVERTED' "
                "ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
    finally:
        ro_db.close()
    return {
        "public_url": norm_u,
        "l1_beacon_address": BEACON_ADDRESS,
        "already_announced": True,
        "txid": (str(prev_vtx["txid"]) if prev_vtx else ""),
        "raw_tx_hex": "",
        "vsize": 0,
        "fee_sats": (int(prev_vtx["fee_sats"]) if prev_vtx else 0),
    }


def collect_station_status(cfg, probe_network=True, node=None):
    """Reads live WAL status, 1-for-1 Vault backing & satoshi harvest totals (with zero HTTP admin surface)."""
    now_ts = int(time.time())
    warnings, errors = [], []
    key_exists = os.path.exists(cfg.key_path)
    db_exists = (cfg.db_path != ":memory:") and os.path.exists(cfg.db_path)
    srv_running = is_station_db_locked(cfg.db_path)

    v_addr = ch_addr = ""
    if key_exists:
        try:
            v_addr, ch_addr = _derive_station_addresses_from_key(cfg.key_path, create_if_missing=False)
            if cfg.cold_address in (v_addr, ch_addr):
                errors.append(
                    "Cold Savings Wallet address cannot match your live Station Vault or 2-of-2 account key."
                )
        except ValueError as exc:
            errors.append(str(exc))
    else:
        warnings.append(
            "Station master key is not initialized yet — launch `python3 nah_back_station.py` or run `--setup`."
        )

    if cfg.cold_address == DEFAULT_COLD_ADDRESS:
        warnings.append(
            "Cold Savings Wallet address is not set yet — set STATION_COLD_ADDRESS in nah_station.env (or run --setup) to enable automatic profit sweeps."
        )

    net_info = {"probed": False, "synced": True}
    fee_snap = {}
    if probe_network:
        own_node = None
        try:
            if not cfg.node_api and node is None:
                raise ValueError(
                    "Set NAH_CORE_DB and BTC_RPC_URL in nah_station.env when EXPLORER_API is set to none."
                )
            eff_node = node if node is not None else BitcoinNahNode(cfg)
            own_node = eff_node if node is None else None
            pf = eff_node.probe_upstreams_preflight()
            net_info = {"probed": True, **pf}
            fee_snap = dict(pf.get("feerates_sat_vb") or {})
            if not pf["synced"]:
                errors.append("Bitcoin network and nah balance explorer are not synced to the same latest block yet.")
        except Exception as exc:
            net_info = {"probed": True, "synced": False, "error": sanitize_log_str(exc, 140)}
            errors.append(f"Bitcoin explorer check failed: {sanitize_log_str(exc, 140)}")
        finally:
            if own_node is not None:
                own_node.close()

    rep = {}
    solvent = True
    st_code = "NOT_INITIALIZED"
    st_note = "Run `python3 nah_back_station.py` to initialize and start your Station."

    if db_exists:
        ro_db = None
        try:
            ro_db = StationDB(cfg.db_path, read_only=True, cfg=cfg)
            with ro_db.read_cursor() as rcur:
                rep = ro_db.query_station_report(rcur, cfg, now_ts, vault_address=v_addr)
            eff_v = int(rep["vault_nahs"])
            tot_l = int(rep["pocket_liabilities_nahs"])
            solvent = bool(eff_v >= tot_l)
            idx_ok = bool(net_info.get("synced", True)) if probe_network else True
            st_code, st_note = resolve_live_station_health(
                rep["status"], rep["status_note"], solvent,
                idx_ok, True, True, True, deficit_nah=max(0, tot_l - eff_v),
            )
            if not solvent:
                errors.append(st_note)
            elif st_code in ("WARMING_UP", "LOW_FEE_SATS", "LOW_FREE_NAH", "RESTORE_HOLD"):
                warnings.append(st_note)
        except Exception as exc:
            errors.append(f"Could not read Station database: {sanitize_log_str(exc, 140)}")
            st_code = "DB_ERROR"
            st_note = "Could not read Station database."
        finally:
            if ro_db is not None:
                ro_db.close()

    all_ok = bool(key_exists and db_exists and solvent and not errors)
    return {
        "ok": all_ok,
        "station_version": STATION_VERSION,
        "server_unix_time": now_ts,
        "server_running": srv_running,
        "key_exists": key_exists,
        "db_exists": db_exists,
        "status": st_code,
        "status_note": st_note,
        "vault_address": v_addr,
        "channel_station_address": ch_addr,
        "cold_address": cfg.cold_address,
        "public_url": cfg.public_url,
        "proof_of_reserves_solvent": solvent,
        "network": net_info,
        "feerates_sat_vb": fee_snap,
        **rep,
        "warnings": warnings,
        "errors": errors,
    }


def verify_account_por_cli(cfg, raw_address, station_url="", verify_onchain=True, node=None):
    """Audits a bc1p wallet's 1-for-1 balance proof, Vault ownership signature & 3-conf Bitcoin Vault backing."""
    clean_addr = normalize_p2tr_address(raw_address, "Wallet address")
    allow_loop = bool(cfg.allow_loopback_peers)
    now_ts = int(time.time())

    if str(station_url or "").strip():
        norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loop)
        state = _peer_http_json(
            norm_u, f"{API_PREFIX}/state/{clean_addr}", method="GET",
            allow_loopback_http=allow_loop,
        )
        st_pk_hex = parse_strict_hex(state.get("station_pubkey_hex"), 32, "Station account key").hex()
        v_addr = normalize_p2tr_address(state.get("vault_address"), "Station Vault address")
        rep_pub = str(state.get("public_url") or "").strip()
        norm_host = urllib.parse.urlsplit(norm_u).hostname or ""
        if rep_pub:
            eff_pub_u = normalize_peer_station_url(rep_pub, allow_loopback_http=allow_loop)
            if eff_pub_u != norm_u:
                raise ValueError("Remote Station reported public URL does not match audited URL")
        elif allow_loop and is_loopback_peer(norm_host):
            eff_pub_u = ""
        else:
            raise ValueError("Remote Station did not report a matching public HTTPS URL")

        proof = state.get("por_merkle_proof")
        if not isinstance(proof, dict):
            raise ValueError("Remote Station did not return a 1-for-1 balance proof")
        exp_liab = parse_strict_int(
            state.get("por_account_liability_nah", proof.get("liability_nah", 0)),
            "Account balance", 0, MAX_CIRCULATING_NAHS,
        )
        rep_vault_nah = parse_strict_int(state.get("vault_nahs", 0), "Station Vault nah", 0, MAX_CIRCULATING_NAHS)
        hints = normalize_bond_utxo_hints(state.get("bond_utxo_hints") or ())
        src_lbl = norm_u
    else:
        if not os.path.exists(cfg.key_path) or not os.path.exists(cfg.db_path):
            raise ValueError("Local Station key or database file not found — pass --station-url to verify a remote Station")
        ch_priv, v_priv, rev_seed = load_existing_autonomous_keys(cfg.key_path)
        ro_db = None
        try:
            st_pk32 = xonly_pubkey_from_priv(ch_priv)
            st_pk_hex = st_pk32.hex()
            v_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(v_priv))
            eff_pub_u = cfg.public_url
            ro_db = StationDB(cfg.db_path, read_only=True, cfg=cfg)
            with ro_db.read_cursor() as rcur:
                br = ro_db.query_por_account_breakdown(rcur, clean_addr)
                exp_liab = int(br["por_account_liability_nah"])
                proof = ro_db.get_por_account_proof(
                    clean_addr, rev_seed, ch_priv, v_addr,
                    now_ts=now_ts, rcur=rcur, expected_account_nah=exp_liab,
                    vault_priv32=v_priv,
                )
                rep_vault_nah = ro_db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds)
                hints = ro_db.query_bond_utxo_hints(rcur)
            src_lbl = cfg.db_path
        finally:
            if ro_db is not None:
                ro_db.close()
            zero_wipe_bytes(ch_priv)
            zero_wipe_bytes(v_priv)
            zero_wipe_bytes(rev_seed)

    if clean_addr in (BEACON_ADDRESS, v_addr, encode_bech32m_p2tr(bytes.fromhex(st_pk_hex))):
        raise ValueError("Verified address must be a personal bc1p wallet address, not a Station address")

    r_hex = str(proof.get("por_root_hex") or "")
    r_ts = int(proof.get("por_root_ts", 0))
    tot_liab = int(proof.get("por_total_liabilities_nah", 0))
    leaf_cnt = int(proof.get("por_leaf_count", 0))
    v_bind_sig = str(proof.get("vault_bind_sig_hex") or "")

    own_ok = verify_vault_bind_proof(
        eff_pub_u, st_pk_hex, v_addr, r_hex, r_ts, v_bind_sig, allow_loopback_http=allow_loop
    )
    merkle_ok = verify_por_merkle_sum_proof(
        proof, clean_addr, st_pk_hex, vault_address=v_addr,
        expected_liability_nah=exp_liab, require_vault_bind=True,
        public_url=eff_pub_u, allow_loopback_http=allow_loop, now_ts=now_ts,
    )

    onchain_ok = False
    ver_vault_nah = rep_vault_nah
    ver_bond_sats = 0
    onchain_err = ""

    if verify_onchain:
        own_node = None
        try:
            eff_node = node if node is not None else BitcoinNahNode(cfg)
            own_node = eff_node if node is None else None
            bond_pair = eff_node.verify_peer_vault_bond(v_addr, bond_utxo_hints=hints)
            if bond_pair is None:
                onchain_err = "Could not verify Bitcoin Vault balance on the Bitcoin explorer."
            else:
                ver_vault_nah, ver_bond_sats = int(bond_pair[0]), int(bond_pair[1])
                onchain_ok = (ver_vault_nah >= tot_liab)
                if not onchain_ok:
                    onchain_err = (
                        f"Confirmed Bitcoin Vault balance ({ver_vault_nah:,} nah) is below total user Pockets ({tot_liab:,} nah)."
                    )
        finally:
            if own_node is not None:
                own_node.close()

    solvent_ok = (ver_vault_nah >= tot_liab) and (rep_vault_nah >= tot_liab)
    verified = bool(merkle_ok and own_ok and solvent_ok and (onchain_ok if verify_onchain else True))

    if not merkle_ok:
        note = "FAILED: Account 1-for-1 balance proof or signature did not verify."
    elif not own_ok:
        note = "FAILED: Station failed to prove ownership of its Bitcoin Vault address."
    elif verify_onchain and not onchain_ok:
        note = f"FAILED: {onchain_err or 'On-chain Bitcoin Vault balance is below user Pocket balances.'}"
    elif not solvent_ok:
        note = "FAILED: Station Vault nah is below 1-for-1 user Pocket balances."
    elif exp_liab > 0:
        note = f"Verified {exp_liab:,} nah included in {tot_liab:,} nah total Pockets, backed 1-for-1 by {ver_vault_nah:,} Vault nah."
    else:
        note = f"Verified 0 nah balance proof (Station Vault holds {ver_vault_nah:,} nah covering {tot_liab:,} nah total Pockets)."

    return {
        "verified": verified,
        "note": note,
        "station_source": src_lbl,
        "address": clean_addr,
        "vault_address": v_addr,
        "station_pubkey_hex": st_pk_hex,
        "account_liability_nah": exp_liab,
        "por_total_liabilities_nah": tot_liab,
        "por_leaf_count": leaf_cnt,
        "por_root_hex": r_hex,
        "por_root_ts": r_ts,
        "merkle_proof_valid": merkle_ok,
        "vault_ownership_verified": own_ok,
        "onchain_vault_verified": bool(onchain_ok if verify_onchain else False),
        "verified_vault_nahs": ver_vault_nah,
        "verified_vault_bond_sats": ver_bond_sats,
    }


__all__ = [
    "API_PREFIX", "DEFAULT_DB_PATH", "DEFAULT_FALLBACK_MEMPOOL_API",
    "DEFAULT_HOST", "DEFAULT_KEY_PATH", "DEFAULT_PORT",
    "SECONDARY_FALLBACK_MEMPOOL_API", "StationConfig",
    "collect_station_status", "ensure_station_bootstrapped",
    "export_sealed_station_backup", "format_http_host_port",
    "import_unsealed_station_backup", "is_station_db_locked",
    "parse_env_file", "read_existing_beacon_announcement",
    "render_default_env_template", "setup_station_data",
    "verify_account_por_cli",
]


if __name__ == "__main__":
    print(f"nah_back_setup.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
