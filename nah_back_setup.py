#!/usr/bin/env python3
"""
nah_back_setup.py (v8.0 — Station Configuration, Setup Wizard, Backups & Diagnostics)
Operator configuration, onboarding setup, encrypted backup/restore, systemd
service generation, and plain-English status reporting for the nah Micro-Bank
Station: validates nah_station.env settings, reverse-proxy IP header policy,
and treasury bounds, detects live running Station server locks, creates
hot-safe NAHBKP80 encrypted backups inside 0700-isolated snapshot directories
so transient SQLite journal files never leak under permissive umasks, restores
snapshots atomically with +1,024 counter jumps and 24-hour Cold-sweep safety
holds, generates LimitNOFILE/ReadWritePaths-hardened systemd units, and
collects live or offline Station harvest and funding diagnostics.
Requires Files 1, 2, 6, 7, 8, and 9 (keys, rules, recovery, storage, sync, network).
"""

import getpass
import hashlib
import ipaddress
import json
import os
import secrets
import sqlite3
import sys
import time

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
    DEFAULT_ENV_FILE, DEFAULT_EXPLORER_API,
    DEFAULT_GRANT_VOLUME_RECLAIM_BPS, DEFAULT_HTLC_HOLD_FEE_NAH,
    DEFAULT_INBOUND_IDLE_RECLAIM_SECONDS, DEFAULT_L1_EXIT_FEE_SATS,
    DEFAULT_LOW_FREE_NAHS_ALERT, DEFAULT_LOW_USABLE_SATS_ALERT,
    DEFAULT_MAX_ACTIVE_POCKETS, DEFAULT_MAX_ACTIVE_USER_CHANNELS,
    DEFAULT_MAX_BRIDGES_PER_ADDRESS, DEFAULT_MAX_BRIDGES_PER_DEST,
    DEFAULT_MAX_BRIDGE_JAM_FEE_NAH, DEFAULT_MAX_CHANNEL_NAHS,
    DEFAULT_MAX_INBOUND_GRANT_NAHS, DEFAULT_MAX_PAYMENT_NAHS,
    DEFAULT_MAX_POCKET_NAHS, DEFAULT_MAX_STICKY_PEERS,
    DEFAULT_MAX_TRACKED_BRIDGES, DEFAULT_MAX_TRACKED_PEERS,
    DEFAULT_MAX_TRANSFERS_RING_BUFFER,
    DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, DEFAULT_MIN_CHANNEL_HTLC_NAH,
    DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS, DEFAULT_MIN_INBOUND_GRANT_NAHS,
    DEFAULT_MIN_L1_WITHDRAW_NAH, DEFAULT_MIN_LUMP_SPLIT_NAHS,
    DEFAULT_MIN_NAH_SWEEP_GAS_SATS, DEFAULT_MIN_PEER_BOND_NAHS,
    DEFAULT_MIN_PEER_BOND_SATS, DEFAULT_MIN_POCKET_BALANCE_NAH,
    DEFAULT_MIN_POR_RESERVE_BPS, DEFAULT_MIN_TRANSFER_NAH,
    DEFAULT_PEER_GOSSIP_INTERVAL_SEC, DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN,
    DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH, DEFAULT_PREP_LOCK_SECONDS,
    DEFAULT_SEED_PEERS, DEFAULT_SEND_FEE_PPM,
    DEFAULT_SPONSORED_MAX_FEERATE, DEFAULT_SPONSORED_NAH_PER_KSAT,
    DEFAULT_TARGET_SAT_UTXOS, DEFAULT_TARGET_VAULT_PACKETS,
    DEFAULT_VAULT_KEEP_NAHS, DEFAULT_VAULT_KEEP_SATS,
    DEFAULT_WALLET_TX_LIMIT_PER_MIN, DEFAULT_ZERO_VOLUME_GRANT_IDLE_SECONDS,
    EXTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS, MAX_DUAL_OPEN_FEE_SATS,
    MAX_FEERATE_SAT_VB, MAX_HTLC_HOLD_FEE_NAH, MAX_L1_EXIT_FEE_SATS,
    MAX_SAFE_FEE_SATS, MAX_SATS_SUPPLY, MAX_SEND_FEE_PPM,
    MAX_SPONSORED_NAH_PER_KSAT, MIN_CLOSE_FEE_SATS, MIN_PASSPHRASE_CHARS,
    MIN_RELAY_FEERATE_SAT_VB, SEALED_BACKUP_AAD, SQLITE_SCHEMA_VERSION,
    STATION_VERSION, SURGE_BASE_BPS, VAULT_EMERGENCY_SATS,
    assert_not_symlink, atomic_write_0600, derive_master_subkeys,
    encode_bech32m_p2tr, load_existing_autonomous_keys,
    load_or_init_autonomous_keys, parse_strict_int, read_raw_master_key32,
    seal_encrypted_blob, sha256, unseal_encrypted_blob,
    validate_distinct_user_p2tr, xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    compute_sponsored_fee_nah, normalize_peer_station_url, parse_opt_bool_flag,
    safe_pos_float, sanitize_log_str, validate_ceremony_fee_sats,
)
from nah_back_recovery import StationRecoveryMixin
from nah_back_storage import StationDB, open_readonly_sqlite_conn
from nah_back_sync import validate_indexer_base_url, validate_upstream_base_url
from nah_back_network import BitcoinNahNode

# ==============================================================================
# IMMUTABLE SETUP, DEFAULT SERVER & BACKUP ARCHIVE CONSTANTS
# ==============================================================================
DEFAULT_STATION_HOST = "127.0.0.1"
DEFAULT_STATION_PORT = 8780
DEFAULT_DB_PATH = "nah_station.db"
DEFAULT_KEY_PATH = "nah_station.key"
DEFAULT_MAX_HTTP_WORKERS = 32
DEFAULT_FALLBACK_MEMPOOL_API = "https://mempool.space/api"
MAX_BACKUP_FILE_BYTES = 268_435_456

_BACKUP_INNER_MAGIC = b"NAHARC80"
_HEX_BYTES = b"0123456789abcdef"
_DISABLED_TOKENS = frozenset(("none", "off", "false", "disabled"))
_VALID_PROXY_IP_HEADERS = frozenset((
    "AUTO", "X-FORWARDED-FOR", "CF-CONNECTING-IP", "X-REAL-IP",
))

_OVERRIDE_KEY_ALIASES = {
    "HOST": "STATION_HOST",
    "BIND_HOST": "STATION_HOST",
    "PORT": "STATION_PORT",
    "DB_PATH": "STATION_DB_PATH",
    "KEY_PATH": "STATION_KEY_PATH",
    "COLD_ADDRESS": "STATION_COLD_ADDRESS",
    "PUBLIC_URL": "STATION_PUBLIC_URL",
}

_KNOWN_TEMPLATE_KEYS = frozenset((
    "STATION_COLD_ADDRESS", "STATION_PUBLIC_URL", "AUTO_ANNOUNCE_BEACON",
    "SEED_PEERS", "SEND_FEE_PPM", "DUAL_OPEN_FEE_SATS", "L1_EXIT_FEE_SATS",
    "SPONSORED_NAH_PER_KSAT", "SPONSORED_MAX_FEERATE", "VAULT_KEEP_NAHS",
    "COLD_SWEEP_MIN_NAHS", "VAULT_KEEP_SATS", "COLD_SWEEP_MIN_SATS",
    "COLD_SWEEP_MAX_FEERATE", "STATION_HOST", "STATION_PORT",
    "STATION_DB_PATH", "STATION_KEY_PATH", "EXPLORER_API", "NAH_CORE_DB",
    "BTC_RPC_URL", "BTC_RPC_COOKIE", "BTC_RPC_USER", "BTC_RPC_PASS",
))


def _create_private_0700_temp_dir(parent_dir, prefix):
    """Creates a dedicated 0700 temp directory inside parent_dir so SQLite -journal sidecars never leak."""
    base_d = os.path.abspath(parent_dir or ".")
    os.makedirs(base_d, mode=0o700, exist_ok=True)
    tmp_d = os.path.join(base_d, f"{prefix}.{os.getpid()}.{secrets.token_hex(6)}")
    assert_not_symlink(tmp_d)
    os.mkdir(tmp_d, 0o700)
    try:
        os.chmod(tmp_d, 0o700)
    except OSError:
        if os.name == "posix":
            try:
                os.rmdir(tmp_d)
            except OSError:
                pass
            raise
    return tmp_d


def _cleanup_private_temp_dir(tmp_dir):
    if not tmp_dir or os.path.islink(tmp_dir) or not os.path.isdir(tmp_dir):
        return
    try:
        for fname in os.listdir(tmp_dir):
            fpath = os.path.join(tmp_dir, fname)
            try:
                if os.path.islink(fpath) or os.path.isfile(fpath):
                    os.unlink(fpath)
            except OSError:
                pass
        os.rmdir(tmp_dir)
    except OSError:
        pass


def _systemd_quote_path(raw_path):
    clean = str(raw_path or "").replace("\r", "").replace("\n", "")
    escaped = clean.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


# === 1. .ENV PARSER, WRITER & STATION CONFIGURATION VALIDATOR ===
def load_env_file(env_path):
    """Parses a KEY=VALUE Station .env file into a dictionary without executing shell syntax."""
    raw_p = str(env_path or "").strip()
    if not raw_p:
        return {}
    abs_p = os.path.abspath(os.path.expanduser(raw_p))
    assert_not_symlink(abs_p)
    if not os.path.exists(abs_p):
        return {}

    out = {}
    with open(abs_p, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export ") and "=" in line[7:]:
                line = line[7:].strip()
            if "=" not in line:
                continue
            k_raw, _, v_raw = line.partition("=")
            key = k_raw.strip().upper()
            if not key:
                continue
            val = v_raw.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            elif " #" in val:
                val = val.split(" #", 1)[0].strip()
            out[key] = val
    return out


def _fmt_env_value(val):
    if isinstance(val, bool):
        return "true" if val else "false"
    s = str(val if val is not None else "").strip()
    if any(ch in s for ch in (" ", "#", '"', "'")):
        escaped = s.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return s


def render_station_env_text(values_dict=None):
    """Renders a clean, plain-English nah_station.env configuration file."""
    v = {str(k).strip().upper(): str(val).strip() for k, val in (values_dict or {}).items() if val is not None}

    def _val(key, default_str=""):
        return _fmt_env_value(v.get(key, default_str))

    lines = [
        f"# nah Micro-Bank Station v{STATION_VERSION} Configuration",
        "# Edit values below and restart your Station to apply changes.",
        "",
        "# 1. Cold Savings Wallet (surplus nah & BTC fees sweep here hands-off)",
        f"STATION_COLD_ADDRESS={_val('STATION_COLD_ADDRESS', '')}",
        "",
        "# 2. Public HTTPS Address & Peer Station Directory",
        f"STATION_PUBLIC_URL={_val('STATION_PUBLIC_URL', '')}",
        f"AUTO_ANNOUNCE_BEACON={_val('AUTO_ANNOUNCE_BEACON', 'false')}",
        f"SEED_PEERS={_val('SEED_PEERS', ','.join(DEFAULT_SEED_PEERS))}",
        "",
        "# 3. Station Fee Schedule",
        f"SEND_FEE_PPM={_val('SEND_FEE_PPM', str(DEFAULT_SEND_FEE_PPM))}",
        f"DUAL_OPEN_FEE_SATS={_val('DUAL_OPEN_FEE_SATS', str(DEFAULT_DUAL_OPEN_FEE_SATS))}",
        f"L1_EXIT_FEE_SATS={_val('L1_EXIT_FEE_SATS', str(DEFAULT_L1_EXIT_FEE_SATS))}",
        f"SPONSORED_NAH_PER_KSAT={_val('SPONSORED_NAH_PER_KSAT', str(DEFAULT_SPONSORED_NAH_PER_KSAT))}",
        f"SPONSORED_MAX_FEERATE={_val('SPONSORED_MAX_FEERATE', str(DEFAULT_SPONSORED_MAX_FEERATE))}",
        "",
        "# 4. Working Vault Reserves & Automatic Cold Sweep Thresholds",
        f"VAULT_KEEP_NAHS={_val('VAULT_KEEP_NAHS', str(DEFAULT_VAULT_KEEP_NAHS))}",
        f"COLD_SWEEP_MIN_NAHS={_val('COLD_SWEEP_MIN_NAHS', str(DEFAULT_COLD_SWEEP_MIN_NAHS))}",
        f"VAULT_KEEP_SATS={_val('VAULT_KEEP_SATS', str(DEFAULT_VAULT_KEEP_SATS))}",
        f"COLD_SWEEP_MIN_SATS={_val('COLD_SWEEP_MIN_SATS', str(DEFAULT_COLD_SWEEP_MIN_SATS))}",
        f"COLD_SWEEP_MAX_FEERATE={_val('COLD_SWEEP_MAX_FEERATE', str(DEFAULT_COLD_SWEEP_MAX_FEERATE))}",
        "",
        "# 5. Local HTTP Listener & Data Files",
        f"STATION_HOST={_val('STATION_HOST', DEFAULT_STATION_HOST)}",
        f"STATION_PORT={_val('STATION_PORT', str(DEFAULT_STATION_PORT))}",
        f"STATION_DB_PATH={_val('STATION_DB_PATH', DEFAULT_DB_PATH)}",
        f"STATION_KEY_PATH={_val('STATION_KEY_PATH', DEFAULT_KEY_PATH)}",
        "",
        "# 6. Bitcoin & Balance Explorer (or optional local Bitcoin Core + nah-core node)",
        f"EXPLORER_API={_val('EXPLORER_API', DEFAULT_EXPLORER_API)}",
    ]

    for opt_k in ("NAH_CORE_DB", "BTC_RPC_URL", "BTC_RPC_COOKIE", "BTC_RPC_USER", "BTC_RPC_PASS"):
        if v.get(opt_k):
            lines.append(f"{opt_k}={_val(opt_k)}")
        else:
            lines.append(f"# {opt_k}=")

    extra_keys = sorted(k for k in v if k not in _KNOWN_TEMPLATE_KEYS and v[k] != "")
    if extra_keys:
        lines.append("")
        lines.append("# 7. Advanced Overrides")
        for ek in extra_keys:
            lines.append(f"{ek}={_val(ek)}")

    lines.append("")
    return "\n".join(lines)


def _parse_float_bound(val, field_name, min_val, max_val):
    f = safe_pos_float(val)
    if f is None:
        raise ValueError(f"{field_name} must be a positive number")
    if f < float(min_val):
        raise ValueError(f"{field_name} must be at least {min_val}")
    if f > float(max_val):
        raise ValueError(f"{field_name} cannot exceed {max_val}")
    return round(float(f), 4)


def _parse_trusted_proxy_networks(raw_csv):
    nets = []
    for tok in str(raw_csv or "127.0.0.1,::1").split(","):
        s = tok.strip()
        if not s:
            continue
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            raise ValueError(f"Trusted proxy address '{sanitize_log_str(s, 48)}' is not a valid IP or subnet")
        nets.append(net)
    return tuple(nets)


class StationConfig:
    """Validated immutable configuration for a nah Micro-Bank Station."""

    def __init__(self, env=None, *, env_file=None, include_os_env=False, **overrides):
        eff_env_file = env_file
        raw = {}
        if isinstance(env, (str, os.PathLike)):
            eff_env_file = str(env)
        if eff_env_file:
            raw.update(load_env_file(eff_env_file))
        if include_os_env:
            for ok, ov in os.environ.items():
                raw[str(ok).upper()] = str(ov)
        if isinstance(env, dict):
            for dk, dv in env.items():
                if dv is not None:
                    raw[str(dk).strip().upper()] = str(dv)
        for ok, ov in overrides.items():
            if ov is None:
                continue
            up_k = str(ok).strip().upper()
            mapped_k = _OVERRIDE_KEY_ALIASES.get(up_k, up_k)
            if isinstance(ov, (list, tuple)):
                raw[mapped_k] = ",".join(str(x) for x in ov)
            elif isinstance(ov, bool):
                raw[mapped_k] = "true" if ov else "false"
            else:
                raw[mapped_k] = str(ov)

        self.env_file = (
            os.path.abspath(os.path.expanduser(str(eff_env_file).strip()))
            if eff_env_file else os.path.abspath(DEFAULT_ENV_FILE)
        )

        def _has(key):
            return key in raw and str(raw[key]).strip() != ""

        def _str(key, default_val=""):
            val = raw.get(key)
            return default_val if val is None else str(val).strip()

        def _int(key, default_val, label, min_val=None, max_val=None):
            if not _has(key):
                return int(default_val)
            return parse_strict_int(raw[key], label, min_val=min_val, max_val=max_val)

        def _float(key, default_val, label, min_val, max_val):
            if not _has(key):
                return float(default_val)
            return _parse_float_bound(raw[key], label, min_val, max_val)

        def _bool(key, default_val, label):
            if not _has(key):
                return bool(default_val)
            return parse_opt_bool_flag(raw[key], label, allow_str=True)

        # 1. Listener, Proxy & File Paths
        raw_host = _str("STATION_HOST") or _str("BIND_HOST") or DEFAULT_STATION_HOST
        if any(ord(c) <= 32 or ord(c) >= 127 for c in raw_host):
            raise ValueError("Station bind host is invalid")
        self.host = raw_host
        self.port = _int(
            "STATION_PORT" if _has("STATION_PORT") else "PORT",
            DEFAULT_STATION_PORT, "Station HTTP port", 0, 65535,
        )
        self.max_http_workers = _int(
            "MAX_HTTP_WORKERS", DEFAULT_MAX_HTTP_WORKERS, "Maximum HTTP worker threads", 2, 256
        )
        self.trust_proxy_headers = _bool(
            "TRUST_PROXY_HEADERS", False, "Trust reverse-proxy headers"
        )
        self.trusted_proxies = _parse_trusted_proxy_networks(
            _str("TRUSTED_PROXY_IPS", "127.0.0.1,::1")
        )
        raw_pih = (_str("PROXY_IP_HEADER") or "AUTO").upper()
        if raw_pih not in _VALID_PROXY_IP_HEADERS:
            raise ValueError(
                "PROXY_IP_HEADER must be AUTO, X-Forwarded-For, CF-Connecting-IP, or X-Real-IP"
            )
        self.proxy_ip_header = raw_pih

        raw_db = _str("STATION_DB_PATH") or _str("DB_PATH") or DEFAULT_DB_PATH
        if raw_db == ":memory:":
            self.db_path = ":memory:"
        else:
            self.db_path = os.path.abspath(os.path.expanduser(raw_db))
            assert_not_symlink(self.db_path)

        raw_key = _str("STATION_KEY_PATH") or _str("KEY_PATH") or DEFAULT_KEY_PATH
        self.key_path = os.path.abspath(os.path.expanduser(raw_key))
        assert_not_symlink(self.key_path)

        # 2. Identity, Public HTTPS URL, Cold Wallet & Seed Peers
        self.allow_loopback_peers = _bool(
            "ALLOW_LOOPBACK_PEERS", False, "Allow localhost peer Stations"
        )
        raw_pub = _str("STATION_PUBLIC_URL") or _str("PUBLIC_URL")
        self.public_url = (
            normalize_peer_station_url(raw_pub, allow_loopback_http=self.allow_loopback_peers)
            if raw_pub else ""
        )
        self.auto_announce_beacon = _bool(
            "AUTO_ANNOUNCE_BEACON", DEFAULT_AUTO_ANNOUNCE_BEACON, "Automatic directory announcement"
        )
        self.cold_wallet_url = validate_upstream_base_url(
            _str("COLD_WALLET_URL", DEFAULT_COLD_WALLET_URL)
        )

        raw_cold = _str("STATION_COLD_ADDRESS") or _str("COLD_ADDRESS")
        if not raw_cold or raw_cold.lower() in _DISABLED_TOKENS:
            self.cold_address = DEFAULT_COLD_ADDRESS
            self.cold_address_configured = False
        elif raw_cold.lower() == DEFAULT_COLD_ADDRESS:
            self.cold_address = DEFAULT_COLD_ADDRESS
            self.cold_address_configured = False
        else:
            self.cold_address = validate_distinct_user_p2tr(
                raw_cold, (BEACON_ADDRESS,), field_name="Cold Savings Wallet address"
            )
            self.cold_address_configured = True

        if "SEED_PEERS" in raw:
            raw_seeds = _str("SEED_PEERS")
            if not raw_seeds or raw_seeds.lower() in _DISABLED_TOKENS:
                seed_list = []
            else:
                seed_list = [s.strip() for s in raw_seeds.split(",") if s.strip()]
        else:
            seed_list = list(DEFAULT_SEED_PEERS)

        norm_seeds = []
        for su in seed_list:
            if not self.allow_loopback_peers and ("127.0.0.1" in su or "localhost" in su.lower() or "[::1]" in su):
                if "SEED_PEERS" in raw:
                    norm_u = normalize_peer_station_url(su, allow_loopback_http=False)
                else:
                    continue
            else:
                norm_u = normalize_peer_station_url(su, allow_loopback_http=self.allow_loopback_peers)
            if norm_u != self.public_url and norm_u not in norm_seeds:
                norm_seeds.append(norm_u)
        self.seed_peers = tuple(norm_seeds)

        # 3. Bitcoin & Balance Explorer / Local Sovereign Node (Path 1 & Path 2)
        exp_raw = _str("EXPLORER_API", DEFAULT_EXPLORER_API)
        explorer_disabled = ("EXPLORER_API" in raw and (not exp_raw or exp_raw.lower() in _DISABLED_TOKENS))
        explorer_url = "" if explorer_disabled else validate_upstream_base_url(exp_raw, allow_empty=True)

        raw_nah_db = _str("NAH_CORE_DB")
        if raw_nah_db and raw_nah_db.lower() not in _DISABLED_TOKENS:
            pref_db = raw_nah_db if raw_nah_db.lower().startswith("sqlite://") else f"sqlite://{raw_nah_db}"
            nah_db_url = validate_indexer_base_url(pref_db)
        else:
            nah_db_url = ""

        if "NODE_API" in raw:
            rn = _str("NODE_API")
            self.node_api = (
                "" if (not rn or rn.lower() in _DISABLED_TOKENS) else validate_indexer_base_url(rn)
            )
        elif nah_db_url:
            self.node_api = nah_db_url
        else:
            self.node_api = validate_indexer_base_url(explorer_url) if explorer_url else ""

        fb_nodes = []
        fb_nodes_disabled = False
        if "FALLBACK_NODE_APIS" in raw:
            rfb = _str("FALLBACK_NODE_APIS")
            if not rfb or rfb.lower() in _DISABLED_TOKENS:
                fb_nodes_disabled = True
            else:
                for tok in rfb.split(","):
                    if tok.strip():
                        u = validate_indexer_base_url(tok.strip())
                        if u != self.node_api and u not in fb_nodes:
                            fb_nodes.append(u)
        if not fb_nodes_disabled and nah_db_url and self.node_api == nah_db_url and explorer_url:
            u_exp = validate_indexer_base_url(explorer_url)
            if u_exp != self.node_api and u_exp not in fb_nodes:
                fb_nodes.append(u_exp)
        self.fallback_node_apis = tuple(fb_nodes)
        self.indexer_quorum = _int("INDEXER_QUORUM", 1, "Balance explorer quorum", 1, 8)

        if "MEMPOOL_API" in raw:
            self.mempool_api = validate_upstream_base_url(_str("MEMPOOL_API"), allow_empty=True)
        else:
            self.mempool_api = explorer_url

        if "FALLBACK_MEMPOOL_API" in raw:
            self.fallback_mempool_api = validate_upstream_base_url(
                _str("FALLBACK_MEMPOOL_API"), allow_empty=True
            )
        else:
            self.fallback_mempool_api = DEFAULT_FALLBACK_MEMPOOL_API if self.mempool_api else ""
        if self.fallback_mempool_api == self.mempool_api:
            self.fallback_mempool_api = ""

        self.btc_rpc_url = validate_upstream_base_url(_str("BTC_RPC_URL"), allow_empty=True)
        self.btc_rpc_user = _str("BTC_RPC_USER")
        self.btc_rpc_pass = _str("BTC_RPC_PASS")
        raw_cookie = _str("BTC_RPC_COOKIE")
        if raw_cookie and raw_cookie.lower() not in _DISABLED_TOKENS:
            self.btc_rpc_cookie = os.path.abspath(os.path.expanduser(raw_cookie))
            assert_not_symlink(self.btc_rpc_cookie)
        else:
            self.btc_rpc_cookie = ""

        # 4. Fee Schedule & Transfer Bounds
        self.send_fee_ppm = _int(
            "SEND_FEE_PPM", DEFAULT_SEND_FEE_PPM,
            "Payment fee rate (nah per million)", 0, MAX_SEND_FEE_PPM,
        )
        self.dual_open_fee_sats = (
            validate_ceremony_fee_sats(
                raw["DUAL_OPEN_FEE_SATS"], "Account opening service fee", MAX_DUAL_OPEN_FEE_SATS
            )
            if _has("DUAL_OPEN_FEE_SATS") else int(DEFAULT_DUAL_OPEN_FEE_SATS)
        )
        self.l1_exit_fee_sats = (
            validate_ceremony_fee_sats(
                raw["L1_EXIT_FEE_SATS"], "Withdrawal service fee", MAX_L1_EXIT_FEE_SATS
            )
            if _has("L1_EXIT_FEE_SATS") else int(DEFAULT_L1_EXIT_FEE_SATS)
        )
        self.htlc_hold_fee_nah = _int(
            "HTLC_HOLD_FEE_NAH", DEFAULT_HTLC_HOLD_FEE_NAH,
            "Expired locked-payment hold fee", 0, MAX_HTLC_HOLD_FEE_NAH,
        )
        self.max_bridge_jam_fee_nah = _int(
            "MAX_BRIDGE_JAM_FEE_NAH", DEFAULT_MAX_BRIDGE_JAM_FEE_NAH,
            "Maximum connector hold fee", 0, MAX_CIRCULATING_NAHS,
        )
        self.sponsored_nah_per_ksat = _int(
            "SPONSORED_NAH_PER_KSAT", DEFAULT_SPONSORED_NAH_PER_KSAT,
            "Zero-BTC withdrawal rate (nah per 1,000 sats)", 0, MAX_SPONSORED_NAH_PER_KSAT,
        )
        self.min_relay_feerate = _float(
            "MIN_RELAY_FEERATE", MIN_RELAY_FEERATE_SAT_VB,
            "Minimum Bitcoin network fee rate", 0.1, MAX_FEERATE_SAT_VB,
        )
        self.sponsored_max_feerate = _float(
            "SPONSORED_MAX_FEERATE", DEFAULT_SPONSORED_MAX_FEERATE,
            "Zero-BTC withdrawal maximum fee rate", self.min_relay_feerate, MAX_FEERATE_SAT_VB,
        )

        self.min_transfer_nah = _int(
            "MIN_TRANSFER_NAH", DEFAULT_MIN_TRANSFER_NAH,
            "Minimum transfer amount", 1, MAX_CIRCULATING_NAHS,
        )
        self.min_channel_htlc_nah = _int(
            "MIN_CHANNEL_HTLC_NAH",
            max(self.min_transfer_nah, DEFAULT_MIN_CHANNEL_HTLC_NAH),
            "Minimum 2-of-2 locked-payment amount",
            self.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        self.min_l1_withdraw_nah = _int(
            "MIN_L1_WITHDRAW_NAH",
            max(self.min_transfer_nah, DEFAULT_MIN_L1_WITHDRAW_NAH),
            "Minimum Bitcoin withdrawal amount",
            self.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        self.max_pocket_nahs = _int(
            "MAX_POCKET_NAHS",
            max(self.min_transfer_nah, DEFAULT_MAX_POCKET_NAHS),
            "Maximum Pocket balance",
            self.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        self.min_pocket_balance_nah = _int(
            "MIN_POCKET_BALANCE_NAH",
            min(self.max_pocket_nahs, max(self.min_transfer_nah, DEFAULT_MIN_POCKET_BALANCE_NAH)),
            "Minimum active Pocket balance",
            self.min_transfer_nah, self.max_pocket_nahs,
        )
        self.max_payment_nahs = _int(
            "MAX_PAYMENT_NAHS",
            max(self.min_transfer_nah, DEFAULT_MAX_PAYMENT_NAHS),
            "Maximum single transfer amount",
            self.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        self.max_channel_nahs = _int(
            "MAX_CHANNEL_NAHS",
            max(self.min_transfer_nah, DEFAULT_MAX_CHANNEL_NAHS),
            "Maximum 2-of-2 account balance",
            self.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        self.min_inbound_grant_nahs = _int(
            "MIN_INBOUND_GRANT_NAHS",
            min(self.max_channel_nahs, max(self.min_transfer_nah, DEFAULT_MIN_INBOUND_GRANT_NAHS)),
            "Minimum upfront receiving room",
            self.min_transfer_nah, self.max_channel_nahs,
        )
        self.max_inbound_grant_nahs = _int(
            "MAX_INBOUND_GRANT_NAHS",
            min(self.max_channel_nahs, max(self.min_inbound_grant_nahs, DEFAULT_MAX_INBOUND_GRANT_NAHS)),
            "Maximum upfront receiving room",
            self.min_inbound_grant_nahs, self.max_channel_nahs,
        )

        self.max_active_pockets = _int(
            "MAX_ACTIVE_POCKETS", DEFAULT_MAX_ACTIVE_POCKETS,
            "Maximum active Pockets", 1, 10_000_000,
        )
        self.max_active_user_channels = _int(
            "MAX_ACTIVE_USER_CHANNELS", DEFAULT_MAX_ACTIVE_USER_CHANNELS,
            "Maximum active 2-of-2 accounts per wallet", 1, 64,
        )
        self.pocket_micro_tx_threshold_nah = _int(
            "POCKET_MICRO_TX_THRESHOLD_NAH", DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH,
            "Small-payment rate-limit threshold", 1, MAX_CIRCULATING_NAHS,
        )
        self.pocket_micro_tx_limit_per_min = _int(
            "POCKET_MICRO_TX_LIMIT_PER_MIN", DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN,
            "Small payments per minute limit", 1, 10_000,
        )
        self.wallet_tx_limit_per_min = _int(
            "WALLET_TX_LIMIT_PER_MIN", DEFAULT_WALLET_TX_LIMIT_PER_MIN,
            "Wallet actions per minute limit", 1, 10_000,
        )
        self.max_transfers_ring_buffer = _int(
            "MAX_TRANSFERS_RING_BUFFER", DEFAULT_MAX_TRANSFERS_RING_BUFFER,
            "Transfer receipt ring-buffer limit", 1_000, 10_000_000,
        )
        self.prep_lock_seconds = _int(
            "PREP_LOCK_SECONDS", DEFAULT_PREP_LOCK_SECONDS,
            "Prepared transaction reservation lifetime (seconds)", 30, 900,
        )

        # 5. Vault Reserves, Automatic Cold Sweeps, Reclaims & Peer Directory
        self.vault_keep_sats = _int(
            "VAULT_KEEP_SATS", DEFAULT_VAULT_KEEP_SATS,
            "Vault working BTC reserve (sats)", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY,
        )
        self.cold_sweep_min_sats = _int(
            "COLD_SWEEP_MIN_SATS", DEFAULT_COLD_SWEEP_MIN_SATS,
            "Minimum BTC Cold sweep batch (sats)", EXTERNAL_CARRIER_SATS, MAX_SATS_SUPPLY,
        )
        min_gas_floor = VAULT_EMERGENCY_SATS + EXTERNAL_CARRIER_SATS + MIN_CLOSE_FEE_SATS
        self.min_nah_sweep_gas_sats = _int(
            "MIN_NAH_SWEEP_GAS_SATS", DEFAULT_MIN_NAH_SWEEP_GAS_SATS,
            "Minimum BTC reserve required before sweeping nah", min_gas_floor, MAX_SATS_SUPPLY,
        )
        self.vault_keep_nahs = _int(
            "VAULT_KEEP_NAHS", DEFAULT_VAULT_KEEP_NAHS,
            "Vault working nah ceiling", 0, MAX_CIRCULATING_NAHS,
        )
        self.cold_sweep_min_nahs = _int(
            "COLD_SWEEP_MIN_NAHS", DEFAULT_COLD_SWEEP_MIN_NAHS,
            "Minimum nah Cold sweep batch", 1, MAX_CIRCULATING_NAHS,
        )
        self.cold_sweep_max_feerate = _float(
            "COLD_SWEEP_MAX_FEERATE", DEFAULT_COLD_SWEEP_MAX_FEERATE,
            "Maximum Cold sweep network fee rate", 0.1, MAX_FEERATE_SAT_VB,
        )
        self.auto_split_max_feerate = _float(
            "AUTO_SPLIT_MAX_FEERATE", DEFAULT_AUTO_SPLIT_MAX_FEERATE,
            "Maximum Vault maintenance fee rate", 0.1, MAX_FEERATE_SAT_VB,
        )
        self.bootstrap_split_max_feerate = _float(
            "BOOTSTRAP_SPLIT_MAX_FEERATE", DEFAULT_BOOTSTRAP_SPLIT_MAX_FEERATE,
            "Maximum initial Vault split fee rate", 0.1, MAX_FEERATE_SAT_VB,
        )

        self.min_por_reserve_bps = _int(
            "MIN_POR_RESERVE_BPS", DEFAULT_MIN_POR_RESERVE_BPS,
            "Receiving-room reserve buffer (basis points)", 0, 9_000,
        )
        self.target_vault_packets = _int(
            "TARGET_VAULT_PACKETS", DEFAULT_TARGET_VAULT_PACKETS,
            "Target parallel Vault nah coins", 1, 32,
        )
        self.target_sat_utxos = _int(
            "TARGET_SAT_UTXOS", DEFAULT_TARGET_SAT_UTXOS,
            "Target parallel Vault BTC fee coins", 1, 32,
        )
        self.min_lump_split_nahs = _int(
            "MIN_LUMP_SPLIT_NAHS", DEFAULT_MIN_LUMP_SPLIT_NAHS,
            "Minimum Vault nah coin size to split", 1, MAX_CIRCULATING_NAHS,
        )
        self.min_economical_sweep_nahs = _int(
            "MIN_ECONOMICAL_SWEEP_NAHS", DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
            "Minimum economical on-chain recovery stake", 1, MAX_CIRCULATING_NAHS,
        )
        self.max_urgent_subfloor_boost_sats = _int(
            "MAX_URGENT_SUBFLOOR_BOOST_SATS", DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS,
            "Maximum small-stake urgent fee bump (sats)", 0, MAX_SAFE_FEE_SATS,
        )
        self.low_free_nahs_alert = _int(
            "LOW_FREE_NAHS_ALERT", DEFAULT_LOW_FREE_NAHS_ALERT,
            "Low free Vault nah warning threshold", 0, MAX_CIRCULATING_NAHS,
        )
        self.low_usable_sats_alert = _int(
            "LOW_USABLE_SATS_ALERT", DEFAULT_LOW_USABLE_SATS_ALERT,
            "Low Vault BTC fee reserve warning threshold", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY,
        )

        self.depleted_channel_reclaim_bps = _int(
            "DEPLETED_CHANNEL_RECLAIM_BPS", DEFAULT_DEPLETED_CHANNEL_RECLAIM_BPS,
            "Depleted account reclaim threshold (basis points)", 5_000, 10_000,
        )
        self.depleted_channel_idle_seconds = _int(
            "DEPLETED_CHANNEL_IDLE_SECONDS", DEFAULT_DEPLETED_CHANNEL_IDLE_SECONDS,
            "Depleted account idle seconds before reclaim", 3_600, 365 * 86_400,
        )
        self.zero_volume_grant_idle_seconds = _int(
            "ZERO_VOLUME_GRANT_IDLE_SECONDS", DEFAULT_ZERO_VOLUME_GRANT_IDLE_SECONDS,
            "Unused receiving-room idle seconds before reclaim", 3_600, 365 * 86_400,
        )
        self.grant_volume_reclaim_bps = _int(
            "GRANT_VOLUME_RECLAIM_BPS", DEFAULT_GRANT_VOLUME_RECLAIM_BPS,
            "Minimum receiving-room usage target (basis points)", 0, 10_000,
        )
        self.inbound_idle_reclaim_seconds = _int(
            "INBOUND_IDLE_RECLAIM_SECONDS", DEFAULT_INBOUND_IDLE_RECLAIM_SECONDS,
            "Low-volume receiving-room idle seconds before reclaim", 3_600, 365 * 86_400,
        )

        self.min_peer_bond_nahs = _int(
            "MIN_PEER_BOND_NAHS", DEFAULT_MIN_PEER_BOND_NAHS,
            "Minimum peer Station Vault nah bond", 1, MAX_CIRCULATING_NAHS,
        )
        self.min_peer_bond_sats = _int(
            "MIN_PEER_BOND_SATS", DEFAULT_MIN_PEER_BOND_SATS,
            "Minimum peer Station Vault BTC bond (sats)", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY,
        )
        self.peer_gossip_interval_sec = _int(
            "PEER_GOSSIP_INTERVAL_SEC", DEFAULT_PEER_GOSSIP_INTERVAL_SEC,
            "Peer directory refresh interval (seconds)", 15, 86_400,
        )
        self.max_tracked_peers = _int(
            "MAX_TRACKED_PEERS", DEFAULT_MAX_TRACKED_PEERS,
            "Maximum tracked peer Stations", 16, 500_000,
        )
        self.max_sticky_peers = _int(
            "MAX_STICKY_PEERS", DEFAULT_MAX_STICKY_PEERS,
            "Maximum sticky peer Stations", 1, 1_024,
        )
        self.max_tracked_bridges = _int(
            "MAX_TRACKED_BRIDGES", DEFAULT_MAX_TRACKED_BRIDGES,
            "Maximum tracked cross-Station connectors", 16, 100_000,
        )
        self.max_bridges_per_dest = _int(
            "MAX_BRIDGES_PER_DEST", DEFAULT_MAX_BRIDGES_PER_DEST,
            "Maximum connectors per destination Station", 1, 256,
        )
        self.max_bridges_per_address = _int(
            "MAX_BRIDGES_PER_ADDRESS", DEFAULT_MAX_BRIDGES_PER_ADDRESS,
            "Maximum connector quotes per wallet address", 1, 256,
        )

    @classmethod
    def from_env(cls, env_file=DEFAULT_ENV_FILE, include_os_env=True, **overrides):
        return cls(env_file=env_file, include_os_env=include_os_env, **overrides)

    def relay_feerate_floor(self):
        return max(0.1, float(self.min_relay_feerate))

    @staticmethod
    def protected_vault_sat_floor():
        return int(VAULT_EMERGENCY_SATS)

    def cold_sweep_keep_sats(self):
        return max(self.protected_vault_sat_floor(), int(self.vault_keep_sats))

    def effective_min_lump_split_nahs(self):
        return max(int(self.min_lump_split_nahs), 2 * max(100_000, int(self.min_l1_withdraw_nah)))

    def effective_low_sats_alert(self):
        return max(self.protected_vault_sat_floor(), int(self.low_usable_sats_alert))

    def effective_low_nahs_alert(self):
        return max(0, int(self.low_free_nahs_alert))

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
            "sponsored_withdraw_enabled": bool(self.sponsored_nah_per_ksat > 0),
            "sponsored_base_nah_per_ksat": int(self.sponsored_nah_per_ksat),
            "sponsored_nah_per_ksat": int(eff_ksat),
            "sponsored_surge_bps": int(surge_bps),
            "sponsored_max_feerate_sat_vb": float(self.sponsored_max_feerate),
            "min_transfer_nah": int(self.min_transfer_nah),
            "min_channel_htlc_nah": max(int(self.min_transfer_nah), int(self.min_channel_htlc_nah)),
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
            "emergency_reserve_sats": self.protected_vault_sat_floor(),
            "cold_sweep_min_sats": int(self.cold_sweep_min_sats),
            "min_nah_sweep_gas_sats": int(self.min_nah_sweep_gas_sats),
            "cold_sweep_max_feerate_sat_vb": float(self.cold_sweep_max_feerate),
            "auto_split_max_feerate_sat_vb": float(self.auto_split_max_feerate),
            "bootstrap_split_max_feerate_sat_vb": float(self.bootstrap_split_max_feerate),
            "target_vault_packets": int(self.target_vault_packets),
            "target_sat_utxos": int(self.target_sat_utxos),
            "min_por_reserve_bps": int(self.min_por_reserve_bps),
            "min_peer_bond_nahs": int(self.min_peer_bond_nahs),
            "min_peer_bond_sats": int(self.min_peer_bond_sats),
            "auto_announce_beacon": bool(self.auto_announce_beacon),
        }


def load_station_config(env_file=DEFAULT_ENV_FILE, include_os_env=True, **overrides):
    return StationConfig.from_env(
        env_file=env_file, include_os_env=include_os_env, **overrides
    )


# === 2. LIVE SERVER LOCK CHECK & FIRST-RUN / UPDATE SETUP WIZARD ===
def is_station_db_locked(db_path):
    """Returns True when a running Station server currently holds the exclusive database lock."""
    raw_p = str(db_path or "").strip()
    if fcntl is None or not raw_p or raw_p == ":memory:":
        return False
    abs_p = os.path.abspath(os.path.expanduser(raw_p))
    lk_path = abs_p + ".lock"
    if not os.path.exists(lk_path):
        return False
    assert_not_symlink(lk_path)
    try:
        fd = os.open(lk_path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return False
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
        try:
            os.close(fd)
        except OSError:
            pass


def setup_station_data(
    env_file=DEFAULT_ENV_FILE,
    cold_address=None,
    public_url=None,
    explorer_api=None,
    send_fee_ppm=None,
    dual_open_fee_sats=None,
    l1_exit_fee_sats=None,
    sponsored_nah_per_ksat=None,
    auto_announce_beacon=None,
    extra_env=None,
    interactive=False,
    input_fn=input,
    output_fn=print,
    probe_network=False,
):
    """Creates or updates nah_station.env, 0600 Station keys & database (safe even while server is running)."""
    abs_env = os.path.abspath(os.path.expanduser(str(env_file or DEFAULT_ENV_FILE).strip()))
    assert_not_symlink(abs_env)
    env_existed = os.path.exists(abs_env)
    env_map = load_env_file(abs_env)

    if interactive:
        output_fn(f"=== nah Micro-Bank Station v{STATION_VERSION} Setup ===")
        cur_cold = env_map.get("STATION_COLD_ADDRESS", "")
        ans_cold = str(
            input_fn(
                f"Cold Savings bc1p address for hands-off profit sweeps [{cur_cold or 'leave blank for later'}]: "
            ) or ""
        ).strip()
        if ans_cold:
            env_map["STATION_COLD_ADDRESS"] = ans_cold

        cur_pub = env_map.get("STATION_PUBLIC_URL", "")
        ans_pub = str(
            input_fn(
                f"Public HTTPS URL (e.g. https://station.example.com) [{cur_pub or 'private/local'}]: "
            ) or ""
        ).strip()
        if ans_pub.lower() in _DISABLED_TOKENS:
            env_map["STATION_PUBLIC_URL"] = ""
        elif ans_pub:
            env_map["STATION_PUBLIC_URL"] = ans_pub

        cur_ppm = env_map.get("SEND_FEE_PPM", str(DEFAULT_SEND_FEE_PPM))
        ans_ppm = str(
            input_fn(f"Instant payment fee in nah per million [{cur_ppm}]: ") or ""
        ).strip()
        if ans_ppm:
            env_map["SEND_FEE_PPM"] = ans_ppm

        cur_exit = env_map.get("L1_EXIT_FEE_SATS", str(DEFAULT_L1_EXIT_FEE_SATS))
        ans_exit = str(
            input_fn(f"Bitcoin withdrawal / shared-open service fee in sats [{cur_exit}]: ") or ""
        ).strip()
        if ans_exit:
            env_map["L1_EXIT_FEE_SATS"] = ans_exit
            if "DUAL_OPEN_FEE_SATS" not in env_map:
                env_map["DUAL_OPEN_FEE_SATS"] = ans_exit

    explicit_updates = {
        "STATION_COLD_ADDRESS": cold_address,
        "STATION_PUBLIC_URL": public_url,
        "EXPLORER_API": explorer_api,
        "SEND_FEE_PPM": send_fee_ppm,
        "DUAL_OPEN_FEE_SATS": dual_open_fee_sats,
        "L1_EXIT_FEE_SATS": l1_exit_fee_sats,
        "SPONSORED_NAH_PER_KSAT": sponsored_nah_per_ksat,
        "AUTO_ANNOUNCE_BEACON": (
            ("true" if auto_announce_beacon else "false")
            if auto_announce_beacon is not None else None
        ),
    }
    for ek, ev in explicit_updates.items():
        if ev is not None:
            env_map[ek] = str(ev).strip()
    for xk, xv in (extra_env or {}).items():
        if xv is not None:
            up_k = str(xk).strip().upper()
            env_map[_OVERRIDE_KEY_ALIASES.get(up_k, up_k)] = str(xv).strip()

    cfg = StationConfig(env_map, env_file=abs_env, include_os_env=False)
    key_existed = os.path.exists(cfg.key_path)

    ch_priv = v_priv = rev_seed = None
    try:
        ch_priv, v_priv, rev_seed = load_or_init_autonomous_keys(cfg.key_path)
        ch_pk32 = xonly_pubkey_from_priv(ch_priv)
        v_pk32 = xonly_pubkey_from_priv(v_priv)
        ch_addr = encode_bech32m_p2tr(ch_pk32)
        vault_addr = encode_bech32m_p2tr(v_pk32)
        ch_pk_hex = ch_pk32.hex()
    finally:
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)

    if cfg.cold_address in (vault_addr, ch_addr):
        raise ValueError(
            "Cold Savings Wallet address must be a separate personal bc1p wallet, not your Station Vault or account address"
        )

    atomic_write_0600(
        cfg.env_file,
        render_station_env_text(env_map).encode("utf-8"),
        strict_chmod=False,
    )

    server_running = is_station_db_locked(cfg.db_path)
    if cfg.db_path != ":memory:":
        if server_running:
            if os.path.exists(cfg.db_path):
                db_ro = StationDB(cfg.db_path, read_only=True, cfg=cfg)
                db_ro.close()
        else:
            db_rw = StationDB(cfg.db_path, read_only=False, cfg=cfg)
            db_rw.close()

    preflight = None
    if probe_network:
        node = BitcoinNahNode(cfg)
        try:
            preflight = node.probe_upstreams_preflight()
        except Exception as exc:
            preflight = {"synced": False, "error": sanitize_log_str(exc, 140)}
        finally:
            node.close()

    rec_sats = max(cfg.cold_sweep_keep_sats(), cfg.effective_low_sats_alert())
    rec_nahs = max(
        cfg.effective_low_nahs_alert(),
        (int(cfg.min_peer_bond_nahs) if cfg.public_url else 100_000_000),
    )
    return {
        "station_version": STATION_VERSION,
        "env_file": cfg.env_file,
        "env_created": (not env_existed),
        "db_path": cfg.db_path,
        "key_path": cfg.key_path,
        "key_created": (not key_existed),
        "vault_address": vault_addr,
        "channel_station_address": ch_addr,
        "channel_station_pubkey": ch_pk_hex,
        "cold_address": (cfg.cold_address if cfg.cold_address_configured else ""),
        "cold_address_configured": bool(cfg.cold_address_configured),
        "public_url": cfg.public_url,
        "recommended_initial_sats": rec_sats,
        "recommended_initial_nahs": rec_nahs,
        "server_running": bool(server_running),
        "preflight": preflight,
    }


# === 3. ENCRYPTED HOT-SAFE BACKUP (NAHBKP80) & OFFLINE SNAPSHOT RESTORE ===
def resolve_backup_passphrase(explicit_passphrase=None, confirm=False, prompt_label="Backup"):
    """Resolves a backup passphrase from flag, NAH_BACKUP_PASSPHRASE, or hidden terminal prompt."""
    if explicit_passphrase is not None and str(explicit_passphrase) != "":
        pw = str(explicit_passphrase)
    elif os.environ.get("NAH_BACKUP_PASSPHRASE"):
        pw = str(os.environ["NAH_BACKUP_PASSPHRASE"])
    elif sys.stdin is not None and sys.stdin.isatty():
        pw = getpass.getpass(f"{prompt_label} passphrase (at least {MIN_PASSPHRASE_CHARS} characters): ")
        if confirm:
            pw2 = getpass.getpass(f"Confirm {prompt_label.lower()} passphrase: ")
            if pw != pw2:
                raise ValueError("Passphrases did not match")
    else:
        raise ValueError(
            "Provide a backup passphrase via --passphrase or the NAH_BACKUP_PASSPHRASE environment variable"
        )
    if len(pw) < MIN_PASSPHRASE_CHARS:
        raise ValueError(f"Backup passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")
    return pw


def create_sealed_station_backup(cfg, backup_path, passphrase):
    """Creates a hot-safe NAHBKP80 encrypted backup containing the master key, database & .env."""
    abs_out = os.path.abspath(os.path.expanduser(str(backup_path or "").strip()))
    if not abs_out:
        raise ValueError("Backup output file path is required")
    assert_not_symlink(abs_out)
    if abs_out in (cfg.db_path, cfg.key_path, cfg.env_file):
        raise ValueError("Backup file path must be separate from your live Station key, database, and config files")
    if cfg.db_path == ":memory:":
        raise ValueError("Cannot export a file backup from an in-memory test database")
    if not os.path.exists(cfg.key_path):
        raise ValueError(f"Station key file not found ({cfg.key_path}) — run --setup first")

    server_running = is_station_db_locked(cfg.db_path)
    if not os.path.exists(cfg.db_path):
        if server_running:
            raise ValueError(f"Station database file not found ({cfg.db_path})")
        db_init = StationDB(cfg.db_path, read_only=False, cfg=cfg)
        db_init.close()

    out_dir = os.path.dirname(abs_out) or "."
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    db_dir = os.path.dirname(cfg.db_path) or "."
    tmp_snap_dir = _create_private_0700_temp_dir(db_dir, ".tmp.bkp")
    tmp_snap = os.path.join(tmp_snap_dir, "snapshot.db")

    master32 = ch_priv = v_priv = rev_seed = pt_buf = db_buf = None
    try:
        master32 = read_raw_master_key32(cfg.key_path)
        ch_priv, v_priv, rev_seed = derive_master_subkeys(master32)
        vault_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(v_priv))
        ch_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(ch_priv))
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd_s = os.open(tmp_snap, flags, 0o600)
        os.close(fd_s)

        src_conn = open_readonly_sqlite_conn(cfg.db_path, timeout=15.0)
        try:
            dst_conn = sqlite3.connect(tmp_snap, timeout=15.0)
            try:
                src_conn.backup(dst_conn)
                dst_conn.execute("PRAGMA journal_mode = DELETE")
                chk = dst_conn.execute("PRAGMA integrity_check").fetchone()
                if not chk or str(chk[0]).strip().lower() != "ok":
                    raise ValueError("Database snapshot integrity check did not pass")
                dst_conn.commit()
            finally:
                dst_conn.close()
        finally:
            src_conn.close()

        snap_size = os.path.getsize(tmp_snap)
        if snap_size > (MAX_BACKUP_FILE_BYTES - 1_048_576):
            raise ValueError("Station database exceeds maximum single-file encrypted backup size")
        with open(tmp_snap, "rb") as f_db:
            db_buf = bytearray(f_db.read())
        db_hash = hashlib.sha256(db_buf).hexdigest()

        env_bytes = b""
        if cfg.env_file and os.path.exists(cfg.env_file):
            assert_not_symlink(cfg.env_file)
            with open(cfg.env_file, "rb") as f_env:
                env_bytes = f_env.read(262_144)

        now_ts = int(time.time())
        meta = {
            "station_version": STATION_VERSION,
            "schema_version": SQLITE_SCHEMA_VERSION,
            "created_at": now_ts,
            "vault_address": vault_addr,
            "channel_station_address": ch_addr,
            "db_sha256": db_hash,
            "db_bytes": len(db_buf),
        }
        meta_b = json.dumps(meta, separators=(",", ":")).encode("utf-8")

        total_len = (
            len(_BACKUP_INNER_MAGIC) + 4 + len(meta_b) + 32
            + 4 + len(env_bytes) + 4 + len(db_buf)
        )
        pt_buf = bytearray(total_len)
        pos = 0
        pt_buf[pos : pos + 8] = _BACKUP_INNER_MAGIC
        pos += 8
        pt_buf[pos : pos + 4] = len(meta_b).to_bytes(4, "big")
        pos += 4
        pt_buf[pos : pos + len(meta_b)] = meta_b
        pos += len(meta_b)
        pt_buf[pos : pos + 32] = master32
        pos += 32
        pt_buf[pos : pos + 4] = len(env_bytes).to_bytes(4, "big")
        pos += 4
        pt_buf[pos : pos + len(env_bytes)] = env_bytes
        pos += len(env_bytes)
        pt_buf[pos : pos + 4] = len(db_buf).to_bytes(4, "big")
        pos += 4
        pt_buf[pos : pos + len(db_buf)] = db_buf

        sealed = seal_encrypted_blob(pt_buf, passphrase, aad=SEALED_BACKUP_AAD)
        atomic_write_0600(abs_out, sealed, strict_chmod=False)
        return {
            "station_version": STATION_VERSION,
            "backup_path": abs_out,
            "bytes_written": len(sealed),
            "db_bytes": len(db_buf),
            "vault_address": vault_addr,
            "channel_station_address": ch_addr,
            "server_running": bool(server_running),
            "created_at": now_ts,
        }
    finally:
        zero_wipe_bytes(master32)
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)
        zero_wipe_bytes(db_buf)
        zero_wipe_bytes(pt_buf)
        _cleanup_private_temp_dir(tmp_snap_dir)


def restore_sealed_station_backup(
    cfg, backup_path, passphrase, restore_env=False, force=False
):
    """Restores an offline NAHBKP80 backup and arms snapshot counter jumps & 24-hour safety holds."""
    abs_in = os.path.abspath(os.path.expanduser(str(backup_path or "").strip()))
    assert_not_symlink(abs_in)
    if not os.path.exists(abs_in):
        raise ValueError(f"Backup file not found ({abs_in})")
    if cfg.db_path == ":memory:":
        raise ValueError("Cannot restore a file backup into an in-memory test path")
    if is_station_db_locked(cfg.db_path):
        raise ValueError(
            "Stop the running Station server before restoring a backup (for example: sudo systemctl stop nah-station)"
        )
    if not force and (os.path.exists(cfg.db_path) or os.path.exists(cfg.key_path)):
        raise ValueError(
            "Existing Station key or database file found — pass --force to replace existing Station files"
        )

    fsize = os.path.getsize(abs_in)
    if fsize > (MAX_BACKUP_FILE_BYTES + 1_048_576):
        raise ValueError("Encrypted backup file exceeds maximum allowed size")
    with open(abs_in, "rb") as f_in:
        sealed_bytes = f_in.read(MAX_BACKUP_FILE_BYTES + 1_048_576)

    db_dir = os.path.dirname(cfg.db_path) or "."
    tmp_rest_dir = _create_private_0700_temp_dir(db_dir, ".tmp.restore")
    tmp_db = os.path.join(tmp_rest_dir, "restored.db")

    pt_buf = master32 = key_line = ch_priv = v_priv = rev_seed = None
    try:
        pt_buf = unseal_encrypted_blob(
            sealed_bytes, passphrase,
            aad=SEALED_BACKUP_AAD, max_plaintext_bytes=MAX_BACKUP_FILE_BYTES,
        )
        mv = memoryview(pt_buf)
        if len(mv) < 52 or bytes(mv[:8]) != _BACKUP_INNER_MAGIC:
            raise ValueError(f"Backup archive payload does not match Station v{STATION_VERSION} format")

        pos = 8
        meta_len = int.from_bytes(mv[pos : pos + 4], "big")
        pos += 4
        if meta_len <= 0 or meta_len > 65_536 or (pos + meta_len + 40) > len(mv):
            raise ValueError("Backup archive header is damaged")
        meta = json.loads(bytes(mv[pos : pos + meta_len]).decode("utf-8"))
        pos += meta_len
        if int(meta.get("schema_version", 0)) != SQLITE_SCHEMA_VERSION:
            raise ValueError(
                f"Backup database version ({meta.get('schema_version')}) does not match Station v{STATION_VERSION}"
            )

        master32 = bytearray(mv[pos : pos + 32])
        pos += 32
        if master32 == b"\x00" * 32:
            raise ValueError("Backup master key is invalid")
        ch_priv, v_priv, rev_seed = derive_master_subkeys(master32)
        vault_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(v_priv))
        ch_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(ch_priv))
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)

        if meta.get("vault_address") and str(meta["vault_address"]).lower() != vault_addr:
            raise ValueError("Backup Vault address does not match restored master key")

        env_len = int.from_bytes(mv[pos : pos + 4], "big")
        pos += 4
        if env_len > 262_144 or (pos + env_len + 4) > len(mv):
            raise ValueError("Backup config section is damaged")
        env_bytes = bytes(mv[pos : pos + env_len])
        pos += env_len

        db_len = int.from_bytes(mv[pos : pos + 4], "big")
        pos += 4
        if db_len <= 0 or (pos + db_len) != len(mv):
            raise ValueError("Backup database section is truncated or damaged")
        db_view = mv[pos : pos + db_len]
        if sha256(db_view).hex() != str(meta.get("db_sha256") or "").lower():
            raise ValueError("Backup database checksum verification failed")

        atomic_write_0600(tmp_db, db_view, strict_chmod=False)
        now_ts = int(time.time())
        r_conn = sqlite3.connect(tmp_db, timeout=15.0, isolation_level=None)
        try:
            r_conn.row_factory = sqlite3.Row
            chk = r_conn.execute("PRAGMA integrity_check").fetchone()
            if not chk or str(chk[0]).strip().lower() != "ok":
                raise ValueError("Restored database failed integrity verification")
            uv = int(r_conn.execute("PRAGMA user_version").fetchone()[0])
            if uv != SQLITE_SCHEMA_VERSION:
                raise ValueError(f"Restored database version ({uv}) does not match Station v{STATION_VERSION}")

            r_conn.execute("BEGIN IMMEDIATE")
            cur = r_conn.cursor()
            try:
                guards = StationRecoveryMixin.apply_snapshot_recovery_guards_db(cur, now_ts, cfg=cfg)
                cur.execute("UPDATE station_metrics SET clean_shutdown = 2 WHERE id = 1")
                r_conn.execute("COMMIT")
            except BaseException:
                r_conn.execute("ROLLBACK")
                raise
            finally:
                cur.close()
            r_conn.execute("PRAGMA journal_mode = DELETE")
        finally:
            r_conn.close()

        key_line = bytearray(65)
        for i, b_val in enumerate(master32):
            key_line[2 * i] = _HEX_BYTES[b_val >> 4]
            key_line[2 * i + 1] = _HEX_BYTES[b_val & 0x0F]
        key_line[64] = 0x0A
        atomic_write_0600(cfg.key_path, key_line, strict_chmod=True)

        try:
            os.chmod(tmp_db, 0o600)
        except OSError:
            pass
        for side in (cfg.db_path + "-wal", cfg.db_path + "-shm"):
            if os.path.exists(side):
                assert_not_symlink(side)
                os.unlink(side)
        os.replace(tmp_db, cfg.db_path)
        try:
            os.chmod(cfg.db_path, 0o600)
        except OSError:
            pass

        env_restored = False
        if restore_env and env_bytes:
            atomic_write_0600(cfg.env_file, env_bytes, strict_chmod=False)
            env_restored = True

        return {
            "station_version": STATION_VERSION,
            "backup_created_at": int(meta.get("created_at", 0)),
            "restored_at": now_ts,
            "db_path": cfg.db_path,
            "key_path": cfg.key_path,
            "env_restored": env_restored,
            "vault_address": vault_addr,
            "channel_station_address": ch_addr,
            **guards,
        }
    finally:
        zero_wipe_bytes(pt_buf)
        zero_wipe_bytes(master32)
        zero_wipe_bytes(key_line)
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)
        _cleanup_private_temp_dir(tmp_rest_dir)


# === 4. OPERATOR STATUS DIAGNOSTICS & SYSTEMD SERVICE GENERATOR ===
def collect_station_status(cfg, probe_network=True):
    """Collects plain-English Station Vault, Pocket, harvest & connectivity health (online or offline)."""
    now_ts = int(time.time())
    server_running = is_station_db_locked(cfg.db_path)
    warnings = []
    errors = []

    key_exists = os.path.exists(cfg.key_path)
    db_exists = (cfg.db_path == ":memory:") or os.path.exists(cfg.db_path)
    if not key_exists:
        return {
            "station_version": STATION_VERSION,
            "checked_at": now_ts,
            "status": "SETUP_REQUIRED",
            "status_note": "Station is not set up yet — run: python3 nah_back_station.py --setup",
            "server_running": bool(server_running),
            "initial_funding_needed": True,
            "key_exists": False,
            "db_exists": bool(db_exists),
            "env_file": cfg.env_file,
            "db_path": cfg.db_path,
            "key_path": cfg.key_path,
            "warnings": ["Run python3 nah_back_station.py --setup to generate your Station keys and config."],
            "errors": [],
        }

    ch_priv = v_priv = rev_seed = None
    try:
        ch_priv, v_priv, rev_seed = load_existing_autonomous_keys(cfg.key_path)
        ch_pk32 = xonly_pubkey_from_priv(ch_priv)
        v_pk32 = xonly_pubkey_from_priv(v_priv)
        vault_addr = encode_bech32m_p2tr(v_pk32)
        ch_addr = encode_bech32m_p2tr(ch_pk32)
        ch_pk_hex = ch_pk32.hex()
    finally:
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)

    if os.name == "posix":
        try:
            k_mode = os.stat(cfg.key_path).st_mode & 0o777
            if (k_mode & 0o077) != 0:
                warnings.append(
                    f"Master key file permissions ({oct(k_mode)}) allow group or world access — fix with: chmod 600 {cfg.key_path}"
                )
        except OSError:
            pass

    if not cfg.cold_address_configured:
        warnings.append(
            "Cold Savings Wallet (STATION_COLD_ADDRESS) is not set yet — set a personal bc1p address in nah_station.env to enable automatic profit sweeps."
        )
    elif cfg.cold_address in (vault_addr, ch_addr):
        errors.append(
            "STATION_COLD_ADDRESS matches your live Station Vault or account address — change it to a separate offline bc1p wallet."
        )

    low_sats = cfg.effective_low_sats_alert()
    if db_exists and cfg.db_path != ":memory:":
        db_ro = StationDB(cfg.db_path, read_only=True, cfg=cfg)
        try:
            with db_ro.read_cursor() as rcur:
                report = db_ro.query_station_report(rcur, cfg, now_ts, vault_address=vault_addr)
                had_activity = db_ro.has_prior_user_activity_ro(rcur)
        finally:
            db_ro.close()
    else:
        had_activity = False
        report = {
            "vault_address": vault_addr,
            "vault_nahs": 0,
            "pocket_liabilities_nahs": 0,
            "free_unallocated_nahs": 0,
            "channel_station_nahs": 0,
            "usable_sats": 0,
            "trusted_mempool_sats": 0,
            "accreted_carrier_sats": 0,
            "confirmed_bond_sats": 0,
            "confirmed_vault_packets": 0,
            "confirmed_sat_utxos": 0,
            "active_channels": 0,
            "active_pockets": 0,
            "verified_peer_stations": 0,
            "active_bridge_quotes": 0,
            "restore_hold_active": False,
            "restore_hold_until": 0,
            "earned_operator_fees_30d_nah": 0,
            "earned_ceremony_sats_30d": 0,
            "lifetime_earned_fee_nah": 0,
            "lifetime_earned_fee_sats": 0,
            "total_cold_swept_nahs": 0,
            "total_cold_swept_sats": 0,
            "announced_beacon_url": "",
            "status": "LOW_FEE_SATS",
            "status_note": (
                f"Initial Vault deposit needed — send at least {low_sats:,} plain BTC fee sats "
                f"plus working nah liquidity to your Vault address to start operating."
            ),
        }

    initial_funding_needed = bool(
        not had_activity
        and int(report.get("vault_nahs", 0)) == 0
        and int(report.get("usable_sats", 0)) == 0
        and int(report.get("trusted_mempool_sats", 0)) == 0
    )

    preflight = None
    if probe_network:
        node = BitcoinNahNode(cfg)
        try:
            preflight = node.probe_upstreams_preflight()
            if not bool(preflight.get("synced", False)):
                warnings.append(
                    "Bitcoin or nah balance explorer is still syncing to the latest block."
                )
        except Exception as exc:
            msg = sanitize_log_str(exc, 140)
            preflight = {"synced": False, "error": msg}
            warnings.append(f"Bitcoin explorer connectivity check failed: {msg}")
        finally:
            node.close()

    if cfg.public_url:
        if int(report.get("vault_nahs", 0)) < int(cfg.min_peer_bond_nahs):
            warnings.append(
                f"Public directory listing requires at least {cfg.min_peer_bond_nahs:,} confirmed Vault nah "
                f"({int(report.get('vault_nahs', 0)):,} nah currently confirmed)."
            )
        if int(report.get("confirmed_bond_sats", 0)) < int(cfg.min_peer_bond_sats):
            warnings.append(
                f"Public directory listing requires at least {cfg.min_peer_bond_sats:,} confirmed Vault BTC sats "
                f"({int(report.get('confirmed_bond_sats', 0)):,} sats currently confirmed)."
            )

    return {
        "station_version": STATION_VERSION,
        "checked_at": now_ts,
        "server_running": bool(server_running),
        "initial_funding_needed": initial_funding_needed,
        "key_exists": True,
        "db_exists": bool(db_exists),
        "env_file": cfg.env_file,
        "db_path": cfg.db_path,
        "key_path": cfg.key_path,
        "host": cfg.host,
        "port": int(cfg.port),
        "public_url": cfg.public_url,
        "cold_address": (cfg.cold_address if cfg.cold_address_configured else ""),
        "cold_address_configured": bool(cfg.cold_address_configured),
        "channel_station_address": ch_addr,
        "channel_station_pubkey": ch_pk_hex,
        **report,
        "fee_schedule": cfg.fee_schedule_dict(
            surge_bps=int(report.get("sponsored_surge_bps", SURGE_BASE_BPS))
        ),
        "treasury_policy": cfg.treasury_policy_dict(),
        "preflight": preflight,
        "warnings": warnings,
        "errors": errors,
    }


def render_systemd_service_unit(
    cfg, python_bin=None, station_script_path=None, service_user=None
):
    """Renders a hardened systemd service unit for 24/7 hands-off Station operation."""
    py_exec = os.path.abspath(python_bin or sys.executable or "/usr/bin/python3")
    if station_script_path:
        script_p = os.path.abspath(station_script_path)
    else:
        script_p = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "nah_back_station.py"
        )
    work_dir = os.path.abspath(os.path.dirname(cfg.env_file) or os.path.dirname(script_p) or ".")
    svc_user = str(service_user or os.environ.get("SUDO_USER") or os.environ.get("USER") or "nah").strip()
    svc_user = "".join(ch for ch in svc_user if 32 < ord(ch) < 127) or "nah"

    rw_dirs = []
    for cand_d in (
        work_dir,
        os.path.dirname(cfg.env_file),
        os.path.dirname(cfg.key_path),
        ("" if cfg.db_path == ":memory:" else os.path.dirname(cfg.db_path)),
    ):
        if cand_d:
            abs_d = os.path.abspath(cand_d)
            if abs_d not in rw_dirs:
                rw_dirs.append(abs_d)
    rw_paths_str = " ".join(_systemd_quote_path(d) for d in rw_dirs)

    lines = [
        "[Unit]",
        f"Description=nah Micro-Bank Station v{STATION_VERSION}",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        f"User={svc_user}",
        f"WorkingDirectory={_systemd_quote_path(work_dir)}",
        f"ExecStart={_systemd_quote_path(py_exec)} {_systemd_quote_path(script_p)} --env {_systemd_quote_path(cfg.env_file)}",
        "Restart=always",
        "RestartSec=5",
        "TimeoutStopSec=25",
        "LimitNOFILE=65535",
        "UMask=0077",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "ProtectSystem=full",
        f"ReadWritePaths={rw_paths_str}",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(lines)


__all__ = [
    "DEFAULT_DB_PATH", "DEFAULT_FALLBACK_MEMPOOL_API", "DEFAULT_KEY_PATH",
    "DEFAULT_MAX_HTTP_WORKERS", "DEFAULT_STATION_HOST",
    "DEFAULT_STATION_PORT", "MAX_BACKUP_FILE_BYTES", "StationConfig",
    "collect_station_status", "create_sealed_station_backup",
    "is_station_db_locked", "load_env_file", "load_station_config",
    "render_station_env_text", "render_systemd_service_unit",
    "resolve_backup_passphrase", "restore_sealed_station_backup",
    "setup_station_data",
]


if __name__ == "__main__":
    print(f"nah_back_setup.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
