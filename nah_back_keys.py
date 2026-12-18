#!/usr/bin/env python3
"""nah_back_keys.py (v8.0 — Secp256k1, BIP-340 Schnorr, Taproot/Runestone Codecs, StationConfig & Rules)"""

import collections
import contextlib
import errno
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
import secrets
import threading
import time
import urllib.parse

STATION_VERSION = "8.0"
PROTOCOL_TAG_V = "v80"
SQLITE_SCHEMA_VERSION = 800

RUNE_BLOCK, RUNE_TX = 946_855, 118
NAH_RUNE_SPACED_NAME = "NAH•SOVEREIGN•DIAMOND"
MAX_CIRCULATING_NAHS = 85_300_000_000_000
MAX_SATS_SUPPLY = 2_100_000_000_000_000
MAX_OP_RETURN_RELAY_BYTES = 83
MAX_EPOCH_OR_NONCE = 10_000_000_000

INTERNAL_CARRIER_SATS = 330
EXTERNAL_CARRIER_SATS = 546
BIP125_MIN_RBF_DELTA = 150

CARRIER_PEEL_STEADY_SATS = 25_000
CARRIER_PEEL_LOW_RESERVE_SATS = 5_000
VAULT_EMERGENCY_SATS = 50_000
SURGE_BASE_BPS = 10_000
SPONSORED_WITHDRAW_COOLDOWN_SECONDS = 15

MIN_VAULT_FEE_SATS, MIN_WITHDRAW_FEE_SATS = 22, 30
MIN_USER_SAT_UTXO, MAX_SAFE_FEE_SATS = 1_000, 500_000
MIN_RELAY_FEERATE_SAT_VB, MAX_FEERATE_SAT_VB = 0.1, 1_000.0
USER_FEE_JITTER_RATIO = 0.85

MAX_SEND_FEE_PPM = 50_000
MAX_L1_EXIT_FEE_SATS = 50_000
MAX_SPONSORED_NAH_PER_KSAT = 10_000_000_000

MIN_L1_CONFIRMATIONS = 3
QUORUM_MAX_TIP_DELTA_BLOCKS = 2
MAX_CONSENSUS_TX_HEX_BYTES = 800_000

MAX_SPLIT_PACKETS = 7
MAX_CONSOLIDATE_INPUTS = 12
MAX_TREASURY_SWEEP_INPUTS = 12
MAX_VAULT_INPUTS_PER_WITHDRAW = 12
MAX_USER_SAT_INPUTS_PER_WITHDRAW = 4
MAX_WITHDRAW_CHANGE_PACKETS = 2
MAX_VAULT_MEMPOOL_DEPTH = 4
MAX_PEERS_PAGE_LIMIT = 250
MAX_BOND_UTXO_HINTS = 16

L1_BEACON_MAGIC = b"NAH1"

POR_LEAF_BLIND_TAG = b"nah/por_blind/v8"
POR_LEAF_HASH_TAG = "nah/por_leaf/v8"
POR_NODE_HASH_TAG = "nah/por_node/v8"
POR_ROOT_DOMAIN_TAG = "nah/por_root/v8"
VAULT_BIND_DOMAIN_TAG = "nah/vault_bind/v8"
STATION_AUTH_DOMAIN_TAG = "nah/station_auth/v8"
PAYMENT_RECEIPT_DOMAIN_TAG = "nah/payment_receipt/v8"
PEER_ANNOUNCE_DOMAIN_TAG = "nah/peer_announce/v8"
NUMS_DOMAIN_TAG = "nah/nums/v8"
MASTER_KEY_DOMAIN_PREFIX = "nah/master/v8"

AUTH_MAX_PAST_SKEW_SEC, AUTH_MAX_FUTURE_SKEW_SEC = 180, 60
PEER_ANNOUNCE_TTL_SEC, POR_ROOT_MAX_CACHE_AGE_SEC = 900, 60

HTTP_SCHEME, HTTPS_SCHEME = "http://", "https://"

DEFAULT_ENV_FILE = "nah_station.env"
DEFAULT_STATION_HOST, DEFAULT_STATION_PORT = "127.0.0.1", 8090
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
DEFAULT_L1_EXIT_FEE_SATS = 330
DEFAULT_SPONSORED_NAH_PER_KSAT = 0
DEFAULT_SPONSORED_MAX_FEERATE = 25.0

DEFAULT_MIN_TRANSFER_NAH = 100
DEFAULT_MIN_L1_WITHDRAW_NAH = 100_000
DEFAULT_MIN_POCKET_BALANCE_NAH = 100_000
DEFAULT_MAX_POCKET_NAHS = 100_000_000_000
DEFAULT_MAX_PAYMENT_NAHS = 100_000_000_000
DEFAULT_MAX_ACTIVE_POCKETS = 100_000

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

DEFAULT_TARGET_VAULT_PACKETS, DEFAULT_TARGET_SAT_UTXOS = 6, 4
DEFAULT_MIN_LUMP_SPLIT_NAHS = 100_000_000
DEFAULT_LOW_FREE_NAHS_ALERT = 100_000_000
DEFAULT_LOW_USABLE_SATS_ALERT = 50_000

DEFAULT_MIN_PEER_BOND_NAHS = 100_000_000
DEFAULT_MIN_PEER_BOND_SATS = 50_000
DEFAULT_PEER_GOSSIP_INTERVAL_SEC = 120
DEFAULT_MAX_TRACKED_PEERS, DEFAULT_MAX_STICKY_PEERS = 25_000, 32
DEFAULT_PEERS_PAGE_LIMIT = 100

HTTP_GET_BASE_LIMIT_PER_MIN, HTTP_POST_BASE_LIMIT_PER_MIN = 360, 180
MAX_SPENT_DEPOSIT_REGISTER_CONFS = 1_008

DEPOSIT_LOCK_TTL_SECONDS, EVICTION_PENALTY_SECONDS = 900, 900
EXPIRED_PREP_COOLDOWN_SECONDS = 300
CANCEL_WITHDRAW_COOLDOWN_SECONDS = 30
DEPOSIT_MISSING_TTL_SECONDS = 1_800
MICRO_RECEIPT_RETENTION_SECONDS = 7 * 86_400
TERMINAL_RETENTION_SECONDS = 30 * 86_400

PEER_MAX_CONSEC_FAILS = 3
PEER_MIN_REANNOUNCE_SECONDS = 60
PEER_STALE_MAX_AGE_SECONDS = 3 * 86_400
MAX_GOSSIP_PROBES_PER_CYCLE = 8
SURGE_RATCHET_STEP_BPS, SURGE_MAX_BPS, SURGE_DECAY_HALF_LIFE_SEC = 1_500, 100_000, 300

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_TAG_CACHE = {}
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {c: i for i, c in enumerate(_BECH32_CHARSET)}
_BECH32M_CONST = 0x2BC830A3
_HEX_BYTES = b"0123456789abcdef"
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_MAX_U128, _MAX_U64, _MAX_U32 = (1 << 128) - 1, (1 << 64) - 1, (1 << 32) - 1
_OS_ROOT_SYMLINKS = frozenset(("/tmp", "/var", "/etc", "/var/run"))
_VARINT_SPECS = {0xFD: (2, 0xFD), 0xFE: (4, 0x10000), 0xFF: (8, 0x100000000)}
_COINBASE_OUTPOINT_LE = (b"\x00" * 32) + b"\xff\xff\xff\xff"
_BENCHMARK_NET = ipaddress.IPv4Network("198.18.0.0/15")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_DISABLED_TOKENS = frozenset(("", "none", "off", "false", "disabled", "0"))
_BOOL_TRUE = frozenset(("1", "true", "yes", "on"))
_BOOL_FALSE = frozenset(("0", "false", "no", "off", ""))
_ALLOWED_URI_KEYS = frozenset(("amount", "station", "rail", "memo"))
_PEER_HEALTH_REASONS = (
    ("proof_of_reserves_solvent", "Peer Station Vault backing is below 1-for-1 user Pocket balances"),
    ("indexer_synced", "Peer Station is not synced to the latest Bitcoin block yet"),
    ("workers_healthy", "Peer Station background service is not ready"),
)
_PEER_ROW_STR_KEYS = ("station_url", "station_pubkey_hex", "station_address", "vault_address")
_PEER_ROW_INT_KEYS = (
    "send_fee_ppm", "l1_exit_fee_sats", "sponsored_nah_per_ksat",
    "free_unallocated_nahs", "confirmed_bond_nahs", "confirmed_bond_sats",
    "fail_count", "verified_at",
)
_PUBLIC_INFO_INT_KEYS = (
    "vault_nahs", "pocket_liabilities_nahs", "free_unallocated_nahs",
    "usable_sats", "trusted_mempool_sats", "accreted_carrier_sats", "confirmed_bond_sats",
    "confirmed_vault_packets", "confirmed_sat_utxos", "active_pockets",
    "verified_peer_stations", "earned_operator_fees_30d_nah",
    "earned_ceremony_sats_30d", "lifetime_earned_fee_nah", "lifetime_earned_fee_sats",
    "total_cold_swept_nahs", "total_cold_swept_sats",
)


# === 1. MEMORY WIPING, JSON/ROW HELPERS, STRICT PARSERS, OUTPOINTS, URLS & RATE BUCKETS ===
def _is_buf_len(val, expected_len):
    return isinstance(val, (bytes, bytearray, memoryview)) and len(val) == expected_len


def _is_blank_opt(val):
    return val is None or (isinstance(val, str) and not val.strip())


def is_hex_str(val, expected_len=None):
    if not isinstance(val, str):
        return False
    s = val.strip()
    if expected_len is not None and len(s) != int(expected_len):
        return False
    return bool(s) and all(c in _HEX_CHARS for c in s)


def is_hex64(val):
    return is_hex_str(val, 64)


def clean_hex64(val):
    s = str(val or "").strip().lower()
    return s if is_hex64(s) else ""


def close_quietly(*objs):
    for obj in objs:
        if obj is not None:
            with contextlib.suppress(Exception):
                obj.close()


def lru_put_bounded(odict, key, val, max_entries):
    odict[key] = val
    odict.move_to_end(key)
    cap = int(max_entries)
    while len(odict) > cap:
        odict.popitem(last=False)
    return val


def append_unique_urls(dest, candidates, *, exclude_url="", max_total=None, predicate=None):
    for u in (candidates or ()):
        if max_total is not None and len(dest) >= int(max_total):
            break
        if u and u != exclude_url and u not in dest and (predicate is None or predicate(u)):
            dest.append(u)
    return dest


def sanitize_log_str(val, max_len=160):
    raw = str(val if val is not None else "")
    cleaned = "".join(ch if (32 <= ord(ch) < 127 or ord(ch) >= 160) else " " for ch in raw)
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
        if s.isascii() and s.isdigit():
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


def unix_ts(ts=None):
    return int(time.time()) if ts is None else int(ts)


def compact_json(obj, *, sort_keys=False):
    return json.dumps(obj, sort_keys=bool(sort_keys), separators=(",", ":"))


def json_loads_or(raw_json, default=None):
    if not raw_json:
        return default
    try:
        return json.loads(raw_json)
    except ValueError:
        return default


def require_json_dict(obj, label="Request body"):
    if not isinstance(obj, dict):
        raise ValueError(f"{label} must be a JSON object")
    return obj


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
    if not (clean := txt.strip()):
        return {}
    try:
        obj = json.loads(clean, parse_constant=_reject_json_constant)
    except ValueError as exc:
        raise ValueError(f"Invalid request format: {sanitize_log_str(exc, 80)}") from exc
    return require_json_dict(obj)


def row_get(row, key, default=None):
    if row is None:
        return default
    keys = row.keys() if hasattr(row, "keys") else row
    return row[key] if (key in keys and row[key] is not None) else default


def project_row(row, str_keys=(), int_keys=(), **extra):
    return {
        **{k: str(row[k]) for k in str_keys},
        **{k: int(row[k]) for k in int_keys},
        **extra,
    }


def outpoint_dict(txid, vout, **extra):
    tx_s, vo_i = str(txid).strip().lower(), int(vout)
    return {"outpoint": f"{tx_s}:{vo_i}", "txid": tx_s, "vout": vo_i, **extra}


def nah_out_meta(vout, nah_amount, sats_value):
    return {"vout": int(vout), "nah_amount": int(nah_amount), "sats_value": int(sats_value)}


def sat_out_meta(vout, sats_value):
    return {"vout": int(vout), "sats_value": int(sats_value)}


def zero_wipe_bytes(*bufs):
    for buf in bufs:
        if isinstance(buf, bytearray):
            for i in range(len(buf)):
                buf[i] = 0
        elif isinstance(buf, memoryview) and not buf.readonly:
            buf[:] = b"\x00" * len(buf)


def hmac_sha256(key_buf, msg_bytes=b""):
    if isinstance(key_buf, (bytes, bytearray)):
        return hmac.new(key_buf, msg_bytes, hashlib.sha256).digest()
    tmp_k = bytearray(key_buf)
    try:
        return hmac.new(tmp_k, msg_bytes, hashlib.sha256).digest()
    finally:
        zero_wipe_bytes(tmp_k)


def assert_not_symlink(path):
    raw = str(path or "").strip()
    if not raw or raw == ":memory:":
        return
    exp = os.path.expanduser(raw)
    strip_p = exp.rstrip(os.sep) or exp
    cur = os.path.abspath(strip_p)
    if any(os.path.islink(p) for p in (exp, strip_p, cur)):
        raise ValueError(f"Symbolic links are not allowed for Station files ({raw})")
    while (parent := os.path.dirname(cur)) != cur:
        if parent not in _OS_ROOT_SYMLINKS and os.path.islink(parent):
            raise ValueError(f"Symbolic link parent paths are not allowed ({raw})")
        cur = parent


def resolve_safe_path(path, default=""):
    abs_p = os.path.abspath(os.path.expanduser(str(path or default).strip()))
    assert_not_symlink(abs_p)
    return abs_p


def chmod_0600_quietly(path, strict=False):
    try:
        os.chmod(path, 0o600)
    except OSError:
        if strict and os.name == "posix":
            raise


def _unlink_quietly(path):
    with contextlib.suppress(OSError):
        if os.path.exists(path):
            os.unlink(path)


def _write_excl_0600_file(target_path, data_bytes, strict_chmod=False):
    os.makedirs(os.path.dirname(target_path) or ".", mode=0o700, exist_ok=True)
    fd = os.open(
        target_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        try:
            mv, off = memoryview(data_bytes), 0
            while off < len(mv):
                off += os.write(fd, mv[off:])
            os.fsync(fd)
        finally:
            os.close(fd)
        chmod_0600_quietly(target_path, strict=strict_chmod)
    except BaseException:
        _unlink_quietly(target_path)
        raise


def atomic_write_0600(path, data_bytes, strict_chmod=True):
    abs_p = resolve_safe_path(path)
    tmp_p = os.path.join(
        os.path.dirname(abs_p) or ".",
        f".tmp.{os.path.basename(abs_p)}.{os.getpid()}.{secrets.token_hex(6)}",
    )
    _write_excl_0600_file(tmp_p, data_bytes, strict_chmod=strict_chmod)
    try:
        os.replace(tmp_p, abs_p)
    except BaseException:
        _unlink_quietly(tmp_p)
        raise


def parse_strict_hex(val, expected_bytes, field_name="Value"):
    exp_len = int(expected_bytes) * 2
    if not is_hex_str(val, exp_len):
        raise ValueError(f"{field_name} must be a {exp_len}-character hexadecimal string")
    return bytes.fromhex(val.strip())


def parse_opt_hex(val, expected_bytes, field_name):
    return "" if _is_blank_opt(val) else parse_strict_hex(val, expected_bytes, field_name).hex()


def coerce_bytes32(val, field_name="Value"):
    if isinstance(val, (bytes, bytearray, memoryview)):
        if len(val) != 32:
            raise ValueError(f"{field_name} must be 32 bytes")
        return bytes(val)
    return parse_strict_hex(val, 32, field_name)


def parse_strict_int(val, field_name="Value", min_val=None, max_val=None):
    if isinstance(val, bool) or val is None:
        raise ValueError(f"{field_name} must be a whole number")
    if isinstance(val, int):
        out = val
    elif isinstance(val, str):
        s = val.strip()
        digits = s[1:] if s.startswith("-") else s
        if not digits or not (digits.isascii() and digits.isdigit()):
            raise ValueError(f"{field_name} must be a whole number")
        out = int(s, 10)
    else:
        raise ValueError(f"{field_name} must be a whole number")
    if min_val is not None and out < int(min_val):
        raise ValueError(f"{field_name} must be at least {int(min_val):,}")
    if max_val is not None and out > int(max_val):
        raise ValueError(f"{field_name} cannot exceed {int(max_val):,}")
    return out


def parse_epoch_int(val, label):
    return parse_strict_int(val, label, 1, MAX_EPOCH_OR_NONCE)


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


def confirmed_depth(block_height, tip_height):
    bh, th = int(block_height or 0), int(tip_height or 0)
    return (th - bh + 1) if (bh >= 1 and th >= RUNE_BLOCK and th >= bh) else 0


def resolve_utxo_confs(utxo_dict, eff_tip, fallback_bh=0, default_confirmed_confs=0):
    is_conf = bool(row_get(utxo_dict, "confirmed", False))
    bh = int(row_get(utxo_dict, "block_height", 0) or fallback_bh or 0)
    if is_conf and bh > 0:
        confs = confirmed_depth(bh, eff_tip)
    else:
        confs = int(row_get(utxo_dict, "confirmations", 0) or 0)
        if is_conf and confs <= 0:
            confs = int(default_confirmed_confs)
    return bh, confs


def confirmed_utxo_confs(utxo_dict, eff_tip, default_confirmed_confs=0):
    if not isinstance(utxo_dict, dict) or not utxo_dict.get("confirmed"):
        return 0
    return resolve_utxo_confs(utxo_dict, eff_tip, default_confirmed_confs=default_confirmed_confs)[1]


def extract_vout_idx(obj):
    for k in ("vout", "output_index", "n"):
        if obj.get(k) is not None:
            return safe_nonneg_int(obj[k])
    return None


def _valid_txid_vout(raw_txid, raw_vout):
    tl, vi = clean_hex64(raw_txid), safe_nonneg_int(raw_vout)
    return (tl, int(vi)) if (tl and vi is not None and vi <= 65535) else ("", -1)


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
        return _valid_txid_vout(item.get("txid") or item.get("tx_hash"), extract_vout_idx(item))
    return ("", -1)


def parse_user_outpoint_list(
    raw_list, max_inputs=MAX_USER_SAT_INPUTS_PER_WITHDRAW, item_label="wallet coin"
):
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


def normalize_bond_utxo_hints(raw_hints, max_hints=MAX_BOND_UTXO_HINTS):
    if not isinstance(raw_hints, (list, tuple)):
        return []
    return append_unique_urls(
        [],
        (f"{tl}:{vi}" for it in raw_hints for tl, vi in (extract_utxo_txid_vout(it),) if tl and vi >= 0),
        max_total=max(1, min(64, int(max_hints))),
    )


def parse_ip_literal(host_or_ip):
    if isinstance(host_or_ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip_obj = host_or_ip
    else:
        raw = str(host_or_ip or "").strip().strip("[]").split("%", 1)[0]
        if not raw:
            return None
        try:
            ip_obj = ipaddress.ip_address(raw)
        except ValueError:
            return None
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def is_loopback_peer(host_or_ip):
    raw = str(host_or_ip or "").strip().strip("[]").lower()
    return True if raw == "localhost" else bool((ip_obj := parse_ip_literal(raw)) is not None and ip_obj.is_loopback)


def is_restricted_ip_address(host_or_ip, allow_private=False, allow_loopback=False):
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


def _split_validated_http_url(raw_url, max_len, label, *, allow_loopback=True, allow_private=False):
    clean = str(raw_url or "").strip().rstrip("/")
    if not clean or len(clean) > int(max_len) or any(ord(c) <= 32 or ord(c) >= 127 for c in clean):
        raise ValueError(f"Invalid {label} URL")
    parts = urllib.parse.urlsplit(clean)
    scheme, host = parts.scheme.lower(), (parts.hostname or "").lower()
    if not host or "%" in host or ".." in host or scheme not in ("https", "http"):
        raise ValueError(f"Invalid {label} URL")
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError(f"{label} URL cannot contain login credentials, ?query, or #fragment")
    try:
        port_v = parts.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in {label} URL") from exc
    if port_v is not None and not (1 <= port_v <= 65535):
        raise ValueError(f"{label} URL port must be between 1 and 65535")
    base_path = (parts.path or "").rstrip("/")
    if ".." in base_path.split("/"):
        raise ValueError(f"{label} URL path cannot contain '..'")
    is_loop = is_loopback_peer(host)
    if is_loop and not allow_loopback:
        raise ValueError(f"Localhost {label} URLs require local peer testing to be enabled")
    if scheme == "http" and not (is_loop and allow_loopback):
        raise ValueError(f"Non-loopback {label} URLs must use https://")
    if is_restricted_ip_address(host, allow_private=allow_private, allow_loopback=allow_loopback):
        raise ValueError(f"{label} URL cannot target a private or restricted IP address")
    def_port = 443 if scheme == "https" else 80
    return scheme, host, port_v, int(port_v or def_port), def_port, base_path, is_loop


def validate_http_endpoint_url(raw_url, *, allow_loopback=True, allow_private=False, label="Endpoint"):
    scheme, host, _, eff_port, _, base_path, _ = _split_validated_http_url(
        raw_url, 240, label, allow_loopback=allow_loopback, allow_private=allow_private
    )
    return scheme, host, eff_port, base_path


def normalize_peer_station_url(raw_url, allow_loopback_http=False):
    scheme, host, port_v, _, def_port, clean_path, is_loop = _split_validated_http_url(
        raw_url, 160, "Station", allow_loopback=allow_loopback_http, allow_private=False
    )
    if not is_loop and "." not in host and parse_ip_literal(host) is None:
        raise ValueError("Public Station URL must use a valid domain name")
    if clean_path.endswith("/station/v1"):
        clean_path = clean_path[:-11]
    port_s = f":{port_v}" if (port_v is not None and port_v != def_port) else ""
    host_fmt = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host_fmt}{port_s}{clean_path}"


def normalize_optional_peer_url(raw_url, allow_loopback_http=False):
    s = str(raw_url or "").strip()
    return normalize_peer_station_url(s, allow_loopback_http=allow_loopback_http) if s else ""


def normalize_rate_limit_ip(raw_ip):
    ip_obj = parse_ip_literal(raw_ip)
    if ip_obj is None:
        return sanitize_log_str(raw_ip, 64).lower() or "unknown"
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj.exploded
    return f"{ipaddress.IPv6Network((ip_obj, 64), strict=False).network_address.compressed}/64"


def resolve_client_ip(raw_peer_ip, headers, cfg):
    peer_s = str(raw_peer_ip or "127.0.0.1").strip()
    if not getattr(cfg, "trust_proxy_headers", False):
        return peer_s
    peer_obj = parse_ip_literal(peer_s)
    if peer_obj is None or not any(peer_obj in net for net in getattr(cfg, "_trusted_proxy_nets", ())):
        return peer_s
    hdr_name = str(getattr(cfg, "proxy_ip_header", DEFAULT_PROXY_IP_HEADER) or DEFAULT_PROXY_IP_HEADER)
    raw_fwd = (headers.get(hdr_name) or headers.get("X-Forwarded-For") or "") if headers else ""
    if raw_fwd and parse_ip_literal(first_hop := raw_fwd.split(",", 1)[0].strip()) is not None:
        return first_hop
    return peer_s


def parse_http_query_dict(query_str):
    if not query_str:
        return {}
    pairs = urllib.parse.parse_qsl(query_str, keep_blank_values=False, max_num_fields=32)
    return {str(k).strip(): str(v).strip() for k, v in pairs if str(k).strip()}


class BoundedLRUBuckets:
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


def sha256(data):
    return hashlib.sha256(data).digest()


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def tagged_hash(tag, *chunks):
    tag_s = tag.decode("utf-8") if isinstance(tag, (bytes, bytearray)) else str(tag)
    prefix = _TAG_CACHE.get(tag_s)
    if prefix is None:
        th = hashlib.sha256(tag_s.encode("utf-8")).digest()
        prefix = th + th
        _TAG_CACHE[tag_s] = prefix
    h = hashlib.sha256(prefix)
    for ch in chunks:
        h.update(ch)
    return h.digest()


def tagged_msg_digest(tag, msg_str):
    return tagged_hash(tag, str(msg_str).encode("utf-8"))


def format_protocol_transcript(action, *parts):
    body = "|".join(
        bytes(val).hex() if isinstance(val, (bytes, bytearray, memoryview)) else str(val)
        for val in parts
    )
    return f"nah_{action}_{PROTOCOL_TAG_V}|{body}"


def tagged_protocol_digest(domain_tag, action, *parts):
    return tagged_msg_digest(domain_tag, format_protocol_transcript(action, *parts))


def _bip340_challenge(r32, pk32, msg32):
    return int.from_bytes(tagged_hash("BIP0340/challenge", r32, pk32, msg32), "big") % _N


# === 2. SECP256K1, BECH32M, BIP-340 SCHNORR, 0600 MASTER KEYS & SIGNED ENVELOPES ===
def _jac_double(pt):
    if pt is None or pt[1] == 0:
        return None
    x1, y1, z1 = pt
    ysq = (y1 * y1) % _P
    s = (4 * x1 * ysq) % _P
    m = (3 * x1 * x1) % _P
    x3 = (m * m - 2 * s) % _P
    y3 = (m * (s - x3) - 8 * ysq * ysq) % _P
    return (x3, y3, (2 * y1 * z1) % _P)


def _jac_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    z1z1, z2z2 = (z1 * z1) % _P, (z2 * z2) % _P
    u1, u2 = (x1 * z2z2) % _P, (x2 * z1z1) % _P
    s1, s2 = (y1 * z2 * z2z2) % _P, (y2 * z1 * z1z1) % _P
    if u1 == u2:
        return _jac_double(p1) if s1 == s2 else None
    h = (u2 - u1) % _P
    i = (4 * h * h) % _P
    j = (h * i) % _P
    r = (2 * (s2 - s1)) % _P
    v = (u1 * i) % _P
    x3 = (r * r - j - 2 * v) % _P
    y3 = (r * (v - x3) - 2 * s1 * j) % _P
    z3 = (((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h) % _P
    return (x3, y3, z3)


def _jac_add_affine(p1, ax, ay):
    if p1 is None:
        return (ax, ay, 1)
    x1, y1, z1 = p1
    z1z1 = (z1 * z1) % _P
    u2, s2 = (ax * z1z1) % _P, (ay * z1 * z1z1) % _P
    if x1 == u2:
        return _jac_double(p1) if y1 == s2 else None
    h = (u2 - x1) % _P
    i = (4 * h * h) % _P
    j = (h * i) % _P
    r = (2 * (s2 - y1)) % _P
    v = (x1 * i) % _P
    x3 = (r * r - j - 2 * v) % _P
    y3 = (r * (v - x3) - 2 * y1 * j) % _P
    return (x3, y3, (2 * z1 * h) % _P)


def _to_affine(pt):
    if pt is None or pt[2] == 0:
        return None
    z_inv = pow(pt[2], _P - 2, _P)
    z2 = (z_inv * z_inv) % _P
    return ((pt[0] * z2) % _P, (pt[1] * z2 * z_inv) % _P)


def _point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return _to_affine(_jac_add_affine((a[0], a[1], 1), b[0], b[1]))


def _point_mul(pt, scalar):
    k = int(scalar) % _N
    if pt is None or k == 0:
        return None
    acc, cur = None, (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _jac_add(acc, cur)
        cur = _jac_double(cur)
        k >>= 1
    return _to_affine(acc)


def _build_g_table():
    windows, base = [], (_GX, _GY, 1)
    for _ in range(64):
        row, cur = [None] * 16, None
        for d in range(1, 16):
            cur = _jac_add(cur, base)
            row[d] = _to_affine(cur)
        windows.append(tuple(row))
        for _ in range(4):
            base = _jac_double(base)
    return tuple(windows)


_G_WINDOWS = _build_g_table()


def _g_mul(scalar):
    k = int(scalar) % _N
    if k == 0:
        return None
    acc, win_idx = None, 0
    while k:
        nib = k & 0x0F
        if nib:
            ap = _G_WINDOWS[win_idx][nib]
            acc = _jac_add_affine(acc, ap[0], ap[1])
        k >>= 4
        win_idx += 1
    return _to_affine(acc)


def lift_x(x32):
    if not _is_buf_len(x32, 32):
        return None
    x = int.from_bytes(x32, "big")
    if x >= _P:
        return None
    c = (pow(x, 3, _P) + 7) % _P
    y = pow(c, (_P + 1) // 4, _P)
    return None if (y * y) % _P != c else (x, y if (y & 1) == 0 else (_P - y))


def _even_y_keypair(priv32, err_msg="Invalid private key"):
    if not _is_buf_len(priv32, 32) or not (1 <= (d0 := int.from_bytes(priv32, "big")) < _N):
        raise ValueError(err_msg)
    pt = _g_mul(d0)
    return (d0 if (pt[1] & 1) == 0 else (_N - d0)), pt[0].to_bytes(32, "big")


def xonly_pubkey_from_priv(priv32):
    return _even_y_keypair(priv32, "Private key must be 32 valid secp256k1 bytes")[1]


def p2tr_spk(xonly_pk32):
    return b"\x51\x20" + coerce_bytes32(xonly_pk32, "Taproot public key")


def _bech32_polymod(values):
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for bit, gen in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            if (b >> bit) & 1:
                chk ^= gen
    return chk


def _bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc, bits, ret = 0, 0, []
    maxv, max_acc = (1 << tobits) - 1, (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def encode_bech32m_p2tr(xonly_pk32, hrp="bc"):
    pk_b = bytes(xonly_pk32)
    if lift_x(pk_b) is None:
        raise ValueError("Invalid bc1p wallet public key")
    words = [1] + _convertbits(pk_b, 8, 5, pad=True)
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + words + [0, 0, 0, 0, 0, 0]) ^ _BECH32M_CONST
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in (words + checksum))


def spk_bytes_to_p2tr_address(spk_bytes):
    b = bytes(spk_bytes or b"")
    if len(b) == 34 and b[:2] == b"\x51\x20":
        with contextlib.suppress(ValueError):
            return encode_bech32m_p2tr(b[2:])
    return ""


def decode_p2tr_address(addr, expected_hrp="bc"):
    if not isinstance(addr, str):
        return None
    s = addr.strip()
    if not (14 <= len(s) <= 90) or (s.lower() != s and s.upper() != s):
        return None
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or (pos + 7) > len(s) or s[:pos] != expected_hrp:
        return None
    data = [_BECH32_MAP.get(ch) for ch in s[pos + 1 :]]
    if any(w is None for w in data) or _bech32_polymod(_bech32_hrp_expand(expected_hrp) + data) != _BECH32M_CONST:
        return None
    words = data[:-6]
    if not words or words[0] != 1:
        return None
    prog = _convertbits(words[1:], 5, 8, pad=False)
    if prog is None or len(prog) != 32:
        return None
    pk32 = bytes(prog)
    return pk32 if lift_x(pk32) is not None else None


def _require_p2tr_pk32(addr, field_name="Wallet address"):
    if (pk32 := decode_p2tr_address(addr)) is None:
        raise ValueError(f"{field_name} must be a valid bc1p Bitcoin address")
    return pk32


def normalize_p2tr_address(addr, field_name="Wallet address"):
    _require_p2tr_pk32(addr, field_name)
    return addr.strip().lower()


def parse_opt_p2tr(val, field_name="Wallet address"):
    return "" if _is_blank_opt(val) else normalize_p2tr_address(val, field_name)


def addr_to_p2tr_spk(addr, field_name="Wallet address"):
    return p2tr_spk(_require_p2tr_pk32(addr, field_name))


def _derive_nums_p2tr(seed_label):
    for ctr in range(256):
        cand = tagged_hash(NUMS_DOMAIN_TAG, f"{seed_label}|{ctr}".encode("ascii"))
        if lift_x(cand) is not None:
            return cand, p2tr_spk(cand), encode_bech32m_p2tr(cand)
    raise RuntimeError("Unspendable directory address derivation failed")


_, BEACON_SPK, BEACON_ADDRESS = _derive_nums_p2tr("NAH_STATION_DIRECTORY_BEACON")
_, _, DEFAULT_COLD_ADDRESS = _derive_nums_p2tr("NAH_STATION_DEFAULT_COLD_WALLET")


def validate_distinct_user_p2tr(addr, forbidden_addrs=(), field_name="Wallet address"):
    clean = normalize_p2tr_address(addr, field_name)
    blocked = {BEACON_ADDRESS} | {
        fa.strip().lower() for fa in (forbidden_addrs or ()) if isinstance(fa, str) and fa.strip()
    }
    if clean in blocked:
        raise ValueError(f"{field_name} must be a personal bc1p wallet address, not a Station or directory address")
    return clean


def schnorr_sign(msg32, priv32, aux_rand32=None):
    if not _is_buf_len(msg32, 32):
        raise ValueError("Signature message must be 32 bytes")
    d, pk_b = _even_y_keypair(priv32, "Invalid signing key")
    aux = (b"\x00" * 32) if aux_rand32 is None else coerce_bytes32(aux_rand32, "Signature randomness")
    t_buf = bytearray((d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big"))
    try:
        k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t_buf, pk_b, msg32), "big") % _N
    finally:
        zero_wipe_bytes(t_buf)
    if k0 == 0:
        raise RuntimeError("Invalid zero signing code")
    r_pt = _g_mul(k0)
    k = k0 if (r_pt[1] & 1) == 0 else (_N - k0)
    r_b = r_pt[0].to_bytes(32, "big")
    e = _bip340_challenge(r_b, pk_b, msg32)
    return r_b + ((k + e * d) % _N).to_bytes(32, "big")


def schnorr_verify(msg32, pubkey32, sig64):
    if not (_is_buf_len(msg32, 32) and _is_buf_len(pubkey32, 32) and _is_buf_len(sig64, 64)):
        return False
    if (p_pt := lift_x(pubkey32)) is None:
        return False
    r, s = int.from_bytes(sig64[:32], "big"), int.from_bytes(sig64[32:], "big")
    if r >= _P or s >= _N:
        return False
    e = _bip340_challenge(sig64[:32], pubkey32, msg32)
    r_pt = _point_add(_g_mul(s), _point_mul((p_pt[0], _P - p_pt[1]), e))
    return r_pt is not None and (r_pt[1] & 1) == 0 and r_pt[0] == r


def verify_schnorr_hex(raw_sig_hex, digest32, pubkey32, field_label="Signature"):
    sig64 = parse_strict_hex(raw_sig_hex, 64, field_label)
    return sig64.hex() if schnorr_verify(digest32, bytes(pubkey32), sig64) else ""


def require_schnorr_sig(raw_sig_hex, digest32, pubkey32, field_label, err_msg):
    if not (sig_hex := verify_schnorr_hex(raw_sig_hex, digest32, pubkey32, field_label)):
        raise ValueError(err_msg)
    return sig_hex


def format_station_auth_msg(action, *parts, ts):
    return format_protocol_transcript(action, *parts, int(ts))


def station_auth_msg_fn(action, *parts):
    return lambda ts: format_station_auth_msg(action, *parts, ts=ts)


def role_auth_msg_fn(action, *tail_parts):
    return lambda addr, ts: format_station_auth_msg(action, addr, *tail_parts, ts=ts)


def compute_station_auth_digest(station_pubkey32, message_str):
    pk_b = coerce_bytes32(station_pubkey32, "Station signing public key")
    return tagged_hash(STATION_AUTH_DOMAIN_TAG, pk_b, b"|", str(message_str).encode("utf-8"))


def require_fresh_timestamp(ts_int, now_ts, max_past_sec, err_msg):
    cur = unix_ts(now_ts)
    if not ((cur - int(max_past_sec)) <= int(ts_int) <= (cur + AUTH_MAX_FUTURE_SKEW_SEC)):
        raise ValueError(err_msg)
    return cur


def parse_fresh_timestamp(raw_ts, label, now_ts, max_past_sec, err_msg):
    ts = parse_epoch_int(raw_ts, label)
    return ts, require_fresh_timestamp(ts, now_ts, max_past_sec, err_msg)


def verify_schnorr_auth_payload(pk_user32, body, msg_builder, station_pubkey32, now_ts=None):
    require_json_dict(body)
    ts, cur_ts = parse_fresh_timestamp(
        body.get("timestamp"), "Request timestamp", now_ts, AUTH_MAX_PAST_SKEW_SEC,
        "Wallet clock is out of sync with Station time — check your device clock and retry",
    )
    require_schnorr_sig(
        body.get("auth_sig_hex"),
        compute_station_auth_digest(station_pubkey32, msg_builder(ts)),
        pk_user32, "Wallet signature", "Invalid wallet signature",
    )
    return cur_ts


def _payment_receipt_digest(transfer_id, sender, recipient, amount_nah, operator_fee_nah, rail, created_at):
    return tagged_protocol_digest(
        PAYMENT_RECEIPT_DOMAIN_TAG, "receipt",
        str(transfer_id).lower(), str(sender).lower(), str(recipient).lower(),
        int(amount_nah), int(operator_fee_nah), str(rail).strip().upper(), int(created_at),
    )


def verify_payment_receipt(receipt_dict, station_pubkey):
    try:
        if not isinstance(receipt_dict, dict):
            return False
        pk32 = coerce_bytes32(station_pubkey, "Station signing key")
        tid = parse_strict_hex(receipt_dict.get("transfer_id"), 16, "Receipt ID").hex()
        s_a = normalize_p2tr_address(receipt_dict.get("sender_address"), "Sender address")
        r_a = normalize_p2tr_address(receipt_dict.get("recipient_address"), "Recipient address")
        amt = parse_strict_int(receipt_dict.get("amount_nah"), "Amount", 0, MAX_CIRCULATING_NAHS)
        fee = parse_strict_int(receipt_dict.get("operator_fee_nah", 0), "Fee", 0, MAX_CIRCULATING_NAHS)
        rail = str(receipt_dict.get("rail") or "").strip().upper()
        ts = parse_epoch_int(receipt_dict.get("created_at"), "Timestamp")
        return bool(verify_schnorr_hex(
            receipt_dict.get("receipt_sig_hex"),
            _payment_receipt_digest(tid, s_a, r_a, amt, fee, rail, ts),
            pk32, "Receipt signature",
        ))
    except ValueError:
        return False


def format_transfer_record(row, station_pubkey_hex=""):
    out = project_row(
        row,
        ("transfer_id", "rail", "receipt_sig_hex"),
        ("amount_nah", "operator_fee_nah", "station_fee_sats", "created_at"),
        sender_address=str(row_get(row, "sender") or row["sender_address"]),
        recipient_address=str(row_get(row, "recipient") or row["recipient_address"]),
    )
    if station_pubkey_hex:
        out["station_pubkey_hex"] = str(station_pubkey_hex)
    return out


def sign_ephemeral_receipt(
    tid, sender_addr, recipient_addr, amount_nah, operator_fee_nah,
    station_fee_sats, rail, created_at, station_priv32, station_pubkey_hex="",
):
    digest = _payment_receipt_digest(
        tid, sender_addr, recipient_addr, amount_nah, operator_fee_nah, rail, created_at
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
            "receipt_sig_hex": schnorr_sign(digest, station_priv32).hex(),
            "created_at": created_at,
        },
        station_pubkey_hex=station_pubkey_hex,
    )


def compute_por_empty_root_hash(vault_address, root_ts):
    clean_v = normalize_p2tr_address(vault_address, "Vault address")
    return tagged_msg_digest(POR_ROOT_DOMAIN_TAG, f"{PROTOCOL_TAG_V}|EMPTY|{clean_v}|{int(root_ts)}").hex()


def compute_por_root_digest(vault_address, root_hex, total_liabilities_nah, leaf_count, root_ts):
    clean_v = normalize_p2tr_address(vault_address, "Vault address")
    r_hex = parse_strict_hex(root_hex, 32, "Balance proof root").hex()
    return tagged_protocol_digest(
        POR_ROOT_DOMAIN_TAG, "por_root",
        clean_v, r_hex, int(total_liabilities_nah), int(leaf_count), int(root_ts),
    )


def _prepare_vault_bind_digest(
    public_url, station_pubkey, vault_address, por_root_hex, por_root_ts, allow_loopback_http
):
    norm_u = normalize_optional_peer_url(public_url, allow_loopback_http=allow_loopback_http)
    st_pk_hex = coerce_bytes32(station_pubkey, "Station signing key").hex()
    v_addr = normalize_p2tr_address(vault_address, "Vault address")
    r_hex = parse_strict_hex(por_root_hex, 32, "Balance proof root").hex()
    ts = parse_epoch_int(por_root_ts, "Proof timestamp")
    return tagged_protocol_digest(
        VAULT_BIND_DOMAIN_TAG, "vault_bind", norm_u, st_pk_hex, v_addr, r_hex, ts
    ), v_addr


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
        return bool(verify_schnorr_hex(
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
    clean_lp = str(label_prefix or "").strip()
    pref = f"{clean_lp} " if clean_lp else ""
    if not isinstance(por_dict, dict):
        raise ValueError(f"{pref}balance proof root is missing")
    st_pk32 = coerce_bytes32(station_pubkey, "Station signing key")
    clean_v = normalize_p2tr_address(vault_address, "Vault address")

    r_hex = parse_strict_hex(por_dict.get("por_root_hex"), 32, f"{pref}balance proof root").hex()
    tot_liab = parse_strict_int(
        por_dict.get("por_total_liabilities_nah"), f"{pref}user Pocket balances", 0, MAX_CIRCULATING_NAHS
    )
    leaf_cnt = parse_strict_int(por_dict.get("por_leaf_count"), f"{pref}Pocket count", 0, 50_000_000)
    r_ts, _ = parse_fresh_timestamp(
        por_dict.get("por_root_ts"), f"{pref}proof timestamp",
        now_ts, max_age_sec, f"{pref}balance proof timestamp is stale",
    )
    if leaf_cnt == 0:
        if tot_liab != 0 or r_hex != compute_por_empty_root_hash(clean_v, r_ts):
            raise ValueError(f"{pref}empty balance proof root is invalid")
    elif tot_liab < leaf_cnt:
        raise ValueError(f"{pref}balance proof total is below active Pocket count")

    require_schnorr_sig(
        por_dict.get("por_sig_hex"),
        compute_por_root_digest(clean_v, r_hex, tot_liab, leaf_cnt, r_ts),
        st_pk32, f"{pref}proof signature", f"{pref}balance proof signature failed verification",
    )
    if require_vault_bind and not verify_vault_bind_proof(
        public_url, st_pk32, clean_v, r_hex, r_ts,
        str(por_dict.get("vault_bind_sig_hex") or "").strip(),
        allow_loopback_http=allow_loopback_http,
    ):
        raise ValueError(f"{pref}failed to prove ownership of its Bitcoin Vault address")
    return r_hex, tot_liab, leaf_cnt, r_ts


def _require_master_key32(master32):
    if not _is_buf_len(master32, 32) or bytes(master32) == b"\x00" * 32:
        raise ValueError("Station master key must be 32 non-zero bytes")


def _derive_valid_privkey(master32, label):
    for ctr in range(256):
        cand = bytearray(hmac_sha256(master32, f"{label}|{ctr}".encode("ascii")))
        if 1 <= int.from_bytes(cand, "big") < _N:
            return cand
        zero_wipe_bytes(cand)
    raise RuntimeError("Master subkey derivation failed")


def derive_master_subkeys(master32):
    """Preserves exact nah/master/v8 HMAC labels so existing 64-char key files keep identical addresses."""
    _require_master_key32(master32)
    st_priv = _derive_valid_privkey(master32, f"{MASTER_KEY_DOMAIN_PREFIX}/channel_key")
    v_priv = _derive_valid_privkey(master32, f"{MASTER_KEY_DOMAIN_PREFIX}/vault_key")
    if xonly_pubkey_from_priv(st_priv) == xonly_pubkey_from_priv(v_priv):
        zero_wipe_bytes(v_priv)
        v_priv = _derive_valid_privkey(master32, f"{MASTER_KEY_DOMAIN_PREFIX}/vault_key_alt")
    blind_seed = bytearray(hmac_sha256(master32, f"{MASTER_KEY_DOMAIN_PREFIX}/revocation_seed".encode("ascii")))
    return st_priv, v_priv, blind_seed


def _hex_char_to_nibble(b_val):
    if 0x30 <= b_val <= 0x39:
        return b_val - 0x30
    if 0x61 <= b_val <= 0x66:
        return b_val - 0x61 + 10
    if 0x41 <= b_val <= 0x46:
        return b_val - 0x41 + 10
    return -1


def read_raw_master_key32(key_path):
    abs_p = resolve_safe_path(key_path)
    if not os.path.exists(abs_p):
        raise ValueError(f"Station key file not found ({abs_p})")
    raw_buf = bytearray(256)
    fd = os.open(abs_p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with io.FileIO(fd, "rb", closefd=True) as fio:
        n = fio.readinto(raw_buf) or 0

    out32 = bytearray(32)
    try:
        s, e = 0, n
        while s < e and raw_buf[s] in (0x20, 0x09, 0x0A, 0x0D):
            s += 1
        while e > s and raw_buf[e - 1] in (0x20, 0x09, 0x0A, 0x0D):
            e -= 1
        if (e - s) != 64:
            raise ValueError("Station master key file must contain 64 hexadecimal characters")
        for idx in range(32):
            hi, lo = _hex_char_to_nibble(raw_buf[s + 2 * idx]), _hex_char_to_nibble(raw_buf[s + 2 * idx + 1])
            if hi < 0 or lo < 0:
                raise ValueError("Station master key file contains invalid hexadecimal characters")
            out32[idx] = (hi << 4) | lo
        _require_master_key32(out32)
        return out32
    except BaseException:
        zero_wipe_bytes(out32)
        raise
    finally:
        zero_wipe_bytes(raw_buf)


def write_raw_master_key32(key_path, master32, exclusive=False):
    abs_p = resolve_safe_path(key_path)
    _require_master_key32(master32)
    line_buf = bytearray(65)
    try:
        for i, b_val in enumerate(master32):
            line_buf[2 * i] = _HEX_BYTES[b_val >> 4]
            line_buf[2 * i + 1] = _HEX_BYTES[b_val & 0x0F]
        line_buf[64] = 0x0A
        if exclusive:
            _write_excl_0600_file(abs_p, line_buf, strict_chmod=False)
        else:
            atomic_write_0600(abs_p, line_buf, strict_chmod=True)
    finally:
        zero_wipe_bytes(line_buf)


def load_station_subkeys_and_addresses(key_path="", *, master32=None, auto_init=True):
    if master32 is not None:
        st_priv, v_priv, blind_seed = derive_master_subkeys(master32)
    else:
        abs_p = resolve_safe_path(key_path)
        st_priv = v_priv = blind_seed = None
        if auto_init and not os.path.exists(abs_p):
            gen_m = bytearray(secrets.token_bytes(32))
            try:
                write_raw_master_key32(abs_p, gen_m, exclusive=True)
                st_priv, v_priv, blind_seed = derive_master_subkeys(gen_m)
            except OSError as exc:
                if exc.errno != errno.EEXIST:
                    raise
            finally:
                zero_wipe_bytes(gen_m)
        if st_priv is None:
            file_m = read_raw_master_key32(abs_p)
            try:
                st_priv, v_priv, blind_seed = derive_master_subkeys(file_m)
            finally:
                zero_wipe_bytes(file_m)
    try:
        st_pk32, v_pk32 = xonly_pubkey_from_priv(st_priv), xonly_pubkey_from_priv(v_priv)
        return (
            st_priv, v_priv, blind_seed, st_pk32, v_pk32,
            encode_bech32m_p2tr(st_pk32), encode_bech32m_p2tr(v_pk32),
        )
    except BaseException:
        zero_wipe_bytes(st_priv, v_priv, blind_seed)
        raise


def read_station_identity(key_path="", *, master32=None, auto_init=False):
    st_priv, v_priv, blind_seed, st_pk32, _, st_addr, v_addr = load_station_subkeys_and_addresses(
        key_path, master32=master32, auto_init=auto_init
    )
    zero_wipe_bytes(st_priv, v_priv, blind_seed)
    return {"vault_address": v_addr, "station_address": st_addr, "station_pubkey_hex": st_pk32.hex()}


# === 3. SEGWIT WIRE CODEC, MIDSTATES, ORD RUNESTONES, BEACONS & FUNDING VERIFIERS ===
def _encode_varint(n):
    v = int(n)
    if v < 0:
        raise ValueError("Transaction item count cannot be negative")
    if v < 0xFD:
        return bytes([v])
    if v <= 0xFFFF:
        return b"\xfd" + v.to_bytes(2, "little")
    if v <= 0xFFFFFFFF:
        return b"\xfe" + v.to_bytes(4, "little")
    return b"\xff" + v.to_bytes(8, "little")


def read_varint(buf, offset):
    if offset >= len(buf):
        raise ValueError("Unexpected end of transaction data")
    b0 = buf[offset]
    if b0 < 0xFD:
        return b0, offset + 1
    n_bytes, min_v = _VARINT_SPECS[b0]
    end = offset + 1 + n_bytes
    if end > len(buf):
        raise ValueError("Truncated transaction data length")
    if (v := int.from_bytes(buf[offset + 1 : end], "little")) < min_v:
        raise ValueError("Malformed transaction data length")
    return v, end


def encode_outpoint_le(txid_hex, vout):
    return bytes.fromhex(str(txid_hex).strip())[::-1] + int(vout).to_bytes(4, "little")


def _encode_txout_le(val, spk):
    spk_b = bytes(spk)
    return int(val).to_bytes(8, "little") + _encode_varint(len(spk_b)) + spk_b


def _vsize_from_lengths(base_len, full_len):
    return (int(base_len) * 3 + int(full_len) + 3) // 4


def _serialize_tx_parts(version, inputs, outputs, witnesses=None, locktime=0):
    ver_b = int(version).to_bytes(4, "little", signed=True)
    in_b = _encode_varint(len(inputs)) + b"".join(
        encode_outpoint_le(inp[0], inp[1]) + b"\x00" + (int(inp[4]) if len(inp) >= 5 else int(inp[2])).to_bytes(4, "little")
        for inp in inputs
    )
    out_b = _encode_varint(len(outputs)) + b"".join(_encode_txout_le(val, spk) for val, spk in outputs)
    lt_b = int(locktime).to_bytes(4, "little")
    base_raw = ver_b + in_b + out_b + lt_b

    if not (witnesses and any(witnesses)):
        return base_raw, base_raw
    if len(witnesses) != len(inputs):
        raise ValueError("Transaction signature count does not match input count")
    wit_b = b"".join(
        _encode_varint(len(w_stack)) + b"".join(_encode_varint(len(ib)) + ib for ib in (bytes(x) for x in w_stack))
        for w_stack in witnesses
    )
    return base_raw, (ver_b + b"\x00\x01" + in_b + out_b + wit_b + lt_b)


def serialize_tx_with_vsize(version, inputs, outputs, witnesses=None, locktime=0):
    base_raw, full_raw = _serialize_tx_parts(version, inputs, outputs, witnesses, locktime)
    return sha256d(base_raw)[::-1].hex(), full_raw.hex(), _vsize_from_lengths(len(base_raw), len(full_raw))


def serialize_tx(version, inputs, outputs, witnesses=None, locktime=0):
    txid, raw_hex, _ = serialize_tx_with_vsize(version, inputs, outputs, witnesses, locktime)
    return txid, raw_hex


def compute_tx_vsize(version, inputs, outputs, witnesses=None, locktime=0):
    base_raw, full_raw = _serialize_tx_parts(version, inputs, outputs, witnesses, locktime)
    return _vsize_from_lengths(len(base_raw), len(full_raw))


def serialize_unsigned_keypath_tx(version, inputs, outputs):
    base_raw, _ = _serialize_tx_parts(version, inputs, outputs, None, 0)
    wit_extra = (2 + 66 * len(inputs)) if inputs else 0
    return sha256d(base_raw)[::-1].hex(), base_raw.hex(), _vsize_from_lengths(len(base_raw), len(base_raw) + wit_extra)


def parse_tx_wire_from_buf(buf, offset=0, *, fast_outspends=False, consensus_permissive=False):
    end_buf = len(buf)
    if offset + 5 > end_buf:
        raise ValueError("Truncated transaction header")
    ver_b, pos = buf[offset : offset + 4], offset + 4
    enforce_rules = fast_outspends or not consensus_permissive

    has_wit = bool(pos + 2 <= end_buf and buf[pos] == 0x00 and buf[pos + 1] == 0x01)
    if has_wit:
        pos += 2
    elif buf[pos] == 0x00 and enforce_rules:
        raise ValueError("Malformed empty transaction input list")

    vin_start = pos
    in_cnt, pos = read_varint(buf, pos)
    if in_cnt == 0 and (has_wit or enforce_rules):
        raise ValueError("Malformed empty transaction input list")

    inputs, spent_ops, seen_prevouts, has_scriptsig = [], [], set(), False
    for _ in range(in_cnt):
        if pos + 36 > end_buf:
            raise ValueError("Truncated transaction input")
        op36 = bytes(buf[pos : pos + 36])
        slen, pos = read_varint(buf, pos + 36)
        if pos + slen + 4 > end_buf:
            raise ValueError("Truncated transaction input script")
        if fast_outspends:
            if op36[32:] != b"\xff\xff\xff\xff":
                spent_ops.append(op36)
        else:
            if not consensus_permissive and op36 == _COINBASE_OUTPOINT_LE:
                raise ValueError("Newly mined block-reward inputs are not allowed")
            if op36 in seen_prevouts:
                raise ValueError("Transaction cannot spend the same input coin twice")
            seen_prevouts.add(op36)
            if slen > 0:
                has_scriptsig = True
            seq = int.from_bytes(buf[pos + slen : pos + slen + 4], "little")
            inputs.append((op36[:32][::-1].hex(), int.from_bytes(op36[32:], "little"), seq))
        pos += slen + 4

    out_cnt, pos = read_varint(buf, pos)
    if out_cnt == 0 and enforce_rules:
        raise ValueError("Invalid transaction inputs or output total")
    outputs, tot_out_sats = [], 0
    for _ in range(out_cnt):
        if pos + 8 > end_buf:
            raise ValueError("Truncated transaction output")
        val_pos = pos
        pklen, pos = read_varint(buf, pos + 8)
        if pos + pklen > end_buf:
            raise ValueError("Truncated output address script")
        if not fast_outspends:
            val = int.from_bytes(buf[val_pos : val_pos + 8], "little")
            if val > MAX_SATS_SUPPLY:
                raise ValueError("Transaction output exceeds maximum BTC supply")
            tot_out_sats += val
            outputs.append((val, bytes(buf[pos : pos + pklen])))
        pos += pklen
    if not fast_outspends and not consensus_permissive and (in_cnt == 0 or tot_out_sats > MAX_SATS_SUPPLY):
        raise ValueError("Invalid transaction inputs or output total")
    vout_end = pos

    witnesses = []
    if has_wit:
        for _ in range(in_cnt):
            w_cnt, pos = read_varint(buf, pos)
            stack = []
            for _ in range(w_cnt):
                ilen, pos = read_varint(buf, pos)
                if pos + ilen > end_buf:
                    raise ValueError("Incomplete transaction signature data")
                if not fast_outspends:
                    stack.append(bytes(buf[pos : pos + ilen]))
                pos += ilen
            if not fast_outspends:
                witnesses.append(stack)
        if not fast_outspends and not consensus_permissive and not any(witnesses):
            raise ValueError("Transaction is missing required signature data")
    elif not fast_outspends:
        if not consensus_permissive and not has_scriptsig:
            raise ValueError("Transaction is missing required signature data")
        witnesses = [[] for _ in range(in_cnt)]

    if pos + 4 > end_buf:
        raise ValueError("Unexpected extra or missing bytes at end of transaction")
    lt_b, end_pos = buf[pos : pos + 4], pos + 4

    h = hashlib.sha256()
    if has_wit:
        h.update(ver_b)
        h.update(buf[vin_start:vout_end])
        h.update(lt_b)
        base_len = 8 + (vout_end - vin_start)
    else:
        h.update(buf[offset:end_pos])
        base_len = end_pos - offset
    txid_be = hashlib.sha256(h.digest()).digest()[::-1]

    if fast_outspends:
        return txid_be, tuple(spent_ops), end_pos
    return {
        "version": int.from_bytes(ver_b, "little", signed=True),
        "inputs": inputs,
        "outputs": outputs,
        "witnesses": witnesses,
        "locktime": int.from_bytes(lt_b, "little"),
        "txid": txid_be.hex(),
        "vsize": _vsize_from_lengths(base_len, end_pos - offset),
        "has_witness": has_wit,
    }, end_pos


def _decode_tx_hex_buf(raw_hex):
    if not isinstance(raw_hex, str):
        raise ValueError("Signed transaction must be a hexadecimal string")
    clean = raw_hex.strip()
    if len(clean) < 20 or len(clean) > MAX_CONSENSUS_TX_HEX_BYTES or (len(clean) & 1):
        raise ValueError("Invalid signed transaction length")
    try:
        return bytes.fromhex(clean)
    except ValueError as exc:
        raise ValueError("Signed transaction contains non-hexadecimal characters") from exc


def parse_raw_segwit_tx(raw_hex, consensus_permissive=False):
    buf = _decode_tx_hex_buf(raw_hex)
    parsed, end_pos = parse_tx_wire_from_buf(buf, 0, fast_outspends=False, consensus_permissive=consensus_permissive)
    if end_pos != len(buf):
        raise ValueError("Unexpected extra or missing bytes at end of transaction")
    return parsed


def scan_raw_tx_outspends(raw_hex):
    try:
        buf = _decode_tx_hex_buf(raw_hex)
        txid_be, spent_ops, end_pos = parse_tx_wire_from_buf(buf, 0, fast_outspends=True)
    except ValueError:
        return None
    return (txid_be.hex(), spent_ops) if end_pos == len(buf) else None


def parse_tx_hex_or_none(raw_hex):
    if not isinstance(raw_hex, str) or not raw_hex:
        return None
    try:
        return parse_raw_segwit_tx(raw_hex, consensus_permissive=True)
    except ValueError:
        return None


def extract_raw_tx_input_ops(raw_tx_hex):
    parsed = parse_tx_hex_or_none(str(raw_tx_hex or "").strip())
    return set() if parsed is None else {f"{str(it).lower()}:{int(iv)}" for it, iv, _ in (parsed.get("inputs") or ())}


class TapSighashMidstate:
    def __init__(self, version, inputs, outputs, locktime=0):
        self.version_b = int(version).to_bytes(4, "little", signed=True)
        self.locktime_b = int(locktime).to_bytes(4, "little")
        self.sha_prevouts = sha256(b"".join(encode_outpoint_le(t, v) for t, v, _, _, _ in inputs))
        self.sha_amounts = sha256(b"".join(int(sats).to_bytes(8, "little") for _, _, sats, _, _ in inputs))
        self.sha_scriptpubkeys = sha256(b"".join(_encode_varint(len(spk)) + bytes(spk) for _, _, _, spk, _ in inputs))
        self.sha_sequences = sha256(b"".join(int(seq).to_bytes(4, "little") for _, _, _, _, seq in inputs))
        self.sha_outputs = sha256(b"".join(_encode_txout_le(val, spk) for val, spk in outputs))


def compute_taproot_keypath_sighash(version, inputs, outputs, input_index, locktime=0, hash_type=0x00, midstate=None):
    ht, idx = int(hash_type), int(input_index)
    if ht not in (0x00, 0x01):
        raise ValueError("Unsupported transaction signature type")
    if not (0 <= idx < len(inputs)):
        raise ValueError("Transaction signature input index is out of range")
    mid = TapSighashMidstate(version, inputs, outputs, locktime) if midstate is None else midstate
    msg = (
        b"\x00" + bytes([ht]) + mid.version_b + mid.locktime_b
        + mid.sha_prevouts + mid.sha_amounts + mid.sha_scriptpubkeys
        + mid.sha_sequences + mid.sha_outputs + b"\x00"
        + idx.to_bytes(4, "little")
    )
    return tagged_hash("TapSighash", msg)


def compute_keypath_sighashes(version, inputs, outputs, *, start_index=0, end_index=None, locktime=0, midstate=None):
    stop = len(inputs) if end_index is None else int(end_index)
    mid = TapSighashMidstate(version, inputs, outputs, locktime) if midstate is None else midstate
    return [
        compute_taproot_keypath_sighash(version, inputs, outputs, idx, locktime, midstate=mid)
        for idx in range(int(start_index), stop)
    ]


def _encode_leb128(n):
    v = int(n)
    if v < 0:
        raise ValueError("Token instruction value cannot be negative")
    out = bytearray()
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def push_opreturn_data(
    payload, prefix=b"\x6a", max_total_bytes=MAX_OP_RETURN_RELAY_BYTES,
    label="Transaction data output", err_msg="",
):
    data = bytes(payload)
    clen = len(data)
    hdr_len = 1 if clen <= 75 else (2 if clen <= 255 else 3)
    total_len = len(prefix) + hdr_len + clen
    if clen > 255 or total_len > int(max_total_bytes):
        raise ValueError(
            err_msg or f"{label} ({total_len} bytes) exceeds the {int(max_total_bytes)}-byte Bitcoin standard relay limit"
        )
    return bytes(prefix) + (bytes([clen]) if clen <= 75 else bytes((0x4C, clen))) + data


def extract_opreturn_pushdata(spk_bytes, prefix=b"\x6a", *, single_push=False, max_payload_bytes=None):
    b, pref = bytes(spk_bytes or b""), bytes(prefix)
    if not b.startswith(pref):
        return None
    pos, end = len(pref), len(b)
    if single_push and pos >= end:
        return None
    chunks = []
    while pos < end:
        op = b[pos]
        pos += 1
        if op <= 75:
            dlen = op
        elif op in (0x4C, 0x4D, 0x4E):
            n_len = 1 << (op - 0x4C)
            if (single_push and n_len > 1) or (pos + n_len > end):
                return None
            dlen = int.from_bytes(b[pos : pos + n_len], "little")
            pos += n_len
        else:
            return None
        if pos + dlen > end:
            return None
        chunks.append(b[pos : pos + dlen])
        pos += dlen
        if single_push and pos != end:
            return None
    data = b"".join(chunks)
    return None if (max_payload_bytes is not None and len(data) > int(max_payload_bytes)) else data


def build_l1_beacon_opret_spk(station_url, allow_loopback_http=False):
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    return push_opreturn_data(
        L1_BEACON_MAGIC + norm_u.encode("ascii"),
        prefix=b"\x6a", max_total_bytes=MAX_OP_RETURN_RELAY_BYTES,
        err_msg="Station public URL exceeds the 76-character Bitcoin directory limit",
    )


def extract_l1_beacon_station_url(spk_bytes, allow_loopback_http=False):
    payload = extract_opreturn_pushdata(spk_bytes, prefix=b"\x6a", single_push=True, max_payload_bytes=80)
    if not payload or not payload.startswith(L1_BEACON_MAGIC):
        return ""
    try:
        return normalize_peer_station_url(
            payload[len(L1_BEACON_MAGIC) :].decode("ascii"), allow_loopback_http=allow_loopback_http
        )
    except (UnicodeDecodeError, ValueError):
        return ""


def build_nah_runestone_spk(edicts, num_outputs):
    tot_outs = parse_strict_int(num_outputs, "Transaction output count", 2, 256)
    active = [
        (amt_i, vo_i)
        for amt, vo in (edicts or ())
        for amt_i in (parse_strict_int(amt, "nah output amount", 0, MAX_CIRCULATING_NAHS),)
        for vo_i in (parse_strict_int(vo, "nah output number", 1, tot_outs - 1),)
        if amt_i > 0
    ]
    parts = [_encode_leb128(0)] + [
        _encode_leb128(RUNE_BLOCK if idx == 0 else 0)
        + _encode_leb128(RUNE_TX if idx == 0 else 0)
        + _encode_leb128(amt_i)
        + _encode_leb128(vo_i)
        for idx, (amt_i, vo_i) in enumerate(active)
    ]
    return push_opreturn_data(
        b"".join(parts), prefix=b"\x6a\x5d",
        max_total_bytes=MAX_OP_RETURN_RELAY_BYTES, label="Transaction nah token instruction",
    )


def init_optional_nah_outputs(has_runestone):
    return ([(0, b"")] if bool(has_runestone) else []), []


def append_nah_output(outputs, edicts, out_sats, spk, nah_amt=0):
    vo = len(outputs)
    outputs.append((int(out_sats), spk))
    if int(nah_amt) > 0:
        edicts.append((int(nah_amt), vo))
    return vo


def _decode_leb128_u128_list(payload):
    vals, pos = [], 0
    while pos < len(payload):
        n = shift = 0
        while True:
            if pos >= len(payload) or shift > 127:
                return None
            b = payload[pos]
            pos += 1
            val = (b & 0x7F) << shift
            if (n | val) > _MAX_U128:
                return None
            n |= val
            if (b & 0x80) == 0:
                vals.append(n)
                break
            shift += 7
    return vals


def _distribute_across_targets(targets, pool_total, per_target_amt, emit_fn):
    if per_target_amt == 0:
        base_q, rem_q = divmod(int(pool_total), len(targets))
        for idx_d, tvo in enumerate(targets):
            if (give := (base_q + 1) if idx_d < rem_q else base_q) > 0:
                emit_fn(tvo, give)
        return 0
    rem_p, step = int(pool_total), int(per_target_amt)
    for tvo in targets:
        if (give := min(rem_p, step)) > 0:
            emit_fn(tvo, give)
            rem_p -= give
    return rem_p


def _rs_result(status, alloc=None, open_caps=None):
    caps = {} if open_caps is None else open_caps
    return {"status": status, "alloc": ({} if alloc is None else alloc), "open_vouts": set(caps), "open_caps": caps}


def allocate_runestone_nah_outputs(outputs, input_nah=None):
    outs = list(outputs or ())
    non_opret = [idx for idx, (_, spk) in enumerate(outs) if not bytes(spk).startswith(b"\x6a")]
    non_opret_set = set(non_opret)
    first_non_opret = non_opret[0] if non_opret else None
    rs_spk = next((bytes(spk) for _, spk in outs if len(spk) >= 2 and bytes(spk)[:2] == b"\x6a\x5d"), None)
    known = input_nah is not None
    rem_nah = max(0, int(input_nah)) if known else 0

    if rs_spk is None:
        alloc, open_caps = {}, {}
        if first_non_opret is not None:
            if known:
                if rem_nah > 0:
                    alloc[first_non_opret] = rem_nah
            else:
                open_caps[first_non_opret] = None
        return _rs_result("NONE", alloc, open_caps)

    payload = extract_opreturn_pushdata(rs_spk, prefix=b"\x6a\x5d")
    if (ints := _decode_leb128_u128_list(payload) if payload is not None else None) is None:
        return _rs_result("CENOTAPH")

    fields, body_start, i = {}, None, 0
    while i < len(ints):
        tag = ints[i]
        if tag == 0:
            body_start = i + 1
            break
        if (i + 1) >= len(ints):
            return _rs_result("CENOTAPH")
        fields.setdefault(tag, []).append(ints[i + 1])
        i += 2

    edicts_flat = ints[body_start:] if body_start is not None else []
    if (len(edicts_flat) % 4) != 0:
        return _rs_result("CENOTAPH")

    def _take_tag(tag_num, count=1, validator=None):
        arr = fields.get(tag_num)
        if not arr or len(arr) < count:
            return None
        vals = tuple(arr[:count])
        if validator is not None and not validator(vals):
            return None
        del arr[:count]
        if not arr:
            del fields[tag_num]
        return vals

    flag_vals = _take_tag(2, 1)
    flags = int(flag_vals[0]) if flag_vals is not None else 0
    etching = (flags & 0b001) != 0
    terms = etching and ((flags & 0b010) != 0)
    flags &= ~0b111 if etching else ~0b001
    if flags != 0:
        return _rs_result("CENOTAPH")

    _take_tag(4, 1)
    pm_vals, cap_vals, amt_vals = _take_tag(6, 1), _take_tag(8, 1), _take_tag(10, 1)
    for u64_tag in (12, 14, 16, 18):
        _take_tag(u64_tag, 1, lambda v: v[0] <= _MAX_U64)
    _take_tag(20, 2, lambda v: v[0] <= _MAX_U64 and v[1] <= _MAX_U32 and not (v[0] == 0 and v[1] > 0))
    ptr_vals = _take_tag(22, 1, lambda v: v[0] < len(outs))
    pointer_vo = int(ptr_vals[0]) if ptr_vals is not None else None

    if etching:
        premine_amt = int(pm_vals[0]) if pm_vals is not None else 0
        mint_cap = int(cap_vals[0]) if (terms and cap_vals is not None) else 0
        mint_amt = int(amt_vals[0]) if (terms and amt_vals is not None) else 0
        if premine_amt + (mint_cap * mint_amt) > _MAX_U128:
            return _rs_result("CENOTAPH")
    if any((t & 1) == 0 for t in fields):
        return _rs_result("CENOTAPH")

    alloc, open_caps = {}, {}
    max_rem_nah = None
    cur_b = cur_tx = 0

    def _add_alloc(vo_idx, amount):
        alloc[vo_idx] = alloc.get(vo_idx, 0) + int(amount)

    def _add_open_cap(vo_idx, extra_cap):
        if extra_cap is None or (vo_idx in open_caps and open_caps[vo_idx] is None):
            open_caps[vo_idx] = None
        else:
            open_caps[vo_idx] = int(open_caps.get(vo_idx, 0)) + int(extra_cap)

    for j in range(0, len(edicts_flat), 4):
        b_d, tx_d, amt, out_vo = edicts_flat[j : j + 4]
        if b_d > _MAX_U64 or tx_d > _MAX_U32 or out_vo > len(outs):
            return _rs_result("CENOTAPH")
        if b_d == 0:
            cur_tx += tx_d
            if cur_tx > _MAX_U32:
                return _rs_result("CENOTAPH")
        else:
            cur_b += b_d
            if cur_b > _MAX_U64:
                return _rs_result("CENOTAPH")
            cur_tx = tx_d
        if cur_b == 0 and cur_tx > 0:
            return _rs_result("CENOTAPH")
        if not (cur_b == RUNE_BLOCK and cur_tx == RUNE_TX) or (not known and max_rem_nah == 0):
            continue

        if out_vo == len(outs):
            if not non_opret:
                continue
            if known:
                rem_nah = _distribute_across_targets(non_opret, rem_nah, amt, _add_alloc)
            elif max_rem_nah is None:
                for tvo in non_opret:
                    _add_open_cap(tvo, None) if amt == 0 else _add_alloc(tvo, amt)
                if amt == 0:
                    max_rem_nah = 0
            else:
                max_rem_nah = _distribute_across_targets(non_opret, max_rem_nah, amt, _add_open_cap)
        else:
            tvo = int(out_vo)
            can_credit = tvo in non_opret_set
            if known:
                give = rem_nah if amt == 0 else min(rem_nah, int(amt))
                rem_nah -= give
                if give > 0 and can_credit:
                    _add_alloc(tvo, give)
            elif amt == 0:
                if can_credit:
                    _add_open_cap(tvo, max_rem_nah)
                max_rem_nah = 0
            elif max_rem_nah is None:
                if can_credit:
                    _add_alloc(tvo, amt)
            else:
                give_c = min(int(amt), max_rem_nah)
                if can_credit and give_c > 0:
                    _add_open_cap(tvo, give_c)
                max_rem_nah = max(0, max_rem_nah - int(amt))

    def_vo = pointer_vo if pointer_vo is not None else first_non_opret
    if def_vo is not None and def_vo in non_opret_set:
        if known:
            if rem_nah > 0:
                _add_alloc(def_vo, rem_nah)
        elif max_rem_nah is None or max_rem_nah > 0:
            _add_open_cap(def_vo, max_rem_nah)

    return _rs_result("OK", alloc, open_caps)


def allocate_capped_runestone_outputs(outputs, known_input_nah, exact_input_nah=True, taint_open_when_zero=True):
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

    eff_alloc = (
        {
            int(vo): int(amt)
            for vo, amt in rs_known["alloc"].items()
            if not (not exact and multi_open and vo in open_vouts) and int(amt) > 0
        }
        if (cap_n > 0 and rs_known["status"] != "CENOTAPH") else {}
    )
    return {"status": rs_known["status"], "alloc": eff_alloc, "tainted_vouts": tainted_vouts}


def verify_nah_conservation_gate(outputs, expected_total_nah, internal_spk=None):
    exp = parse_strict_int(expected_total_nah, "Expected nah total", 1, MAX_CIRCULATING_NAHS)
    outs = list(outputs or ())
    res = allocate_runestone_nah_outputs(outs, input_nah=exp)
    if res["status"] == "CENOTAPH":
        raise ValueError("Transaction contains a damaged nah token instruction")
    if sum(int(v) for v in res["alloc"].values()) != exp:
        raise ValueError("Transaction nah outputs do not match 100% of input nah")
    int_b = bytes(internal_spk) if internal_spk is not None else None
    for vo, amt in res["alloc"].items():
        if int(amt) <= 0:
            continue
        sats_v, spk_b = int(outs[vo][0]), bytes(outs[vo][1])
        if spk_b.startswith(b"\x6a") or spk_b == BEACON_SPK:
            raise ValueError("nah output cannot target an unspendable data or directory beacon output")
        min_sats = INTERNAL_CARRIER_SATS if (int_b is not None and spk_b == int_b) else EXTERNAL_CARRIER_SATS
        if sats_v < min_sats:
            raise ValueError(f"nah output #{vo} BTC balance ({sats_v} sats) is below {min_sats}-sat safety floor")
    return True


def verify_funding_runestone_safe(outputs, target_vout, expected_nah):
    outs = list(outputs or ())
    vo = parse_strict_int(target_vout, "Target output number", 0, max(0, len(outs) - 1))
    amt = parse_strict_int(expected_nah, "Expected nah amount", 1, MAX_CIRCULATING_NAHS)
    if bytes(outs[vo][1]).startswith(b"\x6a"):
        raise ValueError("Deposit output cannot be an unspendable data output")
    res = allocate_runestone_nah_outputs(outs, input_nah=None)
    if res["status"] == "CENOTAPH":
        raise ValueError("Transaction contains a damaged nah token instruction that would permanently burn funds")
    if res["status"] == "NONE":
        if vo not in res["open_vouts"]:
            raise ValueError("This transaction sends nah only to its first output, not the selected output")
        return True
    fixed = int(res["alloc"].get(vo, 0))
    if vo in res["open_vouts"]:
        if fixed > amt:
            raise ValueError(f"Transaction sends more than {amt:,} nah to output #{vo}")
        cap_extra = res["open_caps"].get(vo)
        if cap_extra is not None and (fixed + int(cap_extra)) < amt:
            raise ValueError(
                f"Transaction sends at most {fixed + int(cap_extra):,} nah to output #{vo}, expected {amt:,} nah"
            )
        return True
    if fixed != amt:
        raise ValueError(f"Transaction sends {fixed:,} nah to output #{vo}, expected {amt:,} nah")
    return True


def validate_standard_l1_funding_envelope(parsed_tx, current_height=0, current_time=0, label="Deposit transaction"):
    if not isinstance(parsed_tx, dict):
        raise ValueError(f"{label} could not be read")
    if (ver := int(parsed_tx.get("version", 0))) not in (1, 2):
        raise ValueError(f"{label} must use standard Bitcoin format (version 1 or 2)")
    ins, outs = (parsed_tx.get("inputs") or ()), (parsed_tx.get("outputs") or ())
    if not (1 <= len(ins) <= 64) or not (1 <= len(outs) <= 64):
        raise ValueError(f"{label} must have between 1 and 64 inputs and outputs")
    if int(parsed_tx.get("vsize", 0)) > 100_000:
        raise ValueError(f"{label} exceeds standard Bitcoin size limit")
    if ver >= 2 and any(int(seq) < 0x80000000 and (int(seq) & 0x007FFFFF) != 0 for _, _, seq in ins):
        raise ValueError(f"{label} cannot include block-delay locks on input coins")
    lt = int(parsed_tx.get("locktime", 0))
    if lt > 0 and any(int(seq) < 0xFFFFFFFF for _, _, seq in ins):
        if lt < 500_000_000:
            cur_h = int(current_height or 0)
            if cur_h < RUNE_BLOCK:
                raise ValueError(f"{label} uses a block-height lock ({lt}) while current Bitcoin block height is unknown")
            if lt > cur_h:
                raise ValueError(f"{label} unlock block ({lt}) is ahead of current Bitcoin block ({cur_h})")
        else:
            cur_t = int(current_time) if int(current_time or 0) > 0 else unix_ts()
            if lt > (cur_t + AUTH_MAX_FUTURE_SKEW_SEC):
                raise ValueError(f"{label} unlock time ({lt}) is in the future")
    return True


def verify_l1_funding_output_tx(
    raw_hex, target_vout, expected_spk, *, expected_nah=0, exact_sats=None,
    min_sats=INTERNAL_CARRIER_SATS, expected_txid=None, current_height=0,
    current_time=0, parsed_tx=None, label="Deposit transaction",
    vout_label="Deposit output number",
    spk_err="Deposit output does not pay this Station's Vault address",
):
    parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
    validate_standard_l1_funding_envelope(parsed, current_height=current_height, current_time=current_time, label=label)
    if expected_txid is not None and parsed["txid"] != str(expected_txid).strip().lower():
        raise ValueError("Signed transaction ID does not match expected transaction ID")
    vo = parse_strict_int(target_vout, vout_label, 0, len(parsed["outputs"]) - 1)
    sats_v, spk_b = parsed["outputs"][vo]
    sats_i = int(sats_v)
    if bytes(spk_b) != bytes(expected_spk) or (exact_sats is not None and sats_i != int(exact_sats)):
        raise ValueError(spk_err)
    if exact_sats is None and sats_i < int(min_sats):
        raise ValueError(f"Deposit output BTC balance ({sats_i} sats) must be at least {int(min_sats)} sats")
    if int(expected_nah) > 0:
        verify_funding_runestone_safe(parsed["outputs"], vo, int(expected_nah))
    return parsed, vo, sats_i


# === 4. STATIONCONFIG, .ENV HOT-RELOAD ENGINE & SYSTEMD RENDERER ===
def clean_endpoint(raw_val):
    s = str(raw_val or "").strip()
    return "" if s.lower() in _DISABLED_TOKENS else s.rstrip("/")


def clamp_feerate(feerate_sat_vb, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, default=None):
    raw = safe_pos_float(feerate_sat_vb, default) if default is not None else float(feerate_sat_vb)
    return min(MAX_FEERATE_SAT_VB, max(MIN_RELAY_FEERATE_SAT_VB, float(min_relay_feerate), float(raw)))


def clamp_carrier_fee_sats(fee_sats):
    f = int(fee_sats or 0)
    return 0 if f < INTERNAL_CARRIER_SATS else f


def validate_ceremony_fee_sats(val, field_name="Service fee", max_sats=MAX_L1_EXIT_FEE_SATS):
    fee = parse_strict_int(val, field_name, 0, int(max_sats))
    if 0 < fee < INTERNAL_CARRIER_SATS:
        raise ValueError(f"{field_name} must be 0 or at least {INTERNAL_CARRIER_SATS} sats")
    return fee


class ConfigHolderMixin:
    def _init_config_holder(self, cfg=None):
        self._cfg_lock = threading.RLock()
        self._cfg = cfg

    @property
    def cfg(self):
        with self._cfg_lock:
            return self._cfg

    def _get_cfg(self):
        return cfg_or_default(self.cfg)

    def update_config(self, new_cfg):
        with self._cfg_lock:
            self._cfg = new_cfg


_BOOT_ATTRS = (
    "station_host", "station_port", "max_http_workers", "trust_proxy_headers",
    "trusted_proxy_ips", "proxy_ip_header", "station_db_path", "station_key_path",
    "nah_core_db", "btc_rpc_url", "btc_rpc_cookie", "btc_rpc_user", "btc_rpc_pass",
    "explorer_api", "fallback_mempool_api", "allow_loopback_peers",
)
_ENV_KEY_OVERRIDES = {"cold_address": "STATION_COLD_ADDRESS", "public_url": "STATION_PUBLIC_URL"}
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
            ("l1_exit_fee_sats", "ceremony_fee", DEFAULT_L1_EXIT_FEE_SATS, MAX_L1_EXIT_FEE_SATS),
            ("sponsored_nah_per_ksat", "int", DEFAULT_SPONSORED_NAH_PER_KSAT, 0, MAX_SPONSORED_NAH_PER_KSAT),
            ("sponsored_max_feerate", "feerate", DEFAULT_SPONSORED_MAX_FEERATE),
            ("min_relay_feerate", "feerate", MIN_RELAY_FEERATE_SAT_VB),
        ),
    ),
    (
        ("# Pocket & Micro-Transaction Bounds:",),
        (
            ("min_transfer_nah", "int", DEFAULT_MIN_TRANSFER_NAH, 1, MAX_CIRCULATING_NAHS, True),
            ("min_l1_withdraw_nah", "int", DEFAULT_MIN_L1_WITHDRAW_NAH, 1, MAX_CIRCULATING_NAHS, True),
            ("min_pocket_balance_nah", "int", DEFAULT_MIN_POCKET_BALANCE_NAH, 1, MAX_CIRCULATING_NAHS, True),
            ("max_pocket_nahs", "int", DEFAULT_MAX_POCKET_NAHS, "min_pocket_balance_nah", MAX_CIRCULATING_NAHS, True),
            ("max_payment_nahs", "int", DEFAULT_MAX_PAYMENT_NAHS, "min_transfer_nah", MAX_CIRCULATING_NAHS, True),
            ("max_active_pockets", "int", DEFAULT_MAX_ACTIVE_POCKETS, 1, 50_000_000, True),
            ("pocket_micro_tx_threshold_nah", "int", DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH, 1, MAX_CIRCULATING_NAHS),
            ("pocket_micro_tx_limit_per_min", "int", DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN, 1, 10_000),
            ("wallet_tx_limit_per_min", "int", DEFAULT_WALLET_TX_LIMIT_PER_MIN, 1, 10_000),
            ("max_transfers_ring_buffer", "int", DEFAULT_MAX_TRANSFERS_RING_BUFFER, 1_000, 10_000_000),
            ("prep_lock_seconds", "int", DEFAULT_PREP_LOCK_SECONDS, 30, 3_600),
        ),
    ),
    (
        ("# Vault Harvest, Parallel Splits & Directory Bond:",),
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
            ("min_peer_bond_nahs", "int", DEFAULT_MIN_PEER_BOND_NAHS, 1, MAX_CIRCULATING_NAHS, True),
            ("min_peer_bond_sats", "int", DEFAULT_MIN_PEER_BOND_SATS, VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY, True),
            ("low_free_nahs_alert", "int", DEFAULT_LOW_FREE_NAHS_ALERT, 0, MAX_CIRCULATING_NAHS),
            ("low_usable_sats_alert", "int", DEFAULT_LOW_USABLE_SATS_ALERT, VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
        ),
    ),
    (
        (),
        (
            ("max_tracked_peers", "int", DEFAULT_MAX_TRACKED_PEERS, 16, 100_000),
            ("max_sticky_peers", "int", DEFAULT_MAX_STICKY_PEERS, 1, 512),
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
            if not (key := k.strip().upper()):
                continue
            val = v.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            elif "#" in val:
                cut = next((idx for idx, ch in enumerate(val) if ch == "#" and idx > 0 and val[idx - 1].isspace()), None)
                if cut is not None:
                    val = val[:cut].strip()
            env[key] = val
    return env


class StationConfig:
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
            raise ValueError("Configure either local Sovereign Node (NAH_CORE_DB + BTC_RPC_URL) or EXPLORER_API")

        raw_cold = _kw_str_or(kw, "cold_address", DEFAULT_COLD_ADDRESS) or DEFAULT_COLD_ADDRESS
        self.cold_address = (
            DEFAULT_COLD_ADDRESS
            if raw_cold.lower() == DEFAULT_COLD_ADDRESS
            else validate_distinct_user_p2tr(raw_cold, (BEACON_ADDRESS,), field_name="STATION_COLD_ADDRESS")
        )
        self.public_url = normalize_optional_peer_url(
            clean_endpoint(kw.get("public_url", "")), allow_loopback_http=self.allow_loopback_peers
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
        eff_ksat, _ = compute_sponsored_fee_nah(1_000, self.sponsored_nah_per_ksat, surge_bps=surge_bps)
        return {
            "send_fee_ppm": int(self.send_fee_ppm),
            "l1_exit_fee_sats": int(self.l1_exit_fee_sats),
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
    abs_env, hot_kw = _parse_env_kwargs(env_path, _HOT_RELOAD_ENV_MAP, prev_cfg.env_path)
    new_cfg = StationConfig(**{
        **{a: getattr(prev_cfg, a) for a in _BOOT_ATTRS},
        **hot_kw,
        "env_path": abs_env,
    })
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


DEFAULT_CFG = StationConfig(station_db_path=":memory:", station_key_path="")


def cfg_or_default(cfg=None):
    return DEFAULT_CFG if cfg is None else cfg


def compute_http_ip_rate_limit(cfg=None, *, is_post=False):
    w_lim = max(1, int(cfg_or_default(cfg).wallet_tx_limit_per_min))
    return max(HTTP_POST_BASE_LIMIT_PER_MIN, w_lim * 3) if is_post else max(HTTP_GET_BASE_LIMIT_PER_MIN, w_lim * 6)


# === 5. POCKET BOUNDS, MICRO-FEE MATH, COLD SWEEP, QR URI, PEER SCORING & FORMATTERS ===
def parse_opt_quoted_fee_nah(body):
    if not isinstance(body, dict) or body.get("signed_fee_nah") is None:
        return None
    return parse_strict_int(body.get("signed_fee_nah"), "Quoted fee", 0, MAX_CIRCULATING_NAHS)


def parse_pocket_auth_nonce(body_or_val):
    raw = body_or_val.get("auth_nonce") if isinstance(body_or_val, dict) else body_or_val
    return parse_epoch_int(raw, "Pocket step number")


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


def compute_full_sweep_send_terms(
    balance_nah, current_fee_ppm,
    min_transfer_nah=DEFAULT_MIN_TRANSFER_NAH, max_payment_nahs=MAX_CIRCULATING_NAHS,
):
    bal = max(0, int(balance_nah))
    best = max_send_for_budget(bal, current_fee_ppm, min_transfer_nah, max_payment_nahs)
    if best > 0:
        base_f = compute_operator_fee_nah(best, current_fee_ppm)
        if 0 <= (rem := bal - (best + base_f)) <= 2:
            return {"full_sweep_send_nah": best, "full_sweep_fee_nah": base_f + rem}
    return {"full_sweep_send_nah": 0, "full_sweep_fee_nah": 0}


def compute_pocket_spendable_bounds(pocket_row_or_bal, cfg=None, *, current_fee_ppm=None):
    c = cfg_or_default(cfg)
    cur_ppm = int(c.send_fee_ppm if current_fee_ppm is None else current_fee_ppm)
    min_fl, min_tr, max_pay = int(c.min_pocket_balance_nah), int(c.min_transfer_nah), int(c.max_payment_nahs)
    p_bal = max(
        0,
        int(pocket_row_or_bal) if isinstance(pocket_row_or_bal, int) else int(row_get(pocket_row_or_bal, "nah_balance", 0)),
    )
    if p_bal < min_tr:
        max_send = part_max = fs_send = fs_fee = 0
    else:
        part_max = max_send_for_budget(max(0, p_bal - min_fl), cur_ppm, min_tr, max_pay)
        sw = compute_full_sweep_send_terms(p_bal, cur_ppm, min_tr, max_pay)
        fs_send, fs_fee = int(sw["full_sweep_send_nah"]), int(sw["full_sweep_fee_nah"])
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


def compute_sponsored_fee_nah(sats_covered, base_nah_per_ksat, surge_bps=SURGE_BASE_BPS):
    if (base_k := max(0, int(base_nah_per_ksat))) <= 0:
        return 0, 0
    s_bps = max(SURGE_BASE_BPS, min(SURGE_MAX_BPS, int(surge_bps or SURGE_BASE_BPS)))
    eff_ksat = (base_k * s_bps + 9_999) // 10_000
    sats_i = max(0, int(sats_covered))
    return eff_ksat, (max(1, (sats_i * eff_ksat + 999) // 1_000) if sats_i > 0 else 0)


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
    return {
        "should_sweep": bool(sweep_nah > 0 or sweep_sats > 0),
        "sweep_nah": sweep_nah, "sweep_sats": sweep_sats,
        "free_nah_after_keep": surplus_nah, "free_sats_after_keep": surplus_sats,
    }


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
            lk_row["user_address"] == clean_dep and str(row_get(lk_row, "withdrawal_id", "")) != ""
        ) or (lk_row["user_address"] != clean_dep and int(lk_row["verified_owner"]) == 1):
            raise ValueError(f"Deposit input coin {in_op} is already locked by an active withdrawal")


def _opt_query_int(query_params, key, label, min_val, max_val, default):
    q = query_params if isinstance(query_params, dict) else {}
    raw = q.get(key)
    return parse_strict_int(raw, label, min_val, max_val) if raw not in (None, "") else int(default)


def decode_nah_payment_uri(
    raw_uri, forbidden_addrs=(), allow_loopback_http=False, local_station_url=""
):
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

    amt = _opt_query_int(q, "amount", "QR amount", 1, MAX_CIRCULATING_NAHS, 0)
    st_u = normalize_optional_peer_url(q.get("station", ""), allow_loopback_http=allow_loopback_http)
    loc_u = normalize_optional_peer_url(local_station_url, allow_loopback_http=allow_loopback_http)
    rail = sanitize_log_str(q.get("rail", ""), 32).upper()
    memo = sanitize_log_str(q.get("memo", ""), 80)

    return {
        "recipient_address": clean_r,
        "amount_nah": amt,
        "station_url": st_u,
        "preferred_rail": rail,
        "memo": memo,
        "is_local_station": bool(not st_u or (loc_u and st_u == loc_u)),
    }


def _validate_peer_vault_address(raw_vault_addr, st_addr, extra_forbidden=()):
    return validate_distinct_user_p2tr(
        raw_vault_addr, (BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, st_addr, *extra_forbidden), field_name="Peer Vault address"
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
    if is_signed_announce:
        if int(ann_ts) <= max(int(r["last_announce_ts"]) for r in conflict_rows):
            raise ValueError("A newer announcement is already active for this Station Vault or signing key")
    else:
        stale_cut = int(now_ts) - PEER_STALE_MAX_AGE_SECONDS
        if not all(
            int(r["fail_count"]) >= PEER_MAX_CONSEC_FAILS or int(r["verified_at"]) < stale_cut
            for r in conflict_rows
        ):
            return False, 0
    return True, max(int(r["is_sticky"]) for r in conflict_rows)


def resolve_peer_sticky_and_announce_ts(existing_row, url, cfg, inherited_sticky, ann_ts, sticky_cnt):
    c = cfg_or_default(cfg)
    in_seeds = url in set(c.seed_peers or ())
    if existing_row is not None:
        return (
            1 if (int(existing_row["is_sticky"]) or in_seeds or inherited_sticky) else 0,
            max(int(existing_row["last_announce_ts"]), int(ann_ts)),
        )
    return (
        1 if (in_seeds or inherited_sticky or int(sticky_cnt) < min(4, int(c.max_sticky_peers))) else 0,
        int(ann_ts),
    )


def _parse_peer_fee_pair(send_fee_ppm, l1_exit_fee_sats, prefix=""):
    clean_p = str(prefix or "").strip()

    def _lbl(base):
        return f"{clean_p} {base}" if clean_p else (base[0].upper() + base[1:])

    return (
        parse_strict_int(send_fee_ppm, _lbl("payment fee rate (nah per million)"), 0, MAX_SEND_FEE_PPM),
        validate_ceremony_fee_sats(l1_exit_fee_sats, _lbl("withdrawal fee"), MAX_L1_EXIT_FEE_SATS),
    )


def _pack_peer_announcement_fields(
    station_url, st_pk32, vault_address, send_fee_ppm, l1_exit_fee_sats,
    sponsored_nah_per_ksat, free_unallocated_nahs, usable_sats, ts,
    bond_utxo_hints, allow_loopback_http,
):
    norm_u = normalize_peer_station_url(station_url, allow_loopback_http=allow_loopback_http)
    st_addr = encode_bech32m_p2tr(st_pk32)
    v_addr = _validate_peer_vault_address(vault_address, st_addr)
    s_ppm, e_sats = _parse_peer_fee_pair(send_fee_ppm, l1_exit_fee_sats)
    spons_k = parse_strict_int(sponsored_nah_per_ksat, "Sponsored exit rate", 0, MAX_SPONSORED_NAH_PER_KSAT)
    free_n = parse_strict_int(free_unallocated_nahs, "Free Vault nah", 0, MAX_CIRCULATING_NAHS)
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


def verify_peer_announcement(body, now_ts=None, allow_loopback_http=False):
    require_json_dict(body, "Peer Station announcement")
    st_pk32 = parse_strict_hex(body.get("station_pubkey_hex"), 32, "Peer Station signing key")
    fields, v_pk32, digest = _pack_peer_announcement_fields(
        body.get("station_url"), st_pk32, body.get("vault_address"),
        body.get("send_fee_ppm"), body.get("l1_exit_fee_sats"),
        body.get("sponsored_nah_per_ksat", 0), body.get("free_unallocated_nahs", 0),
        body.get("usable_sats", 0), body.get("timestamp"),
        (body.get("bond_utxo_hints") or ()), allow_loopback_http,
    )
    require_fresh_timestamp(
        fields["timestamp"], now_ts, PEER_ANNOUNCE_TTL_SEC, "Peer Station announcement timestamp has expired"
    )
    err_msg = "Peer Station dual-key announcement signature failed verification"
    require_schnorr_sig(body.get("station_sig_hex"), digest, st_pk32, "Peer Station signature", err_msg)
    require_schnorr_sig(body.get("vault_sig_hex"), digest, v_pk32, "Peer Vault signature", err_msg)
    return fields


def validate_peer_info_payload(
    info, confirmed_bond_nahs, confirmed_bond_sats,
    min_bond_nahs=DEFAULT_MIN_PEER_BOND_NAHS, min_bond_sats=DEFAULT_MIN_PEER_BOND_SATS,
    forbidden_addrs=(), now_ts=None, expected_station_url="", allow_loopback_http=False,
):
    if not isinstance(info, dict):
        raise ValueError("Peer Station status response is invalid")
    for flag_k, plain_reason in _PEER_HEALTH_REASONS:
        if not bool(info.get(flag_k, False)):
            raise ValueError(plain_reason)

    exp_u = normalize_optional_peer_url(expected_station_url, allow_loopback_http=allow_loopback_http)
    rep_u = normalize_optional_peer_url(info.get("public_url"), allow_loopback_http=allow_loopback_http)
    if exp_u and rep_u != exp_u:
        raise ValueError("Peer Station reported public URL does not match probed URL")

    st_pk32 = parse_strict_hex(info.get("station_pubkey_hex"), 32, "Peer Station signing key")
    st_addr = encode_bech32m_p2tr(st_pk32)
    forbidden_set = {str(a).strip().lower() for a in (forbidden_addrs or ()) if str(a).strip()}
    if st_addr in forbidden_set:
        raise ValueError("Peer Station shares a signing key with this Station")
    v_addr = _validate_peer_vault_address(info.get("vault_address"), st_addr, forbidden_set)

    _, tot_liab, _, _ = verify_por_root_envelope(
        info.get("por_root"), st_pk32, v_addr,
        require_vault_bind=True, public_url=rep_u,
        allow_loopback_http=allow_loopback_http, now_ts=now_ts,
        max_age_sec=PEER_ANNOUNCE_TTL_SEC, label_prefix="Peer Station",
    )

    bond_n, bond_s = int(confirmed_bond_nahs), int(confirmed_bond_sats)
    if not meets_peer_directory_bond(bond_n, bond_s, tot_liab, min_bond_nahs, min_bond_sats):
        raise ValueError("Peer Station confirmed Bitcoin Vault bond is below required backing or directory floor")

    if not isinstance(fs := info.get("fee_schedule"), dict):
        raise ValueError("Peer Station fee schedule is missing")
    s_ppm, e_sats = _parse_peer_fee_pair(fs.get("send_fee_ppm"), fs.get("l1_exit_fee_sats"), prefix="Peer")
    spons_k = parse_strict_int(
        fs.get("sponsored_nah_per_ksat", 0), "Peer sponsored exit rate", 0, MAX_SPONSORED_NAH_PER_KSAT
    )
    spons_max_r = _parse_feerate(
        fs.get("sponsored_max_feerate", DEFAULT_SPONSORED_MAX_FEERATE), "Peer sponsored max feerate"
    )
    rep_free = parse_strict_int(info.get("free_unallocated_nahs", 0), "Peer free nah", 0, MAX_CIRCULATING_NAHS)
    return {
        "station_pubkey_hex": st_pk32.hex(), "station_address": st_addr, "vault_address": v_addr,
        "send_fee_ppm": s_ppm, "l1_exit_fee_sats": e_sats,
        "sponsored_nah_per_ksat": spons_k, "sponsored_max_feerate": spons_max_r,
        "free_unallocated_nahs": min(rep_free, max(0, bond_n - tot_liab)),
    }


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
    free_n, req_amt = int(cand.get("free_unallocated_nahs", 0)), max(0, int(required_amount_nah))
    if not meets_peer_directory_bond(bond_n, bond_s, 0, min_bond_nahs, min_bond_sats) or free_n < req_amt:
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
    bond_score = min(10.0, 5.0 + 5.0 * math.log10(max(1.0, float(bond_n) / float(max(1, int(min_bond_nahs))))))

    return {"eligible": True, "score": round(price_score + proximity_score + rel_score + fresh_score + room_score + bond_score, 4)}


def build_self_peer_candidate_dict(
    cfg, now_ts, st_pubkey32, st_addr, vault_addr,
    eff_v, tot_l, trusted_n, bond_s, free_n, synced, workers_ok,
):
    c = cfg_or_default(cfg)
    if not c.public_url:
        return None
    pk_b = bytes(st_pubkey32)
    return {
        "station_url": c.public_url,
        "station_pubkey_hex": pk_b.hex(),
        "station_address": (st_addr or encode_bech32m_p2tr(pk_b)),
        "vault_address": vault_addr,
        "send_fee_ppm": int(c.send_fee_ppm),
        "l1_exit_fee_sats": int(c.l1_exit_fee_sats),
        "sponsored_nah_per_ksat": int(c.sponsored_nah_per_ksat),
        "sponsored_max_feerate": float(c.sponsored_max_feerate),
        "free_unallocated_nahs": int(free_n),
        "confirmed_bond_nahs": int(trusted_n),
        "confirmed_bond_sats": int(bond_s),
        "proof_of_reserves_solvent": bool(int(eff_v) >= int(tot_l)),
        "indexer_synced": bool(synced),
        "workers_healthy": bool(workers_ok),
        "latency_ms": 1.0,
        "fail_count": 0,
        "verified_at": int(now_ts),
    }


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


def filter_crawled_peer_items(raw_peers, cfg, pub_u, forbidden_addrs, limit=100):
    c = cfg_or_default(cfg)
    allow_loop, min_bn, min_bs = bool(c.allow_loopback_peers), int(c.min_peer_bond_nahs), int(c.min_peer_bond_sats)
    forbidden = {str(a).strip().lower() for a in (forbidden_addrs or ()) if str(a).strip()}
    parsed_cands, seen_urls = [], set()
    for item in (raw_peers or ())[: max(1, int(limit))]:
        if not isinstance(item, dict) or item.get("proof_of_reserves_solvent") is False:
            continue
        rep_bn, rep_bs = safe_nonneg_int(item.get("confirmed_bond_nahs")), safe_nonneg_int(item.get("confirmed_bond_sats"))
        if (rep_bn is not None and rep_bn < min_bn) or (rep_bs is not None and rep_bs < min_bs):
            continue
        try:
            cand_u = normalize_peer_station_url(item.get("station_url"), allow_loopback_http=allow_loop)
        except ValueError:
            continue
        if not cand_u or cand_u == pub_u or cand_u in seen_urls:
            continue
        raw_v = str(item.get("vault_address") or "").strip().lower()
        raw_pk = clean_hex64(item.get("station_pubkey_hex"))
        if decode_p2tr_address(raw_v) is None or raw_v in forbidden or not raw_pk:
            continue
        seen_urls.add(cand_u)
        parsed_cands.append((cand_u, raw_v, raw_pk))
    return parsed_cands


def compute_adaptive_gossip_cycle_limit(
    is_sovereign, tracked_cnt, interval_sec, target_window_sec=2 * 86_400, max_adaptive=24, discovery_reserve=4
):
    if not is_sovereign or int(tracked_cnt) <= 0:
        return MAX_GOSSIP_PROBES_PER_CYCLE
    cycles = max(1.0, float(target_window_sec) / max(15.0, float(interval_sec)))
    return min(int(max_adaptive), max(MAX_GOSSIP_PROBES_PER_CYCLE, int(math.ceil(int(tracked_cnt) / cycles)) + int(discovery_reserve)))


def plan_gossip_probe_queue(
    failed_discovery_until, now_ts, cycle_limit, pub_u,
    refresh_db_urls, unbootstrapped_seeds, unseen_discovery, tracked_cnt,
    *, discovery_reserve=4, failed_cooldown_sec=1_800, max_cooldown_retries=2,
):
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
    refresh_cap = max(min(cap, MAX_GOSSIP_PROBES_PER_CYCLE // 2), cap - int(discovery_reserve)) if fresh_discovery else cap
    append_unique_urls(probe_queue, refresh_db_urls, exclude_url=pub_u, max_total=refresh_cap)
    for batch in (fresh_discovery, refresh_db_urls, fresh_seeds):
        append_unique_urls(probe_queue, batch, exclude_url=pub_u, max_total=cap)
    if len(probe_queue) < cap and cooldown_retries:
        retry_cap = cap if int(tracked_cnt) == 0 else min(cap, len(probe_queue) + int(max_cooldown_retries))
        append_unique_urls(probe_queue, cooldown_retries, exclude_url=pub_u, max_total=retry_cap)
    return probe_queue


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


def unpack_treasury_meta_json(raw_json):
    if not isinstance(pm := json_loads_or(raw_json, None), dict):
        return [], []
    return (
        [it for it in (pm.get("nah_inputs") or ()) if isinstance(it, dict)],
        [it for it in (pm.get("sats") or ()) if isinstance(it, dict)],
    )


def parse_peers_page_params(query_params):
    return (
        _opt_query_int(query_params, "limit", "Page limit", 1, MAX_PEERS_PAGE_LIMIT, DEFAULT_PEERS_PAGE_LIMIT),
        _opt_query_int(query_params, "offset", "Page offset", 0, 1_000_000, 0),
    )


def parse_peers_filter_amount_nah(query_params):
    return _opt_query_int(query_params, "amount_nah", "Minimum free nah", 0, MAX_CIRCULATING_NAHS, 0)


def parse_peers_require_sponsored(query_params):
    q = query_params if isinstance(query_params, dict) else {}
    return parse_opt_bool_flag(q.get("require_sponsored", False), "require_sponsored", allow_str=True)


def parse_sat_hints_query(raw_hints_csv):
    return normalize_bond_utxo_hints(_split_csv_or_seq(raw_hints_csv), max_hints=32) if raw_hints_csv else []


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


def resolve_station_operational_status(
    eff_vault_nah, total_liabilities_nah, indexer_synced,
    workers_ok, db_status="HEALTHY", db_note="",
):
    eff_v, tot_l = int(eff_vault_nah), int(total_liabilities_nah)
    solvent = bool(eff_v >= tot_l)
    if not solvent:
        st_code = "RESERVE_DEFICIT"
        st_note = str(db_note) if (db_status == "RESERVE_DEFICIT" and db_note) else format_reserve_deficit_note(tot_l - eff_v)
    elif not indexer_synced:
        st_code, st_note = "SYNCING_EXPLORER", "Station is catching up with the latest Bitcoin block."
    elif not workers_ok:
        st_code, st_note = "WORKER_REFRESHING", "Station background maintenance service is refreshing."
    else:
        st_code = str(db_status or "HEALTHY")
        st_note = str(db_note or "Station is healthy and harvesting hands-off.")
    return solvent, st_code, st_note


def _build_status_header_payload(now_ts, eff_v, tot_l, synced, workers_ok, db_st="HEALTHY", db_note=""):
    solvent, st_code, st_note = resolve_station_operational_status(
        eff_v, tot_l, synced, workers_ok, db_status=db_st, db_note=db_note
    )
    return solvent, {
        "station_version": STATION_VERSION,
        "server_unix_time": int(now_ts),
        "status": st_code,
        "status_note": st_note,
        "proof_of_reserves_solvent": bool(solvent),
        "indexer_synced": bool(synced),
        "workers_healthy": bool(workers_ok),
    }


def format_station_info_payload(
    cfg, now_ts, station_pubkey32, vault_address, indexer_synced,
    stats, fee_snap=None, loop_health=None, por_tree=None,
):
    c = cfg_or_default(cfg)
    workers_ok = bool((loop_health or {}).get("workers_healthy", True))
    _, hdr = _build_status_header_payload(
        now_ts, stats["vault_nahs"], stats["pocket_liabilities_nahs"],
        indexer_synced, workers_ok,
        db_st=stats.get("status", "HEALTHY"), db_note=stats.get("status_note", ""),
    )
    return {
        **hdr,
        "public_url": c.public_url,
        "announced_beacon_url": str(stats.get("announced_beacon_url") or ""),
        "cold_wallet_url": c.cold_wallet_url,
        "station_pubkey_hex": bytes(station_pubkey32).hex(),
        "station_address": encode_bech32m_p2tr(station_pubkey32),
        "vault_address": vault_address,
        "cold_address": c.cold_address,
        **{k: int(stats.get(k, 0)) for k in _PUBLIC_INFO_INT_KEYS},
        "effective_new_pocket_floor_nah": stats.get("effective_new_pocket_floor_nah"),
        "bond_utxo_hints": list(stats.get("bond_utxo_hints") or ()),
        "por_root": dict(por_tree or {}),
        "fee_schedule": c.fee_schedule_dict(surge_bps=int(stats.get("sponsored_surge_bps", SURGE_BASE_BPS))),
        "treasury_policy": c.treasury_policy_dict(),
        "feerates_sat_vb": dict(fee_snap or {}),
    }


def format_healthz_payload(now_ts, sync_st, worker_snap, eff_v, tot_l, db_st, db_note):
    synced, w_ok = bool(sync_st["synced"]), bool(worker_snap["workers_healthy"])
    solvent, hdr = _build_status_header_payload(now_ts, eff_v, tot_l, synced, w_ok, db_st=db_st, db_note=db_note)
    return {
        "ok": bool(solvent and synced and w_ok),
        **hdr,
        "sync_mode": sync_st["sync_mode"],
        "synced_tip": int(sync_st["effective_tip"]),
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
        "station_pubkey_hex": ident["station_pubkey_hex"],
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
        f"Pockets & Peers    : {rep['active_pockets']:,} Active Pockets | {rep['verified_peer_stations']:,} Verified Peers",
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
        f"Station Signing Key: {ident['station_pubkey_hex']}",
        f"Cold Sweep Target  : {c.cold_address}",
    ]
    if c.public_url:
        lines.append(f"Public URL (Auto-Beacon): {c.public_url}")
    lines.append(
        f"\nDay-1 Funding: Send 75,000-100,000 plain BTC sats in ONE transaction (min {int(c.low_usable_sats_alert):,} sats) + "
        f"at least {max(int(c.min_peer_bond_nahs), int(c.low_free_nahs_alert)):,} nah "
        f"to Hot Vault Address {ident['vault_address']}"
    )
    return "\n".join(lines) + "\n"
