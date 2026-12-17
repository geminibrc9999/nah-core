#!/usr/bin/env python3
"""nah_back_keys.py (v8.0 — Secp256k1, 2-of-2 MuSig2 Commitments, Taproot, Envelopes & Runestones)
Pure-stdlib cryptography, MuSig2 commitments, Shachain, Taproot, Schnorr envelopes, Runestones & keys."""

import collections
import contextlib
import errno
import hashlib
import hmac
import ipaddress
import json
import math
import os
import secrets
import threading
import time
import urllib.parse

# ==============================================================================
# IMMUTABLE PROTOCOL & TIMECHAIN CONSENSUS CONSTANTS
# ==============================================================================
STATION_VERSION = "8.0"
PROTOCOL_TAG_V = "v80"
SQLITE_SCHEMA_VERSION = 800

RUNE_BLOCK = 946_855
RUNE_TX = 118
NAH_RUNE_SPACED_NAME = "NAH•SOVEREIGN•DIAMOND"
MAX_CIRCULATING_NAHS = 85_300_000_000_000
MAX_SATS_SUPPLY = 2_100_000_000_000_000
SHACHAIN_MAX_INDEX = (1 << 48) - 1
MAX_OP_RETURN_RELAY_BYTES = 83
MAX_EPOCH_OR_NONCE = 10_000_000_000

TRUC_TX_VERSION = 3
MAX_TRUC_CHILD_VBYTES = 1_000
P2A_SPK = b"\x51\x02\x4e\x73"
P2A_ANCHOR_SATS = 240

INTERNAL_CARRIER_SATS = 330
EXTERNAL_CARRIER_SATS = 546
STATION_DELAYED_CARRIER_SATS = 660
HTLC_CARRIER_SATS = 800
COMMIT_BASE_FEE_SATS = 330
BIP125_MIN_RBF_DELTA = 150

CARRIER_PEEL_STEADY_SATS = 25_000
CARRIER_PEEL_LOW_RESERVE_SATS = 5_000
VAULT_EMERGENCY_SATS = 50_000
SURGE_BASE_BPS = 10_000
SPONSORED_WITHDRAW_COOLDOWN_SECONDS = 15

MIN_CHANNEL_SATS = 3_000
MAX_CHANNEL_FUNDING_SATS = 100_000_000
MIN_CLOSE_FEE_SATS = 22
MIN_WITHDRAW_FEE_SATS = 30
MIN_USER_SAT_UTXO = 1_000
MAX_SAFE_FEE_SATS = 500_000
MIN_RELAY_FEERATE_SAT_VB = 0.1
MAX_FEERATE_SAT_VB = 1_000.0
USER_FEE_JITTER_RATIO = 0.85

MAX_SEND_FEE_PPM = 50_000
MAX_DUAL_OPEN_FEE_SATS = 50_000
MAX_L1_EXIT_FEE_SATS = 50_000
MAX_HTLC_HOLD_FEE_NAH = 1_000_000
MAX_SPONSORED_NAH_PER_KSAT = 10_000_000_000

MIN_L1_CONFIRMATIONS = 3
QUORUM_MAX_TIP_DELTA_BLOCKS = 2
MAX_CONSENSUS_TX_HEX_BYTES = 800_000

MAX_SPLIT_PACKETS = 7
MAX_CONSOLIDATE_INPUTS = 12
MAX_TREASURY_SWEEP_INPUTS = 12
MAX_VAULT_INPUTS_PER_WITHDRAW = 12
MAX_USER_SAT_INPUTS_PER_WITHDRAW = 4
MAX_DUAL_OPEN_VAULT_INPUTS = 4
MAX_FUNDING_INPUTS = 12
MAX_USER_DUAL_OPEN_INPUTS = MAX_FUNDING_INPUTS
MAX_WITHDRAW_CHANGE_PACKETS = 2
MAX_P2A_SAT_INPUTS = 2
MAX_VAULT_MEMPOOL_DEPTH = 4
REORG_DEMOTED_MEMPOOL_DEPTH = 999
MAX_PEERS_PAGE_LIMIT = 250
MAX_BOND_UTXO_HINTS = 16

CSV_EXIT_BLOCKS = 1_008
HTLC_HOLDER_CSV_BLOCKS = 36
INBOUND_HTLC_CLTV_DELTA = 576
OUTBOUND_HTLC_CLTV_DELTA = 1_440
BRIDGE_OUTBOUND_HTLC_CLTV_DELTA = 2_880
MAX_OUTBOUND_CLTV_DELTA = 4_320
HTLC_CHANNEL_MIN_CLTV_GAP = 720
HTLC_POCKET_MIN_CLTV_GAP = 288
BRIDGE_MIN_CLTV_GAP = 576
BRIDGE_POCKET_ACK_SAFETY_BLOCKS = 288
LOCK_ACK_MIN_CLTV_LEAD_BLOCKS = 144
BRIDGE_DEST_MIN_FORWARD_BLOCKS = (
    INBOUND_HTLC_CLTV_DELTA + HTLC_CHANNEL_MIN_CLTV_GAP + LOCK_ACK_MIN_CLTV_LEAD_BLOCKS
)
LOCAL_LOCK_ACK_MAX_CLTV_DELTA = OUTBOUND_HTLC_CLTV_DELTA + LOCK_ACK_MIN_CLTV_LEAD_BLOCKS
OFFCHAIN_SETTLE_CLTV_BUFFER = 108
HTLC_STATION_BROADCAST_LEAD_BLOCKS = 72
HTLC_URGENT_BOOST_LEAD_BLOCKS = 90
HTLC_POST_EXPIRY_GRACE_BLOCKS = 6
BRIDGE_PICKUP_TTL_SECONDS = 300
BRIDGE_SAFE_FORWARD_SECONDS = 180

L1_BEACON_MAGIC = b"NAH1"

POR_LEAF_BLIND_TAG = b"nah/por_blind/v8"
POR_LEAF_HASH_TAG = "nah/por_leaf/v8"
POR_NODE_HASH_TAG = "nah/por_node/v8"
POR_ROOT_DOMAIN_TAG = "nah/por_root/v8"
VAULT_BIND_DOMAIN_TAG = "nah/vault_bind/v8"
STATION_AUTH_DOMAIN_TAG = "nah/station_auth/v8"
PAYMENT_RECEIPT_DOMAIN_TAG = "nah/payment_receipt/v8"
HTLC_INVOICE_DOMAIN_TAG = "nah/htlc_invoice/v8"
HTLC_LOCK_ACK_DOMAIN_TAG = "nah/htlc_lock_ack/v8"
PEER_ANNOUNCE_DOMAIN_TAG = "nah/peer_announce/v8"
BRIDGE_QUOTE_DOMAIN_TAG = "nah/bridge_quote/v8"
CHANNEL_BACKUP_DOMAIN_TAG = "nah/channel_backup/v8"
NUMS_DOMAIN_TAG = "nah/nums/v8"
MASTER_KEY_DOMAIN_PREFIX = "nah/master/v8"

AUTH_MAX_PAST_SKEW_SEC = 180
AUTH_MAX_FUTURE_SKEW_SEC = 60
PEER_ANNOUNCE_TTL_SEC = 900
POR_ROOT_MAX_CACHE_AGE_SEC = 60
INVOICE_MAX_TTL_SEC = 86_400
BRIDGE_QUOTE_MAX_TTL_SEC = 3_600

TERMINAL_CHANNEL_STATUSES_SQL = (
    "('CLOSED', 'FORCE_CLOSED', 'BREACH_CONFIRMED', 'INVALID_FUNDING')"
)
PUBLIC_CHANNEL_FIELDS = (
    "channel_id", "user_address", "user_pubkey", "funding_address",
    "funding_txid", "funding_vout", "funding_sats", "total_nah",
    "inbound_grant_nah", "cumulative_volume_nah", "fee_ppm",
    "close_fee_sats", "state_num", "user_nah", "station_nah",
    "htlc_direction", "htlc_amount_nah", "htlc_hash_hex",
    "htlc_cltv_expiry", "current_user_rev_pub", "latest_user_txid",
    "closing_holder", "closing_txid", "status", "created_at",
    "updated_at", "closed_at",
)
BACKUP_CHANNEL_FIELDS = PUBLIC_CHANNEL_FIELDS + ("latest_user_tx_hex",)

# ==============================================================================
# SECP256K1 CURVE PARAMETERS, NETWORK RANGES & PRECOMPUTED TABLES
# ==============================================================================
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
_MAX_U128 = (1 << 128) - 1
_MAX_U64 = (1 << 64) - 1
_MAX_U32 = (1 << 32) - 1
_OS_ROOT_SYMLINKS = frozenset(("/tmp", "/var", "/etc", "/var/run"))
_VARINT_SPECS = {0xFD: (2, 0xFD), 0xFE: (4, 0x10000), 0xFF: (8, 0x100000000)}
_COINBASE_OUTPOINT_LE = (b"\x00" * 32) + b"\xff\xff\xff\xff"
_BENCHMARK_NET = ipaddress.IPv4Network("198.18.0.0/15")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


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


# === 1. MEMORY WIPING, JSON/ROW HELPERS, STRICT PARSERS, OUTPOINTS, URLS & FILES ===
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


def project_row(row, str_keys=(), int_keys=(), **extra):
    return {
        **{k: str(row[k]) for k in str_keys},
        **{k: int(row[k]) for k in int_keys},
        **extra,
    }


def project_channel_fields(row, fields=PUBLIC_CHANNEL_FIELDS):
    keys = row.keys() if hasattr(row, "keys") else row
    return {k: row[k] for k in fields if k in keys}


def outpoint_dict(txid, vout, **extra):
    tx_s, vo_i = str(txid).strip().lower(), int(vout)
    return {"outpoint": f"{tx_s}:{vo_i}", "txid": tx_s, "vout": vo_i, **extra}


def nah_out_meta(vout, nah_amount, sats_value):
    return {"vout": int(vout), "nah_amount": int(nah_amount), "sats_value": int(sats_value)}


def sat_out_meta(vout, sats_value):
    return {"vout": int(vout), "sats_value": int(sats_value)}


def zero_wipe_bytes(*bufs):
    """Overwrites mutable bytearrays or writable memoryviews with zeroes in place."""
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
    """Rejects symlinked files or parent directories (permitting OS root symlinks like /tmp and /var)."""
    raw = str(path or "").strip()
    if not raw or raw == ":memory:":
        return
    expanded = os.path.expanduser(raw)
    stripped = expanded.rstrip(os.sep) or expanded
    cur = os.path.abspath(stripped)
    if os.path.islink(expanded) or os.path.islink(stripped) or os.path.islink(cur):
        raise ValueError(f"Symbolic links are not allowed for Station files ({raw})")
    seen = set()
    while cur and cur not in seen:
        seen.add(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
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
    p_dir = os.path.dirname(abs_p) or "."
    tmp_p = os.path.join(p_dir, f".tmp.{os.path.basename(abs_p)}.{os.getpid()}.{secrets.token_hex(6)}")
    _write_excl_0600_file(tmp_p, data_bytes, strict_chmod=strict_chmod)
    try:
        os.replace(tmp_p, abs_p)
    except BaseException:
        _unlink_quietly(tmp_p)
        raise


def is_hex64(val):
    return is_hex_str(val, 64)


def clean_hex64(val):
    s = str(val or "").strip().lower()
    return s if is_hex64(s) else ""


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
        if not s or not (s[1:].isdigit() if s[0] == "-" else s.isdigit()):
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


def confirmed_depth(block_height, tip_height):
    bh, th = int(block_height or 0), int(tip_height or 0)
    return (th - bh + 1) if (bh >= RUNE_BLOCK and th >= bh) else 0


def extract_vout_idx(obj):
    for k in ("vout", "output_index", "n"):
        if obj.get(k) is not None:
            return safe_nonneg_int(obj.get(k))
    return None


def _valid_txid_vout(raw_txid, raw_vout):
    tl = clean_hex64(raw_txid)
    vi = safe_nonneg_int(raw_vout)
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
        (
            f"{tl}:{vi}"
            for item in raw_hints
            for tl, vi in (extract_utxo_txid_vout(item),)
            if tl and vi >= 0
        ),
        max_total=max(1, min(64, int(max_hints))),
    )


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


def _split_validated_http_url(raw_url, max_len, label):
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
    return scheme, host, port_v, base_path


def validate_http_endpoint_url(
    raw_url, *, allow_loopback=True, allow_private=False, label="Endpoint"
):
    """Validates an HTTP(S) base URL against credential, traversal & private-IP SSRF rules."""
    scheme, host, port, base_path = _split_validated_http_url(raw_url, 240, label)
    if scheme == "http" and not (is_loopback_peer(host) and allow_loopback):
        raise ValueError(f"Non-loopback {label} endpoints must use https://")
    if is_restricted_ip_address(host, allow_private=allow_private, allow_loopback=allow_loopback):
        raise ValueError(f"{label} endpoint cannot target a restricted or link-local IP")
    eff_port = port or (443 if scheme == "https" else 80)
    return scheme, host, int(eff_port), base_path


def normalize_peer_station_url(raw_url, allow_loopback_http=False):
    scheme, host_low, port_v, clean_path = _split_validated_http_url(raw_url, 160, "Station")
    is_loop = is_loopback_peer(host_low)
    if is_loop and not allow_loopback_http:
        raise ValueError("Localhost Station URLs require local peer testing to be enabled (ALLOW_LOOPBACK_PEERS=true)")
    if scheme == "http" and not (is_loop and allow_loopback_http):
        raise ValueError("Public Station URLs must start with https://")
    if is_restricted_ip_address(host_low, allow_private=False, allow_loopback=allow_loopback_http):
        raise ValueError("Station URL cannot point to a private or non-public network IP address")
    if not is_loop and "." not in host_low and parse_ip_literal(host_low) is None:
        raise ValueError("Public Station URL must use a valid domain name")

    if clean_path.endswith("/station/v1"):
        clean_path = clean_path[: -len("/station/v1")]
    def_port = 443 if scheme == "https" else 80
    port_s = f":{port_v}" if (port_v is not None and port_v != def_port) else ""
    host_fmt = f"[{host_low}]" if ":" in host_low else host_low
    return f"{scheme}://{host_fmt}{port_s}{clean_path}"


def normalize_optional_peer_url(raw_url, allow_loopback_http=False):
    s = str(raw_url or "").strip()
    return normalize_peer_station_url(s, allow_loopback_http=allow_loopback_http) if s else ""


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


def _nonzero_tagged_scalar(tag, *chunks):
    return (int.from_bytes(tagged_hash(tag, *chunks), "big") % (_N - 1)) + 1


def _bip340_challenge(r32, pk32, msg32):
    return int.from_bytes(tagged_hash("BIP0340/challenge", r32, pk32, msg32), "big") % _N


# === 2. SECP256K1, BECH32M, SCHNORR, MUSIG2, AUTH & SIGNED ENVELOPES ===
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
    if (y * y) % _P != c:
        return None
    return (x, y if (y & 1) == 0 else (_P - y))


def _encode_cpoint33(pt):
    if pt is None:
        return b"\x00" * 33
    return (b"\x02" if (pt[1] & 1) == 0 else b"\x03") + pt[0].to_bytes(32, "big")


def _decode_cpoint33(b33, allow_inf=False):
    if not _is_buf_len(b33, 33):
        raise ValueError("Invalid one-time co-signing code length")
    if bytes(b33) == b"\x00" * 33:
        if allow_inf:
            return None
        raise ValueError("Empty one-time co-signing code is not allowed")
    if b33[0] not in (0x02, 0x03):
        raise ValueError("Invalid one-time co-signing code format")
    pt = lift_x(b33[1:])
    if pt is None:
        raise ValueError("Public key or co-signing code is not valid")
    return pt if b33[0] == 0x02 else (pt[0], _P - pt[1])


def _even_y_keypair(priv32, err_msg="Invalid private key"):
    if not _is_buf_len(priv32, 32):
        raise ValueError(err_msg)
    d0 = int.from_bytes(priv32, "big")
    if not (1 <= d0 < _N):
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
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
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
    if any(w is None for w in data):
        return None
    if _bech32_polymod(_bech32_hrp_expand(expected_hrp) + data) != _BECH32M_CONST:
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
    pk32 = decode_p2tr_address(addr)
    if pk32 is None:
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
    p_pt = lift_x(pubkey32)
    if p_pt is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= _P or s >= _N:
        return False
    e = _bip340_challenge(sig64[:32], pubkey32, msg32)
    r_pt = _point_add(_g_mul(s), _point_mul((p_pt[0], _P - p_pt[1]), e))
    return r_pt is not None and (r_pt[1] & 1) == 0 and r_pt[0] == r


def verify_schnorr_hex(raw_sig_hex, digest32, pubkey32, field_label="Signature"):
    sig64 = parse_strict_hex(raw_sig_hex, 64, field_label)
    return sig64.hex() if schnorr_verify(digest32, bytes(pubkey32), sig64) else ""


def require_schnorr_sig(raw_sig_hex, digest32, pubkey32, field_label, err_msg):
    sig_hex = verify_schnorr_hex(raw_sig_hex, digest32, pubkey32, field_label)
    if not sig_hex:
        raise ValueError(err_msg)
    return sig_hex


def musig2_key_agg(pk_a32, pk_b32):
    """Aggregates two sorted 32-byte x-only Taproot keys via the v8.0 KeyAgg transcript."""
    a_b, b_b = bytes(pk_a32), bytes(pk_b32)
    if a_b == b_b:
        raise ValueError("2-of-2 account keys must be two different public keys")
    pa, pb = lift_x(a_b), lift_x(b_b)
    if pa is None or pb is None:
        raise ValueError("Invalid 2-of-2 public key")
    p0, p1 = (a_b, b_b) if a_b < b_b else (b_b, a_b)
    l_hash = tagged_hash("KeyAgg list", p0, p1)
    c0 = int.from_bytes(tagged_hash("KeyAgg coefficient", l_hash, p0), "big") % _N
    pt0, pt1 = (pa, pb) if p0 == a_b else (pb, pa)
    q_pt = _point_add(_point_mul(pt0, c0), pt1)
    if q_pt is None:
        raise ValueError("Combined 2-of-2 public key is invalid")
    coeff_a, coeff_b = (c0, 1) if p0 == a_b else (1, c0)
    return q_pt[0].to_bytes(32, "big"), (q_pt[1] & 1), coeff_a, coeff_b


def derive_2of2_funding_output(pk_user32, channel_pubkey32):
    agg_x32 = musig2_key_agg(pk_user32, channel_pubkey32)[0]
    return agg_x32, p2tr_spk(agg_x32), encode_bech32m_p2tr(agg_x32)


def _decode_distinct_pubnonce_pair(pn_a66, pn_b66, err_msg):
    a, b = bytes(pn_a66), bytes(pn_b66)
    if len(a) != 66 or len(b) != 66 or a == b:
        raise ValueError(err_msg)
    return (
        _decode_cpoint33(a[:33]),
        _decode_cpoint33(a[33:]),
        _decode_cpoint33(b[:33]),
        _decode_cpoint33(b[33:]),
    )


def validate_distinct_pubnonces(pn_a66, pn_b66):
    pts = _decode_distinct_pubnonce_pair(
        pn_a66, pn_b66,
        "One-time co-signing codes for your transaction and the Station transaction must be distinct",
    )
    if len(set(pts)) != 4:
        raise ValueError("One-time co-signing codes must be fresh and distinct")


def musig2_nonce_gen_buf(priv32, msg32=b"", other_pk32=b""):
    pk_b = xonly_pubkey_from_priv(priv32)
    rand32 = bytearray(secrets.token_bytes(32))
    try:
        k1 = _nonzero_tagged_scalar("MuSig/nonce", rand32, priv32, pk_b, msg32, other_pk32, b"\x01")
        k2 = _nonzero_tagged_scalar("MuSig/nonce", rand32, priv32, pk_b, msg32, other_pk32, b"\x02")
    finally:
        zero_wipe_bytes(rand32)
    sec_buf = bytearray(64)
    sec_buf[:32] = k1.to_bytes(32, "big")
    sec_buf[32:] = k2.to_bytes(32, "big")
    return sec_buf, _encode_cpoint33(_g_mul(k1)) + _encode_cpoint33(_g_mul(k2))


def musig2_nonce_agg(pn_a66, pn_b66):
    r1_a, r2_a, r1_b, r2_b = _decode_distinct_pubnonce_pair(
        pn_a66, pn_b66, "Invalid or duplicate one-time co-signing codes"
    )
    return _encode_cpoint33(_point_add(r1_a, r1_b)) + _encode_cpoint33(_point_add(r2_a, r2_b))


def _musig2_session_ctx(aggnonce66, q_x32, msg32):
    if len(aggnonce66) != 66 or len(msg32) != 32:
        raise ValueError("Invalid 2-of-2 signing session parameters")
    r1 = _decode_cpoint33(aggnonce66[:33], allow_inf=True)
    r2 = _decode_cpoint33(aggnonce66[33:], allow_inf=True)
    b_coeff = int.from_bytes(tagged_hash("MuSig/noncecoef", aggnonce66, q_x32, msg32), "big") % _N
    r_pt = _point_add(r1, _point_mul(r2, b_coeff))
    if r_pt is None:
        raise ValueError("Combined one-time co-signing code is invalid")
    r_x = r_pt[0].to_bytes(32, "big")
    g_r = 1 if (r_pt[1] & 1) == 0 else (_N - 1)
    return b_coeff, r_x, g_r, _bip340_challenge(r_x, q_x32, msg32)


def _musig2_signer_ctx(signer_pk32, other_pk32, aggnonce66, msg32):
    q_x, q_par, c_signer, _ = musig2_key_agg(signer_pk32, other_pk32)
    b_coeff, _, g_r, e = _musig2_session_ctx(aggnonce66, q_x, msg32)
    g_acc = 1 if q_par == 0 else (_N - 1)
    return q_x, b_coeff, g_r, (e * c_signer * g_acc) % _N


def musig2_partial_sign_buf(msg32, signer_priv32, secnonce64_buf, aggnonce66, signer_pk32, other_pk32):
    if not isinstance(secnonce64_buf, (bytearray, memoryview)) or len(secnonce64_buf) != 64:
        raise ValueError("One-time co-signing session buffer is invalid or already used")
    k1 = int.from_bytes(secnonce64_buf[:32], "big")
    k2 = int.from_bytes(secnonce64_buf[32:], "big")
    zero_wipe_bytes(secnonce64_buf)
    if not (1 <= k1 < _N and 1 <= k2 < _N):
        raise ValueError("One-time co-signing session code was already used")
    d_even, derived_pk32 = _even_y_keypair(signer_priv32, "Invalid 2-of-2 signing key")
    if derived_pk32 != bytes(signer_pk32):
        raise ValueError("Signer private key does not match public key")
    q_x, b_coeff, g_r, e_acc = _musig2_signer_ctx(signer_pk32, other_pk32, aggnonce66, msg32)
    s_part = (g_r * (k1 + b_coeff * k2) + e_acc * d_even) % _N
    return q_x, (g_r == 1), s_part


def musig2_partial_verify(s_partial_int, signer_pubnonce66, signer_pk32, other_pk32, aggnonce66, msg32):
    try:
        s_i = int(s_partial_int)
        if not (0 <= s_i < _N) or len(signer_pubnonce66) != 66:
            return False
        r1_i = _decode_cpoint33(signer_pubnonce66[:33])
        r2_i = _decode_cpoint33(signer_pubnonce66[33:])
        _, b_coeff, g_r, e_acc = _musig2_signer_ctx(signer_pk32, other_pk32, aggnonce66, msg32)
        r_i = _point_mul(_point_add(r1_i, _point_mul(r2_i, b_coeff)), g_r)
        return _g_mul(s_i) == _point_add(r_i, _point_mul(lift_x(signer_pk32), e_acc))
    except ValueError:
        return False


def musig2_partial_sig_agg(s_a_int, s_b_int, aggnonce66, agg_x32, msg32):
    sa, sb = int(s_a_int), int(s_b_int)
    if not (0 <= sa < _N and 0 <= sb < _N):
        raise ValueError("Partial signature is out of range")
    _, r_x, _, _ = _musig2_session_ctx(aggnonce66, agg_x32, msg32)
    sig64 = r_x + ((sa + sb) % _N).to_bytes(32, "big")
    if not schnorr_verify(msg32, agg_x32, sig64):
        raise ValueError("Combined 2-of-2 signature failed verification")
    return sig64


class ScopedNonceReplayRing:
    """Blocks 2-of-2 public nonce reuse across MuSig2 signing sessions."""

    def __init__(self, max_entries=32_768):
        self._max = max(256, int(max_entries))
        self._lock = threading.Lock()
        self._seen = collections.OrderedDict()

    def register(self, pk_user32, *pubnonces66):
        pk_b, items = bytes(pk_user32), [bytes(pn) for pn in pubnonces66]
        if len(set(items)) != len(items):
            raise ValueError("One-time co-signing codes must be distinct")
        with self._lock:
            if any((pk_b, pn) in self._seen for pn in items):
                raise ValueError("One-time co-signing code was already used — generate a fresh co-signing code")
            for pn in items:
                lru_put_bounded(self._seen, (pk_b, pn), True, self._max)

    def clear(self):
        with self._lock:
            self._seen.clear()


class MuSigSessionPool:
    """Single-use 2-of-2 session pool that zero-wipes secret nonces on pop, expiry, or eviction."""

    def __init__(self, max_sessions=8_192, ttl_sec=180.0):
        self._max = max(64, int(max_sessions))
        self._ttl = max(15.0, float(ttl_sec))
        self._lock = threading.Lock()
        self._pool = collections.OrderedDict()

    @staticmethod
    def wipe_entry(sess_dict):
        if not isinstance(sess_dict, dict):
            return
        zero_wipe_bytes(
            sess_dict.get("secnonce64"),
            *(
                sub.get("secnonce64")
                for sub_k in ("tx_user", "tx_station")
                if isinstance(sub := sess_dict.get(sub_k), dict)
            ),
        )

    def _sweep_unlocked(self, now_m):
        while self._pool:
            oldest_k, (exp_m, _, payload) = next(iter(self._pool.items()))
            if exp_m > now_m:
                break
            self._pool.pop(oldest_k, None)
            self.wipe_entry(payload)

    def put(self, session_id, purpose, payload_dict):
        sid, purp = str(session_id), str(purpose).strip().upper()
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
        sid, want = str(session_id), str(expected_purpose).strip().upper()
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


def verify_htlc_preimage(payment_hash, preimage_val):
    ph_b = coerce_bytes32(payment_hash, "Payment lock ID")
    pre_b = coerce_bytes32(preimage_val, "Payment unlock code")
    if sha256(pre_b) != ph_b:
        raise ValueError("Payment unlock code does not match this locked payment")
    return ph_b.hex(), pre_b


def format_htlc_auth_target(recip_ch_id, recip_addr, dest_url=""):
    target_leaf = str(recip_ch_id) if recip_ch_id else str(recip_addr)
    return f"{dest_url}|{target_leaf}" if dest_url else target_leaf


def format_station_auth_msg(action, *parts, ts):
    return format_protocol_transcript(action, *parts, int(ts))


def station_auth_msg_fn(action, *parts):
    return lambda ts: format_station_auth_msg(action, *parts, ts=ts)


def role_auth_msg_fn(action, *tail_parts):
    return lambda addr, ts: format_station_auth_msg(action, addr, *tail_parts, ts=ts)


def compute_station_auth_digest(station_pubkey32, message_str):
    pk_b = coerce_bytes32(station_pubkey32, "Station account public key")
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


def verify_user_auth_address(
    raw_addr, forbidden_addrs, body, msg_builder, station_pubkey32,
    now_ts=None, field_name="Wallet address",
):
    clean = validate_distinct_user_p2tr(raw_addr, forbidden_addrs, field_name=field_name)
    pk32 = decode_p2tr_address(clean)
    cur_ts = verify_schnorr_auth_payload(
        pk32, body, lambda ts: msg_builder(clean, ts), station_pubkey32, now_ts=now_ts
    )
    return clean, pk32, cur_ts


def verify_htlc_target_auth(pk_user32, body, recip_ch_id, recip_addr, dest_url, msg_builder, station_pubkey32):
    target_id = format_htlc_auth_target(recip_ch_id, recip_addr, dest_url)
    return verify_schnorr_auth_payload(
        pk_user32, body, lambda ts: msg_builder(target_id, ts), station_pubkey32
    )


def _payment_receipt_digest(transfer_id, sender, recipient, amount_nah, operator_fee_nah, rail, created_at):
    return tagged_protocol_digest(
        PAYMENT_RECEIPT_DOMAIN_TAG, "receipt",
        str(transfer_id).lower(), str(sender).lower(), str(recipient).lower(),
        int(amount_nah), int(operator_fee_nah), str(rail).strip().upper(), int(created_at),
    )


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
        ts = parse_epoch_int(receipt_dict.get("created_at"), "Timestamp")
        return bool(verify_schnorr_hex(
            receipt_dict.get("receipt_sig_hex"),
            _payment_receipt_digest(tid, s_a, r_a, amt, fee, rail, ts),
            pk32, "Receipt signature",
        ))
    except ValueError:
        return False


def format_transfer_record(row, station_pubkey_hex=""):
    keys = row.keys() if hasattr(row, "keys") else row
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
    st_pk_hex = coerce_bytes32(station_pubkey, "Station account key").hex()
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
    """Validates PoR root fields, empty/non-empty invariants, freshness, Schnorr sig & Vault binding."""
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
    r_ts, _ = parse_fresh_timestamp(
        por_dict.get("por_root_ts"), f"{pref}proof timestamp",
        now_ts, max_age_sec, f"{pref}balance proof timestamp is stale",
    )
    if leaf_cnt == 0:
        if tot_liab != 0 or r_hex != compute_por_empty_root_hash(clean_v, r_ts):
            raise ValueError(f"{pref}empty balance proof root is invalid")
    elif tot_liab < leaf_cnt:
        raise ValueError(f"{pref}balance proof total is below active account count")

    require_schnorr_sig(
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


def _htlc_invoice_digest(rcid, amount_nah, payment_hash_hex, invoice_expiry, station_url=""):
    return tagged_protocol_digest(
        HTLC_INVOICE_DOMAIN_TAG, "invoice",
        str(station_url or ""), str(rcid or "").lower(),
        int(amount_nah), str(payment_hash_hex).lower(), int(invoice_expiry),
    )


def sign_htlc_invoice(
    recipient_channel_id, amount_nah, payment_hash_hex, invoice_expiry,
    recipient_priv32, station_url="", allow_loopback_http=False,
):
    rcid = parse_opt_hex(recipient_channel_id, 16, "Recipient account ID")
    amt = parse_strict_int(amount_nah, "Payment request amount", 1, MAX_CIRCULATING_NAHS)
    ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
    exp = parse_epoch_int(invoice_expiry, "Payment request expiry")
    norm_u = normalize_optional_peer_url(station_url, allow_loopback_http=allow_loopback_http)
    return schnorr_sign(_htlc_invoice_digest(rcid, amt, ph, exp, norm_u), recipient_priv32).hex()


def verify_recipient_htlc_invoice_payload(
    body, recipient_channel_id, amount_nah, payment_hash_hex, recipient_pubkey_hex,
    now_ts=None, station_url="", local_station_url="", allow_loopback_http=False,
):
    require_json_dict(body, "Payment request details")
    cur_ts = unix_ts(now_ts)
    exp = parse_epoch_int(body.get("invoice_expiry"), "Payment request expiry")
    if exp <= cur_ts:
        raise ValueError("Recipient payment request has expired — ask for a fresh QR or payment request")
    if exp > (cur_ts + INVOICE_MAX_TTL_SEC):
        raise ValueError("Recipient payment request expiry exceeds the 24-hour safety limit")

    sig64 = parse_strict_hex(body.get("invoice_sig_hex"), 64, "Recipient payment request signature")
    pk32 = coerce_bytes32(recipient_pubkey_hex, "Recipient public key")
    rcid = str(recipient_channel_id or "").strip().lower()
    ph = parse_strict_hex(payment_hash_hex, 32, "Payment lock ID").hex()
    amt = parse_strict_int(amount_nah, "Payment amount", 1, MAX_CIRCULATING_NAHS)

    norm_u = normalize_optional_peer_url(station_url, allow_loopback_http=allow_loopback_http)
    loc_u = normalize_optional_peer_url(local_station_url, allow_loopback_http=allow_loopback_http)
    cand_urls = (norm_u, loc_u) if (not norm_u and loc_u) else (norm_u,)
    if any(schnorr_verify(_htlc_invoice_digest(rcid, amt, ph, exp, u), pk32, sig64) for u in cand_urls):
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
    ts_i = parse_epoch_int(ts, "Lock receipt timestamp")
    return {
        "station_url": norm_u,
        "payment_hash_hex": ph,
        "sender_address": s_a,
        "recipient_address": r_a,
        "deliver_nah": amt,
        "cltv_expiry": cltv,
        "timestamp": ts_i,
    }, tagged_protocol_digest(
        HTLC_LOCK_ACK_DOMAIN_TAG, "lock_ack", norm_u, ph, s_a, r_a, amt, cltv, ts_i
    )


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
    require_json_dict(ack_dict, "Destination payment lock receipt")
    fields, digest = _pack_lock_ack_fields(
        ack_dict.get("station_url"), ack_dict.get("payment_hash_hex"),
        ack_dict.get("sender_address"), ack_dict.get("recipient_address"),
        ack_dict.get("deliver_nah"), ack_dict.get("cltv_expiry"),
        ack_dict.get("timestamp"), allow_loopback_http,
    )
    require_fresh_timestamp(
        fields["timestamp"], now_ts, PEER_ANNOUNCE_TTL_SEC,
        "Destination payment lock receipt timestamp has expired",
    )
    sig_hex = require_schnorr_sig(
        ack_dict.get("lock_ack_sig_hex"), digest, dest_station_pubkey32,
        "Destination lock receipt signature",
        "Destination payment lock receipt signature failed verification",
    )
    return {**fields, "lock_ack_sig_hex": sig_hex}


# === 3. 48-BIT SHACHAIN SAFETY-LOCK TREE & TAPROOT BREACH/RECOVERY SCRIPTS ===
def _shachain_root(rev_seed32, channel_id):
    return hmac_sha256(rev_seed32, f"nah/shachain/{PROTOCOL_TAG_V}|{str(channel_id).strip().lower()}".encode("ascii"))


def _shachain_descend(seed32, idx48, start_depth=0, end_depth=48, clamp_scalar=False):
    cur, idx_i = bytes(seed32), int(idx48)
    for d in range(int(start_depth), int(end_depth)):
        cur = tagged_hash("nah/shachain/step", cur, bytes([d, (idx_i >> (47 - d)) & 1]))
    if clamp_scalar and not (1 <= int.from_bytes(cur, "big") < _N):
        cur = tagged_hash("nah/shachain/scalar", cur)
    return cur


def derive_station_rev_pair(rev_seed32, channel_id, state_num):
    idx = parse_strict_int(state_num, "Account step number", 0, SHACHAIN_MAX_INDEX)
    sec = _shachain_descend(_shachain_root(rev_seed32, channel_id), idx, 0, 48, clamp_scalar=True)
    return sec, xonly_pubkey_from_priv(sec)


def export_station_revocation_history(rev_seed32, channel_id, current_state_num):
    """Exports <=48 dyadic prefix nodes covering all replaced steps [0, current_state_num)."""
    limit = parse_strict_int(current_state_num, "Account step number", 0, SHACHAIN_MAX_INDEX + 1)
    if limit == 0:
        return []
    root, nodes = _shachain_root(rev_seed32, channel_id), []
    for bit_pos in range(47, -1, -1):
        if (limit >> bit_pos) & 1:
            depth = 48 - bit_pos
            prefix_val = (limit >> (bit_pos + 1)) << 1
            seed = _shachain_descend(root, prefix_val << bit_pos, 0, depth, clamp_scalar=False)
            nodes.append({"depth": depth, "prefix": prefix_val, "seed_hex": seed.hex()})
    return nodes


def recover_shachain_revocation_secret(exported_nodes, target_state_num):
    idx = parse_strict_int(target_state_num, "Replaced step number", 0, SHACHAIN_MAX_INDEX)
    for entry in (exported_nodes or ()):
        depth = parse_strict_int(entry.get("depth"), "Tree depth", 1, 48)
        pref = parse_strict_int(entry.get("prefix"), "Tree prefix", 0, 1 << depth)
        if (idx >> (48 - depth)) == pref:
            seed = parse_strict_hex(entry.get("seed_hex"), 32, "Safety-lock seed")
            return _shachain_descend(seed, idx, depth, 48, clamp_scalar=True)
    raise ValueError(f"Step #{idx} is not covered by the exported safety-lock history")


def _push_script_num(val):
    n = int(val)
    if n == 0:
        return b"\x00"
    if n == -1:
        return b"\x4f"
    if 1 <= n <= 16:
        return bytes([0x50 + n])
    neg = n < 0
    abs_n = -n if neg else n
    out = bytearray()
    while abs_n:
        out.append(abs_n & 0xFF)
        abs_n >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes([len(out)]) + bytes(out)


def _revocation_internal_and_tweak(pk_defender32, pk_rev32, merkle_root32):
    if not _is_buf_len(merkle_root32, 32):
        raise ValueError("Recovery script summary must be 32 bytes")
    p_def, p_rev = lift_x(pk_defender32), lift_x(pk_rev32)
    if p_def is None or p_rev is None:
        raise ValueError("Invalid account-protection or safety-lock public key")
    c_def = _nonzero_tagged_scalar("nah/rev_key/def", pk_defender32, pk_rev32)
    c_rev = _nonzero_tagged_scalar("nah/rev_key/rev", pk_defender32, pk_rev32)
    p_int = _point_add(_point_mul(p_def, c_def), _point_mul(p_rev, c_rev))
    if p_int is None:
        raise ValueError("Combined breach-protection key is invalid")
    int_x32 = p_int[0].to_bytes(32, "big")
    tweak = int.from_bytes(tagged_hash("TapTweak", int_x32, merkle_root32), "big") % _N
    return int_x32, c_def, c_rev, tweak


def _finalize_revocation_taproot(pk_defender32, pk_rev32, merkle_root32):
    int_x32, _, _, tweak = _revocation_internal_and_tweak(pk_defender32, pk_rev32, merkle_root32)
    q_pt = _point_add(lift_x(int_x32), _g_mul(tweak))
    if q_pt is None:
        raise ValueError("Derived Bitcoin output address key is invalid")
    return p2tr_spk(q_pt[0].to_bytes(32, "big")), bytes([0xC0 | (q_pt[1] & 1)]) + int_x32


def derive_taproot_breach_privkey(defender_priv32, rev_secret32, merkle_root32):
    """Derives a zero-wipeable 0-wait Taproot keypath confiscation private key."""
    d_def, pk_def = _even_y_keypair(defender_priv32, "Invalid breach recovery private key")
    d_rev, pk_rev = _even_y_keypair(rev_secret32, "Invalid breach recovery private key")
    _, c_def, c_rev, tweak = _revocation_internal_and_tweak(pk_def, pk_rev, merkle_root32)
    d_int = (c_def * d_def + c_rev * d_rev) % _N
    if (_g_mul(d_int)[1] & 1) == 1:
        d_int = _N - d_int
    d_out = (d_int + tweak) % _N
    if d_out == 0:
        raise ValueError("Derived breach recovery key is invalid")
    return bytearray(d_out.to_bytes(32, "big"))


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


def _tapleaf_hash(script_bytes):
    return tagged_hash("TapLeaf", b"\xc0", _encode_varint(len(script_bytes)), script_bytes)


def build_delayed_taproot(pk_owner32, pk_defender32, pk_rev32, csv_blocks=CSV_EXIT_BLOCKS):
    if lift_x(pk_owner32) is None:
        raise ValueError("Invalid delayed payout public key")
    csv_i = parse_strict_int(csv_blocks, "Recovery delay blocks", 1, 65535)
    leaf = _push_script_num(csv_i) + b"\xb2\x75\x20" + bytes(pk_owner32) + b"\xac"
    mr = _tapleaf_hash(leaf)
    spk, ctrl = _finalize_revocation_taproot(pk_defender32, pk_rev32, mr)
    return spk, leaf, ctrl, mr


def build_htlc_taproot(
    payment_hash32, cltv_expiry, pk_claim32, pk_refund32,
    pk_defender32, pk_rev32, *, claim_csv=1, timeout_csv=1,
):
    ph = bytes(payment_hash32)
    if len(ph) != 32 or lift_x(pk_claim32) is None or lift_x(pk_refund32) is None:
        raise ValueError("Invalid locked-payment ID or public key")
    cltv_i = parse_strict_int(cltv_expiry, "Locked-payment timeout block", RUNE_BLOCK, 10_000_000)
    c_csv = parse_strict_int(claim_csv, "Claim delay blocks", 1, 65535)
    t_csv = parse_strict_int(timeout_csv, "Timeout delay blocks", 1, 65535)
    script_s = (
        b"\x82" + _push_script_num(32) + b"\x88\xa8\x20" + ph + b"\x88"
        + _push_script_num(c_csv) + b"\xb2\x75\x20" + bytes(pk_claim32) + b"\xac"
    )
    script_t = (
        _push_script_num(cltv_i) + b"\xb1\x75"
        + _push_script_num(t_csv) + b"\xb2\x75\x20" + bytes(pk_refund32) + b"\xac"
    )
    lh_s, lh_t = _tapleaf_hash(script_s), _tapleaf_hash(script_t)
    lo, hi = (lh_s, lh_t) if lh_s <= lh_t else (lh_t, lh_s)
    mr = tagged_hash("TapBranch", lo, hi)
    spk, hdr = _finalize_revocation_taproot(pk_defender32, pk_rev32, mr)
    return {
        "spk": spk,
        "merkle_root": mr,
        "claim_csv_blocks": c_csv,
        "timeout_csv_blocks": t_csv,
        "script_success": script_s,
        "ctrl_success": hdr + lh_t,
        "script_timeout": script_t,
        "ctrl_timeout": hdr + lh_s,
    }


def _project_script_out(meta, include_merkle_root=False):
    out = project_row(meta, (), ("vout", "sats", "nah_amount"), spk_hex=meta["spk"].hex())
    if include_merkle_root:
        out["merkle_root_hex"] = meta["merkle_root"].hex()
    return out


def _project_htlc_out(hm, include_merkle_root=False):
    return {
        **_project_script_out(hm, include_merkle_root=include_merkle_root),
        "direction": hm["direction"],
        "payment_hash_hex": hm["payment_hash32"].hex(),
        "cltv_expiry": int(hm["cltv_expiry"]),
    }


def extract_revoked_user_outputs(tx_user_dict, station_nah):
    items = [{"kind": "DELAYED", **_project_script_out(tx_user_dict["delayed_meta"], include_merkle_root=True)}]
    if int(station_nah) > 0 and int(tx_user_dict["station_vout"]) >= 1:
        items.append({
            "kind": "DIRECT_STATION",
            "vout": int(tx_user_dict["station_vout"]),
            "sats": INTERNAL_CARRIER_SATS,
            "nah_amount": int(station_nah),
        })
    hm = tx_user_dict.get("htlc_meta")
    if hm is not None:
        items.append({"kind": "HTLC", **_project_htlc_out(hm, include_merkle_root=True)})
    return items


def format_sovereign_exit_kit(tx_user_dict, station_pubkey32):
    dm, hm = tx_user_dict["delayed_meta"], tx_user_dict.get("htlc_meta")
    htlc_kit = (
        {
            **_project_htlc_out(hm),
            "claim_csv_blocks": int(hm["claim_csv_blocks"]),
            "timeout_csv_blocks": int(hm["timeout_csv_blocks"]),
            "script_success_hex": hm["script_success"].hex(),
            "ctrl_success_hex": hm["ctrl_success"].hex(),
            "script_timeout_hex": hm["script_timeout"].hex(),
            "ctrl_timeout_hex": hm["ctrl_timeout"].hex(),
        }
        if hm is not None else None
    )
    return {
        "tx_user_txid": tx_user_dict["txid"],
        "version": int(tx_user_dict.get("version", TRUC_TX_VERSION)),
        "p2a_vout": int(tx_user_dict["p2a_vout"]),
        "p2a_sats": int(tx_user_dict["p2a_sats"]),
        "csv_exit_blocks": CSV_EXIT_BLOCKS,
        "station_pubkey_hex": bytes(station_pubkey32).hex(),
        "delayed_output": {
            **_project_script_out(dm, include_merkle_root=True),
            "leaf_script_hex": dm["leaf_script"].hex(),
            "ctrl_block_hex": dm["ctrl_block"].hex(),
        },
        "htlc_output": htlc_kit,
    }


# === 4. SEGWIT WIRE CODEC, MIDSTATES, ORD RUNESTONES, BEACONS & FUNDING VERIFIERS ===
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
    v = int.from_bytes(buf[offset + 1 : end], "little")
    if v < min_v:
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
        encode_outpoint_le(inp[0], inp[1])
        + b"\x00"
        + (int(inp[4]) if len(inp) >= 5 else int(inp[2])).to_bytes(4, "little")
        for inp in inputs
    )
    out_b = _encode_varint(len(outputs)) + b"".join(
        _encode_txout_le(val, spk) for val, spk in outputs
    )
    lt_b = int(locktime).to_bytes(4, "little")
    base_raw = ver_b + in_b + out_b + lt_b

    if not (witnesses and any(len(w) > 0 for w in witnesses)):
        return base_raw, base_raw
    if len(witnesses) != len(inputs):
        raise ValueError("Transaction signature count does not match input count")
    wit_b = b"".join(
        _encode_varint(len(w_stack))
        + b"".join(_encode_varint(len(ib)) + ib for ib in (bytes(x) for x in w_stack))
        for w_stack in witnesses
    )
    return base_raw, (ver_b + b"\x00\x01" + in_b + out_b + wit_b + lt_b)


def serialize_tx_with_vsize(version, inputs, outputs, witnesses=None, locktime=0):
    base_raw, full_raw = _serialize_tx_parts(version, inputs, outputs, witnesses, locktime)
    return (
        sha256d(base_raw)[::-1].hex(),
        full_raw.hex(),
        _vsize_from_lengths(len(base_raw), len(full_raw)),
    )


def serialize_tx(version, inputs, outputs, witnesses=None, locktime=0):
    txid, raw_hex, _ = serialize_tx_with_vsize(version, inputs, outputs, witnesses, locktime)
    return txid, raw_hex


def compute_tx_vsize(version, inputs, outputs, witnesses=None, locktime=0):
    base_raw, full_raw = _serialize_tx_parts(version, inputs, outputs, witnesses, locktime)
    return _vsize_from_lengths(len(base_raw), len(full_raw))


def serialize_unsigned_keypath_tx(version, inputs, outputs):
    base_raw, _ = _serialize_tx_parts(version, inputs, outputs, None, 0)
    wit_extra = (2 + 66 * len(inputs)) if inputs else 0
    vsize = _vsize_from_lengths(len(base_raw), len(base_raw) + wit_extra)
    return sha256d(base_raw)[::-1].hex(), base_raw.hex(), vsize


def parse_tx_wire_from_buf(buf, offset=0, *, fast_outspends=False, consensus_permissive=False):
    """Cursor-based SegWit wire scanner shared by full tx validation, block indexing & mempool outspend scans."""
    end_buf = len(buf)
    if offset + 5 > end_buf:
        raise ValueError("Truncated transaction header")
    ver_b = buf[offset : offset + 4]
    pos = offset + 4

    has_wit = bool(pos + 2 <= end_buf and buf[pos] == 0x00 and buf[pos + 1] == 0x01)
    if has_wit:
        pos += 2
    elif buf[pos] == 0x00 and (fast_outspends or not consensus_permissive):
        raise ValueError("Malformed empty transaction input list")

    vin_start = pos
    in_cnt, pos = read_varint(buf, pos)
    if in_cnt == 0 and (has_wit or fast_outspends or not consensus_permissive):
        raise ValueError("Malformed empty transaction input list")

    if fast_outspends:
        spent_ops = []
        for _ in range(in_cnt):
            if pos + 36 > end_buf:
                raise ValueError("Truncated transaction input")
            op36 = bytes(buf[pos : pos + 36])
            slen, pos = read_varint(buf, pos + 36)
            if pos + slen + 4 > end_buf:
                raise ValueError("Truncated transaction input script")
            pos += slen + 4
            if op36[32:] != b"\xff\xff\xff\xff":
                spent_ops.append(op36)

        out_cnt, pos = read_varint(buf, pos)
        if out_cnt == 0:
            raise ValueError("Invalid transaction inputs or output total")
        for _ in range(out_cnt):
            if pos + 8 > end_buf:
                raise ValueError("Truncated transaction output")
            pklen, pos = read_varint(buf, pos + 8)
            if pos + pklen > end_buf:
                raise ValueError("Truncated output address script")
            pos += pklen
        vout_end = pos

        if has_wit:
            for _ in range(in_cnt):
                w_cnt, pos = read_varint(buf, pos)
                for _ in range(w_cnt):
                    ilen, pos = read_varint(buf, pos)
                    if pos + ilen > end_buf:
                        raise ValueError("Incomplete transaction signature data")
                    pos += ilen
    else:
        inputs, seen_prevouts, has_nonempty_scriptsig = [], set(), False
        for _ in range(in_cnt):
            if pos + 36 > end_buf:
                raise ValueError("Truncated transaction input")
            op36 = bytes(buf[pos : pos + 36])
            if not consensus_permissive and op36 == _COINBASE_OUTPOINT_LE:
                raise ValueError("Newly mined block-reward inputs are not allowed")
            if op36 in seen_prevouts:
                raise ValueError("Transaction cannot spend the same input coin twice")
            seen_prevouts.add(op36)
            slen, pos = read_varint(buf, pos + 36)
            if pos + slen + 4 > end_buf:
                raise ValueError("Truncated transaction input script")
            if slen > 0:
                has_nonempty_scriptsig = True
            pos += slen
            seq = int.from_bytes(buf[pos : pos + 4], "little")
            pos += 4
            inputs.append((op36[:32][::-1].hex(), int.from_bytes(op36[32:], "little"), seq))

        out_cnt, pos = read_varint(buf, pos)
        outputs, tot_out_sats = [], 0
        for _ in range(out_cnt):
            if pos + 8 > end_buf:
                raise ValueError("Truncated transaction output")
            val = int.from_bytes(buf[pos : pos + 8], "little")
            if val > MAX_SATS_SUPPLY:
                raise ValueError("Transaction output exceeds maximum BTC supply")
            tot_out_sats += val
            pklen, pos = read_varint(buf, pos + 8)
            if pos + pklen > end_buf:
                raise ValueError("Truncated output address script")
            outputs.append((val, bytes(buf[pos : pos + pklen])))
            pos += pklen
        if not consensus_permissive and (in_cnt == 0 or out_cnt == 0 or tot_out_sats > MAX_SATS_SUPPLY):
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
                    stack.append(bytes(buf[pos : pos + ilen]))
                    pos += ilen
                witnesses.append(stack)
            if not consensus_permissive and not any(len(w) > 0 for w in witnesses):
                raise ValueError("Transaction is missing required signature data")
        else:
            if not consensus_permissive and not has_nonempty_scriptsig:
                raise ValueError("Transaction is missing required signature data")
            witnesses = [[] for _ in range(in_cnt)]

    if pos + 4 > end_buf:
        raise ValueError("Unexpected extra or missing bytes at end of transaction")
    lt_b = buf[pos : pos + 4]
    end_pos = pos + 4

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


def parse_raw_segwit_tx(raw_hex, consensus_permissive=False):
    if not isinstance(raw_hex, str):
        raise ValueError("Signed transaction must be a hexadecimal string")
    clean = raw_hex.strip()
    if len(clean) < 20 or len(clean) > MAX_CONSENSUS_TX_HEX_BYTES or (len(clean) % 2) != 0:
        raise ValueError("Invalid signed transaction length")
    try:
        buf = bytes.fromhex(clean)
    except ValueError as exc:
        raise ValueError("Signed transaction contains non-hexadecimal characters") from exc
    parsed, end_pos = parse_tx_wire_from_buf(
        buf, 0, fast_outspends=False, consensus_permissive=consensus_permissive
    )
    if end_pos != len(buf):
        raise ValueError("Unexpected extra or missing bytes at end of transaction")
    return parsed


def scan_raw_tx_outspends(raw_hex):
    """Fast-scans a raw transaction hex string into (txid_hex, tuple_of_36byte_le_outpoints)."""
    if not isinstance(raw_hex, str):
        return None
    clean = raw_hex.strip()
    if len(clean) < 20 or len(clean) > MAX_CONSENSUS_TX_HEX_BYTES or (len(clean) & 1):
        return None
    try:
        buf = bytes.fromhex(clean)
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
    return (
        set() if parsed is None
        else {f"{str(it).lower()}:{int(iv)}" for it, iv, _ in (parsed.get("inputs") or ())}
    )


def extract_preimage_from_htlc_spend_tx(raw_tx_hex, parent_txid, htlc_vout, payment_hash32):
    p_tx, vo_i, ph = str(parent_txid or "").strip().lower(), int(htlc_vout), bytes(payment_hash32)
    parsed = parse_tx_hex_or_none(raw_tx_hex)
    if parsed is None:
        return None
    for idx, (in_tx, in_vo, _) in enumerate(parsed["inputs"]):
        if in_tx == p_tx and int(in_vo) == vo_i:
            for item in parsed["witnesses"][idx]:
                if len(item) == 32 and sha256(item) == ph:
                    return bytes(item)
    return None


class TapSighashMidstate:
    """Precomputes shared BIP-341 SHA-256 digests across all inputs of a transaction."""

    def __init__(self, version, inputs, outputs, locktime=0):
        self.version_b = int(version).to_bytes(4, "little", signed=True)
        self.locktime_b = int(locktime).to_bytes(4, "little")
        self.sha_prevouts = sha256(b"".join(encode_outpoint_le(t, v) for t, v, _, _, _ in inputs))
        self.sha_amounts = sha256(b"".join(int(sats).to_bytes(8, "little") for _, _, sats, _, _ in inputs))
        self.sha_scriptpubkeys = sha256(
            b"".join(_encode_varint(len(spk)) + bytes(spk) for _, _, _, spk, _ in inputs)
        )
        self.sha_sequences = sha256(b"".join(int(seq).to_bytes(4, "little") for _, _, _, _, seq in inputs))
        self.sha_outputs = sha256(b"".join(_encode_txout_le(val, spk) for val, spk in outputs))


def _tap_sighash_common(version, inputs, outputs, input_index, locktime, hash_type, ext_flag, midstate):
    ht, idx = int(hash_type), int(input_index)
    if ht not in (0x00, 0x01):
        raise ValueError("Unsupported transaction signature type")
    if not (0 <= idx < len(inputs)):
        raise ValueError("Transaction signature input index is out of range")
    mid = midstate if midstate is not None else TapSighashMidstate(version, inputs, outputs, locktime)
    return (
        b"\x00" + bytes([ht]) + mid.version_b + mid.locktime_b
        + mid.sha_prevouts + mid.sha_amounts + mid.sha_scriptpubkeys
        + mid.sha_sequences + mid.sha_outputs + bytes([(int(ext_flag) << 1)])
        + idx.to_bytes(4, "little")
    )


def compute_taproot_keypath_sighash(version, inputs, outputs, input_index, locktime=0, hash_type=0x00, midstate=None):
    return tagged_hash(
        "TapSighash", _tap_sighash_common(version, inputs, outputs, input_index, locktime, hash_type, 0, midstate)
    )


def compute_tapscript_sighash(version, inputs, outputs, input_index, leaf_script, locktime=0, hash_type=0x00, midstate=None):
    msg = _tap_sighash_common(version, inputs, outputs, input_index, locktime, hash_type, 1, midstate)
    return tagged_hash("TapSighash", msg, _tapleaf_hash(leaf_script) + b"\x00\xff\xff\xff\xff")


def compute_keypath_sighashes(
    version, inputs, outputs, *, start_index=0, end_index=None, locktime=0, midstate=None
):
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
            err_msg or (
                f"{label} ({total_len} bytes) exceeds the "
                f"{int(max_total_bytes)}-byte Bitcoin standard relay limit"
            )
        )
    hdr = bytes([clen]) if clen <= 75 else bytes((0x4C, clen))
    return bytes(prefix) + hdr + data


def extract_opreturn_pushdata(
    spk_bytes, prefix=b"\x6a", *, single_push=False, max_payload_bytes=None
):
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
    if max_payload_bytes is not None and len(data) > int(max_payload_bytes):
        return None
    return data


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


def build_nah_runestone_spk(edicts, num_outputs):
    """Builds canonical ord OP_RETURN OP_13 Runestone (<=83 bytes) for Rune 946855:118."""
    tot_outs = parse_strict_int(num_outputs, "Transaction output count", 2, 256)
    active = []
    for amt, vo in (edicts or ()):
        amt_i = parse_strict_int(amt, "nah output amount", 0, MAX_CIRCULATING_NAHS)
        vo_i = parse_strict_int(vo, "nah output number", 1, tot_outs - 1)
        if amt_i > 0:
            active.append((amt_i, vo_i))

    parts = [_encode_leb128(0)] + [
        _encode_leb128(RUNE_BLOCK if idx == 0 else 0)
        + _encode_leb128(RUNE_TX if idx == 0 else 0)
        + _encode_leb128(amt_i)
        + _encode_leb128(vo_i)
        for idx, (amt_i, vo_i) in enumerate(active)
    ]
    return push_opreturn_data(
        b"".join(parts), prefix=b"\x6a\x5d",
        max_total_bytes=MAX_OP_RETURN_RELAY_BYTES,
        label="Transaction nah token instruction",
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
        n, shift = 0, 0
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
            give = (base_q + 1) if idx_d < rem_q else base_q
            if give > 0:
                emit_fn(tvo, give)
        return 0
    rem_p, step = int(pool_total), int(per_target_amt)
    for tvo in targets:
        give = min(rem_p, step)
        if give > 0:
            emit_fn(tvo, give)
            rem_p -= give
    return rem_p


def _rs_result(status, alloc=None, open_vouts=None, open_caps=None):
    return {
        "status": status,
        "alloc": ({} if alloc is None else alloc),
        "open_vouts": (set() if open_vouts is None else open_vouts),
        "open_caps": ({} if open_caps is None else open_caps),
    }


def allocate_runestone_nah_outputs(outputs, input_nah=None):
    """Allocates Rune 946855:118 across outputs with 100% ord & nah_core v2.2 consensus parity."""
    outs = list(outputs or ())
    non_opret = [idx for idx, (_, spk) in enumerate(outs) if not bytes(spk).startswith(b"\x6a")]
    non_opret_set = set(non_opret)
    first_non_opret = non_opret[0] if non_opret else None
    rs_spk = next(
        (bytes(spk) for _, spk in outs if len(spk) >= 2 and bytes(spk)[:2] == b"\x6a\x5d"),
        None,
    )
    known = input_nah is not None
    rem_nah = max(0, int(input_nah)) if known else 0

    if rs_spk is None:
        alloc, open_vouts, open_caps = {}, set(), {}
        if first_non_opret is not None:
            if known:
                if rem_nah > 0:
                    alloc[first_non_opret] = rem_nah
            else:
                open_vouts.add(first_non_opret)
                open_caps[first_non_opret] = None
        return _rs_result("NONE", alloc, open_vouts, open_caps)

    payload = extract_opreturn_pushdata(rs_spk, prefix=b"\x6a\x5d")
    ints = _decode_leb128_u128_list(payload) if payload is not None else None
    if ints is None:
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
    pm_vals = _take_tag(6, 1)
    cap_vals = _take_tag(8, 1)
    amt_vals = _take_tag(10, 1)
    for u64_tag in (12, 14, 16, 18):
        _take_tag(u64_tag, 1, lambda v: v[0] <= _MAX_U64)
    _take_tag(
        20, 2,
        lambda v: v[0] <= _MAX_U64 and v[1] <= _MAX_U32 and not (v[0] == 0 and v[1] > 0),
    )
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

    alloc, open_vouts, open_caps = {}, set(), {}
    max_rem_nah = None
    cur_b = cur_tx = 0

    def _add_alloc(vo_idx, amount):
        alloc[vo_idx] = alloc.get(vo_idx, 0) + int(amount)

    def _add_open_cap(vo_idx, extra_cap):
        open_vouts.add(vo_idx)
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

    return _rs_result("OK", alloc, open_vouts, open_caps)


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
        if spk_b.startswith(b"\x6a") or spk_b in (P2A_SPK, BEACON_SPK):
            raise ValueError("nah output cannot target an unspendable data or priority fee-bump output")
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
        cap_extra = res.get("open_caps", {}).get(vo)
        if cap_extra is not None and (fixed + int(cap_extra)) < amt:
            raise ValueError(
                f"Transaction sends at most {fixed + int(cap_extra):,} nah to output #{vo}, expected {amt:,} nah"
            )
        return True
    if fixed != amt:
        raise ValueError(f"Transaction sends {fixed:,} nah to output #{vo}, expected {amt:,} nah")
    return True


def validate_standard_l1_funding_envelope(parsed_tx, current_height=0, current_time=0, label="Funding transaction"):
    if not isinstance(parsed_tx, dict):
        raise ValueError(f"{label} could not be read")
    ver = int(parsed_tx.get("version", 0))
    if ver not in (1, 2):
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
    current_time=0, parsed_tx=None, label="Funding transaction",
    vout_label="Target output number",
    spk_err="Funding transaction output address or BTC deposit amount does not match",
):
    parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
    validate_standard_l1_funding_envelope(
        parsed, current_height=current_height, current_time=current_time, label=label
    )
    if expected_txid is not None and parsed["txid"] != str(expected_txid).strip().lower():
        raise ValueError("Signed funding transaction ID does not match prepared account funding ID")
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


def verify_raw_funding_tx_bytes(
    raw_hex, expected_txid, expected_vout, expected_sats, expected_spk,
    expected_nah=0, current_height=0, current_time=0, parsed_tx=None,
):
    return verify_l1_funding_output_tx(
        raw_hex, expected_vout, expected_spk,
        expected_nah=expected_nah, exact_sats=int(expected_sats),
        expected_txid=str(expected_txid or ""),
        current_height=current_height, current_time=current_time,
        parsed_tx=parsed_tx, label="Account funding transaction",
        vout_label="Account funding output number",
    )[0]


# === 5. MIRRORED v3 2-OF-2 COMMITMENTS, STATE CO-SIGNING & BACKUPS ===
def scalar_hex32(val):
    return int(val).to_bytes(32, "big").hex()


def parse_partial_sig(raw_val, label):
    b = parse_strict_hex(raw_val, 32, label)
    return b.hex(), int.from_bytes(b, "big")


def parse_safety_lock_pubkey(raw_val, label):
    pk = parse_strict_hex(raw_val, 32, label)
    if lift_x(pk) is None:
        raise ValueError(f"Invalid {label[0].lower() + label[1:]}")
    return pk


def parse_dual_user_pubnonces(body):
    r_u_txu = parse_strict_hex(
        body.get("user_pubnonce_tx_user_hex"), 66, "One-time co-signing code for your transaction"
    )
    r_u_txs = parse_strict_hex(
        body.get("user_pubnonce_tx_station_hex"), 66, "One-time co-signing code for Station transaction"
    )
    validate_distinct_pubnonces(r_u_txu, r_u_txs)
    return r_u_txu, r_u_txs


def unsigned_plan_fields(plan):
    return {
        "unsigned_hex": plan["unsigned_hex"],
        "sighash_hex": plan["sighash32"].hex(),
        "vsize": int(plan["vsize"]),
    }


def musig_nonce_resp(pub_st66, agg66, **extra):
    return {"station_pubnonce66_hex": pub_st66.hex(), "aggnonce66_hex": agg66.hex(), **extra}


def musig_sig_ctx(sh32, user_pubnonce66, aggnonce66, secnonce64, **extra):
    return {
        "sighash32": sh32,
        "user_pubnonce66": user_pubnonce66,
        "aggnonce66": aggnonce66,
        "secnonce64": secnonce64,
        **extra,
    }


def gen_agg_musig_nonce(channel_priv32, pk_user32, sh32, user_pubnonce66):
    sec_buf, pub_st66 = musig2_nonce_gen_buf(channel_priv32, sh32, pk_user32)
    try:
        return sec_buf, pub_st66, musig2_nonce_agg(user_pubnonce66, pub_st66)
    except BaseException:
        zero_wipe_bytes(sec_buf)
        raise


def gen_dual_musig_nonces(channel_priv32, pk_user32, sh_u, sh_s, r_u_txu, r_u_txs):
    sec_u, pub_st_u, agg_u = gen_agg_musig_nonce(channel_priv32, pk_user32, sh_u, r_u_txu)
    try:
        sec_s, pub_st_s, agg_s = gen_agg_musig_nonce(channel_priv32, pk_user32, sh_s, r_u_txs)
    except BaseException:
        zero_wipe_bytes(sec_u)
        raise
    return sec_u, pub_st_u, agg_u, sec_s, pub_st_s, agg_s


def verify_and_cosign_musig_ctx(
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
    return s_st, musig2_partial_sig_agg(s_user, s_st, agg_n, agg_pk, sh32)


def cosign_2of2_keypath_tx(
    sess, plan, s_user, pk_user32, channel_priv32, channel_pubkey32, label
):
    sh32 = plan["sighash32"]
    if sh32 != sess.get("sighash32") or bytes(pk_user32) != sess.get("user_pubkey32"):
        raise ValueError(f"{label} fee or destination does not match the prepared signing session")
    _, sig64 = verify_and_cosign_musig_ctx(
        sess, s_user, sh32, pk_user32, channel_priv32, channel_pubkey32,
        f"Your partial signature on the {label.lower()} transaction failed verification",
    )
    return serialize_tx(2, plan["inputs"], plan["outputs"], [[sig64]], 0)


def serialize_signed_commitment_pair(tx_u, sig_u64, tx_s, sig_s64):
    _, signed_u_hex = serialize_tx(tx_u["version"], tx_u["inputs"], tx_u["outputs"], [[bytes(sig_u64)]], 0)
    _, signed_s_hex = serialize_tx(tx_s["version"], tx_s["inputs"], tx_s["outputs"], [[bytes(sig_s64)]], 0)
    return signed_u_hex, signed_s_hex


def sign_open_state0_commitments(pair, channel_priv32, channel_pubkey32, pk_user32, r_u_txu, r_u_txs):
    """Co-signs initial commitments & wipes secret nonces in RAM so zero nonces touch SQLite."""
    tx_u, tx_s = pair["tx_user"], pair["tx_station"]
    sh_u, sh_s = tx_u["sighash32"], tx_s["sighash32"]
    sec_u, pub_st_u, agg_u, sec_s, pub_st_s, agg_s = gen_dual_musig_nonces(
        channel_priv32, pk_user32, sh_u, sh_s, r_u_txu, r_u_txs
    )
    try:
        _, _, s_st_u = musig2_partial_sign_buf(sh_u, channel_priv32, sec_u, agg_u, channel_pubkey32, pk_user32)
        _, _, s_st_s = musig2_partial_sign_buf(sh_s, channel_priv32, sec_s, agg_s, channel_pubkey32, pk_user32)
    finally:
        zero_wipe_bytes(sec_u, sec_s)

    def _state0_view(tx_d, pub_st, agg_n, **extra):
        return musig_nonce_resp(pub_st, agg_n, txid=tx_d["txid"], **unsigned_plan_fields(tx_d), **extra)

    txs_open = {
        "user_pubnonce66_hex": bytes(r_u_txs).hex(),
        "aggnonce66_hex": agg_s.hex(),
        "station_partial_sig_hex": scalar_hex32(s_st_s),
    }
    bundle = {
        "tx_user": _state0_view(tx_u, pub_st_u, agg_u, station_partial_sig_hex=scalar_hex32(s_st_u)),
        "tx_station": _state0_view(tx_s, pub_st_s, agg_s),
        "sovereign_exit_kit": format_sovereign_exit_kit(tx_u, channel_pubkey32),
    }
    return txs_open, bundle


def verify_and_sign_state0_confirm(pair, draft, sig_tx_u64, s_u_txs, pk_user32, channel_pubkey32):
    agg_pk, tx_u, tx_s = pair["agg_pubkey32"], pair["tx_user"], pair["tx_station"]
    if not schnorr_verify(tx_u["sighash32"], agg_pk, bytes(sig_tx_u64)):
        raise ValueError("Combined 2-of-2 signature on your initial recovery transaction failed verification")

    txs_open = draft.get("tx_station_open") if isinstance(draft, dict) else None
    if not isinstance(txs_open, dict):
        raise ValueError("Account open draft signing state is missing — prepare a new account open")

    r_u_txs = parse_strict_hex(txs_open.get("user_pubnonce66_hex"), 66, "Your one-time co-signing code")
    agg_s = parse_strict_hex(txs_open.get("aggnonce66_hex"), 66, "Combined one-time co-signing code")
    _, s_st_s = parse_partial_sig(txs_open.get("station_partial_sig_hex"), "Station partial signature")
    if not musig2_partial_verify(s_u_txs, r_u_txs, pk_user32, channel_pubkey32, agg_s, tx_s["sighash32"]):
        raise ValueError("Your partial signature on the initial Station transaction failed verification")

    sig_tx_s64 = musig2_partial_sig_agg(s_u_txs, s_st_s, agg_s, agg_pk, tx_s["sighash32"])
    return serialize_signed_commitment_pair(tx_u, sig_tx_u64, tx_s, sig_tx_s64)


def parse_2of2_funding_and_balances(
    funding_txid, funding_vout, funding_sats, user_nah, station_nah, min_sats, sats_label
):
    return (
        parse_strict_hex(funding_txid, 32, "Account funding transaction ID").hex(),
        parse_strict_int(funding_vout, "Account funding output number", 0, 65535),
        parse_strict_int(funding_sats, sats_label, min_sats, MAX_CHANNEL_FUNDING_SATS),
        parse_strict_int(user_nah, "Your account nah balance", 0, MAX_CIRCULATING_NAHS),
        parse_strict_int(station_nah, "Station account nah balance", 0, MAX_CIRCULATING_NAHS),
    )


def finalize_2of2_spend_tx(
    version, f_tx, f_vo, f_sats, funding_spk, outputs, edicts, tot_nah, internal_spk
):
    if tot_nah > 0:
        outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))
        verify_nah_conservation_gate(outputs, tot_nah, internal_spk=internal_spk)
    inputs = [(f_tx, int(f_vo), int(f_sats), funding_spk, 0xFFFFFFFD)]
    sh32 = compute_taproot_keypath_sighash(version, inputs, outputs, 0, 0)
    txid, unsigned_hex, vsize = serialize_unsigned_keypath_tx(version, inputs, outputs)
    return {
        "txid": txid,
        "unsigned_hex": unsigned_hex,
        "inputs": inputs,
        "outputs": outputs,
        "sighash32": sh32,
        "vsize": vsize,
    }


def normalize_htlc_spec(htlc_spec):
    if not htlc_spec:
        return None
    direction = str(htlc_spec.get("direction") or "").strip().upper()
    if direction not in ("USER_TO_STATION", "STATION_TO_USER"):
        raise ValueError("Locked-payment direction must be outgoing or incoming")
    raw_ph = htlc_spec.get("payment_hash32")
    if raw_ph is None:
        raw_ph = htlc_spec.get("payment_hash_hex")
    return {
        "direction": direction,
        "amount_nah": parse_strict_int(htlc_spec.get("amount_nah"), "Locked-payment amount", 1, MAX_CIRCULATING_NAHS),
        "payment_hash32": coerce_bytes32(raw_ph, "Payment lock ID"),
        "cltv_expiry": parse_strict_int(htlc_spec.get("cltv_expiry"), "Locked-payment timeout block", RUNE_BLOCK, 10_000_000),
    }


def assert_channel_total_conserved(user_nah, station_nah, htlc_spec, total_nah, prefix="Updated"):
    if int(user_nah) < 0 or int(station_nah) < 0:
        raise ValueError("Account balance cannot become negative")
    h_amt = int(htlc_spec["amount_nah"]) if htlc_spec is not None else 0
    if (int(user_nah) + int(station_nah) + h_amt) != int(total_nah):
        raise ValueError(f"{prefix} 2-of-2 account balances do not conserve total account nah")


def _append_delayed_output(outputs, edicts, out_sats, nah_amt, pk_owner32, pk_defender32, pk_rev32):
    d_spk, d_leaf, d_ctrl, d_mr = build_delayed_taproot(
        pk_owner32, pk_defender32, pk_rev32, CSV_EXIT_BLOCKS
    )
    d_vo = append_nah_output(outputs, edicts, out_sats, d_spk, nah_amt)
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
    vault_spk, user_spk = p2tr_spk(vault_pubkey32), p2tr_spk(pk_user32)

    h_sats = HTLC_CARRIER_SATS if h_spec is not None else 0
    avail_sats = int(f_sats) - COMMIT_BASE_FEE_SATS - P2A_ANCHOR_SATS - h_sats
    st_sats = (
        (INTERNAL_CARRIER_SATS if for_user_holder else STATION_DELAYED_CARRIER_SATS)
        if st_nah > 0 else 0
    )
    u_sats = avail_sats - st_sats
    if u_sats < EXTERNAL_CARRIER_SATS:
        raise ValueError("Account BTC deposit is too small to cover recovery transaction outputs")

    outputs, edicts = init_optional_nah_outputs(tot_nah > 0)
    delayed_meta, station_vout = None, -1

    if for_user_holder:
        delayed_meta = _append_delayed_output(
            outputs, edicts, u_sats, u_nah, pk_user32, channel_pubkey32, u_rev_pub32
        )
        if st_nah > 0:
            station_vout = append_nah_output(outputs, edicts, st_sats, vault_spk, st_nah)
    else:
        if st_nah > 0:
            delayed_meta = _append_delayed_output(
                outputs, edicts, st_sats, st_nah, channel_pubkey32, pk_user32, st_rev_pub32
            )
        append_nah_output(outputs, edicts, u_sats, user_spk, u_nah)

    htlc_meta = None
    if h_spec is not None:
        is_u2s = (h_spec["direction"] == "USER_TO_STATION")
        pk_claim, pk_refund = (channel_pubkey32, pk_user32) if is_u2s else (pk_user32, channel_pubkey32)
        pk_def, pk_rev = (channel_pubkey32, u_rev_pub32) if for_user_holder else (pk_user32, st_rev_pub32)
        holder_claims = (bool(for_user_holder) != is_u2s)
        ht = build_htlc_taproot(
            h_spec["payment_hash32"], h_spec["cltv_expiry"],
            pk_claim, pk_refund, pk_def, pk_rev,
            claim_csv=(HTLC_HOLDER_CSV_BLOCKS if holder_claims else 1),
            timeout_csv=(1 if holder_claims else HTLC_HOLDER_CSV_BLOCKS),
        )
        h_vo = append_nah_output(outputs, edicts, HTLC_CARRIER_SATS, ht["spk"], h_spec["amount_nah"])
        htlc_meta = {
            "vout": h_vo,
            "sats": HTLC_CARRIER_SATS,
            "nah_amount": int(h_spec["amount_nah"]),
            **h_spec,
            **ht,
        }

    p2a_vo = append_nah_output(outputs, edicts, P2A_ANCHOR_SATS, P2A_SPK, 0)
    base_tx = finalize_2of2_spend_tx(
        TRUC_TX_VERSION, f_tx, f_vo, f_sats, funding_spk, outputs, edicts, tot_nah, vault_spk
    )
    return {
        "version": TRUC_TX_VERSION,
        **base_tx,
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
    f_tx, f_vo, f_sats, u_nah, st_nah = parse_2of2_funding_and_balances(
        funding_txid, funding_vout, funding_sats, user_nah, station_nah,
        MIN_CHANNEL_SATS, "Account BTC deposit",
    )
    h_spec = normalize_htlc_spec(htlc_spec)
    agg_x32, funding_spk, funding_addr = derive_2of2_funding_output(pk_user32, channel_pubkey32)
    args = (
        f_tx, f_vo, f_sats, funding_spk, pk_user32, channel_pubkey32,
        vault_pubkey32, u_rev_pub32, st_rev_pub32, u_nah, st_nah, h_spec,
    )
    return {
        "agg_pubkey32": agg_x32,
        "funding_spk": funding_spk,
        "funding_address": funding_addr,
        "tx_user": _build_single_commitment_tx(True, *args),
        "tx_station": _build_single_commitment_tx(False, *args),
    }


def build_channel_row_commitments(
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
    h_spec = (
        {
            "direction": ch_row["htlc_direction"],
            "amount_nah": int(ch_row["htlc_amount_nah"]),
            "payment_hash_hex": ch_row["htlc_hash_hex"],
            "cltv_expiry": int(ch_row["htlc_cltv_expiry"]),
        }
        if int(ch_row["htlc_amount_nah"]) > 0 else None
    )
    return build_channel_row_commitments(
        ch_row, channel_pubkey32, vault_pubkey32, rev_seed32,
        int(ch_row["state_num"]), u_rev32,
        int(ch_row["user_nah"]), int(ch_row["station_nah"]), htlc_spec=h_spec,
    )[0]


def cosign_channel_step_transition(
    ch_snap, step_ctx, new_u_nah, new_st_nah,
    channel_priv32, channel_pubkey32, vault_pubkey32, rev_seed32, htlc_spec=None,
):
    """Verifies safety-lock revocation & co-signs a mirrored 2-of-2 commitment step."""
    sess, prev_u_rev, next_u_rev, s_u_txu, s_u_txs = step_ctx
    cid = ch_snap["channel_id"]
    cur_state = int(ch_snap["state_num"])
    next_state = cur_state + 1
    if int(sess.get("next_state_num", -1)) != next_state:
        raise ValueError(
            f"Another update changed this 2-of-2 account while you were confirming "
            f"(expected step #{next_state}) — refresh your wallet and confirm again"
        )

    h_norm = normalize_htlc_spec(htlc_spec)
    assert_channel_total_conserved(new_u_nah, new_st_nah, h_norm, ch_snap["total_nah"])
    if xonly_pubkey_from_priv(prev_u_rev) != bytes.fromhex(ch_snap["current_user_rev_pub"]):
        raise ValueError("Previous safety-lock secret does not match the current account step")

    pk_user32 = bytes.fromhex(ch_snap["user_pubkey"])
    prev_pair = rebuild_channel_commitments(
        ch_snap, channel_pubkey32, vault_pubkey32, rev_seed32
    )
    rev_outs_json = compact_json(
        extract_revoked_user_outputs(prev_pair["tx_user"], int(ch_snap["station_nah"]))
    )

    prev_st_rev_sec, _ = derive_station_rev_pair(rev_seed32, cid, cur_state)
    new_pair, next_st_rev_pub = build_channel_row_commitments(
        ch_snap, channel_pubkey32, vault_pubkey32, rev_seed32,
        next_state, next_u_rev, new_u_nah, new_st_nah, htlc_spec=h_norm,
    )

    su_ctx, ss_ctx = sess["tx_user"], sess["tx_station"]
    tx_u, tx_s = new_pair["tx_user"], new_pair["tx_station"]
    sh_u, sh_s = tx_u["sighash32"], tx_s["sighash32"]
    if sh_u != su_ctx["sighash32"] or sh_s != ss_ctx["sighash32"]:
        raise ValueError(
            "Prepared payment amounts or timeout block changed after the signing session started — "
            "refresh your quote and try again"
        )

    s_st_u, sig_u64 = verify_and_cosign_musig_ctx(
        su_ctx, s_u_txu, sh_u, pk_user32, channel_priv32, channel_pubkey32,
        "Your partial signature on your updated transaction failed verification",
    )
    _, sig_s64 = verify_and_cosign_musig_ctx(
        ss_ctx, s_u_txs, sh_s, pk_user32, channel_priv32, channel_pubkey32,
        "Your partial signature on the updated Station transaction failed verification",
    )

    signed_u_hex, signed_s_hex = serialize_signed_commitment_pair(tx_u, sig_u64, tx_s, sig_s64)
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
                "station_partial_sig_hex": scalar_hex32(s_st_u),
            },
            "tx_station": {
                "txid": tx_s["txid"],
            },
            "sovereign_exit_kit": format_sovereign_exit_kit(tx_u, channel_pubkey32),
        },
    }


def build_signed_channel_backups(
    clean_user_addr, views, include_raw, now_ts,
    channel_priv32, channel_pubkey32, vault_pubkey32, rev_seed32,
):
    backups = []
    for ch_v in views:
        cid = ch_v["channel_id"]
        pair = rebuild_channel_commitments(
            ch_v, channel_pubkey32, vault_pubkey32, rev_seed32
        )
        entry = {
            **project_channel_fields(ch_v),
            "sovereign_exit_kit": format_sovereign_exit_kit(pair["tx_user"], channel_pubkey32),
            "station_revocation_history": export_station_revocation_history(
                rev_seed32, cid, int(ch_v["state_num"])
            ),
        }
        if include_raw:
            entry["latest_user_tx_hex"] = ch_v["latest_user_tx_hex"]
        backups.append(entry)

    ts = int(now_ts)
    sig_hex = schnorr_sign(
        tagged_protocol_digest(
            CHANNEL_BACKUP_DOMAIN_TAG, "backup",
            clean_user_addr, ts, compact_json(backups, sort_keys=True),
        ),
        channel_priv32,
    ).hex()
    return {
        "user_address": clean_user_addr,
        "station_pubkey_hex": bytes(channel_pubkey32).hex(),
        "exported_at": ts,
        "channel_count": len(backups),
        "channels": backups,
        "backup_sig_hex": sig_hex,
    }


# === 6. ZERO-HEAP-LEAK 0600 MASTER KEYS & STATION IDENTITY ===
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
    _require_master_key32(master32)
    ch_priv = _derive_valid_privkey(master32, f"{MASTER_KEY_DOMAIN_PREFIX}/channel_key")
    v_priv = _derive_valid_privkey(master32, f"{MASTER_KEY_DOMAIN_PREFIX}/vault_key")
    if xonly_pubkey_from_priv(ch_priv) == xonly_pubkey_from_priv(v_priv):
        zero_wipe_bytes(v_priv)
        v_priv = _derive_valid_privkey(master32, f"{MASTER_KEY_DOMAIN_PREFIX}/vault_key_alt")
    rev_seed = bytearray(hmac_sha256(master32, f"{MASTER_KEY_DOMAIN_PREFIX}/revocation_seed".encode("ascii")))
    return ch_priv, v_priv, rev_seed


def _hex_char_to_nibble(b_val):
    if 0x30 <= b_val <= 0x39:
        return b_val - 0x30
    if 0x61 <= b_val <= 0x66:
        return b_val - 0x61 + 10
    if 0x41 <= b_val <= 0x46:
        return b_val - 0x41 + 10
    return -1


def read_raw_master_key32(key_path):
    """Reads a 64-hex-byte 0600 master key file directly into a bytearray without str copies."""
    abs_p = resolve_safe_path(key_path)
    if not os.path.exists(abs_p):
        raise ValueError(f"Station key file not found ({abs_p})")
    raw_buf = bytearray(256)
    fd = os.open(abs_p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        raw_bytes = os.read(fd, 256)
        raw_buf[: len(raw_bytes)] = raw_bytes
        n = len(raw_bytes)
    finally:
        os.close(fd)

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
            hi = _hex_char_to_nibble(raw_buf[s + 2 * idx])
            lo = _hex_char_to_nibble(raw_buf[s + 2 * idx + 1])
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
    """Writes a 32-byte master key as a 64-hex-char 0600 file without Python str copies."""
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
        ch_priv, v_priv, rev_seed = derive_master_subkeys(master32)
    else:
        abs_p = resolve_safe_path(key_path)
        ch_priv = v_priv = rev_seed = None
        if auto_init and not os.path.exists(abs_p):
            gen_m = bytearray(secrets.token_bytes(32))
            try:
                write_raw_master_key32(abs_p, gen_m, exclusive=True)
                ch_priv, v_priv, rev_seed = derive_master_subkeys(gen_m)
            except OSError as exc:
                if exc.errno != errno.EEXIST:
                    raise
            finally:
                zero_wipe_bytes(gen_m)
        if ch_priv is None:
            file_m = read_raw_master_key32(abs_p)
            try:
                ch_priv, v_priv, rev_seed = derive_master_subkeys(file_m)
            finally:
                zero_wipe_bytes(file_m)
    try:
        ch_pk32 = xonly_pubkey_from_priv(ch_priv)
        v_pk32 = xonly_pubkey_from_priv(v_priv)
        return (
            ch_priv, v_priv, rev_seed, ch_pk32, v_pk32,
            encode_bech32m_p2tr(ch_pk32), encode_bech32m_p2tr(v_pk32),
        )
    except BaseException:
        zero_wipe_bytes(ch_priv, v_priv, rev_seed)
        raise


def read_station_identity(key_path="", *, master32=None, auto_init=False):
    ch_priv, v_priv, rev_seed, ch_pk32, _, ch_addr, v_addr = load_station_subkeys_and_addresses(
        key_path, master32=master32, auto_init=auto_init
    )
    zero_wipe_bytes(ch_priv, v_priv, rev_seed)
    return {
        "vault_address": v_addr,
        "channel_station_address": ch_addr,
        "channel_station_pubkey": ch_pk32.hex(),
    }


if __name__ == "__main__":
    print(f"nah_back_keys.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
