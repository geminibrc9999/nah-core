#!/usr/bin/env python3
"""
nah_back_keys.py (v8.0 — Pure-Stdlib Secp256k1, 2-of-2 Keys, Taproot & Runestones)
Zero-dependency elliptic-curve, Schnorr signature, and Bitcoin timechain
consensus foundation for the nah Micro-Bank Station (Rune 946855:118 —
NAH•SOVEREIGN•DIAMOND): precomputed-window secp256k1 arithmetic, BIP-350
Bech32m bc1p addresses, BIP-340 Schnorr signatures, sorted 2-party x-only
BIP-327 MuSig2 co-signing with zero-heap-copy secret-nonce wiping, 0-wait
keypath breach-tweaked BIP-341/342 delayed and locked-payment script trees,
48-bit dyadic shachain safety-lock trees, SegWit v2/v3 (BIP-431 TRUC)
serialization and midstate sighashes, 83-byte-standard ord Runestone encoding
with exact tag-consumption, supply-overflow, remainder-cap, and conservation
gates, 0600 master key derivation, and NAHBKP80 backup sealing.
"""

import errno
import hashlib
import hmac
import os
import secrets
import time

# ==============================================================================
# IMMUTABLE PROTOCOL & TIMECHAIN CONSENSUS CONSTANTS
# ==============================================================================
STATION_VERSION = "8.0"
PROTOCOL_TAG_V = "v80"
SQLITE_SCHEMA_VERSION = 800

RUNE_BLOCK = 946_855
RUNE_TX = 118
MAX_CIRCULATING_NAHS = 85_300_000_000_000
MAX_SATS_SUPPLY = 2_100_000_000_000_000
SHACHAIN_MAX_INDEX = (1 << 48) - 1
MAX_OP_RETURN_RELAY_BYTES = 83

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

MIN_CHANNEL_SATS = 3_000
MAX_CHANNEL_FUNDING_SATS = 100_000_000
MIN_CLOSE_FEE_SATS = 22
MIN_WITHDRAW_FEE_SATS = 30
MIN_USER_SAT_UTXO = 1_000
MAX_SAFE_FEE_SATS = 500_000
MIN_RELAY_FEERATE_SAT_VB = 0.1
MAX_FEERATE_SAT_VB = 1_000.0
USER_FEE_JITTER_RATIO = 0.85

MIN_L1_CONFIRMATIONS = 3
QUORUM_MAX_TIP_DELTA_BLOCKS = 2
MAX_CONSENSUS_TX_HEX_BYTES = 800_000

CSV_EXIT_BLOCKS = 1_008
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
OFFCHAIN_SETTLE_CLTV_BUFFER = 36
HTLC_STATION_BROADCAST_LEAD_BLOCKS = 18
HTLC_URGENT_BOOST_LEAD_BLOCKS = 36
BRIDGE_PICKUP_TTL_SECONDS = 120

SEALED_BACKUP_MAGIC = b"NAHBKP80"
SEALED_BACKUP_AAD = b"nah-station-sealed-backup-v8.0"
MIN_PASSPHRASE_CHARS = 12
L1_BEACON_MAGIC = b"NAH1"

POR_LEAF_BLIND_TAG = b"nah/por_blind/v7"
POR_LEAF_HASH_TAG = "nah/por_leaf/v7"
POR_NODE_HASH_TAG = "nah/por_node/v7"
POR_ROOT_DOMAIN_TAG = "nah/por_root/v7"
VAULT_BIND_DOMAIN_TAG = "nah/vault_bind/v7"
STATION_AUTH_DOMAIN_TAG = "nah/station_auth/v7"
PAYMENT_RECEIPT_DOMAIN_TAG = "nah/payment_receipt/v7"
HTLC_INVOICE_DOMAIN_TAG = "nah/htlc_invoice/v7"
HTLC_LOCK_ACK_DOMAIN_TAG = "nah/htlc_lock_ack/v7"
PEER_ANNOUNCE_DOMAIN_TAG = "nah/peer_announce/v7"
BRIDGE_QUOTE_DOMAIN_TAG = "nah/bridge_quote/v7"
CHANNEL_BACKUP_DOMAIN_TAG = "nah/channel_backup/v7"

AUTH_MAX_PAST_SKEW_SEC = 180
AUTH_MAX_FUTURE_SKEW_SEC = 60
PEER_ANNOUNCE_TTL_SEC = 900
POR_ROOT_MAX_CACHE_AGE_SEC = 60
INVOICE_MAX_TTL_SEC = 86_400
BRIDGE_QUOTE_MAX_TTL_SEC = 3_600

TERMINAL_CHANNEL_STATUSES = frozenset((
    "CLOSED", "FORCE_CLOSED", "BREACH_CONFIRMED", "INVALID_FUNDING",
))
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
# CONFIGURABLE DEFAULTS & TREASURY BOUNDS
# ==============================================================================
DEFAULT_ENV_FILE = "nah_station.env"
DEFAULT_EXPLORER_API = "https://api.nahkahmotors.com"
DEFAULT_COLD_WALLET_URL = "https://nahkahmotors.com"
DEFAULT_SEED_PEERS = ("https://station.nahkahmotors.com",)
DEFAULT_AUTO_ANNOUNCE_BEACON = False

DEFAULT_SEND_FEE_PPM = 1
MAX_SEND_FEE_PPM = 50_000
DEFAULT_DUAL_OPEN_FEE_SATS = 330
MAX_DUAL_OPEN_FEE_SATS = 50_000
DEFAULT_L1_EXIT_FEE_SATS = 330
MAX_L1_EXIT_FEE_SATS = 50_000
DEFAULT_HTLC_HOLD_FEE_NAH = 1
MAX_HTLC_HOLD_FEE_NAH = 1_000_000
DEFAULT_MAX_BRIDGE_JAM_FEE_NAH = 100_000

DEFAULT_SPONSORED_NAH_PER_KSAT = 0
MAX_SPONSORED_NAH_PER_KSAT = 10_000_000_000
DEFAULT_SPONSORED_MAX_FEERATE = 25.0
SPONSORED_WITHDRAW_COOLDOWN_SECONDS = 15
SURGE_BASE_BPS = 10_000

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

VAULT_EMERGENCY_SATS = 50_000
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

MAX_SPLIT_PACKETS = 7
MAX_CONSOLIDATE_INPUTS = 12
MAX_TREASURY_SWEEP_INPUTS = 12
MAX_VAULT_INPUTS_PER_WITHDRAW = 12
MAX_USER_SAT_INPUTS_PER_WITHDRAW = 4
MAX_WITHDRAW_CHANGE_PACKETS = 2
MAX_P2A_SAT_INPUTS = 2
MAX_VAULT_MEMPOOL_DEPTH = 4
REORG_DEMOTED_MEMPOOL_DEPTH = 999
MAX_SNAPSHOT_WALK_HOPS = 32
SNAPSHOT_NONCE_JUMP = 1_024
SNAPSHOT_RESTORE_HOLD_SECONDS = 86_400
UNCLAIMED_INFLOW_SWEEP_HOLD_SECONDS = 7 * 86_400

DEFAULT_MIN_PEER_BOND_NAHS = 100_000_000
DEFAULT_MIN_PEER_BOND_SATS = 50_000
PEER_BOND_FEE_CUSHION_SATS = 2_500
DEFAULT_PEER_GOSSIP_INTERVAL_SEC = 120
DEFAULT_MAX_TRACKED_PEERS = 25_000
DEFAULT_MAX_STICKY_PEERS = 32
DEFAULT_PEERS_PAGE_LIMIT = 100
MAX_PEERS_PAGE_LIMIT = 250
MAX_BOND_UTXO_HINTS = 16
DEFAULT_MAX_TRACKED_BRIDGES = 5_000
DEFAULT_MAX_BRIDGES_PER_DEST = 16
DEFAULT_MAX_BRIDGES_PER_ADDRESS = 8

# ==============================================================================
# SECP256K1 CURVE PARAMETERS & PRECOMPUTED GENERATOR TABLE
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
_MAX_U128 = (1 << 128) - 1
_MAX_U64 = (1 << 64) - 1
_MAX_U32 = (1 << 32) - 1
_OS_ROOT_SYMLINKS = frozenset(("/tmp", "/var", "/etc", "/var/run"))


# === 1. MEMORY WIPING, STRICT PARSERS, STREAMING HASHES & FILE SAFETY ===
def zero_wipe_bytes(buf):
    """Overwrites a mutable bytearray or writable memoryview with zeroes in place."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0
    elif isinstance(buf, memoryview) and not buf.readonly:
        buf[:] = b"\x00" * len(buf)


def _hmac_sha256_obj(key_buf, msg_bytes=b""):
    """Creates an HMAC-SHA256 context without allocating immutable bytes copies of keys."""
    if isinstance(key_buf, (bytes, bytearray)):
        return hmac.new(key_buf, msg_bytes, hashlib.sha256)
    tmp_k = bytearray(key_buf)
    try:
        return hmac.new(tmp_k, msg_bytes, hashlib.sha256)
    finally:
        zero_wipe_bytes(tmp_k)


def hmac_sha256(key_buf, msg_bytes=b""):
    """Computes a 32-byte HMAC-SHA256 digest without leaking mutable key buffers."""
    return _hmac_sha256_obj(key_buf, msg_bytes).digest()


def assert_not_symlink(path):
    """Rejects symlinked files or parent directories (permitting standard OS root symlinks like /tmp and /var)."""
    raw = str(path or "").strip()
    if not raw or raw == ":memory:":
        return
    expanded = os.path.expanduser(raw)
    stripped = expanded.rstrip(os.sep) or expanded
    if os.path.islink(expanded) or os.path.islink(stripped):
        raise ValueError(f"Symbolic links are not allowed for Station files ({raw})")
    cur = os.path.abspath(stripped)
    if os.path.islink(cur):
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


def atomic_write_0600(path, data_bytes, strict_chmod=True):
    """Atomically writes data_bytes to path via an O_EXCL 0600 sibling temp file."""
    abs_p = os.path.abspath(os.path.expanduser(str(path).strip()))
    assert_not_symlink(abs_p)
    p_dir = os.path.dirname(abs_p) or "."
    os.makedirs(p_dir, mode=0o700, exist_ok=True)
    tmp_p = os.path.join(p_dir, f".tmp.{os.path.basename(abs_p)}.{os.getpid()}.{secrets.token_hex(6)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_p, flags, 0o600)
    try:
        try:
            mv = memoryview(data_bytes)
            off = 0
            while off < len(mv):
                off += os.write(fd, mv[off:])
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(tmp_p, 0o600)
        except OSError:
            if strict_chmod and os.name == "posix":
                raise
        os.replace(tmp_p, abs_p)
    except BaseException:
        try:
            if os.path.exists(tmp_p):
                os.unlink(tmp_p)
        except OSError:
            pass
        raise


def is_hex64(val):
    if not isinstance(val, str):
        return False
    s = val.strip()
    return len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)


def parse_strict_hex(val, expected_bytes, field_name="Value"):
    if not isinstance(val, str):
        raise ValueError(f"{field_name} must be a {int(expected_bytes) * 2}-character hexadecimal string")
    clean = val.strip()
    exp_len = int(expected_bytes) * 2
    if len(clean) != exp_len or any(c not in "0123456789abcdefABCDEF" for c in clean):
        raise ValueError(f"{field_name} must be {exp_len} hexadecimal characters")
    return bytes.fromhex(clean)


def coerce_bytes32(val, field_name="Value"):
    """Coerces a 32-byte buffer or 64-character hexadecimal string into 32 immutable bytes."""
    if isinstance(val, (bytes, bytearray, memoryview)):
        b = bytes(val)
        if len(b) != 32:
            raise ValueError(f"{field_name} must be 32 bytes")
        return b
    return parse_strict_hex(val, 32, field_name)


def parse_strict_int(val, field_name="Value", min_val=None, max_val=None):
    if isinstance(val, bool) or val is None:
        raise ValueError(f"{field_name} must be a whole number")
    if isinstance(val, int):
        out = val
    elif isinstance(val, str):
        s = val.strip()
        if not s or (s[0] == "-" and not s[1:].isdigit()) or (s[0] != "-" and not s.isdigit()):
            raise ValueError(f"{field_name} must be a whole number")
        out = int(s, 10)
    else:
        raise ValueError(f"{field_name} must be a whole number")
    if min_val is not None and out < int(min_val):
        raise ValueError(f"{field_name} must be at least {int(min_val):,}")
    if max_val is not None and out > int(max_val):
        raise ValueError(f"{field_name} cannot exceed {int(max_val):,}")
    return out


def confirmed_depth(block_height, tip_height):
    bh, th = int(block_height or 0), int(tip_height or 0)
    if bh < RUNE_BLOCK or th < bh:
        return 0
    return th - bh + 1


def sha256(data):
    return hashlib.sha256(data).digest()


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def tagged_hash(tag, *chunks):
    """Computes BIP-340 domain-separated SHA256(SHA256(tag)||SHA256(tag)||...) without copying buffers."""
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


# === 2. PURE-STDLIB SECP256K1, BECH32M, BIP-340 SCHNORR & BIP-327 MUSIG2 ===
def _jac_double(pt):
    if pt is None or pt[1] == 0:
        return None
    x1, y1, z1 = pt
    ysq = (y1 * y1) % _P
    s = (4 * x1 * ysq) % _P
    m = (3 * x1 * x1) % _P
    x3 = (m * m - 2 * s) % _P
    y3 = (m * (s - x3) - 8 * ysq * ysq) % _P
    z3 = (2 * y1 * z1) % _P
    return (x3, y3, z3)


def _jac_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    z1z1 = (z1 * z1) % _P
    z2z2 = (z2 * z2) % _P
    u1 = (x1 * z2z2) % _P
    u2 = (x2 * z1z1) % _P
    s1 = (y1 * z2 * z2z2) % _P
    s2 = (y2 * z1 * z1z1) % _P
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
    u2 = (ax * z1z1) % _P
    s2 = (ay * z1 * z1z1) % _P
    if x1 == u2:
        return _jac_double(p1) if y1 == s2 else None
    h = (u2 - x1) % _P
    hh = (h * h) % _P
    i = (4 * hh) % _P
    j = (h * i) % _P
    r = (2 * (s2 - y1)) % _P
    v = (x1 * i) % _P
    x3 = (r * r - j - 2 * v) % _P
    y3 = (r * (v - x3) - 2 * y1 * j) % _P
    z3 = (2 * z1 * h) % _P
    return (x3, y3, z3)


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
    acc = None
    ax, ay = pt
    cur = (ax, ay, 1)
    while k:
        if k & 1:
            acc = _jac_add(acc, cur)
        cur = _jac_double(cur)
        k >>= 1
    return _to_affine(acc)


def _build_g_table():
    windows = []
    base = (_GX, _GY, 1)
    for _ in range(64):
        row = [None] * 16
        cur = None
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
    acc = None
    win_idx = 0
    while k:
        nib = k & 0x0F
        if nib:
            ap = _G_WINDOWS[win_idx][nib]
            acc = _jac_add_affine(acc, ap[0], ap[1])
        k >>= 4
        win_idx += 1
    return _to_affine(acc)


def lift_x(x32):
    if not isinstance(x32, (bytes, bytearray, memoryview)) or len(x32) != 32:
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
    if not isinstance(b33, (bytes, bytearray, memoryview)) or len(b33) != 33:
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
    if not isinstance(priv32, (bytes, bytearray, memoryview)) or len(priv32) != 32:
        raise ValueError(err_msg)
    d0 = int.from_bytes(priv32, "big")
    if not (1 <= d0 < _N):
        raise ValueError(err_msg)
    pt = _g_mul(d0)
    d_even = d0 if (pt[1] & 1) == 0 else (_N - d0)
    return d_even, pt[0].to_bytes(32, "big")


def xonly_pubkey_from_priv(priv32):
    _, pk32 = _even_y_keypair(priv32, "Private key must be 32 valid secp256k1 bytes")
    return pk32


def p2tr_spk(xonly_pk32):
    return b"\x51\x20" + coerce_bytes32(xonly_pk32, "Taproot public key")


def _bech32_polymod(values):
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        if b & 1:
            chk ^= 0x3B6A57B2
        if b & 2:
            chk ^= 0x26508E6D
        if b & 4:
            chk ^= 0x1EA119FA
        if b & 8:
            chk ^= 0x3D4233DD
        if b & 16:
            chk ^= 0x2A1462B3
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


def decode_p2tr_address(addr, expected_hrp="bc"):
    if not isinstance(addr, str):
        return None
    s = addr.strip()
    if not (14 <= len(s) <= 90) or (s.lower() != s and s.upper() != s):
        return None
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or (pos + 7) > len(s):
        return None
    hrp = s[:pos]
    if hrp != expected_hrp:
        return None
    data = []
    for ch in s[pos + 1 :]:
        w = _BECH32_MAP.get(ch)
        if w is None:
            return None
        data.append(w)
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data) != _BECH32M_CONST:
        return None
    words = data[:-6]
    if not words or words[0] != 1:
        return None
    prog = _convertbits(words[1:], 5, 8, pad=False)
    if prog is None or len(prog) != 32:
        return None
    pk32 = bytes(prog)
    return pk32 if lift_x(pk32) is not None else None


def normalize_p2tr_address(addr, field_name="Wallet address"):
    if not isinstance(addr, str) or decode_p2tr_address(addr) is None:
        raise ValueError(f"{field_name} must be a valid bc1p Bitcoin address")
    return addr.strip().lower()


def _derive_nums_p2tr(seed_label):
    for ctr in range(256):
        cand = tagged_hash("nah/nums/v7", f"{seed_label}|{ctr}".encode("ascii"))
        if lift_x(cand) is not None:
            return cand, p2tr_spk(cand), encode_bech32m_p2tr(cand)
    raise RuntimeError("Unspendable directory address derivation failed")


_, BEACON_SPK, BEACON_ADDRESS = _derive_nums_p2tr("NAH_STATION_DIRECTORY_BEACON")
_, _, DEFAULT_COLD_ADDRESS = _derive_nums_p2tr("NAH_STATION_DEFAULT_COLD_WALLET")


def validate_distinct_user_p2tr(addr, forbidden_addrs=(), field_name="Wallet address"):
    clean = normalize_p2tr_address(addr, field_name)
    blocked = {BEACON_ADDRESS}
    for fa in (forbidden_addrs or ()):
        if isinstance(fa, str) and fa.strip():
            blocked.add(fa.strip().lower())
    if clean in blocked:
        raise ValueError(f"{field_name} must be a personal bc1p wallet address, not a Station or directory address")
    return clean


def parse_optional_user_p2tr(addr, forbidden_addrs=(), field_name="Wallet address"):
    if addr is None or (isinstance(addr, str) and not addr.strip()):
        return ""
    return validate_distinct_user_p2tr(addr, forbidden_addrs, field_name)


def schnorr_sign(msg32, priv32, aux_rand32=None):
    if not isinstance(msg32, (bytes, bytearray, memoryview)) or len(msg32) != 32:
        raise ValueError("Signature message must be 32 bytes")
    d, pk_b = _even_y_keypair(priv32, "Invalid signing key")
    aux = aux_rand32 if aux_rand32 is not None else (b"\x00" * 32)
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
    e = int.from_bytes(tagged_hash("BIP0340/challenge", r_b, pk_b, msg32), "big") % _N
    sig = r_b + ((k + e * d) % _N).to_bytes(32, "big")
    if not schnorr_verify(msg32, pk_b, sig):
        raise RuntimeError("Generated signature failed self-verification")
    return sig


def schnorr_verify(msg32, pubkey32, sig64):
    if (
        not isinstance(msg32, (bytes, bytearray, memoryview)) or len(msg32) != 32
        or not isinstance(pubkey32, (bytes, bytearray, memoryview)) or len(pubkey32) != 32
        or not isinstance(sig64, (bytes, bytearray, memoryview)) or len(sig64) != 64
    ):
        return False
    p_pt = lift_x(pubkey32)
    if p_pt is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= _P or s >= _N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32], pubkey32, msg32), "big") % _N
    s_g = _g_mul(s)
    e_p = _point_mul((p_pt[0], _P - p_pt[1]), e)
    r_pt = _point_add(s_g, e_p)
    return r_pt is not None and (r_pt[1] & 1) == 0 and r_pt[0] == r


def musig2_key_agg(pk_a32, pk_b32):
    """Aggregates two sorted 32-byte x-only Taproot keys using the Station v8.0 32-byte x-only KeyAgg transcript."""
    a_b, b_b = bytes(pk_a32), bytes(pk_b32)
    if a_b == b_b:
        raise ValueError("2-of-2 account keys must be two different public keys")
    pa, pb = lift_x(a_b), lift_x(b_b)
    if pa is None or pb is None:
        raise ValueError("Invalid 2-of-2 public key")
    p0, p1 = (a_b, b_b) if a_b < b_b else (b_b, a_b)
    l_hash = tagged_hash("KeyAgg list", p0, p1)
    c0 = int.from_bytes(tagged_hash("KeyAgg coefficient", l_hash, p0), "big") % _N
    c1 = 1
    pt0 = pa if p0 == a_b else pb
    pt1 = pb if p0 == a_b else pa
    q_pt = _point_add(_point_mul(pt0, c0), pt1)
    if q_pt is None:
        raise ValueError("Combined 2-of-2 public key is invalid")
    q_x = q_pt[0].to_bytes(32, "big")
    q_parity = q_pt[1] & 1
    coeff_a, coeff_b = (c0, c1) if p0 == a_b else (c1, c0)
    return q_x, q_parity, coeff_a, coeff_b


def derive_2of2_funding_output(pk_user32, channel_pubkey32):
    """Derives (agg_pubkey32, funding_spk, funding_address) for a sorted 2-of-2 Taproot account."""
    agg_x32, _, _, _ = musig2_key_agg(pk_user32, channel_pubkey32)
    return agg_x32, p2tr_spk(agg_x32), encode_bech32m_p2tr(agg_x32)


def validate_distinct_pubnonces(pn_a66, pn_b66):
    a, b = bytes(pn_a66), bytes(pn_b66)
    if len(a) != 66 or len(b) != 66 or a == b:
        raise ValueError("One-time co-signing codes for your transaction and the Station transaction must be distinct")
    pts = [
        _decode_cpoint33(a[:33], allow_inf=False),
        _decode_cpoint33(a[33:], allow_inf=False),
        _decode_cpoint33(b[:33], allow_inf=False),
        _decode_cpoint33(b[33:], allow_inf=False),
    ]
    if len(set(pts)) != 4:
        raise ValueError("One-time co-signing codes must be fresh and distinct")


def musig2_nonce_gen_buf(priv32, msg32=b"", other_pk32=b""):
    pk_b = xonly_pubkey_from_priv(priv32)
    rand32 = bytearray(secrets.token_bytes(32))
    try:
        k1 = (int.from_bytes(tagged_hash("MuSig/nonce", rand32, priv32, pk_b, msg32, other_pk32, b"\x01"), "big") % (_N - 1)) + 1
        k2 = (int.from_bytes(tagged_hash("MuSig/nonce", rand32, priv32, pk_b, msg32, other_pk32, b"\x02"), "big") % (_N - 1)) + 1
    finally:
        zero_wipe_bytes(rand32)
    sec_buf = bytearray(64)
    sec_buf[:32] = k1.to_bytes(32, "big")
    sec_buf[32:] = k2.to_bytes(32, "big")
    pub66 = _encode_cpoint33(_g_mul(k1)) + _encode_cpoint33(_g_mul(k2))
    return sec_buf, pub66


def musig2_nonce_agg(pn_a66, pn_b66):
    a, b = bytes(pn_a66), bytes(pn_b66)
    if len(a) != 66 or len(b) != 66 or a == b:
        raise ValueError("Invalid or duplicate one-time co-signing codes")
    r1 = _point_add(_decode_cpoint33(a[:33]), _decode_cpoint33(b[:33]))
    r2 = _point_add(_decode_cpoint33(a[33:]), _decode_cpoint33(b[33:]))
    return _encode_cpoint33(r1) + _encode_cpoint33(r2)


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
    e = int.from_bytes(tagged_hash("BIP0340/challenge", r_x, q_x32, msg32), "big") % _N
    return b_coeff, r_x, g_r, e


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
    q_x, q_par, c_self, _ = musig2_key_agg(signer_pk32, other_pk32)
    b_coeff, _, g_r, e = _musig2_session_ctx(aggnonce66, q_x, msg32)
    g_acc = 1 if q_par == 0 else (_N - 1)
    s_part = (g_r * k1 + g_r * b_coeff * k2 + e * c_self * g_acc * d_even) % _N
    return q_x, (g_r == 1), s_part


def musig2_partial_verify(s_partial_int, signer_pubnonce66, signer_pk32, other_pk32, aggnonce66, msg32):
    try:
        s_i = int(s_partial_int)
        if not (0 <= s_i < _N) or len(signer_pubnonce66) != 66:
            return False
        r1_i = _decode_cpoint33(signer_pubnonce66[:33])
        r2_i = _decode_cpoint33(signer_pubnonce66[33:])
        q_x, q_par, c_signer, _ = musig2_key_agg(signer_pk32, other_pk32)
        b_coeff, _, g_r, e = _musig2_session_ctx(aggnonce66, q_x, msg32)
        g_acc = 1 if q_par == 0 else (_N - 1)
        r_i = _point_mul(_point_add(r1_i, _point_mul(r2_i, b_coeff)), g_r)
        p_term = _point_mul(lift_x(signer_pk32), (e * c_signer * g_acc) % _N)
        return _g_mul(s_i) == _point_add(r_i, p_term)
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


# === 3. 48-BIT SHACHAIN SAFETY-LOCK TREE & TAPROOT BREACH/RECOVERY SCRIPTS ===
def _shachain_root(rev_seed32, channel_id):
    cid = str(channel_id).strip().lower()
    return hmac_sha256(rev_seed32, f"nah/shachain/{PROTOCOL_TAG_V}|{cid}".encode("ascii"))


def _shachain_descend(seed32, idx48, start_depth=0, end_depth=48, clamp_scalar=False):
    cur = bytes(seed32)
    idx_i = int(idx48)
    for d in range(int(start_depth), int(end_depth)):
        bit = (idx_i >> (47 - d)) & 1
        cur = tagged_hash("nah/shachain/step", cur, bytes([d, bit]))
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
    root = _shachain_root(rev_seed32, channel_id)
    nodes = []
    for bit_pos in range(47, -1, -1):
        if ((limit >> bit_pos) & 1) == 0:
            continue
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


def _revocation_internal_key(pk_defender32, pk_rev32):
    p_def, p_rev = lift_x(pk_defender32), lift_x(pk_rev32)
    if p_def is None or p_rev is None:
        raise ValueError("Invalid account-protection or safety-lock public key")
    c_def = (int.from_bytes(tagged_hash("nah/rev_key/def", pk_defender32, pk_rev32), "big") % (_N - 1)) + 1
    c_rev = (int.from_bytes(tagged_hash("nah/rev_key/rev", pk_defender32, pk_rev32), "big") % (_N - 1)) + 1
    p_int = _point_add(_point_mul(p_def, c_def), _point_mul(p_rev, c_rev))
    if p_int is None:
        raise ValueError("Combined breach-protection key is invalid")
    return p_int[0].to_bytes(32, "big"), c_def, c_rev


def _finalize_taproot_output(internal_x32, merkle_root32):
    p_int = lift_x(internal_x32)
    tweak = int.from_bytes(tagged_hash("TapTweak", internal_x32, merkle_root32), "big") % _N
    q_pt = _point_add(p_int, _g_mul(tweak))
    if q_pt is None:
        raise ValueError("Derived Bitcoin output address key is invalid")
    q_x = q_pt[0].to_bytes(32, "big")
    q_par = q_pt[1] & 1
    return p2tr_spk(q_x), q_par


def derive_taproot_breach_privkey(defender_priv32, rev_secret32, merkle_root32):
    """Derives a zero-wipeable 0-wait Taproot keypath confiscation private key."""
    if not isinstance(merkle_root32, (bytes, bytearray, memoryview)) or len(merkle_root32) != 32:
        raise ValueError("Recovery script summary must be 32 bytes")
    d_def, pk_def = _even_y_keypair(defender_priv32, "Invalid breach recovery private key")
    d_rev, pk_rev = _even_y_keypair(rev_secret32, "Invalid breach recovery private key")
    int_x32, c_def, c_rev = _revocation_internal_key(pk_def, pk_rev)
    d_int = (c_def * d_def + c_rev * d_rev) % _N
    pt_int = _g_mul(d_int)
    if (pt_int[1] & 1) == 1:
        d_int = _N - d_int
    tweak = int.from_bytes(tagged_hash("TapTweak", int_x32, merkle_root32), "big") % _N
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
    # <csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <pk_owner32> OP_CHECKSIG
    leaf = _push_script_num(csv_i) + b"\xb2\x75\x20" + bytes(pk_owner32) + b"\xac"
    mr = _tapleaf_hash(leaf)
    int_x32, _, _ = _revocation_internal_key(pk_defender32, pk_rev32)
    spk, q_par = _finalize_taproot_output(int_x32, mr)
    ctrl = bytes([0xC0 | q_par]) + int_x32
    return spk, leaf, ctrl, mr


def build_htlc_taproot(payment_hash32, cltv_expiry, pk_claim32, pk_refund32, pk_defender32, pk_rev32):
    ph = bytes(payment_hash32)
    if len(ph) != 32 or lift_x(pk_claim32) is None or lift_x(pk_refund32) is None:
        raise ValueError("Invalid locked-payment ID or public key")
    cltv_i = parse_strict_int(cltv_expiry, "Locked-payment timeout block", RUNE_BLOCK, 10_000_000)
    claim_csv, timeout_csv = 1, 1
    # Success: OP_SIZE <32> OP_EQUALVERIFY OP_SHA256 <ph32> OP_EQUALVERIFY <1> OP_CSV OP_DROP <pk_claim32> OP_CHECKSIG
    script_s = (
        b"\x82" + _push_script_num(32) + b"\x88\xa8\x20" + ph + b"\x88"
        + _push_script_num(claim_csv) + b"\xb2\x75\x20" + bytes(pk_claim32) + b"\xac"
    )
    # Timeout: <cltv> OP_CLTV OP_DROP <1> OP_CSV OP_DROP <pk_refund32> OP_CHECKSIG
    script_t = (
        _push_script_num(cltv_i) + b"\xb1\x75"
        + _push_script_num(timeout_csv) + b"\xb2\x75\x20" + bytes(pk_refund32) + b"\xac"
    )
    lh_s, lh_t = _tapleaf_hash(script_s), _tapleaf_hash(script_t)
    lo, hi = (lh_s, lh_t) if lh_s <= lh_t else (lh_t, lh_s)
    mr = tagged_hash("TapBranch", lo, hi)
    int_x32, _, _ = _revocation_internal_key(pk_defender32, pk_rev32)
    spk, q_par = _finalize_taproot_output(int_x32, mr)
    hdr = bytes([0xC0 | q_par]) + int_x32
    return {
        "spk": spk,
        "merkle_root": mr,
        "claim_csv_blocks": claim_csv,
        "timeout_csv_blocks": timeout_csv,
        "script_success": script_s,
        "ctrl_success": hdr + lh_t,
        "script_timeout": script_t,
        "ctrl_timeout": hdr + lh_s,
    }


def format_sovereign_exit_kit(tx_user_dict, station_pubkey32):
    dm = tx_user_dict["delayed_meta"]
    hm = tx_user_dict.get("htlc_meta")
    htlc_kit = None
    if hm is not None:
        htlc_kit = {
            "vout": int(hm["vout"]),
            "sats": int(hm["sats"]),
            "nah_amount": int(hm["nah_amount"]),
            "direction": hm["direction"],
            "payment_hash_hex": hm["payment_hash32"].hex(),
            "cltv_expiry": int(hm["cltv_expiry"]),
            "claim_csv_blocks": int(hm["claim_csv_blocks"]),
            "timeout_csv_blocks": int(hm["timeout_csv_blocks"]),
            "spk_hex": hm["spk"].hex(),
            "script_success_hex": hm["script_success"].hex(),
            "ctrl_success_hex": hm["ctrl_success"].hex(),
            "script_timeout_hex": hm["script_timeout"].hex(),
            "ctrl_timeout_hex": hm["ctrl_timeout"].hex(),
        }
    return {
        "tx_user_txid": tx_user_dict["txid"],
        "version": int(tx_user_dict.get("version", TRUC_TX_VERSION)),
        "p2a_vout": int(tx_user_dict["p2a_vout"]),
        "p2a_sats": int(tx_user_dict["p2a_sats"]),
        "csv_exit_blocks": CSV_EXIT_BLOCKS,
        "station_pubkey_hex": bytes(station_pubkey32).hex(),
        "delayed_output": {
            "vout": int(dm["vout"]),
            "sats": int(dm["sats"]),
            "nah_amount": int(dm["nah_amount"]),
            "spk_hex": dm["spk"].hex(),
            "leaf_script_hex": dm["leaf_script"].hex(),
            "ctrl_block_hex": dm["ctrl_block"].hex(),
            "merkle_root_hex": dm["merkle_root"].hex(),
        },
        "htlc_output": htlc_kit,
    }


# === 4. SEGWIT SERIALIZER, PARSER, MIDSTATE SIGHASHES & ORD RUNESTONES ===
def _read_varint(buf, offset):
    if offset >= len(buf):
        raise ValueError("Unexpected end of transaction data")
    b0 = buf[offset]
    if b0 < 0xFD:
        return b0, offset + 1
    if b0 == 0xFD:
        if offset + 3 > len(buf):
            raise ValueError("Truncated transaction data length")
        v = int.from_bytes(buf[offset + 1 : offset + 3], "little")
        if v < 0xFD:
            raise ValueError("Malformed transaction data length")
        return v, offset + 3
    if b0 == 0xFE:
        if offset + 5 > len(buf):
            raise ValueError("Truncated transaction data length")
        v = int.from_bytes(buf[offset + 1 : offset + 5], "little")
        if v <= 0xFFFF:
            raise ValueError("Malformed transaction data length")
        return v, offset + 5
    if offset + 9 > len(buf):
        raise ValueError("Truncated transaction data length")
    v = int.from_bytes(buf[offset + 1 : offset + 9], "little")
    if v <= 0xFFFFFFFF:
        raise ValueError("Malformed transaction data length")
    return v, offset + 9


def _serialize_tx_parts(version, inputs, outputs, witnesses=None, locktime=0):
    ver_b = int(version).to_bytes(4, "little", signed=True)
    in_parts = [_encode_varint(len(inputs))]
    for inp in inputs:
        tx_le = bytes.fromhex(str(inp[0]).strip())[::-1]
        vo_b = int(inp[1]).to_bytes(4, "little")
        seq = int(inp[4]) if len(inp) >= 5 else int(inp[2])
        in_parts.append(tx_le + vo_b + b"\x00" + seq.to_bytes(4, "little"))
    in_b = b"".join(in_parts)

    out_parts = [_encode_varint(len(outputs))]
    for val, spk in outputs:
        spk_b = bytes(spk)
        out_parts.append(int(val).to_bytes(8, "little") + _encode_varint(len(spk_b)) + spk_b)
    out_b = b"".join(out_parts)
    lt_b = int(locktime).to_bytes(4, "little")
    base_raw = ver_b + in_b + out_b + lt_b

    has_wit = bool(witnesses and any(len(w) > 0 for w in witnesses))
    if not has_wit:
        return base_raw, base_raw
    if len(witnesses) != len(inputs):
        raise ValueError("Transaction signature count does not match input count")
    wit_parts = []
    for w_stack in witnesses:
        wit_parts.append(_encode_varint(len(w_stack)))
        for item in w_stack:
            ib = bytes(item)
            wit_parts.append(_encode_varint(len(ib)) + ib)
    full_raw = ver_b + b"\x00\x01" + in_b + out_b + b"".join(wit_parts) + lt_b
    return base_raw, full_raw


def serialize_tx(version, inputs, outputs, witnesses=None, locktime=0):
    base_raw, full_raw = _serialize_tx_parts(version, inputs, outputs, witnesses, locktime)
    txid = sha256d(base_raw)[::-1].hex()
    return txid, full_raw.hex()


def compute_tx_vsize(version, inputs, outputs, witnesses=None, locktime=0):
    base_raw, full_raw = _serialize_tx_parts(version, inputs, outputs, witnesses, locktime)
    weight = len(base_raw) * 3 + len(full_raw)
    return (weight + 3) // 4


def parse_raw_segwit_tx(raw_hex, consensus_permissive=False):
    if not isinstance(raw_hex, str):
        raise ValueError("Signed transaction must be a hexadecimal string")
    clean = raw_hex.strip()
    if len(clean) < 20 or len(clean) > MAX_CONSENSUS_TX_HEX_BYTES or (len(clean) % 2) != 0:
        raise ValueError("Invalid signed transaction length")
    try:
        buf = bytes.fromhex(clean)
    except ValueError:
        raise ValueError("Signed transaction contains non-hexadecimal characters")

    ver = int.from_bytes(buf[:4], "little", signed=True)
    pos = 4
    has_wit = bool(pos + 2 <= len(buf) and buf[pos] == 0x00 and buf[pos + 1] == 0x01)
    if has_wit:
        pos += 2
    vin_start = pos
    in_cnt, pos = _read_varint(buf, pos)
    if in_cnt == 0 and has_wit:
        raise ValueError("Malformed empty transaction input list")
    inputs = []
    seen_prevouts = set()
    has_nonempty_scriptsig = False
    for _ in range(in_cnt):
        if pos + 36 > len(buf):
            raise ValueError("Truncated transaction input")
        prev_le = buf[pos : pos + 32]
        prev_vo = int.from_bytes(buf[pos + 32 : pos + 36], "little")
        if not consensus_permissive and prev_le == (b"\x00" * 32) and prev_vo == 0xFFFFFFFF:
            raise ValueError("Newly mined block-reward inputs are not allowed")
        prev_key = (prev_le, prev_vo)
        if prev_key in seen_prevouts:
            raise ValueError("Transaction cannot spend the same input coin twice")
        seen_prevouts.add(prev_key)
        slen, pos = _read_varint(buf, pos + 36)
        if pos + slen + 4 > len(buf):
            raise ValueError("Truncated transaction input script")
        if slen > 0:
            has_nonempty_scriptsig = True
        pos += slen
        seq = int.from_bytes(buf[pos : pos + 4], "little")
        pos += 4
        inputs.append((prev_le[::-1].hex(), prev_vo, seq))

    out_cnt, pos = _read_varint(buf, pos)
    outputs = []
    tot_out_sats = 0
    for _ in range(out_cnt):
        if pos + 8 > len(buf):
            raise ValueError("Truncated transaction output")
        val = int.from_bytes(buf[pos : pos + 8], "little")
        if val > MAX_SATS_SUPPLY:
            raise ValueError("Transaction output exceeds maximum BTC supply")
        tot_out_sats += val
        pklen, pos = _read_varint(buf, pos + 8)
        if pos + pklen > len(buf):
            raise ValueError("Truncated output address script")
        outputs.append((val, buf[pos : pos + pklen]))
        pos += pklen
    if not consensus_permissive and (in_cnt == 0 or out_cnt == 0 or tot_out_sats > MAX_SATS_SUPPLY):
        raise ValueError("Invalid transaction inputs or output total")
    vout_end = pos

    witnesses = []
    if has_wit:
        for _ in range(in_cnt):
            w_cnt, pos = _read_varint(buf, pos)
            stack = []
            for _ in range(w_cnt):
                ilen, pos = _read_varint(buf, pos)
                if pos + ilen > len(buf):
                    raise ValueError("Incomplete transaction signature data")
                stack.append(buf[pos : pos + ilen])
                pos += ilen
            witnesses.append(stack)
        if not consensus_permissive and not any(len(w) > 0 for w in witnesses):
            raise ValueError("Transaction is missing required signature data")
    else:
        if not consensus_permissive and not has_nonempty_scriptsig:
            raise ValueError("Transaction is missing required signature data")
        witnesses = [[] for _ in range(in_cnt)]

    if pos + 4 != len(buf):
        raise ValueError("Unexpected extra or missing bytes at end of transaction")
    lt_b = buf[pos : pos + 4]
    lt = int.from_bytes(lt_b, "little")
    base_len = 4 + (vout_end - vin_start) + 4
    txid = sha256d(buf[:4] + buf[vin_start:vout_end] + lt_b)[::-1].hex()
    vsize = (base_len * 3 + len(buf) + 3) // 4
    return {
        "version": ver, "inputs": inputs, "outputs": outputs,
        "witnesses": witnesses, "locktime": lt, "txid": txid,
        "vsize": vsize, "has_witness": has_wit,
    }


def extract_preimage_from_htlc_spend_tx(raw_tx_hex, parent_txid, htlc_vout, payment_hash32):
    p_tx = str(parent_txid or "").strip().lower()
    vo_i = int(htlc_vout)
    ph = bytes(payment_hash32)
    try:
        parsed = parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=True)
    except ValueError:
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
        self.sha_prevouts = sha256(b"".join(
            bytes.fromhex(str(t).strip())[::-1] + int(v).to_bytes(4, "little")
            for t, v, _, _, _ in inputs
        ))
        self.sha_amounts = sha256(b"".join(
            int(sats).to_bytes(8, "little") for _, _, sats, _, _ in inputs
        ))
        self.sha_scriptpubkeys = sha256(b"".join(
            _encode_varint(len(spk)) + bytes(spk) for _, _, _, spk, _ in inputs
        ))
        self.sha_sequences = sha256(b"".join(
            int(seq).to_bytes(4, "little") for _, _, _, _, seq in inputs
        ))
        self.sha_outputs = sha256(b"".join(
            int(val).to_bytes(8, "little") + _encode_varint(len(spk)) + bytes(spk)
            for val, spk in outputs
        ))


def _tap_sighash_common(version, inputs, outputs, input_index, locktime, hash_type, ext_flag, midstate):
    ht = int(hash_type)
    if ht not in (0x00, 0x01):
        raise ValueError("Unsupported transaction signature type")
    idx = int(input_index)
    if not (0 <= idx < len(inputs)):
        raise ValueError("Transaction signature input index is out of range")
    mid = midstate if midstate is not None else TapSighashMidstate(version, inputs, outputs, locktime)
    spend_type = bytes([(int(ext_flag) << 1)])
    return (
        b"\x00" + bytes([ht]) + mid.version_b + mid.locktime_b
        + mid.sha_prevouts + mid.sha_amounts + mid.sha_scriptpubkeys
        + mid.sha_sequences + mid.sha_outputs + spend_type
        + idx.to_bytes(4, "little")
    )


def compute_taproot_keypath_sighash(version, inputs, outputs, input_index, locktime=0, hash_type=0x00, midstate=None):
    msg = _tap_sighash_common(version, inputs, outputs, input_index, locktime, hash_type, 0, midstate)
    return tagged_hash("TapSighash", msg)


def compute_tapscript_sighash(version, inputs, outputs, input_index, leaf_script, locktime=0, hash_type=0x00, midstate=None):
    msg = _tap_sighash_common(version, inputs, outputs, input_index, locktime, hash_type, 1, midstate)
    ext = _tapleaf_hash(leaf_script) + b"\x00\xff\xff\xff\xff"
    return tagged_hash("TapSighash", msg, ext)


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
    """Encodes a standard <=83-byte OP_RETURN scriptPubKey using minimal pushdata opcodes."""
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


def build_nah_runestone_spk(edicts, num_outputs):
    """Builds canonical ord OP_RETURN OP_13 Runestone (at most 83 bytes) for Rune 946855:118."""
    tot_outs = parse_strict_int(num_outputs, "Transaction output count", 2, 256)
    active = []
    for amt, vo in (edicts or ()):
        amt_i = parse_strict_int(amt, "nah output amount", 0, MAX_CIRCULATING_NAHS)
        vo_i = parse_strict_int(vo, "nah output number", 1, tot_outs - 1)
        if amt_i > 0:
            active.append((amt_i, vo_i))

    if not active:
        payload = _encode_leb128(0)
    else:
        parts = [_encode_leb128(0)]
        first = True
        for amt_i, vo_i in active:
            b_d = RUNE_BLOCK if first else 0
            t_d = RUNE_TX if first else 0
            first = False
            parts.append(
                _encode_leb128(b_d) + _encode_leb128(t_d)
                + _encode_leb128(amt_i) + _encode_leb128(vo_i)
            )
        payload = b"".join(parts)

    return push_opreturn_data(
        payload, prefix=b"\x6a\x5d",
        max_total_bytes=MAX_OP_RETURN_RELAY_BYTES,
        label="Transaction nah token instruction",
    )


def _extract_runestone_payload(spk_bytes):
    pos = 2
    chunks = []
    while pos < len(spk_bytes):
        op = spk_bytes[pos]
        pos += 1
        if op <= 75:
            dlen = op
        elif op == 0x4C:
            if pos >= len(spk_bytes):
                return None
            dlen = spk_bytes[pos]
            pos += 1
        elif op == 0x4D:
            if pos + 2 > len(spk_bytes):
                return None
            dlen = int.from_bytes(spk_bytes[pos : pos + 2], "little")
            pos += 2
        elif op == 0x4E:
            if pos + 4 > len(spk_bytes):
                return None
            dlen = int.from_bytes(spk_bytes[pos : pos + 4], "little")
            pos += 4
        else:
            return None
        if pos + dlen > len(spk_bytes):
            return None
        chunks.append(spk_bytes[pos : pos + dlen])
        pos += dlen
    return b"".join(chunks)


def _decode_leb128_u128_list(payload):
    vals = []
    pos = 0
    while pos < len(payload):
        n, shift = 0, 0
        while True:
            if pos >= len(payload) or shift > 126:
                return None
            b = payload[pos]
            pos += 1
            val = (b & 0x7F) << shift
            if n + val > _MAX_U128:
                return None
            n |= val
            if (b & 0x80) == 0:
                vals.append(n)
                break
            shift += 7
    return vals


def allocate_runestone_nah_outputs(outputs, input_nah=None):
    """Allocates Rune 946855:118 across outputs using exact ord tag, supply-overflow, remainder-cap & edict rules."""
    outs = list(outputs or ())
    first_non_opret = next(
        (idx for idx, (_, spk) in enumerate(outs) if not bytes(spk).startswith(b"\x6a")),
        None,
    )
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
        return {
            "status": "NONE", "alloc": alloc, "open_vouts": open_vouts,
            "open_caps": open_caps, "non_nah_vouts": set(),
        }

    cenotaph = {
        "status": "CENOTAPH", "alloc": {}, "open_vouts": set(),
        "open_caps": {}, "non_nah_vouts": set(),
    }
    payload = _extract_runestone_payload(rs_spk)
    if payload is None:
        return cenotaph
    ints = _decode_leb128_u128_list(payload)
    if ints is None:
        return cenotaph

    fields = {}
    body_start = None
    i = 0
    while i < len(ints):
        tag = ints[i]
        if tag == 0:
            body_start = i + 1
            break
        if (i + 1) >= len(ints):
            return cenotaph
        fields.setdefault(tag, []).append(ints[i + 1])
        i += 2

    edicts_flat = ints[body_start:] if body_start is not None else []
    if (len(edicts_flat) % 4) != 0:
        return cenotaph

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

    mint_vals = _take_tag(
        20, 2,
        lambda v: v[0] <= _MAX_U64 and v[1] <= _MAX_U32 and not (v[0] == 0 and v[1] > 0),
    )
    ptr_vals = _take_tag(22, 1, lambda v: v[0] < len(outs))
    pointer_vo = int(ptr_vals[0]) if ptr_vals is not None else None

    # Exact ord Flag & Tag::take semantics: clear Etching/Terms/Turbo and consume tags 4..18 unconditionally
    flag_vals = _take_tag(2, 1)
    flags = int(flag_vals[0]) if flag_vals is not None else 0
    etching = bool(flags & 1)
    flags &= ~1
    terms = bool(flags & 2)
    flags &= ~2
    flags &= ~4  # Turbo
    if flags != 0:
        return cenotaph

    _take_tag(4, 1)  # Tag::Rune
    pm_vals = _take_tag(6, 1)  # Tag::Premine
    cap_vals = _take_tag(8, 1)  # Tag::Cap
    amt_vals = _take_tag(10, 1)  # Tag::Amount
    _take_tag(12, 1, lambda v: v[0] <= _MAX_U64)  # Tag::HeightStart
    _take_tag(14, 1, lambda v: v[0] <= _MAX_U64)  # Tag::HeightEnd
    _take_tag(16, 1, lambda v: v[0] <= _MAX_U64)  # Tag::OffsetStart
    _take_tag(18, 1, lambda v: v[0] <= _MAX_U64)  # Tag::OffsetEnd

    premine_amt = 0
    if etching:
        if pm_vals is not None:
            premine_amt = int(pm_vals[0])
        mint_cap = int(cap_vals[0]) if (terms and cap_vals is not None) else 0
        mint_amt = int(amt_vals[0]) if (terms and amt_vals is not None) else 0
        if premine_amt + (mint_cap * mint_amt) > _MAX_U128:
            return cenotaph

    if any((t & 1) == 0 for t in fields):
        return cenotaph

    other_activity = bool(
        (mint_vals is not None and mint_vals != (RUNE_BLOCK, RUNE_TX))
        or (etching and premine_amt > 0)
    )

    eligible_non_opret = [idx for idx, (_, spk) in enumerate(outs) if not bytes(spk).startswith(b"\x6a")]
    alloc, open_vouts, open_caps, non_nah_vouts = {}, set(), {}, set()
    max_rem_nah = None  # Upper bound on unallocated nah when input_nah is None
    cur_b, cur_tx = 0, 0

    def _add_open_cap(vo_idx, extra_cap):
        open_vouts.add(vo_idx)
        if extra_cap is None or (vo_idx in open_caps and open_caps[vo_idx] is None):
            open_caps[vo_idx] = None
        else:
            open_caps[vo_idx] = int(open_caps.get(vo_idx, 0)) + int(extra_cap)

    for j in range(0, len(edicts_flat), 4):
        b_d, tx_d, amt, out_vo = edicts_flat[j], edicts_flat[j + 1], edicts_flat[j + 2], edicts_flat[j + 3]
        if b_d > _MAX_U64 or tx_d > _MAX_U32 or out_vo > len(outs):
            return cenotaph
        if b_d == 0:
            cur_tx += tx_d
            if cur_tx > _MAX_U32:
                return cenotaph
        else:
            cur_b += b_d
            if cur_b > _MAX_U64:
                return cenotaph
            cur_tx = tx_d
        if cur_b == 0 and cur_tx > 0:
            return cenotaph

        is_nah = (cur_b == RUNE_BLOCK and cur_tx == RUNE_TX)
        targets = eligible_non_opret if out_vo == len(outs) else [int(out_vo)]

        if not is_nah:
            for tvo in targets:
                non_nah_vouts.add(tvo)
            continue

        if not known and max_rem_nah == 0:
            continue

        if out_vo == len(outs):
            if not targets:
                continue
            if known:
                if amt == 0:
                    each = rem_nah // len(targets)
                    if each > 0:
                        for tvo in targets:
                            alloc[tvo] = alloc.get(tvo, 0) + each
                        rem_nah -= each * len(targets)
                else:
                    for tvo in targets:
                        give = min(rem_nah, int(amt))
                        if give > 0:
                            alloc[tvo] = alloc.get(tvo, 0) + give
                            rem_nah -= give
            else:
                if amt == 0:
                    if max_rem_nah is None:
                        for tvo in targets:
                            _add_open_cap(tvo, None)
                        max_rem_nah = len(targets) - 1
                    elif max_rem_nah >= len(targets):
                        each_cap = max_rem_nah // len(targets)
                        for tvo in targets:
                            _add_open_cap(tvo, each_cap)
                        max_rem_nah = len(targets) - 1
                else:
                    if max_rem_nah is None:
                        for tvo in targets:
                            alloc[tvo] = alloc.get(tvo, 0) + int(amt)
                    else:
                        rem_c = max_rem_nah
                        for tvo in targets:
                            give_c = min(int(amt), rem_c)
                            if give_c > 0:
                                _add_open_cap(tvo, give_c)
                                rem_c -= give_c
                        max_rem_nah = max(0, max_rem_nah - int(amt) * len(targets))
        else:
            tvo = int(out_vo)
            is_opret = bytes(outs[tvo][1]).startswith(b"\x6a")
            if known:
                give = rem_nah if amt == 0 else min(rem_nah, int(amt))
                rem_nah -= give
                if give > 0 and not is_opret:
                    alloc[tvo] = alloc.get(tvo, 0) + give
            else:
                if amt == 0:
                    if not is_opret:
                        _add_open_cap(tvo, max_rem_nah)
                    max_rem_nah = 0
                else:
                    if max_rem_nah is None:
                        if not is_opret:
                            alloc[tvo] = alloc.get(tvo, 0) + int(amt)
                    else:
                        give_c = min(int(amt), max_rem_nah)
                        if not is_opret and give_c > 0:
                            _add_open_cap(tvo, give_c)
                        max_rem_nah = max(0, max_rem_nah - int(amt))

    def_vo = pointer_vo if pointer_vo is not None else first_non_opret
    if def_vo is not None and not bytes(outs[def_vo][1]).startswith(b"\x6a"):
        if known:
            if rem_nah > 0:
                alloc[def_vo] = alloc.get(def_vo, 0) + rem_nah
                rem_nah = 0
        elif max_rem_nah is None or max_rem_nah > 0:
            _add_open_cap(def_vo, max_rem_nah)
        if other_activity:
            non_nah_vouts.add(def_vo)

    return {
        "status": "OK", "alloc": alloc, "open_vouts": open_vouts,
        "open_caps": open_caps, "non_nah_vouts": non_nah_vouts,
    }


def verify_nah_conservation_gate(outputs, expected_total_nah, internal_spk=None):
    exp = parse_strict_int(expected_total_nah, "Expected nah total", 1, MAX_CIRCULATING_NAHS)
    outs = list(outputs or ())
    res = allocate_runestone_nah_outputs(outs, input_nah=exp)
    if res["status"] == "CENOTAPH" or res["non_nah_vouts"]:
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
    ins = parsed_tx.get("inputs") or ()
    outs = parsed_tx.get("outputs") or ()
    if not (1 <= len(ins) <= 64) or not (1 <= len(outs) <= 64):
        raise ValueError(f"{label} must have between 1 and 64 inputs and outputs")
    if int(parsed_tx.get("vsize", 0)) > 100_000:
        raise ValueError(f"{label} exceeds standard Bitcoin size limit")
    if ver >= 2:
        for _, _, seq in ins:
            if int(seq) < 0x80000000 and (int(seq) & 0x007FFFFF) != 0:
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
            cur_t = int(current_time) if int(current_time or 0) > 0 else int(time.time())
            if lt > (cur_t + AUTH_MAX_FUTURE_SKEW_SEC):
                raise ValueError(f"{label} unlock time ({lt}) is in the future")
    return True


def verify_raw_funding_tx_bytes(
    raw_hex, expected_txid, expected_vout, expected_sats, expected_spk,
    expected_nah=0, current_height=0, current_time=0, parsed_tx=None,
):
    parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
    validate_standard_l1_funding_envelope(
        parsed, current_height=current_height, current_time=current_time,
        label="Account funding transaction",
    )
    if parsed["txid"] != str(expected_txid or "").strip().lower():
        raise ValueError("Signed funding transaction ID does not match prepared account funding ID")
    vo = parse_strict_int(expected_vout, "Account funding output number", 0, len(parsed["outputs"]) - 1)
    sats_v, spk_b = parsed["outputs"][vo]
    if bytes(spk_b) != bytes(expected_spk) or int(sats_v) != int(expected_sats):
        raise ValueError("Funding transaction output address or BTC deposit amount does not match")
    if int(expected_nah) > 0:
        verify_funding_runestone_safe(parsed["outputs"], vo, int(expected_nah))
    return parsed


# === 5. ZERO-HEAP-LEAK MASTER KEYS & NAHBKP80 AUTHENTICATED BACKUP SEALING ===
def _derive_valid_privkey(master32, label):
    for ctr in range(256):
        cand = bytearray(hmac_sha256(master32, f"{label}|{ctr}".encode("ascii")))
        d = int.from_bytes(cand, "big")
        if 1 <= d < _N:
            return cand
        zero_wipe_bytes(cand)
    raise RuntimeError("Master subkey derivation failed")


def derive_master_subkeys(master32):
    if not isinstance(master32, (bytes, bytearray, memoryview)) or len(master32) != 32:
        raise ValueError("Master key must be 32 bytes")
    ch_priv = _derive_valid_privkey(master32, "nah/master/v7/channel_key")
    v_priv = _derive_valid_privkey(master32, "nah/master/v7/vault_key")
    if xonly_pubkey_from_priv(ch_priv) == xonly_pubkey_from_priv(v_priv):
        zero_wipe_bytes(v_priv)
        v_priv = _derive_valid_privkey(master32, "nah/master/v7/vault_key_alt")
    rev_seed = bytearray(hmac_sha256(master32, b"nah/master/v7/revocation_seed"))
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
    abs_p = os.path.abspath(os.path.expanduser(str(key_path or "").strip()))
    assert_not_symlink(abs_p)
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
        if out32 == b"\x00" * 32:
            raise ValueError("Station master key cannot be all zeroes")
        return out32
    except BaseException:
        zero_wipe_bytes(out32)
        raise
    finally:
        zero_wipe_bytes(raw_buf)


def write_raw_master_key32(key_path, master32, exclusive=False):
    """Writes a 32-byte master key as a 64-hex-char 0600 file without Python str copies."""
    abs_p = os.path.abspath(os.path.expanduser(str(key_path or "").strip()))
    assert_not_symlink(abs_p)
    if (
        not isinstance(master32, (bytes, bytearray, memoryview))
        or len(master32) != 32
        or bytes(master32) == b"\x00" * 32
    ):
        raise ValueError("Station master key must be 32 non-zero bytes")
    line_buf = bytearray(65)
    try:
        for i, b_val in enumerate(master32):
            line_buf[2 * i] = _HEX_BYTES[b_val >> 4]
            line_buf[2 * i + 1] = _HEX_BYTES[b_val & 0x0F]
        line_buf[64] = 0x0A
        if not exclusive:
            atomic_write_0600(abs_p, line_buf, strict_chmod=True)
            return
        p_dir = os.path.dirname(abs_p) or "."
        os.makedirs(p_dir, mode=0o700, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(abs_p, flags, 0o600)
        try:
            os.write(fd, line_buf)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(abs_p, 0o600)
        except OSError:
            pass
    finally:
        zero_wipe_bytes(line_buf)


def load_existing_autonomous_keys(key_path):
    master32 = read_raw_master_key32(key_path)
    try:
        return derive_master_subkeys(master32)
    finally:
        zero_wipe_bytes(master32)


def load_or_init_autonomous_keys(key_path):
    abs_p = os.path.abspath(os.path.expanduser(str(key_path or "").strip()))
    assert_not_symlink(abs_p)
    if os.path.exists(abs_p):
        return load_existing_autonomous_keys(abs_p)

    master32 = bytearray(secrets.token_bytes(32))
    try:
        try:
            write_raw_master_key32(abs_p, master32, exclusive=True)
        except OSError as exc:
            if exc.errno == errno.EEXIST:
                return load_existing_autonomous_keys(abs_p)
            raise
        return derive_master_subkeys(master32)
    finally:
        zero_wipe_bytes(master32)


def read_station_identity(key_path="", *, master32=None, auto_init=False):
    """Derives public Station Vault & 2-of-2 account addresses/pubkeys and zero-wipes subkeys."""
    ch_priv = v_priv = rev_seed = None
    try:
        if master32 is not None:
            if bytes(master32) == b"\x00" * 32:
                raise ValueError("Station master key cannot be all zeroes")
            ch_priv, v_priv, rev_seed = derive_master_subkeys(master32)
        elif auto_init:
            ch_priv, v_priv, rev_seed = load_or_init_autonomous_keys(key_path)
        else:
            ch_priv, v_priv, rev_seed = load_existing_autonomous_keys(key_path)
        ch_pk32 = xonly_pubkey_from_priv(ch_priv)
        v_pk32 = xonly_pubkey_from_priv(v_priv)
        return {
            "vault_address": encode_bech32m_p2tr(v_pk32),
            "channel_station_address": encode_bech32m_p2tr(ch_pk32),
            "channel_station_pubkey": ch_pk32.hex(),
        }
    finally:
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)


def _derive_backup_keys(passphrase, salt16, kdf_id):
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise ValueError(f"Backup passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")
    pw_buf = bytearray(passphrase.encode("utf-8"))
    try:
        if kdf_id == 1 and hasattr(hashlib, "scrypt"):
            dk = bytearray(hashlib.scrypt(pw_buf, salt=bytes(salt16), n=16384, r=8, p=1, maxmem=33_554_432, dklen=64))
        elif kdf_id == 2:
            dk = bytearray(hashlib.pbkdf2_hmac("sha512", pw_buf, bytes(salt16), 250_000, dklen=64))
        else:
            raise ValueError("Unsupported backup encryption format")
        return bytearray(dk[:32]), bytearray(dk[32:]), dk
    finally:
        zero_wipe_bytes(pw_buf)


def _xor_keystream_into(enc_key32, nonce16, src_view, dst_buf):
    total = len(src_view)
    off = 0
    blk_idx = 0
    key_buf = bytearray(48)
    key_buf[:32] = enc_key32
    key_buf[32:] = nonce16
    try:
        while off < total:
            ks = hashlib.blake2b(blk_idx.to_bytes(8, "big"), key=key_buf, digest_size=64).digest()
            take = min(64, total - off)
            chunk_int = int.from_bytes(src_view[off : off + take], "big") ^ int.from_bytes(ks[:take], "big")
            dst_buf[off : off + take] = chunk_int.to_bytes(take, "big")
            off += take
            blk_idx += 1
    finally:
        zero_wipe_bytes(key_buf)


def _compute_backup_mac(mac_k, header_bytes, aad, ct_view):
    aad_b = bytes(aad or b"")
    mac = _hmac_sha256_obj(mac_k, bytes(header_bytes) + len(aad_b).to_bytes(4, "big") + aad_b)
    mac.update(ct_view)
    return mac.digest()


def seal_encrypted_blob(plaintext_bytes, passphrase, aad=SEALED_BACKUP_AAD):
    salt16 = secrets.token_bytes(16)
    nonce16 = secrets.token_bytes(16)
    kdf_id = 1 if hasattr(hashlib, "scrypt") else 2
    enc_k = mac_k = dk_all = ct_buf = None
    try:
        enc_k, mac_k, dk_all = _derive_backup_keys(passphrase, salt16, kdf_id)
        pt_view = memoryview(plaintext_bytes)
        ct_buf = bytearray(len(pt_view))
        _xor_keystream_into(enc_k, nonce16, pt_view, ct_buf)
        header = SEALED_BACKUP_MAGIC + bytes([kdf_id]) + salt16 + nonce16
        return header + bytes(ct_buf) + _compute_backup_mac(mac_k, header, aad, ct_buf)
    finally:
        zero_wipe_bytes(enc_k)
        zero_wipe_bytes(mac_k)
        zero_wipe_bytes(dk_all)
        zero_wipe_bytes(ct_buf)


def unseal_encrypted_blob(sealed_bytes, passphrase, aad=SEALED_BACKUP_AAD, max_plaintext_bytes=268_435_456):
    mv = memoryview(sealed_bytes)
    min_len = len(SEALED_BACKUP_MAGIC) + 1 + 16 + 16 + 32
    if len(mv) < min_len or bytes(mv[:8]) != SEALED_BACKUP_MAGIC:
        raise ValueError(f"File is not a valid Station v{STATION_VERSION} encrypted backup")
    ct_len = len(mv) - min_len
    if ct_len > int(max_plaintext_bytes):
        raise ValueError("Encrypted backup exceeds maximum allowed size")
    kdf_id = mv[8]
    salt16 = bytes(mv[9:25])
    nonce16 = bytes(mv[25:41])
    ct_view = mv[41 : len(mv) - 32]
    tag32 = bytes(mv[len(mv) - 32 :])

    enc_k = mac_k = dk_all = None
    try:
        enc_k, mac_k, dk_all = _derive_backup_keys(passphrase, salt16, kdf_id)
        if not hmac.compare_digest(_compute_backup_mac(mac_k, mv[:41], aad, ct_view), tag32):
            raise ValueError("Backup passphrase is incorrect or backup file is damaged")
        pt_buf = bytearray(ct_len)
        _xor_keystream_into(enc_k, nonce16, ct_view, pt_buf)
        return pt_buf
    finally:
        zero_wipe_bytes(enc_k)
        zero_wipe_bytes(mac_k)
        zero_wipe_bytes(dk_all)


__all__ = [
    "AUTH_MAX_FUTURE_SKEW_SEC", "AUTH_MAX_PAST_SKEW_SEC",
    "BACKUP_CHANNEL_FIELDS", "BEACON_ADDRESS", "BEACON_SPK",
    "BIP125_MIN_RBF_DELTA", "BRIDGE_DEST_MIN_FORWARD_BLOCKS",
    "BRIDGE_MIN_CLTV_GAP", "BRIDGE_OUTBOUND_HTLC_CLTV_DELTA",
    "BRIDGE_PICKUP_TTL_SECONDS", "BRIDGE_POCKET_ACK_SAFETY_BLOCKS",
    "BRIDGE_QUOTE_DOMAIN_TAG", "BRIDGE_QUOTE_MAX_TTL_SEC",
    "CARRIER_PEEL_LOW_RESERVE_SATS", "CARRIER_PEEL_STEADY_SATS",
    "CHANNEL_BACKUP_DOMAIN_TAG", "COMMIT_BASE_FEE_SATS", "CSV_EXIT_BLOCKS",
    "DEFAULT_AUTO_ANNOUNCE_BEACON", "DEFAULT_AUTO_SPLIT_MAX_FEERATE",
    "DEFAULT_BOOTSTRAP_SPLIT_MAX_FEERATE", "DEFAULT_COLD_ADDRESS",
    "DEFAULT_COLD_SWEEP_MAX_FEERATE", "DEFAULT_COLD_SWEEP_MIN_NAHS",
    "DEFAULT_COLD_SWEEP_MIN_SATS", "DEFAULT_COLD_WALLET_URL",
    "DEFAULT_DEPLETED_CHANNEL_IDLE_SECONDS",
    "DEFAULT_DEPLETED_CHANNEL_RECLAIM_BPS", "DEFAULT_DUAL_OPEN_FEE_SATS",
    "DEFAULT_ENV_FILE", "DEFAULT_EXPLORER_API",
    "DEFAULT_GRANT_VOLUME_RECLAIM_BPS", "DEFAULT_HTLC_HOLD_FEE_NAH",
    "DEFAULT_INBOUND_IDLE_RECLAIM_SECONDS", "DEFAULT_L1_EXIT_FEE_SATS",
    "DEFAULT_LOW_FREE_NAHS_ALERT", "DEFAULT_LOW_USABLE_SATS_ALERT",
    "DEFAULT_MAX_ACTIVE_POCKETS", "DEFAULT_MAX_ACTIVE_USER_CHANNELS",
    "DEFAULT_MAX_BRIDGES_PER_ADDRESS", "DEFAULT_MAX_BRIDGES_PER_DEST",
    "DEFAULT_MAX_BRIDGE_JAM_FEE_NAH", "DEFAULT_MAX_CHANNEL_NAHS",
    "DEFAULT_MAX_INBOUND_GRANT_NAHS", "DEFAULT_MAX_PAYMENT_NAHS",
    "DEFAULT_MAX_POCKET_NAHS", "DEFAULT_MAX_STICKY_PEERS",
    "DEFAULT_MAX_TRACKED_BRIDGES", "DEFAULT_MAX_TRACKED_PEERS",
    "DEFAULT_MAX_TRANSFERS_RING_BUFFER",
    "DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS", "DEFAULT_MIN_CHANNEL_HTLC_NAH",
    "DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS", "DEFAULT_MIN_INBOUND_GRANT_NAHS",
    "DEFAULT_MIN_L1_WITHDRAW_NAH", "DEFAULT_MIN_LUMP_SPLIT_NAHS",
    "DEFAULT_MIN_NAH_SWEEP_GAS_SATS", "DEFAULT_MIN_PEER_BOND_NAHS",
    "DEFAULT_MIN_PEER_BOND_SATS", "DEFAULT_MIN_POCKET_BALANCE_NAH",
    "DEFAULT_MIN_POR_RESERVE_BPS", "DEFAULT_MIN_TRANSFER_NAH",
    "DEFAULT_PEERS_PAGE_LIMIT", "DEFAULT_PEER_GOSSIP_INTERVAL_SEC",
    "DEFAULT_POCKET_MICRO_TX_LIMIT_PER_MIN",
    "DEFAULT_POCKET_MICRO_TX_THRESHOLD_NAH", "DEFAULT_PREP_LOCK_SECONDS",
    "DEFAULT_SEED_PEERS", "DEFAULT_SEND_FEE_PPM",
    "DEFAULT_SPONSORED_MAX_FEERATE", "DEFAULT_SPONSORED_NAH_PER_KSAT",
    "DEFAULT_TARGET_SAT_UTXOS", "DEFAULT_TARGET_VAULT_PACKETS",
    "DEFAULT_VAULT_KEEP_NAHS", "DEFAULT_VAULT_KEEP_SATS",
    "DEFAULT_WALLET_TX_LIMIT_PER_MIN", "DEFAULT_ZERO_VOLUME_GRANT_IDLE_SECONDS",
    "EXTERNAL_CARRIER_SATS", "HTLC_CARRIER_SATS", "HTLC_CHANNEL_MIN_CLTV_GAP",
    "HTLC_INVOICE_DOMAIN_TAG", "HTLC_LOCK_ACK_DOMAIN_TAG",
    "HTLC_POCKET_MIN_CLTV_GAP", "HTLC_STATION_BROADCAST_LEAD_BLOCKS",
    "HTLC_URGENT_BOOST_LEAD_BLOCKS", "INBOUND_HTLC_CLTV_DELTA",
    "INTERNAL_CARRIER_SATS", "INVOICE_MAX_TTL_SEC", "L1_BEACON_MAGIC",
    "LOCAL_LOCK_ACK_MAX_CLTV_DELTA", "LOCK_ACK_MIN_CLTV_LEAD_BLOCKS",
    "MAX_BOND_UTXO_HINTS", "MAX_CHANNEL_FUNDING_SATS", "MAX_CIRCULATING_NAHS",
    "MAX_CONSOLIDATE_INPUTS", "MAX_CONSENSUS_TX_HEX_BYTES",
    "MAX_DUAL_OPEN_FEE_SATS", "MAX_FEERATE_SAT_VB", "MAX_HTLC_HOLD_FEE_NAH",
    "MAX_L1_EXIT_FEE_SATS", "MAX_OP_RETURN_RELAY_BYTES",
    "MAX_OUTBOUND_CLTV_DELTA", "MAX_P2A_SAT_INPUTS", "MAX_PEERS_PAGE_LIMIT",
    "MAX_SAFE_FEE_SATS", "MAX_SATS_SUPPLY", "MAX_SEND_FEE_PPM",
    "MAX_SNAPSHOT_WALK_HOPS", "MAX_SPLIT_PACKETS",
    "MAX_SPONSORED_NAH_PER_KSAT", "MAX_TREASURY_SWEEP_INPUTS",
    "MAX_TRUC_CHILD_VBYTES", "MAX_USER_SAT_INPUTS_PER_WITHDRAW",
    "MAX_VAULT_INPUTS_PER_WITHDRAW", "MAX_VAULT_MEMPOOL_DEPTH",
    "MAX_WITHDRAW_CHANGE_PACKETS", "MIN_CHANNEL_SATS", "MIN_CLOSE_FEE_SATS",
    "MIN_L1_CONFIRMATIONS", "MIN_PASSPHRASE_CHARS", "MIN_RELAY_FEERATE_SAT_VB",
    "MIN_USER_SAT_UTXO", "MIN_WITHDRAW_FEE_SATS",
    "OFFCHAIN_SETTLE_CLTV_BUFFER", "OUTBOUND_HTLC_CLTV_DELTA",
    "P2A_ANCHOR_SATS", "P2A_SPK", "PAYMENT_RECEIPT_DOMAIN_TAG",
    "PEER_ANNOUNCE_DOMAIN_TAG", "PEER_ANNOUNCE_TTL_SEC",
    "PEER_BOND_FEE_CUSHION_SATS", "POR_LEAF_BLIND_TAG", "POR_LEAF_HASH_TAG",
    "POR_NODE_HASH_TAG", "POR_ROOT_DOMAIN_TAG", "POR_ROOT_MAX_CACHE_AGE_SEC",
    "PROTOCOL_TAG_V", "PUBLIC_CHANNEL_FIELDS", "QUORUM_MAX_TIP_DELTA_BLOCKS",
    "REORG_DEMOTED_MEMPOOL_DEPTH", "RUNE_BLOCK", "RUNE_TX",
    "SEALED_BACKUP_AAD", "SEALED_BACKUP_MAGIC", "SHACHAIN_MAX_INDEX",
    "SNAPSHOT_NONCE_JUMP", "SNAPSHOT_RESTORE_HOLD_SECONDS",
    "SPONSORED_WITHDRAW_COOLDOWN_SECONDS", "SQLITE_SCHEMA_VERSION",
    "STATION_AUTH_DOMAIN_TAG", "STATION_DELAYED_CARRIER_SATS",
    "STATION_VERSION", "SURGE_BASE_BPS", "TERMINAL_CHANNEL_STATUSES",
    "TERMINAL_CHANNEL_STATUSES_SQL", "TRUC_TX_VERSION", "TapSighashMidstate",
    "UNCLAIMED_INFLOW_SWEEP_HOLD_SECONDS", "USER_FEE_JITTER_RATIO",
    "VAULT_BIND_DOMAIN_TAG", "VAULT_EMERGENCY_SATS",
    "allocate_runestone_nah_outputs", "assert_not_symlink",
    "atomic_write_0600", "build_delayed_taproot", "build_htlc_taproot",
    "build_nah_runestone_spk", "coerce_bytes32",
    "compute_taproot_keypath_sighash", "compute_tapscript_sighash",
    "compute_tx_vsize", "confirmed_depth", "decode_p2tr_address",
    "derive_2of2_funding_output", "derive_master_subkeys",
    "derive_station_rev_pair", "derive_taproot_breach_privkey",
    "encode_bech32m_p2tr", "export_station_revocation_history",
    "extract_preimage_from_htlc_spend_tx", "format_sovereign_exit_kit",
    "hmac_sha256", "is_hex64", "lift_x", "load_existing_autonomous_keys",
    "load_or_init_autonomous_keys", "musig2_key_agg", "musig2_nonce_agg",
    "musig2_nonce_gen_buf", "musig2_partial_sig_agg",
    "musig2_partial_sign_buf", "musig2_partial_verify",
    "normalize_p2tr_address", "p2tr_spk", "parse_optional_user_p2tr",
    "parse_raw_segwit_tx", "parse_strict_hex", "parse_strict_int",
    "push_opreturn_data", "read_raw_master_key32", "read_station_identity",
    "recover_shachain_revocation_secret", "schnorr_sign", "schnorr_verify",
    "seal_encrypted_blob", "serialize_tx", "sha256", "sha256d", "tagged_hash",
    "unseal_encrypted_blob", "validate_distinct_pubnonces",
    "validate_distinct_user_p2tr", "validate_standard_l1_funding_envelope",
    "verify_funding_runestone_safe", "verify_nah_conservation_gate",
    "verify_raw_funding_tx_bytes", "write_raw_master_key32",
    "xonly_pubkey_from_priv", "zero_wipe_bytes",
]


if __name__ == "__main__":
    print(f"nah_back_keys.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
