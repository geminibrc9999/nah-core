#!/usr/bin/env python3
"""
nah-core (v2.2.1): Lightweight Single-Rune Pruned Verifier for NAH•SOVEREIGN•DIAMOND (946855:118)
Zero external dependencies. Runs on top of any Bitcoin Core node (Umbrel / Start9 / Linux).

Architecture Highlights:
  - Trustless Etching Verification (No Hardcoded Supply): Anchors at block 946,855 (tx 118)
    and decodes the on-chain Runestone directly to verify Rune name + spacers, 0 divisibility,
    disabled open-mint terms (0% inflation), and exact integer premine (148,300,000,000,000).
  - Real-Time Pruning & Parent-Hash Chain Locking: Skips blocks 0..946,854, verifies every
    80-byte header prev_block_hash against height - 1, retains a 144-block undo window, and
    prunes finalized spent UTXOs (<10 MB SQLite state, 0600 non-symlink hardened).
  - Raw-Block PoW & CVE-2012-2459 Merkle Verification: Parses raw blocks (verbosity 0) without
    txindex, verifies sha256d(header_80_bytes), enforces anti-mutation Merkle checks, and
    supports both RPC user/pass and Bitcoin Core .cookie authentication (with 401 rotation retry).
  - Canonical `ord` Runestone Consensus Parity: Exact `Runestone::decipher` Tag::take gating
    behind Flag::Etching and Flag::Terms, SupplyOverflow checks, and Cenotaph burns.

Usage:
  python3 nah_core.py sync              # Run continuous pruned verifier daemon
  python3 nah_core.py status            # Print on-chain verified supply & disk footprint
  python3 nah_core.py balance <address> # Query integer NAH balance of any Bitcoin address
  python3 nah_core.py --selftest        # Run offline block/Merkle/etching/Cenotaph/reorg self-test
"""

import base64
import hashlib
import http.client
import json
import os
import sqlite3
import stat
import sys
import tempfile
import time
import urllib.parse

# === IMMUTABLE PROTOCOL ANCHORS (SUPPLY & TERMS VERIFIED ON-CHAIN AT 946855:118) ===
NAH_RUNE_NAME = "NAH•SOVEREIGN•DIAMOND"
NAH_BLOCK = 946855
NAH_TX = 118
SATOSHI_ADDRESS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
REORG_SAFETY_DEPTH = 144

U128_MAX = (1 << 128) - 1
U64_MAX = (1 << 64) - 1
U32_MAX = (1 << 32) - 1
MAX_SPACERS = (1 << 27) - 1

# === NODE RPC & STORAGE CONFIGURATION ===
RPC_URL = os.getenv("BTC_RPC_URL", "http://127.0.0.1:8332")
RPC_USER = os.getenv("BTC_RPC_USER", "")
RPC_PASS = os.getenv("BTC_RPC_PASS", "")
RPC_COOKIE = os.getenv("BTC_RPC_COOKIE", os.path.expanduser("~/.bitcoin/.cookie"))
FALLBACK_RPC_URL = os.getenv("BTC_FALLBACK_RPC_URL", "")
DB_PATH = os.getenv("NAH_DB_PATH", "nah_core_pruned.sqlite")

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_OS_ROOT_SYMLINKS = frozenset(("/tmp", "/var", "/etc", "/var/run"))


class ParentHashMismatchError(RuntimeError):
    """Raised when a newly fetched block's prev_block_hash does not match height - 1."""


def base58check_encode(prefix_byte, payload_bytes):
    data = bytes([prefix_byte]) + payload_bytes
    checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    raw = data + checksum
    num = int.from_bytes(raw, "big")
    res = []
    while num > 0:
        num, rem = divmod(num, 58)
        res.append(B58_ALPHABET[rem])
    for b in raw:
        if b == 0:
            res.append("1")
        else:
            break
    return "".join(reversed(res))


def bech32_polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def bech32_encode(hrp, witver, witprog):
    acc, bits, words = 0, 0, [witver]
    for value in witprog:
        acc = ((acc << 8) | value) & 0xFFFFFFFF
        bits += 8
        while bits >= 5:
            bits -= 5
            words.append((acc >> bits) & 31)
    if bits > 0:
        words.append((acc << (5 - bits)) & 31)
    spec_const = 1 if witver == 0 else 0x2BC830A3
    hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    polymod = bech32_polymod(hrp_exp + words + [0, 0, 0, 0, 0, 0]) ^ spec_const
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in (words + checksum))


def script_to_address(raw_script, hrp="bc"):
    n = len(raw_script)
    if n == 25 and raw_script[:3] == b"\x76\xa9\x14" and raw_script[23:] == b"\x88\xac":
        return base58check_encode(0x00 if hrp == "bc" else 0x6F, raw_script[3:23])
    if n == 23 and raw_script[:2] == b"\xa9\x14" and raw_script[22] == 0x87:
        return base58check_encode(0x05 if hrp == "bc" else 0xC4, raw_script[2:22])
    if n in (22, 34) and raw_script[0] == 0x00 and raw_script[1] == n - 2:
        return bech32_encode(hrp, 0, raw_script[2:])
    if 4 <= n <= 42 and 0x51 <= raw_script[0] <= 0x60 and raw_script[1] == n - 2:
        return bech32_encode(hrp, raw_script[0] - 0x50, raw_script[2:])
    return f"NONSTANDARD_{raw_script.hex()}"


# === BASE-26 `ord` RUNE NAME & SPACER DECODING ===
def encode_rune_name(name):
    n = 0
    for idx, ch in enumerate(name):
        if idx > 0:
            n += 1
        n = n * 26 + (ord(ch) - 65)
    return n


def decode_rune_name(n):
    chars = []
    while True:
        chars.append(chr((n % 26) + 65))
        if n < 26:
            break
        n = n // 26 - 1
    return "".join(reversed(chars))


def format_spaced_rune(raw_name, spacers):
    out = []
    last = len(raw_name) - 1
    for idx, ch in enumerate(raw_name):
        out.append(ch)
        if idx < last and (spacers & (1 << idx)):
            out.append("•")
    return "".join(out)


# === PERSISTENT HTTP KEEP-ALIVE RPC CLIENT (USER/PASS + .COOKIE SUPPORT) ===
_RPC_CONNS = {}


def _resolve_rpc_credentials(parsed):
    if parsed.username:
        return f"{parsed.username}:{parsed.password or ''}"
    if RPC_USER or RPC_PASS:
        return f"{RPC_USER or 'bitcoin'}:{RPC_PASS}"
    if RPC_COOKIE and os.path.exists(RPC_COOKIE):
        try:
            with open(RPC_COOKIE, "r", encoding="utf-8") as f:
                cookie = f.read().strip()
                if cookie:
                    return cookie
        except OSError:
            pass
    return "bitcoin:password"


def rpc_call(method, params=None, endpoint=None):
    if params is None:
        params = []
    url = endpoint or RPC_URL
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 8332)
    path = parsed.path or "/"
    conn_key = (parsed.scheme, host, port)

    payload = json.dumps(
        {"jsonrpc": "1.0", "id": "nah-core", "method": method, "params": params}
    ).encode()

    for attempt in range(2):
        auth = base64.b64encode(_resolve_rpc_credentials(parsed).encode()).decode()
        headers = {
            "Content-Type": "text/plain",
            "Authorization": f"Basic {auth}",
            "Connection": "keep-alive",
        }
        conn = _RPC_CONNS.get(conn_key)
        if conn is None:
            cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
            conn = cls(host, port, timeout=30)
            _RPC_CONNS[conn_key] = conn
        try:
            conn.request("POST", path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw_body = resp.read().decode(errors="replace")
            if resp.status == 401 and attempt == 0:
                conn.close()
                _RPC_CONNS.pop(conn_key, None)
                continue
            if resp.status >= 400:
                conn.close()
                _RPC_CONNS.pop(conn_key, None)
                raise RuntimeError(f"RPC HTTP {resp.status} ({method}): {raw_body}")
            body = json.loads(raw_body)
            if body.get("error"):
                raise RuntimeError(body["error"])
            return body["result"]
        except (http.client.HTTPException, OSError, ConnectionError) as err:
            try:
                conn.close()
            except Exception:
                pass
            _RPC_CONNS.pop(conn_key, None)
            if attempt == 1:
                raise RuntimeError(f"RPC Connection Error ({method}): {err}") from err


def detect_network_hrp():
    try:
        chain = rpc_call("getblockchaininfo").get("chain", "main")
        return "bc" if chain == "main" else ("bcrt" if chain == "regtest" else "tb")
    except Exception:
        return "bc"


def read_varint(buf, pos):
    if pos >= len(buf):
        raise IndexError("Buffer overflow reading varint")
    b = buf[pos]
    if b < 0xFD:
        return b, pos + 1
    if b == 0xFD:
        if pos + 3 > len(buf):
            raise IndexError("Buffer overflow reading 16-bit varint")
        return int.from_bytes(buf[pos + 1 : pos + 3], "little"), pos + 3
    if b == 0xFE:
        if pos + 5 > len(buf):
            raise IndexError("Buffer overflow reading 32-bit varint")
        return int.from_bytes(buf[pos + 1 : pos + 5], "little"), pos + 5
    if pos + 9 > len(buf):
        raise IndexError("Buffer overflow reading 64-bit varint")
    return int.from_bytes(buf[pos + 1 : pos + 9], "little"), pos + 9


def compute_merkle_root(txids):
    """Enforces Bitcoin Core CVE-2012-2459 anti-mutation check at every tree level."""
    if not txids:
        return None
    hashes = [bytes.fromhex(txid)[::-1] for txid in txids]
    while len(hashes) > 1:
        for i in range(0, len(hashes) - 1, 2):
            if hashes[i] == hashes[i + 1]:
                raise ValueError("Mutated Merkle tree detected (CVE-2012-2459 duplicate hash)")
        if len(hashes) % 2 == 1:
            hashes.append(hashes[-1])
        hashes = [
            hashlib.sha256(hashlib.sha256(hashes[i] + hashes[i + 1]).digest()).digest()
            for i in range(0, len(hashes), 2)
        ]
    return hashes[0][::-1].hex()


def verify_and_parse_raw_block(raw_block_hex, expected_hash):
    try:
        raw = bytes.fromhex(raw_block_hex)
        if len(raw) <= 80:
            raise ValueError("Raw block shorter than 80-byte header")

        header = raw[:80]
        computed_hash = hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()
        if computed_hash != expected_hash:
            raise ValueError(f"Block header PoW hash mismatch: {computed_hash} != {expected_hash}")

        prev_block_hash = header[4:36][::-1].hex()
        expected_merkle = header[36:68][::-1].hex()
        n_tx, pos = read_varint(raw, 80)
        if n_tx == 0:
            raise ValueError("Block contains zero transactions")

        parsed_txs, verified_txids = [], []
        for _ in range(n_tx):
            tx_start = pos
            if pos + 4 > len(raw):
                raise IndexError("Overflow reading tx version")
            pos += 4
            if pos >= len(raw):
                raise IndexError("Overflow reading tx marker")
            is_segwit = raw[pos] == 0x00
            if is_segwit:
                if pos + 2 > len(raw) or raw[pos + 1] != 0x01:
                    raise ValueError("Invalid BIP-144 SegWit marker/flag")
                pos += 2

            vin_start = pos
            n_vin, pos = read_varint(raw, pos)
            if n_vin == 0:
                raise ValueError("Transaction has zero inputs")
            spent_outpoints = []
            for _ in range(n_vin):
                if pos + 36 > len(raw):
                    raise IndexError("Overflow reading input outpoint")
                prev_hash = raw[pos : pos + 32][::-1].hex()
                prev_vout = int.from_bytes(raw[pos + 32 : pos + 36], "little")
                pos += 36
                script_len, pos = read_varint(raw, pos)
                if pos + script_len + 4 > len(raw):
                    raise IndexError("Overflow reading scriptSig/sequence")
                pos += script_len + 4
                if not (prev_hash == "00" * 32 and prev_vout == 0xFFFFFFFF):
                    spent_outpoints.append(f"{prev_hash}:{prev_vout}")

            n_vout, pos = read_varint(raw, pos)
            if n_vout == 0:
                raise ValueError("Transaction has zero outputs")
            vout_scripts = []
            for _ in range(n_vout):
                if pos + 8 > len(raw):
                    raise IndexError("Overflow reading output value")
                pos += 8
                pk_len, pos = read_varint(raw, pos)
                if pos + pk_len > len(raw):
                    raise IndexError("Overflow reading scriptPubKey")
                vout_scripts.append(raw[pos : pos + pk_len])
                pos += pk_len
            vin_vout_end = pos

            if is_segwit:
                for _ in range(n_vin):
                    n_items, pos = read_varint(raw, pos)
                    for _ in range(n_items):
                        item_len, pos = read_varint(raw, pos)
                        if pos + item_len > len(raw):
                            raise IndexError("Overflow reading witness item")
                        pos += item_len

            if pos + 4 > len(raw):
                raise IndexError("Overflow reading locktime")
            locktime = raw[pos : pos + 4]
            pos += 4

            non_witness = (
                (raw[tx_start : tx_start + 4] + raw[vin_start:vin_vout_end] + locktime)
                if is_segwit
                else raw[tx_start:pos]
            )
            txid = hashlib.sha256(hashlib.sha256(non_witness).digest()).digest()[::-1].hex()
            verified_txids.append(txid)
            parsed_txs.append((txid, spent_outpoints, vout_scripts))

        if pos != len(raw):
            raise ValueError("Trailing bytes after last transaction in block")
        if compute_merkle_root(verified_txids) != expected_merkle:
            raise ValueError("Cryptographic Merkle Root mismatch against 80-byte block header")

        return prev_block_hash, parsed_txs
    except (IndexError, ValueError, TypeError) as err:
        raise RuntimeError(f"Fatal block verification failure: {err}") from err


def fetch_verified_block(height, tip_height=None):
    expected_hash = rpc_call("getblockhash", [height])
    try:
        raw_block_hex = rpc_call("getblock", [expected_hash, 0])
    except RuntimeError as err:
        if "pruned" not in str(err).lower() and "not available" not in str(err).lower():
            raise
        raw_block_hex = None
        if FALLBACK_RPC_URL:
            raw_block_hex = rpc_call("getblock", [expected_hash, 0], endpoint=FALLBACK_RPC_URL)
        else:
            peers = rpc_call("getpeerinfo")
            is_recent = tip_height is not None and (tip_height - height) <= 280
            req_mask = 0x0401 if is_recent else 0x01
            for peer in peers:
                svc_raw = peer.get("services", "0")
                services = svc_raw if isinstance(svc_raw, int) else int(str(svc_raw), 16)
                if not (services & req_mask):
                    continue
                try:
                    rpc_call("getblockfrompeer", [expected_hash, peer["id"]])
                    for _ in range(8):
                        time.sleep(1)
                        try:
                            raw_block_hex = rpc_call("getblock", [expected_hash, 0])
                            break
                        except RuntimeError:
                            continue
                    if raw_block_hex is not None:
                        break
                except RuntimeError:
                    continue
        if raw_block_hex is None:
            raise RuntimeError(f"Block {height} ({expected_hash}) is pruned locally and unreachable.")

    prev_block_hash, parsed_txs = verify_and_parse_raw_block(raw_block_hex, expected_hash)
    return expected_hash, prev_block_hash, parsed_txs


# === CANONICAL `ord` RUNESTONE & ETCHING STATE MACHINE ===
def decode_leb128_stream(data):
    values, shift, val = [], 0, 0
    for byte in data:
        val |= (byte & 0x7F) << shift
        if val > U128_MAX:
            return None
        if (byte & 0x80) == 0:
            values.append(val)
            val, shift = 0, 0
        else:
            shift += 7
            if shift > 127:
                return None
    return values if shift == 0 else None


def extract_runestone(vout_scripts):
    for raw in vout_scripts:
        if len(raw) >= 2 and raw[0] == 0x6A and raw[1] == 0x5D:
            payload, idx = bytearray(), 2
            while idx < len(raw):
                op = raw[idx]
                idx += 1
                if op <= 75:
                    length = op
                elif op == 76:
                    if idx >= len(raw):
                        return "CENOTAPH"
                    length, idx = raw[idx], idx + 1
                elif op == 77:
                    if idx + 2 > len(raw):
                        return "CENOTAPH"
                    length, idx = int.from_bytes(raw[idx : idx + 2], "little"), idx + 2
                elif op == 78:
                    if idx + 4 > len(raw):
                        return "CENOTAPH"
                    length, idx = int.from_bytes(raw[idx : idx + 4], "little"), idx + 4
                else:
                    return "CENOTAPH"
                if idx + length > len(raw):
                    return "CENOTAPH"
                payload.extend(raw[idx : idx + length])
                idx += length
            return bytes(payload)
    return None


def is_op_return_script(raw_script):
    return len(raw_script) > 0 and raw_script[0] == 0x6A


def non_op_return_outputs(vout_scripts):
    return [i for i, raw in enumerate(vout_scripts) if not is_op_return_script(raw)]


def take_tag(fields, tag, count, validator):
    vals = fields.get(tag)
    if not vals or len(vals) < count:
        return None
    parsed = validator(vals[:count])
    if parsed is None:
        return None
    del vals[:count]
    if not vals:
        del fields[tag]
    return parsed


def valid_rune_id(block, tx):
    return block <= U64_MAX and tx <= U32_MAX and not (block == 0 and tx > 0)


def _valid_symbol(v):
    cp = v[0]
    return chr(cp) if (cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF)) else None


def parse_runestone(payload, num_outputs, default_out):
    """Deciphers edicts, default pointer, and full on-chain Etching parameters per `ord`."""
    if payload == "CENOTAPH":
        return "CENOTAPH", default_out, None
    ints = decode_leb128_stream(payload)
    if ints is None:
        return "CENOTAPH", default_out, None

    fields, edicts, flawed, i = {}, [], False, 0
    while i < len(ints):
        tag = ints[i]
        if tag == 0:
            i += 1
            blk, tx_idx = 0, 0
            while i < len(ints):
                if i + 3 >= len(ints):
                    flawed = True
                    break
                b_delta, t_delta, amt, out = ints[i], ints[i + 1], ints[i + 2], ints[i + 3]
                next_blk = blk if b_delta == 0 else blk + b_delta
                next_tx = (tx_idx + t_delta) if b_delta == 0 else t_delta
                if not valid_rune_id(next_blk, next_tx) or out > num_outputs:
                    flawed = True
                    break
                blk, tx_idx = next_blk, next_tx
                edicts.append((blk, tx_idx, amt, out))
                i += 4
            break
        if i + 1 >= len(ints):
            flawed = True
            break
        fields.setdefault(tag, []).append(ints[i + 1])
        i += 2

    take_tag(fields, 20, 2, lambda v: v if valid_rune_id(v[0], v[1]) else None)
    pointer = take_tag(fields, 22, 1, lambda v: v[0] if v[0] < num_outputs else None)

    flags = take_tag(fields, 2, 1, lambda v: v[0]) or 0
    etching_flag = (flags & 0b001) != 0
    terms_flag = etching_flag and ((flags & 0b010) != 0)
    turbo_flag = etching_flag and ((flags & 0b100) != 0)
    flags &= ~0b111 if etching_flag else ~0b001
    if flags != 0:
        flawed = True

    etch_info = None
    if etching_flag:
        divisibility = take_tag(fields, 1, 1, lambda v: v[0] if v[0] <= 38 else None) or 0
        premine = take_tag(fields, 6, 1, lambda v: v[0])
        rune_val = take_tag(fields, 4, 1, lambda v: v[0])
        spacers = take_tag(fields, 3, 1, lambda v: v[0] if v[0] <= MAX_SPACERS else None) or 0
        symbol = take_tag(fields, 5, 1, _valid_symbol) or "¤"

        cap = amount = None
        if terms_flag:
            cap = take_tag(fields, 8, 1, lambda v: v[0])
            take_tag(fields, 12, 1, lambda v: v[0] if v[0] <= U64_MAX else None)
            take_tag(fields, 14, 1, lambda v: v[0] if v[0] <= U64_MAX else None)
            amount = take_tag(fields, 10, 1, lambda v: v[0])
            take_tag(fields, 16, 1, lambda v: v[0] if v[0] <= U64_MAX else None)
            take_tag(fields, 18, 1, lambda v: v[0] if v[0] <= U64_MAX else None)

        eff_premine = premine or 0
        eff_cap = (cap or 0) if terms_flag else 0
        eff_amount = (amount or 0) if terms_flag else 0
        if eff_premine + (eff_cap * eff_amount) > U128_MAX:
            flawed = True
        can_open_mint = bool(terms_flag and (cap is None or cap > 0) and eff_amount > 0)
        raw_name = decode_rune_name(rune_val) if rune_val is not None else None
        etch_info = {
            "spaced_name": format_spaced_rune(raw_name, spacers) if raw_name is not None else None,
            "premine": eff_premine,
            "divisibility": divisibility,
            "symbol": symbol,
            "mintable": can_open_mint,
            "turbo": turbo_flag,
        }

    if pointer is None:
        pointer = default_out
    if flawed or any(t % 2 == 0 for t in fields):
        return "CENOTAPH", default_out, None
    return edicts, pointer, etch_info


def rollback_block(conn, height):
    with conn:
        conn.execute("DELETE FROM nah_utxos WHERE created_height = ?", (height,))
        conn.execute("UPDATE nah_utxos SET spent_height = NULL WHERE spent_height = ?", (height,))
        conn.execute("DELETE FROM indexed_blocks WHERE height = ?", (height,))
        if height == NAH_BLOCK:
            conn.execute("DELETE FROM nah_meta WHERE id = 1")
    print(f"[!] Chain reorg detected: rolled back block {height}")


def normalize_address(addr):
    addr = addr.strip()
    low = addr.lower()
    return low if low.startswith(("bc1", "tb1", "bcrt1")) else addr


def process_block(conn, height, hrp="bc", tip_height=None, prefetched=None):
    if prefetched is not None:
        block_hash, prev_block_hash, parsed_txs = prefetched
    else:
        block_hash, prev_block_hash, parsed_txs = fetch_verified_block(height, tip_height=tip_height)

    if height == NAH_BLOCK and len(parsed_txs) <= NAH_TX:
        raise RuntimeError(f"Block {NAH_BLOCK} has {len(parsed_txs)} txs; missing etching {NAH_BLOCK}:{NAH_TX}")

    with conn:
        cur = conn.cursor()
        if height > NAH_BLOCK:
            cur.execute("SELECT block_hash FROM indexed_blocks WHERE height = ?", (height - 1,))
            parent_row = cur.fetchone()
            if parent_row is None or parent_row[0] != prev_block_hash:
                raise ParentHashMismatchError(
                    f"Mid-sync chain reorg at {height}: prev_block_hash {prev_block_hash} != indexed parent"
                )

        for tx_idx, (txid, spent_outpoints, vout_scripts) in enumerate(parsed_txs):
            num_outputs = len(vout_scripts)
            eligible_outs = non_op_return_outputs(vout_scripts)
            default_out = eligible_outs[0] if eligible_outs else None
            is_etching_tx = height == NAH_BLOCK and tx_idx == NAH_TX

            unallocated_nah = 0
            preparsed = None

            if is_etching_tx:
                payload = extract_runestone(vout_scripts)
                if payload is None:
                    raise RuntimeError(f"Missing etching Runestone at {NAH_BLOCK}:{NAH_TX}")
                edicts, pointer, etch_info = parse_runestone(payload, num_outputs, default_out)
                if edicts == "CENOTAPH" or etch_info is None:
                    raise RuntimeError(f"Etching tx {NAH_BLOCK}:{NAH_TX} failed Runestone verification")
                if etch_info["spaced_name"] != NAH_RUNE_NAME:
                    raise RuntimeError(
                        f"Rune mismatch at {NAH_BLOCK}:{NAH_TX}: {etch_info['spaced_name']} != {NAH_RUNE_NAME}"
                    )
                if etch_info["divisibility"] != 0:
                    raise RuntimeError(f"Expected 0 divisibility, got {etch_info['divisibility']}")
                if etch_info["mintable"]:
                    raise RuntimeError("Expected fixed-supply Rune, but open mint terms are active")
                if not (0 < etch_info["premine"] <= (1 << 63) - 1):
                    raise RuntimeError("Etched premine out of valid int64 range")
                unallocated_nah = etch_info["premine"]
                preparsed = (edicts, pointer)
                cur.execute(
                    "INSERT OR REPLACE INTO nah_meta "
                    "(id, etch_txid, rune_name, premine, divisibility, symbol, mintable) "
                    "VALUES (1, ?, ?, ?, ?, ?, 0)",
                    (txid, etch_info["spaced_name"], etch_info["premine"], 0, etch_info["symbol"]),
                )

            for outpoint in spent_outpoints:
                cur.execute(
                    "SELECT amount FROM nah_utxos WHERE outpoint = ? AND spent_height IS NULL",
                    (outpoint,),
                )
                row = cur.fetchone()
                if row:
                    unallocated_nah += row[0]
                    cur.execute(
                        "UPDATE nah_utxos SET spent_height = ? WHERE outpoint = ?",
                        (height, outpoint),
                    )

            if unallocated_nah == 0:
                continue

            payload = None if preparsed is not None else extract_runestone(vout_scripts)
            allocations = {}

            if preparsed is not None or payload is not None:
                if preparsed is not None:
                    edicts, pointer = preparsed
                else:
                    edicts, pointer, _ = parse_runestone(payload, num_outputs, default_out)
                if edicts == "CENOTAPH":
                    continue
                for blk, tidx, amt, out in edicts:
                    matches_nah = (blk == NAH_BLOCK and tidx == NAH_TX) or (
                        is_etching_tx and blk == 0 and tidx == 0
                    )
                    if not matches_nah or unallocated_nah == 0:
                        continue
                    if out == num_outputs:
                        if not eligible_outs:
                            continue
                        if amt == 0:
                            n_dest = len(eligible_outs)
                            base_amt, rem = divmod(unallocated_nah, n_dest)
                            for idx_d, target in enumerate(eligible_outs):
                                send = (base_amt + 1) if idx_d < rem else base_amt
                                if send > 0:
                                    allocations[target] = allocations.get(target, 0) + send
                                    unallocated_nah -= send
                        else:
                            for target in eligible_outs:
                                if unallocated_nah == 0:
                                    break
                                send = min(amt, unallocated_nah)
                                allocations[target] = allocations.get(target, 0) + send
                                unallocated_nah -= send
                    else:
                        send = unallocated_nah if amt == 0 else min(amt, unallocated_nah)
                        allocations[out] = allocations.get(out, 0) + send
                        unallocated_nah -= send
                if unallocated_nah > 0 and pointer is not None:
                    allocations[pointer] = allocations.get(pointer, 0) + unallocated_nah
            elif default_out is not None:
                allocations[default_out] = unallocated_nah

            for vout_num, amount in allocations.items():
                if amount > 0 and not is_op_return_script(vout_scripts[vout_num]):
                    addr = script_to_address(vout_scripts[vout_num], hrp=hrp)
                    cur.execute(
                        "INSERT OR REPLACE INTO nah_utxos "
                        "(outpoint, address, amount, created_height, spent_height) VALUES (?, ?, ?, ?, NULL)",
                        (f"{txid}:{vout_num}", addr, amount, height),
                    )

        cur.execute(
            "INSERT OR REPLACE INTO indexed_blocks (height, block_hash) VALUES (?, ?)",
            (height, block_hash),
        )
        cur.execute(
            "DELETE FROM nah_utxos WHERE spent_height IS NOT NULL AND spent_height <= ?",
            (height - REORG_SAFETY_DEPTH,),
        )
        cur.execute("DELETE FROM indexed_blocks WHERE height < ?", (height - REORG_SAFETY_DEPTH,))

    if prefetched is None and (height % 500 == 0 or (tip_height is not None and height == tip_height)):
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")


# === 0600 & NON-SYMLINK HARDENED SQLITE STORAGE ===
def _parse_db_mode():
    raw = os.getenv("NAH_DB_MODE", "0600").strip()
    try:
        mode = int(raw, 8) & 0o777
        return mode if (mode & 0o600) == 0o600 else 0o600
    except ValueError:
        return 0o600


def _assert_not_symlink(path):
    raw = str(path or "").strip()
    if not raw or raw == ":memory:":
        return
    exp = os.path.expanduser(raw)
    strip_p = exp.rstrip(os.sep) or exp
    cur = os.path.abspath(strip_p)
    if any(os.path.islink(p) for p in (exp, strip_p, cur)):
        raise ValueError(f"Symbolic links are not allowed for nah-core SQLite files ({raw})")
    while (parent := os.path.dirname(cur)) != cur:
        if parent not in _OS_ROOT_SYMLINKS and os.path.islink(parent):
            raise ValueError(f"Symbolic link parent paths are not allowed ({raw})")
        cur = parent


def _chmod_db_files(abs_p, mode):
    for sfx in ("", "-wal", "-shm"):
        side = abs_p + sfx
        if os.path.exists(side):
            _assert_not_symlink(side)
            try:
                os.chmod(side, mode)
            except OSError:
                pass


def _prepare_secure_db_path(target):
    _assert_not_symlink(target)
    abs_p = os.path.abspath(os.path.expanduser(target))
    for sfx in ("-wal", "-shm"):
        side = abs_p + sfx
        if os.path.exists(side) or os.path.islink(side):
            _assert_not_symlink(side)
    mode = _parse_db_mode()
    os.makedirs(os.path.dirname(abs_p) or ".", mode=0o700, exist_ok=True)
    fd = os.open(abs_p, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, mode)
            except OSError:
                pass
    finally:
        os.close(fd)
    _chmod_db_files(abs_p, mode)
    return abs_p, mode


def init_db(db_path=None):
    target = str(db_path or DB_PATH).strip() or DB_PATH
    is_mem = target == ":memory:" or target.startswith("file::memory:")
    abs_target, mode = (target, 0o600) if is_mem else _prepare_secure_db_path(target)
    conn = sqlite3.connect(abs_target, timeout=30.0)
    try:
        if not is_mem:
            if conn.execute("PRAGMA auto_vacuum").fetchone()[0] != 1:
                conn.execute("PRAGMA auto_vacuum = FULL")
                conn.execute("VACUUM")
            conn.execute("PRAGMA journal_mode = WAL")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS nah_meta ("
            "id INTEGER PRIMARY KEY CHECK (id = 1), etch_txid TEXT, rune_name TEXT, "
            "premine INTEGER, divisibility INTEGER, symbol TEXT, mintable INTEGER)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS nah_utxos ("
            "outpoint TEXT PRIMARY KEY, address TEXT, amount INTEGER, "
            "created_height INTEGER, spent_height INTEGER DEFAULT NULL)"
        )
        conn.execute("CREATE TABLE IF NOT EXISTS indexed_blocks (height INTEGER PRIMARY KEY, block_hash TEXT)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_address ON nah_utxos(address)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_spent ON nah_utxos(spent_height)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_created ON nah_utxos(created_height)")
        if not is_mem:
            _chmod_db_files(abs_target, mode)
        return conn
    except BaseException:
        conn.close()
        raise


def get_last_synced_height(conn):
    row = conn.execute("SELECT MAX(height) FROM indexed_blocks").fetchone()
    return row[0] if (row and row[0] is not None) else NAH_BLOCK - 1


def total_db_disk_kb(db_path=None):
    base = str(db_path or DB_PATH).strip() or DB_PATH
    total_bytes = 0
    for suffix in ("", "-wal", "-shm"):
        p = base + suffix
        if os.path.exists(p):
            total_bytes += os.path.getsize(p)
    return total_bytes / 1024.0


def print_status(conn, db_path=None):
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.OperationalError:
        pass
    cur = conn.cursor()
    synced = get_last_synced_height(conn)
    meta = cur.execute(
        "SELECT etch_txid, rune_name, premine, divisibility, symbol, mintable FROM nah_meta WHERE id = 1"
    ).fetchone()
    utxo_count, total_unspent = cur.execute(
        "SELECT COUNT(*), COALESCE(SUM(amount), 0) FROM nah_utxos WHERE spent_height IS NULL"
    ).fetchone()
    satoshi_bal = cur.execute(
        "SELECT COALESCE(SUM(amount), 0) FROM nah_utxos WHERE address = ? AND spent_height IS NULL",
        (SATOSHI_ADDRESS,),
    ).fetchone()[0]

    print(f"=== {NAH_RUNE_NAME} (ID: {NAH_BLOCK}:{NAH_TX}) ===")
    print(f"Last Synced Block    : {synced}")
    if meta:
        etch_txid, rname, premine, div, sym, mintable = meta
        print(f"Verified Etching Tx  : {etch_txid[:16]}... ({rname} | div={div} | symbol={sym})")
        print(f"Open Mint / Inflation: {'ACTIVE' if mintable else 'DISABLED (0% future inflation)'}")
        print(f"On-Chain Etched Total: {premine:,} NAH")
        print(f"Protocol Burned      : {premine - total_unspent:,} NAH")
    elif synced >= NAH_BLOCK:
        print("On-Chain Etching Meta: Synced via v2.1 schema (nah_utxos state is active)")
    else:
        print("On-Chain Etching Meta: Not yet verified (run 'sync')")
    print(f"Active Unspent UTXOs : {utxo_count:,}")
    print(f"Locked (Genesis Addr): {satoshi_bal:,} NAH")
    print(f"Circulating Supply   : {total_unspent - satoshi_bal:,} NAH")
    print(f"Pruned DB Disk Size  : {total_db_disk_kb(db_path):.2f} KB (under 10 MB target)")


def _leb128(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append((b | 0x80) if n else b)
        if not n:
            return bytes(out)


def run_selftest():
    print("[1/5] Verifying base-26 Rune name, spacers & Genesis Base58Check address...")
    rune_int = encode_rune_name("NAHSOVEREIGNDIAMOND")
    assert format_spaced_rune(decode_rune_name(rune_int), 2052) == NAH_RUNE_NAME
    genesis_spk = bytes.fromhex("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac")
    assert script_to_address(genesis_spk, "bc") == SATOSHI_ADDRESS

    print("[2/5] Verifying canonical `ord` Etching/Terms gating, odd-tag pass-through & Cenotaph burns...")
    for bad_fields in (
        [6, 1, 0, NAH_BLOCK, NAH_TX, 1000, 1],
        [4, rune_int, 0, NAH_BLOCK, NAH_TX, 1000, 1],
        [8, 10, 0, NAH_BLOCK, NAH_TX, 1000, 1],
        [2, 0b001, 4, rune_int, 8, 1, 0, NAH_BLOCK, NAH_TX, 1000, 1],
        [2, 0b001, 4, rune_int, 10, 500, 0, NAH_BLOCK, NAH_TX, 1000, 1],
        [2, 0b001, 4, rune_int, 12, 950000, 0, NAH_BLOCK, NAH_TX, 1000, 1],
        [2, 0b010, 0, NAH_BLOCK, NAH_TX, 1000, 1],
    ):
        bad_payload = b"".join(_leb128(x) for x in bad_fields)
        assert parse_runestone(bad_payload, 2, 1)[0] == "CENOTAPH", f"Expected CENOTAPH for {bad_fields}"

    odd_ok_payload = b"".join(_leb128(x) for x in [1, 5, 3, 2052, 99, 7, 0, NAH_BLOCK, NAH_TX, 1000, 1])
    odd_edicts, _, odd_etch = parse_runestone(odd_ok_payload, 2, 1)
    assert odd_edicts == [(NAH_BLOCK, NAH_TX, 1000, 1)] and odd_etch is None

    uncapped_body = b"".join(_leb128(x) for x in [2, 0b011, 4, rune_int, 10, 1000])
    _, _, uncapped_info = parse_runestone(uncapped_body, 2, 0)
    assert uncapped_info is not None and uncapped_info["mintable"] is True

    print("[3/5] Building synthetic raw SegWit block 946,855 & testing CVE-2012-2459 guard...")
    raw_txs, txids = [], []
    for idx in range(NAH_TX):
        prev_h = b"\x00" * 32 if idx == 0 else idx.to_bytes(4, "little") + b"\x11" * 28
        prev_v = (0xFFFFFFFF if idx == 0 else 0).to_bytes(4, "little")
        sig = idx.to_bytes(4, "little")
        vin = b"\x01" + prev_h + prev_v + bytes([len(sig)]) + sig + b"\xff\xff\xff\xff"
        spk = b"\x51\x20" + bytes([idx % 251]) * 32
        vout = b"\x01" + (5000).to_bytes(8, "little") + bytes([len(spk)]) + spk
        tx_b = (2).to_bytes(4, "little") + vin + vout + b"\x00\x00\x00\x00"
        raw_txs.append(tx_b)
        txids.append(hashlib.sha256(hashlib.sha256(tx_b).digest()).digest()[::-1].hex())

    premine_nah = 148_300_000_000_000
    locked_nah = 63_000_000_000_000
    rs_body = b"".join(
        _leb128(x)
        for x in [2, 0b101, 1, 0, 3, 2052, 4, rune_int, 6, premine_nah, 22, 1, 0, 0, 0, locked_nah, 0]
    )
    rs_spk = b"\x6a\x5d" + bytes([len(rs_body)]) + rs_body
    treasury_spk = b"\x51\x20" + b"\x22" * 32
    vin_e = b"\x01" + (b"\x99" * 32) + (0).to_bytes(4, "little") + b"\x00\xff\xff\xff\xff"
    outs_e = (
        (546).to_bytes(8, "little") + bytes([len(genesis_spk)]) + genesis_spk
        + (546).to_bytes(8, "little") + bytes([len(treasury_spk)]) + treasury_spk
        + (0).to_bytes(8, "little") + bytes([len(rs_spk)]) + rs_spk
    )
    vout_e = b"\x03" + outs_e
    wit_e = b"\x01\x40" + (b"\x33" * 64)
    tx_e_nowit = (2).to_bytes(4, "little") + vin_e + vout_e + b"\x00\x00\x00\x00"
    tx_e_wit = (2).to_bytes(4, "little") + b"\x00\x01" + vin_e + vout_e + wit_e + b"\x00\x00\x00\x00"
    raw_txs.append(tx_e_wit)
    txids.append(hashlib.sha256(hashlib.sha256(tx_e_nowit).digest()).digest()[::-1].hex())

    try:
        compute_merkle_root([txids[0], txids[0]])
        raise AssertionError("CVE-2012-2459 check failed to reject duplicate hash")
    except ValueError:
        pass

    merkle_le = bytes.fromhex(compute_merkle_root(txids))[::-1]
    header = (0x20000000).to_bytes(4, "little") + (b"\x44" * 32) + merkle_le + (b"\x00" * 12)
    blk_hash = hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()
    raw_blk_hex = (header + bytes([len(raw_txs)]) + b"".join(raw_txs)).hex()
    prev_h, parsed = verify_and_parse_raw_block(raw_blk_hex, blk_hash)

    print("[4/5] Verifying on-chain etching metadata extraction & exact 85.3T supply split...")
    conn = init_db(":memory:")
    process_block(conn, NAH_BLOCK, hrp="bc", prefetched=(blk_hash, prev_h, parsed))
    meta = conn.execute("SELECT rune_name, premine, divisibility, mintable FROM nah_meta").fetchone()
    assert meta == (NAH_RUNE_NAME, premine_nah, 0, 0)
    gen_bal = conn.execute("SELECT amount FROM nah_utxos WHERE address = ?", (SATOSHI_ADDRESS,)).fetchone()[0]
    tot_bal = conn.execute("SELECT SUM(amount) FROM nah_utxos WHERE spent_height IS NULL").fetchone()[0]
    assert gen_bal == 63_000_000_000_000 and (tot_bal - gen_bal) == 85_300_000_000_000

    print("[5/5] Verifying atomic chain reorg rollback, 0600 SQLite permissions & symlink guard...")
    rollback_block(conn, NAH_BLOCK)
    assert conn.execute("SELECT COUNT(*) FROM nah_utxos").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM nah_meta").fetchone()[0] == 0
    conn.close()

    with tempfile.TemporaryDirectory() as tmp:
        disk_db = os.path.join(tmp, "selftest_pruned.sqlite")
        dconn = init_db(disk_db)
        dconn.close()
        if os.name == "posix" and os.getenv("NAH_DB_MODE", "0600").strip() == "0600":
            assert stat.S_IMODE(os.stat(disk_db).st_mode) == 0o600
        sym_db = os.path.join(tmp, "evil_link.sqlite")
        os.symlink(disk_db, sym_db)
        try:
            init_db(sym_db)
            raise AssertionError("Symlink DB check failed to reject symbolic link")
        except ValueError:
            pass

    print("ALL NAH-CORE L1 VERIFIER CHECKS PASSED.")


def main():
    if "--selftest" in sys.argv:
        run_selftest()
        return
    conn = init_db()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "sync"

    try:
        if cmd == "status":
            print_status(conn)
            return
        if cmd == "balance" and len(sys.argv) > 2:
            addr = normalize_address(sys.argv[2])
            bal = conn.execute(
                "SELECT COALESCE(SUM(amount), 0) FROM nah_utxos WHERE address = ? AND spent_height IS NULL",
                (addr,),
            ).fetchone()[0]
            print(f"Address: {addr}\nBalance: {bal:,} NAH")
            return

        hrp = detect_network_hrp()
        print(f"[*] {NAH_RUNE_NAME} verifier v2.2.1 started (hrp='{hrp}'). Skipping blocks 0..{NAH_BLOCK - 1}.")
        while True:
            try:
                tip = rpc_call("getblockcount")
                current_height = get_last_synced_height(conn)

                while current_height > tip and current_height >= NAH_BLOCK:
                    rollback_block(conn, current_height)
                    current_height -= 1

                while current_height >= NAH_BLOCK:
                    row = conn.execute(
                        "SELECT block_hash FROM indexed_blocks WHERE height = ?", (current_height,)
                    ).fetchone()
                    if row is None:
                        raise RuntimeError(f"Reorg exceeded {REORG_SAFETY_DEPTH}-block undo window! Resync required.")
                    if row[0] != rpc_call("getblockhash", [current_height]):
                        rollback_block(conn, current_height)
                        current_height -= 1
                    else:
                        break

                while current_height < tip:
                    current_height += 1
                    process_block(conn, current_height, hrp=hrp, tip_height=tip)
                    if current_height % 100 == 0 or current_height == tip:
                        print(f"[+] Synced block {current_height}/{tip}")
                time.sleep(10)
            except ParentHashMismatchError as reorg_err:
                print(f"[!] {reorg_err} — triggering immediate rollback check...")
            except KeyboardInterrupt:
                raise
            except Exception as err:
                print(f"[!] Transient sync error: {err} — retrying in 5s...")
                time.sleep(5)
    except KeyboardInterrupt:
        print("\n[*] Shutting down cleanly and checkpointing SQLite WAL...")
    finally:
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception:
            pass
        conn.close()


if __name__ == "__main__":
    main()
