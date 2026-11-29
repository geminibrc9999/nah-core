#!/usr/bin/env python3
"""
nah_channel.py (v0.1) — Stage 1 Non-Custodial 2-of-2 Taproot Channel PoC
Asset: NAH•SOVEREIGN•DIAMOND (Rune 946855:118, divisibility = 0)
Zero external dependencies (Python 3.8+ standard library only).

Verifies:
  1. Pure-Python secp256k1 + BIP-340 Schnorr + BIP-341/342 Taproot (Key-Path & Script-Path)
  2. Isolated 2-party MuSig2-style partial signing with one-time nonce deletion
  3. Zero-fee v3 (TRUC / BIP-431) commitments with Ephemeral Pay-to-Anchor (P2A, 0x51024e73),
     key-path breach penalty sweeps, and 144-block OP_CSV Tapscript unilateral exits
  4. Strict Runestone (946855:118) LEB128 encoder & pre-sign Cenotaph conservation gate
"""

import hashlib
import secrets
import struct
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

# --- Protocol Constants ---
RUNE_BLOCK = 946855
RUNE_TX = 118
RUNE_NAME = "NAH•SOVEREIGN•DIAMOND"
DUST_SATS = 330
P2A_SPK = b"\x51\x02\x4e\x73"  # Bitcoin Core 28+ Ephemeral Pay-to-Anchor (requires 0-fee parent)

# --- secp256k1 Parameters ---
P = (1 << 256) - (1 << 32) - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

Point = Optional[Tuple[int, int]]


def modinv(a: int, m: int) -> int:
    return pow(a % m, -1, m)


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        if y1 == 0:
            return None
        lam = (3 * x1 * x1 * modinv(2 * y1, P)) % P
    else:
        lam = ((y2 - y1) * modinv(x2 - x1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(p: Point, scalar: int) -> Point:
    if scalar < 0:
        raise ValueError("Negative scalar")
    res: Point = None
    addend = p
    k = scalar
    while k > 0:
        if k & 1:
            res = point_add(res, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return res


def has_even_y(p: Point) -> bool:
    return p is not None and (p[1] % 2 == 0)


def lift_x(x: int) -> Point:
    if x < 0 or x >= P:
        return None
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if pow(y, 2, P) != c:
        return None
    return (x, y if y % 2 == 0 else P - y)


def xbytes(p: Tuple[int, int]) -> bytes:
    return p[0].to_bytes(32, "big")


def cbytes(p: Tuple[int, int]) -> bytes:
    return (b"\x02" if has_even_y(p) else b"\x03") + xbytes(p)


def tagged_hash(tag: str, msg: bytes) -> bytes:
    th = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(th + th + msg).digest()


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


# --- BIP-340 Schnorr Sign & Verify ---
def schnorr_sign(msg32: bytes, seckey: int, aux32: bytes = b"\x00" * 32) -> bytes:
    if len(msg32) != 32 or not (1 <= seckey < N):
        raise ValueError("Invalid message or secret key")
    pub = point_mul(G, seckey)
    assert pub is not None
    d = seckey if has_even_y(pub) else N - seckey
    t_xor = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux32), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t_xor + xbytes(pub) + msg32), "big") % N
    if k0 == 0:
        raise RuntimeError("Zero nonce")
    R = point_mul(G, k0)
    assert R is not None
    k = k0 if has_even_y(R) else N - k0
    e = int.from_bytes(tagged_hash("BIP0340/challenge", xbytes(R) + xbytes(pub) + msg32), "big") % N
    s = (k + e * d) % N
    return xbytes(R) + s.to_bytes(32, "big")


def schnorr_verify(msg32: bytes, pubkey_x: bytes, sig64: bytes) -> bool:
    if len(msg32) != 32 or len(pubkey_x) != 32 or len(sig64) != 64:
        return False
    P_pt = lift_x(int.from_bytes(pubkey_x, "big"))
    if P_pt is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= P or s >= N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32] + pubkey_x + msg32), "big") % N
    neg_P = (P_pt[0], P - P_pt[1])
    R = point_add(point_mul(G, s), point_mul(neg_P, e))
    if R is None or not has_even_y(R) or R[0] != r:
        return False
    return True


# --- BIP-341 Taproot Tweaking & Isolated 2-Party Signers ---
@dataclass
class TaprootAggKey:
    internal_x: bytes
    output_x: bytes
    a_first: int
    a_second: int
    g_int: int
    tweak: int
    g_out: int
    merkle_root: bytes


def p2tr_spk(output_x: bytes) -> bytes:
    return b"\x51\x20" + output_x


def p2tr_single_key_spk(pub: Tuple[int, int]) -> bytes:
    internal_p = lift_x(pub[0])
    assert internal_p is not None
    t = int.from_bytes(tagged_hash("TapTweak", xbytes(internal_p)), "big")
    if t >= N:
        raise ValueError("TapTweak scalar overflow")
    out_p = point_add(internal_p, point_mul(G, t))
    assert out_p is not None
    return p2tr_spk(xbytes(out_p))


def aggregate_taproot_2of2(
    pub_first: Tuple[int, int], pub_second: Tuple[int, int], merkle_root: bytes = b""
) -> TaprootAggKey:
    pk1, pk2 = cbytes(pub_first), cbytes(pub_second)
    L = tagged_hash("KeyAgg list", pk1 + pk2)
    a1 = int.from_bytes(tagged_hash("KeyAgg coefficient", L + pk1), "big") % N
    a2 = int.from_bytes(tagged_hash("KeyAgg coefficient", L + pk2), "big") % N
    Q_int = point_add(point_mul(pub_first, a1), point_mul(pub_second, a2))
    if Q_int is None:
        raise ValueError("Invalid aggregate internal point at infinity")
    g_int = 1 if has_even_y(Q_int) else N - 1
    P_int = lift_x(Q_int[0])
    assert P_int is not None
    t = int.from_bytes(tagged_hash("TapTweak", xbytes(P_int) + merkle_root), "big")
    if t >= N:
        raise ValueError("TapTweak scalar overflow")
    Q_out = point_add(P_int, point_mul(G, t))
    if Q_out is None:
        raise ValueError("Tweaked point at infinity")
    g_out = 1 if has_even_y(Q_out) else N - 1
    return TaprootAggKey(
        internal_x=xbytes(P_int),
        output_x=xbytes(Q_out),
        a_first=a1,
        a_second=a2,
        g_int=g_int,
        tweak=t,
        g_out=g_out,
        merkle_root=merkle_root,
    )


class PeerSigner:
    """Holds one party's private scalar in isolation; exposes only public points & partial sigs."""

    def __init__(self, seckey: int):
        if not (1 <= seckey < N):
            raise ValueError("Invalid secret scalar")
        self._sec = seckey
        pub = point_mul(G, seckey)
        assert pub is not None
        self.pub: Tuple[int, int] = pub
        self._nonces: Dict[bytes, Tuple[int, int]] = {}

    def derive_per_commit_secret(self, state_num: int) -> int:
        digest = tagged_hash(
            "NAH/per_commit", self._sec.to_bytes(32, "big") + struct.pack("<Q", state_num)
        )
        return int.from_bytes(digest, "big") % (N - 1) + 1

    def new_nonce_pair(self, session_id: bytes) -> Tuple[Tuple[int, int], Tuple[int, int]]:
        if session_id in self._nonces:
            raise RuntimeError("Duplicate MuSig2 session ID")
        k1 = secrets.randbelow(N - 1) + 1
        k2 = secrets.randbelow(N - 1) + 1
        self._nonces[session_id] = (k1, k2)
        r1, r2 = point_mul(G, k1), point_mul(G, k2)
        assert r1 is not None and r2 is not None
        return r1, r2

    def partial_sign(
        self, session_id: bytes, b_coef: int, g_r: int, e: int, a_self: int, g_int: int, g_out: int
    ) -> int:
        k1, k2 = self._nonces.pop(session_id)
        return (g_r * (k1 + b_coef * k2) + e * g_out * g_int * a_self * self._sec) % N

    def sign_schnorr(self, msg32: bytes) -> bytes:
        return schnorr_sign(msg32, self._sec)

    def sign_penalty(self, msg32: bytes, revealed_pc_sec: int, rev_agg: TaprootAggKey) -> bytes:
        d_int = (
            rev_agg.g_int * (rev_agg.a_first * self._sec + rev_agg.a_second * revealed_pc_sec)
        ) % N
        d_penalty = (rev_agg.g_out * (d_int + rev_agg.tweak)) % N
        if d_penalty == 0:
            raise RuntimeError("Zero penalty scalar")
        return schnorr_sign(msg32, d_penalty)


def cosign_taproot_2of2(
    msg32: bytes, signer_first: PeerSigner, signer_second: PeerSigner, agg: TaprootAggKey
) -> bytes:
    """Coordinates a two-nonce MuSig2 round using only public nonces and partial scalars."""
    session_id = secrets.token_bytes(16)
    r1_a, r2_a = signer_first.new_nonce_pair(session_id)
    r1_b, r2_b = signer_second.new_nonce_pair(session_id)

    R1 = point_add(r1_a, r1_b)
    R2 = point_add(r2_a, r2_b)
    r1_ser = b"\x00" * 33 if R1 is None else cbytes(R1)
    r2_ser = b"\x00" * 33 if R2 is None else cbytes(R2)
    b_coef = int.from_bytes(
        tagged_hash("MuSig/noncecoef", r1_ser + r2_ser + agg.output_x + msg32), "big"
    ) % N
    R_tot = point_add(R1, point_mul(R2, b_coef) if R2 is not None else None)
    if R_tot is None:
        R_tot = G  # BIP-327 infinity fallback

    g_r = 1 if has_even_y(R_tot) else N - 1
    r_x = xbytes(R_tot)
    e = int.from_bytes(tagged_hash("BIP0340/challenge", r_x + agg.output_x + msg32), "big") % N

    s1 = signer_first.partial_sign(session_id, b_coef, g_r, e, agg.a_first, agg.g_int, agg.g_out)
    s2 = signer_second.partial_sign(session_id, b_coef, g_r, e, agg.a_second, agg.g_int, agg.g_out)
    s_final = (s1 + s2 + e * agg.g_out * agg.tweak) % N

    sig = r_x + s_final.to_bytes(32, "big")
    if not schnorr_verify(msg32, agg.output_x, sig):
        raise RuntimeError("2-of-2 Schnorr verification failed")
    return sig


# --- Bitcoin Transaction, Tapscript Control Block & BIP-341/342 Sighashes ---
def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def push_bytes(data: bytes) -> bytes:
    ln = len(data)
    if ln == 0:
        return b"\x00"
    if ln < 0x4C:
        return bytes([ln]) + data
    if ln <= 0xFF:
        return b"\x4c" + bytes([ln]) + data
    if ln <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", ln) + data
    return b"\x4e" + struct.pack("<I", ln) + data


def encode_script_num(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    if 1 <= n <= 16:
        return bytes([0x50 + n])
    out = bytearray()
    neg = n < 0
    v = abs(n)
    while v:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return push_bytes(bytes(out))


def csv_delay_tapscript(delay_blocks: int, delayed_xonly: bytes) -> Tuple[bytes, bytes]:
    # <delay_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <delayed_xonly> OP_CHECKSIG
    script = encode_script_num(delay_blocks) + b"\xb2\x75" + push_bytes(delayed_xonly) + b"\xac"
    leaf_hash = tagged_hash("TapLeaf", b"\xc0" + compact_size(len(script)) + script)
    return script, leaf_hash


def verify_taproot_control_block(output_x: bytes, script: bytes, control_block: bytes) -> bool:
    if len(control_block) < 33 or (len(control_block) - 33) % 32 != 0:
        return False
    leaf_ver = control_block[0] & 0xFE
    parity = control_block[0] & 0x01
    internal_x = control_block[1:33]
    P_int = lift_x(int.from_bytes(internal_x, "big"))
    if P_int is None:
        return False
    k = tagged_hash("TapLeaf", bytes([leaf_ver]) + compact_size(len(script)) + script)
    for offset in range(33, len(control_block), 32):
        node = control_block[offset : offset + 32]
        k = tagged_hash("TapBranch", (k + node) if k < node else (node + k))
    t = int.from_bytes(tagged_hash("TapTweak", internal_x + k), "big")
    if t >= N:
        return False
    Q = point_add(P_int, point_mul(G, t))
    if Q is None:
        return False
    q_parity = 0 if has_even_y(Q) else 1
    return q_parity == parity and xbytes(Q) == output_x


@dataclass
class TxIn:
    prev_txid_le: bytes
    prev_vout: int
    sequence: int = 0xFFFFFFFD


@dataclass
class TxOut:
    sats: int
    spk: bytes


@dataclass
class Transaction:
    version: int
    vin: List[TxIn]
    vout: List[TxOut]
    locktime: int = 0
    witnesses: Optional[List[List[bytes]]] = None

    def serialize_unsigned(self) -> bytes:
        out = bytearray(struct.pack("<I", self.version))
        out.extend(compact_size(len(self.vin)))
        for txin in self.vin:
            out.extend(txin.prev_txid_le)
            out.extend(struct.pack("<I", txin.prev_vout))
            out.append(0x00)
            out.extend(struct.pack("<I", txin.sequence))
        out.extend(compact_size(len(self.vout)))
        for txout in self.vout:
            out.extend(struct.pack("<Q", txout.sats))
            out.extend(compact_size(len(txout.spk)))
            out.extend(txout.spk)
        out.extend(struct.pack("<I", self.locktime))
        return bytes(out)

    def serialize_witness(self) -> bytes:
        if not self.witnesses:
            return self.serialize_unsigned()
        out = bytearray(struct.pack("<I", self.version))
        out.extend(b"\x00\x01")
        out.extend(compact_size(len(self.vin)))
        for txin in self.vin:
            out.extend(txin.prev_txid_le)
            out.extend(struct.pack("<I", txin.prev_vout))
            out.append(0x00)
            out.extend(struct.pack("<I", txin.sequence))
        out.extend(compact_size(len(self.vout)))
        for txout in self.vout:
            out.extend(struct.pack("<Q", txout.sats))
            out.extend(compact_size(len(txout.spk)))
            out.extend(txout.spk)
        for wit_stack in self.witnesses:
            out.extend(compact_size(len(wit_stack)))
            for item in wit_stack:
                out.extend(compact_size(len(item)))
                out.extend(item)
        out.extend(struct.pack("<I", self.locktime))
        return bytes(out)

    def txid_le(self) -> bytes:
        return sha256d(self.serialize_unsigned())

    def txid_hex(self) -> str:
        return self.txid_le()[::-1].hex()


def _taproot_common_msg(
    tx: Transaction, input_idx: int, prev_amounts: List[int], prev_spks: List[bytes], spend_type: int
) -> bytes:
    prevouts = b"".join(i.prev_txid_le + struct.pack("<I", i.prev_vout) for i in tx.vin)
    amounts = b"".join(struct.pack("<Q", amt) for amt in prev_amounts)
    spks = b"".join(compact_size(len(s)) + s for s in prev_spks)
    seqs = b"".join(struct.pack("<I", i.sequence) for i in tx.vin)
    outputs = b"".join(
        struct.pack("<Q", o.sats) + compact_size(len(o.spk)) + o.spk for o in tx.vout
    )
    return (
        b"\x00\x00"  # epoch 0 + SIGHASH_DEFAULT
        + struct.pack("<I", tx.version)
        + struct.pack("<I", tx.locktime)
        + hashlib.sha256(prevouts).digest()
        + hashlib.sha256(amounts).digest()
        + hashlib.sha256(spks).digest()
        + hashlib.sha256(seqs).digest()
        + hashlib.sha256(outputs).digest()
        + bytes([spend_type])
        + struct.pack("<I", input_idx)
    )


def taproot_sighash_default(
    tx: Transaction, input_idx: int, prev_amounts: List[int], prev_spks: List[bytes]
) -> bytes:
    return tagged_hash(
        "TapSighash", _taproot_common_msg(tx, input_idx, prev_amounts, prev_spks, spend_type=0)
    )


def taproot_sighash_script(
    tx: Transaction, input_idx: int, prev_amounts: List[int], prev_spks: List[bytes], tapleaf_hash: bytes
) -> bytes:
    base = _taproot_common_msg(tx, input_idx, prev_amounts, prev_spks, spend_type=2)
    ext = tapleaf_hash + b"\x00" + b"\xff\xff\xff\xff"
    return tagged_hash("TapSighash", base + ext)


# --- Runestone (946855:118) Encoder & Pre-Sign Cenotaph Safety Gate ---
def encode_leb128(n: int) -> bytes:
    if n < 0:
        raise ValueError("LEB128 requires non-negative integer")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def decode_leb128_stream(payload: bytes) -> Optional[List[int]]:
    vals: List[int] = []
    n = 0
    shift = 0
    for b in payload:
        if shift > 126:
            return None
        n |= (b & 0x7F) << shift
        if n >= (1 << 128):
            return None
        if (b & 0x80) == 0:
            vals.append(n)
            n = 0
            shift = 0
        else:
            shift += 7
    if shift != 0:
        return None
    return vals


def encode_nah_runestone(edicts: List[Tuple[int, int]]) -> bytes:
    payload = bytearray(encode_leb128(0))  # Tag::Body = 0
    prev_blk, prev_tx = 0, 0
    for amount, out_idx in edicts:
        blk_d = RUNE_BLOCK - prev_blk
        tx_d = RUNE_TX - prev_tx if blk_d == 0 else RUNE_TX
        payload.extend(encode_leb128(blk_d))
        payload.extend(encode_leb128(tx_d))
        payload.extend(encode_leb128(amount))
        payload.extend(encode_leb128(out_idx))
        prev_blk, prev_tx = RUNE_BLOCK, RUNE_TX
    return b"\x6a\x5d" + push_bytes(bytes(payload))


def verify_nah_conservation(tx: Transaction, input_nah: int) -> Tuple[bool, List[int], str]:
    """Simulates ord Runestone::decipher; blocks signing on any Cenotaph flaw or NAH burn."""
    runestone_spks = [o.spk for o in tx.vout if o.spk.startswith(b"\x6a\x5d")]
    if len(runestone_spks) != 1:
        return False, [], "Missing or duplicate Runestone output"
    spk = runestone_spks[0]

    payload = bytearray()
    i = 2
    while i < len(spk):
        op = spk[i]
        i += 1
        if op == 0x00:
            continue
        if 1 <= op <= 0x4B:
            ln = op
        elif op == 0x4C and i < len(spk):
            ln = spk[i]
            i += 1
        elif op == 0x4D and i + 1 < len(spk):
            ln = struct.unpack("<H", spk[i : i + 2])[0]
            i += 2
        elif op == 0x4E and i + 3 < len(spk):
            ln = struct.unpack("<I", spk[i : i + 4])[0]
            i += 4
        else:
            return False, [], "Cenotaph: non-push opcode in Runestone"
        if i + ln > len(spk):
            return False, [], "Cenotaph: truncated pushdata"
        payload.extend(spk[i : i + ln])
        i += ln

    ints = decode_leb128_stream(bytes(payload))
    if ints is None:
        return False, [], "Cenotaph: malformed LEB128 varint"

    idx = 0
    pointer: Optional[int] = None
    while idx < len(ints):
        tag = ints[idx]
        if tag == 0:
            idx += 1
            break
        if idx + 1 >= len(ints):
            return False, [], "Cenotaph: truncated tag field"
        val = ints[idx + 1]
        idx += 2
        if tag == 22:
            if val >= len(tx.vout):
                return False, [], "Cenotaph: out-of-bounds default pointer"
            pointer = val
        elif tag % 2 == 0:
            return False, [], f"Cenotaph: unrecognized even tag {tag}"

    rem = ints[idx:]
    if len(rem) % 4 != 0:
        return False, [], "Cenotaph: trailing integers in edict body"

    unallocated = input_nah
    alloc = [0] * len(tx.vout)
    blk, tx_i = 0, 0
    for j in range(0, len(rem), 4):
        blk_d, tx_d, amt, out_idx = rem[j], rem[j + 1], rem[j + 2], rem[j + 3]
        blk += blk_d
        tx_i = tx_d if blk_d != 0 else tx_i + tx_d
        if blk >= (1 << 64) or tx_i >= (1 << 32) or (blk == 0 and tx_i > 0):
            return False, [], "Cenotaph: invalid edict RuneId"
        if out_idx > len(tx.vout):
            return False, [], "Cenotaph: out-of-bounds edict output index"
        if out_idx == len(tx.vout):
            return False, [], "Channel policy: multi-output split edict disallowed"
        if (blk, tx_i) == (RUNE_BLOCK, RUNE_TX):
            moved = min(unallocated, amt)
            alloc[out_idx] += moved
            unallocated -= moved

    if unallocated > 0:
        target = pointer
        if target is None:
            target = next((k for k, o in enumerate(tx.vout) if not o.spk.startswith(b"\x6a")), None)
        if target is None:
            return False, [], "All NAH burned to OP_RETURN"
        alloc[target] += unallocated

    burned = sum(alloc[k] for k, o in enumerate(tx.vout) if o.spk.startswith(b"\x6a"))
    if burned > 0 or sum(alloc) != input_nah:
        return False, alloc, f"Conservation failure: burned={burned}"
    return True, alloc, "OK"


# --- 2-of-2 Off-Chain NAH Payment Channel State Machine ---
@dataclass
class CommitmentRecord:
    tx: Transaction
    rev_agg: TaprootAggKey
    alice_nah: int
    bob_nah: int


class NahChannel:
    def __init__(
        self,
        funding_txid_le: bytes,
        funding_vout: int,
        funding_sats: int,
        capacity_nah: int,
        alice_signer: PeerSigner,
        bob_signer: PeerSigner,
        bob_rev_signer: PeerSigner,
        csv_delay: int = 144,
    ):
        if funding_sats < 2 * DUST_SATS:
            raise ValueError(f"funding_sats must be at least {2 * DUST_SATS} carrier sats")
        if capacity_nah <= 0:
            raise ValueError("capacity_nah must be positive")
        self.funding_txid_le = funding_txid_le
        self.funding_vout = funding_vout
        self.funding_sats = funding_sats
        self.capacity_nah = capacity_nah
        self.alice_nah = capacity_nah
        self.bob_nah = 0
        self.state_num = 0
        self.csv_delay = csv_delay

        self.alice_signer = alice_signer
        self.bob_signer = bob_signer
        self.bob_rev_signer = bob_rev_signer

        self.funding_agg = aggregate_taproot_2of2(alice_signer.pub, bob_signer.pub)
        self.funding_spk = p2tr_spk(self.funding_agg.output_x)

        self._alice_pc_secrets: Dict[int, int] = {}
        self.revealed_to_bob: Dict[int, int] = {}
        self.commitments: Dict[int, CommitmentRecord] = {}
        self._sign_current_state()

    def _sign_current_state(self) -> Transaction:
        pc_sec = self.alice_signer.derive_per_commit_secret(self.state_num)
        self._alice_pc_secrets[self.state_num] = pc_sec
        pc_pub = point_mul(G, pc_sec)
        assert pc_pub is not None

        _, leaf_hash = csv_delay_tapscript(self.csv_delay, xbytes(self.alice_signer.pub))
        rev_agg = aggregate_taproot_2of2(self.bob_rev_signer.pub, pc_pub, merkle_root=leaf_hash)

        # Preserve 100% of carrier sats (0-fee TRUC parent required for 0-sat Ephemeral P2A)
        vout: List[TxOut] = []
        edicts: List[Tuple[int, int]] = []
        if self.alice_nah > 0 and self.bob_nah > 0:
            alice_sats = self.funding_sats - DUST_SATS
            bob_sats = DUST_SATS
            edicts.append((self.alice_nah, 0))
            vout.append(TxOut(alice_sats, p2tr_spk(rev_agg.output_x)))
            edicts.append((self.bob_nah, 1))
            vout.append(TxOut(bob_sats, p2tr_single_key_spk(self.bob_signer.pub)))
        elif self.alice_nah > 0:
            edicts.append((self.alice_nah, 0))
            vout.append(TxOut(self.funding_sats, p2tr_spk(rev_agg.output_x)))
        else:
            edicts.append((self.bob_nah, 0))
            vout.append(TxOut(self.funding_sats, p2tr_single_key_spk(self.bob_signer.pub)))

        vout.append(TxOut(0, encode_nah_runestone(edicts)))
        vout.append(TxOut(0, P2A_SPK))
        assert sum(o.sats for o in vout) == self.funding_sats

        tx = Transaction(
            version=3,
            vin=[TxIn(self.funding_txid_le, self.funding_vout)],
            vout=vout,
        )
        ok, _, reason = verify_nah_conservation(tx, self.capacity_nah)
        if not ok:
            raise RuntimeError(f"Channel safety gate blocked signing: {reason}")

        sighash = taproot_sighash_default(tx, 0, [self.funding_sats], [self.funding_spk])
        sig = cosign_taproot_2of2(sighash, self.alice_signer, self.bob_signer, self.funding_agg)
        tx.witnesses = [[sig]]
        self.commitments[self.state_num] = CommitmentRecord(
            tx=tx, rev_agg=rev_agg, alice_nah=self.alice_nah, bob_nah=self.bob_nah
        )
        return tx

    def pay_bob(self, amount_nah: int) -> Transaction:
        if amount_nah <= 0 or amount_nah > self.alice_nah:
            raise ValueError("Invalid integer NAH payment amount")
        old_state = self.state_num
        self.alice_nah -= amount_nah
        self.bob_nah += amount_nah
        self.state_num += 1
        new_tx = self._sign_current_state()
        self.revealed_to_bob[old_state] = self._alice_pc_secrets[old_state]
        return new_tx

    def build_penalty_sweep(self, breached_state: int, bob_dest_spk: bytes) -> Transaction:
        if breached_state not in self.revealed_to_bob:
            raise PermissionError("State is not revoked")
        rec = self.commitments[breached_state]
        if rec.alice_nah <= 0:
            raise ValueError("No revocable balance in breached state")
        pc_sec = self.revealed_to_bob[breached_state]
        in_sats = rec.tx.vout[0].sats
        in_spk = rec.tx.vout[0].spk

        sweep_tx = Transaction(
            version=3,
            vin=[TxIn(rec.tx.txid_le(), 0, sequence=0xFFFFFFFD)],
            vout=[
                TxOut(in_sats, bob_dest_spk),
                TxOut(0, encode_nah_runestone([(rec.alice_nah, 0)])),
                TxOut(0, P2A_SPK),
            ],
        )
        ok, _, reason = verify_nah_conservation(sweep_tx, rec.alice_nah)
        if not ok:
            raise RuntimeError(f"Penalty sweep conservation failed: {reason}")
        sighash = taproot_sighash_default(sweep_tx, 0, [in_sats], [in_spk])
        sig = self.bob_rev_signer.sign_penalty(sighash, pc_sec, rec.rev_agg)
        if not schnorr_verify(sighash, rec.rev_agg.output_x, sig):
            raise RuntimeError("Penalty Schnorr signature invalid")
        sweep_tx.witnesses = [[sig]]
        return sweep_tx

    def build_alice_timeout_exit(self, state: int, alice_dest_spk: bytes) -> Transaction:
        rec = self.commitments[state]
        if rec.alice_nah <= 0:
            raise ValueError("No delayed Alice balance in state")
        in_sats = rec.tx.vout[0].sats
        in_spk = rec.tx.vout[0].spk
        script, leaf_hash = csv_delay_tapscript(self.csv_delay, xbytes(self.alice_signer.pub))
        parity = 0 if rec.rev_agg.g_out == 1 else 1
        ctrl_block = bytes([0xC0 | parity]) + rec.rev_agg.internal_x
        if not verify_taproot_control_block(rec.rev_agg.output_x, script, ctrl_block):
            raise RuntimeError("Taproot Control Block Merkle proof failed")

        timeout_tx = Transaction(
            version=3,
            vin=[TxIn(rec.tx.txid_le(), 0, sequence=self.csv_delay)],
            vout=[
                TxOut(in_sats, alice_dest_spk),
                TxOut(0, encode_nah_runestone([(rec.alice_nah, 0)])),
                TxOut(0, P2A_SPK),
            ],
        )
        ok, _, reason = verify_nah_conservation(timeout_tx, rec.alice_nah)
        if not ok:
            raise RuntimeError(f"Timeout exit conservation failed: {reason}")
        sighash = taproot_sighash_script(timeout_tx, 0, [in_sats], [in_spk], leaf_hash)
        sig = self.alice_signer.sign_schnorr(sighash)
        if not schnorr_verify(sighash, xbytes(self.alice_signer.pub), sig):
            raise RuntimeError("Tapscript Schnorr signature invalid")
        timeout_tx.witnesses = [[sig, script, ctrl_block]]
        return timeout_tx

    def cooperative_close(
        self, alice_dest_spk: bytes, bob_dest_spk: bytes, fee_sats: int = 300
    ) -> Transaction:
        needed_outs = (1 if self.alice_nah > 0 else 0) + (1 if self.bob_nah > 0 else 0)
        rem_sats = self.funding_sats - fee_sats
        if fee_sats < 0 or rem_sats < needed_outs * DUST_SATS:
            raise ValueError("Insufficient carrier sats to cover L1 fee and dust outputs")

        vout: List[TxOut] = []
        edicts: List[Tuple[int, int]] = []
        if self.alice_nah > 0 and self.bob_nah > 0:
            edicts.append((self.alice_nah, 0))
            vout.append(TxOut(rem_sats - DUST_SATS, alice_dest_spk))
            edicts.append((self.bob_nah, 1))
            vout.append(TxOut(DUST_SATS, bob_dest_spk))
        elif self.alice_nah > 0:
            edicts.append((self.alice_nah, 0))
            vout.append(TxOut(rem_sats, alice_dest_spk))
        else:
            edicts.append((self.bob_nah, 0))
            vout.append(TxOut(rem_sats, bob_dest_spk))
        vout.append(TxOut(0, encode_nah_runestone(edicts)))

        tx = Transaction(
            version=2,
            vin=[TxIn(self.funding_txid_le, self.funding_vout, sequence=0xFFFFFFFF)],
            vout=vout,
        )
        ok, _, reason = verify_nah_conservation(tx, self.capacity_nah)
        if not ok:
            raise RuntimeError(f"Cooperative close blocked: {reason}")
        sighash = taproot_sighash_default(tx, 0, [self.funding_sats], [self.funding_spk])
        sig = cosign_taproot_2of2(sighash, self.alice_signer, self.bob_signer, self.funding_agg)
        tx.witnesses = [[sig]]
        return tx


def run_selftest() -> None:
    print("[1/6] Verifying secp256k1 BIP-340 ground truth (3*G) & Schnorr primitives...")
    assert (G[1] * G[1] - (pow(G[0], 3, P) + 7)) % P == 0
    assert point_mul(G, N) is None
    g3 = point_mul(G, 3)
    assert g3 is not None and xbytes(g3).hex() == (
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    )
    msg = hashlib.sha256(b"NAH-CORE-STAGE1").digest()
    for seed in range(1, 9):
        sk = int.from_bytes(hashlib.sha256(f"k-{seed}".encode()).digest(), "big") % (N - 1) + 1
        signer = PeerSigner(sk)
        sig = signer.sign_schnorr(msg)
        assert schnorr_verify(msg, xbytes(signer.pub), sig)

    print(f"[2/6] Opening isolated 2-of-2 MuSig2 Taproot channel for {RUNE_NAME} (946855:118)...")
    alice = PeerSigner(int.from_bytes(hashlib.sha256(b"alice-key").digest(), "big") % (N - 1) + 1)
    bob = PeerSigner(int.from_bytes(hashlib.sha256(b"bob-key").digest(), "big") % (N - 1) + 1)
    bob_rev = PeerSigner(int.from_bytes(hashlib.sha256(b"bob-rev").digest(), "big") % (N - 1) + 1)
    lot_nah = 100_000_000_000  # 1 standard 100B NAH builder lot

    ch = NahChannel(
        funding_txid_le=hashlib.sha256(b"genesis-funding-utxo").digest(),
        funding_vout=0,
        funding_sats=1_000,
        capacity_nah=lot_nah,
        alice_signer=alice,
        bob_signer=bob,
        bob_rev_signer=bob_rev,
    )

    print("[3/6] Streaming instant 0-fee TRUC off-chain NAH retail payments (5, 6, 10 NAH)...")
    for item, price in [("Water", 5), ("1L Fuel", 6), ("Coffee", 10)]:
        commit_tx = ch.pay_bob(price)
        assert sum(o.sats for o in commit_tx.vout) == 1_000  # Ephemeral P2A 0-fee invariant
        runestone_len = len(commit_tx.vout[-2].spk)
        print(
            f"      State #{ch.state_num}: Paid {price} NAH ({item}) | "
            f"Runestone={runestone_len}B | txid={commit_tx.txid_hex()[:16]}..."
        )
    assert ch.bob_nah == 21
    assert ch.alice_nah == lot_nah - 21

    print("[4/6] Verifying Cenotaph & burn gate blocks malformed Runestones pre-signature...")
    bad_payload = (
        encode_leb128(0)
        + encode_leb128(RUNE_BLOCK)
        + encode_leb128(RUNE_TX)
        + encode_leb128(10)
        + encode_leb128(99)
    )
    bad_tx = Transaction(
        version=3,
        vin=[TxIn(ch.funding_txid_le, 0)],
        vout=[TxOut(DUST_SATS, ch.funding_spk), TxOut(0, b"\x6a\x5d" + push_bytes(bad_payload))],
    )
    ok, _, reason = verify_nah_conservation(bad_tx, lot_nah)
    assert not ok, "Malformed out-of-bounds edict must be blocked!"
    print(f"      Blocked invalid Runestone ({reason})")

    print("[5/6] Verifying Taproot breach penalty sweeps & 144-block OP_CSV unilateral exit...")
    bob_dest = p2tr_single_key_spk(bob.pub)
    alice_dest = p2tr_single_key_spk(alice.pub)
    penalty_s0 = ch.build_penalty_sweep(breached_state=0, bob_dest_spk=bob_dest)
    penalty_s1 = ch.build_penalty_sweep(breached_state=1, bob_dest_spk=bob_dest)
    timeout_tx = ch.build_alice_timeout_exit(state=ch.state_num, alice_dest_spk=alice_dest)
    print(
        f"      Key-path breach sweeps verified across State 0 & 1 "
        f"(txid={penalty_s1.txid_hex()[:16]}...)"
    )
    print(
        f"      BIP-342 OP_CSV Tapscript + 33B Control Block verified "
        f"(txid={timeout_tx.txid_hex()[:16]}...)"
    )

    print("[6/6] Verifying cooperative 2-of-2 L1 settlement (300 sat miner fee)...")
    close_tx = ch.cooperative_close(alice_dest_spk=alice_dest, bob_dest_spk=bob_dest, fee_sats=300)
    assert sum(o.sats for o in close_tx.vout) == 700
    raw_close = close_tx.serialize_witness()
    print(
        f"      Cooperative L1 close verified ({len(raw_close)}B, "
        f"Alice={ch.alice_nah:,} NAH, Bob={ch.bob_nah} NAH)"
    )
    print("ALL NAH-CHANNEL STAGE 1 CHECKS PASSED.")


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        run_selftest()
