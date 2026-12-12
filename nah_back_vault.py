#!/usr/bin/env python3
"""
nah_back_vault.py (v8.0 — MVCC 1-for-1 Backing Tree, Breach Sweeps & Treasury)
Vault solvency proof engine, timechain recovery sweep builders, and hands-off
treasury planners for the nah Micro-Bank Station:
copy-on-write 256-bit MVCC Sparse Merkle-Sum tree with blinded leaves,
non-inclusion proofs, and Vault-key ownership signatures; BIP-431 v3 0-wait
0-conf keypath breach confiscation plus TRUC-safe v2 post-confirmation breach,
CSV delayed-output, and locked-payment Tapscript sweep builders; and
self-funding 83-byte-standard packet splits, fee-coin fanouts, yield-gated
deposit consolidations, non-cannibalizing Cold profit sweeps, directory
announcements, and multi-batch Cold evacuations.
Requires Files 1..3 (nah_back_keys, nah_back_rules, nah_back_signing).
"""

import collections
import hashlib
import hmac
import json
import math
import threading
import time

from nah_back_keys import (
    BEACON_SPK, CARRIER_PEEL_STEADY_SATS, CSV_EXIT_BLOCKS,
    DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS,
    MAX_CONSOLIDATE_INPUTS, MAX_FEERATE_SAT_VB, MAX_SAFE_FEE_SATS,
    MAX_SPLIT_PACKETS, MAX_TREASURY_SWEEP_INPUTS, MAX_TRUC_CHILD_VBYTES,
    MIN_CLOSE_FEE_SATS, MIN_RELAY_FEERATE_SAT_VB, PEER_ANNOUNCE_TTL_SEC,
    POR_LEAF_BLIND_TAG, POR_LEAF_HASH_TAG, POR_NODE_HASH_TAG,
    POR_ROOT_MAX_CACHE_AGE_SEC, STATION_VERSION, TRUC_TX_VERSION,
    TapSighashMidstate, VAULT_EMERGENCY_SATS, build_nah_runestone_spk,
    compute_taproot_keypath_sighash, compute_tapscript_sighash,
    compute_tx_vsize, derive_taproot_breach_privkey, encode_bech32m_p2tr,
    normalize_p2tr_address, parse_strict_hex, parse_strict_int, schnorr_sign,
    schnorr_verify, serialize_tx, sha256, tagged_hash,
    verify_nah_conservation_gate, xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    build_l1_beacon_opret_spk, compute_cold_sweep_surplus,
    compute_por_empty_root_hash, compute_por_root_digest,
    compute_required_vault_sat_change, normalize_peer_station_url,
    pack_sat_input_meta, pack_vault_input_meta, sign_vault_bind_proof,
    verify_por_timestamp_fresh, verify_vault_bind_proof,
)
from nah_back_signing import P2TR_INPUT_EST_VBYTES

# ==============================================================================
# IMMUTABLE MERKLE-SUM & RECOVERY SWEEP VBYTE CONSTANTS
# ==============================================================================
MVCC_MAX_SNAPSHOTS = 64
CSV_SWEEP_SINGLE_VBYTES = 168
HTLC_SWEEP_SINGLE_VBYTES = 212
BEACON_EST_VBYTES = 172


# === 1. SPARSE MERKLE-SUM PRIMITIVES & PRECOMPUTED EMPTY SUBTREES ===
def _por_account_key32(clean_addr):
    return tagged_hash(POR_LEAF_HASH_TAG, b"KEY|", clean_addr.encode("ascii"))


def _por_leaf_hash(key32, liability_nah, blind32):
    return tagged_hash(
        POR_LEAF_HASH_TAG, b"LEAF|", bytes(key32),
        int(liability_nah).to_bytes(8, "big"), bytes(blind32),
    )


def _por_node_hash(depth, left_hash32, left_sum, right_hash32, right_sum):
    return tagged_hash(
        POR_NODE_HASH_TAG, bytes([int(depth)]),
        bytes(left_hash32), int(left_sum).to_bytes(8, "big"),
        bytes(right_hash32), int(right_sum).to_bytes(8, "big"),
    )


def _build_empty_subtree_hashes():
    arr = [b""] * 257
    arr[256] = tagged_hash(POR_LEAF_HASH_TAG, b"EMPTY")
    for d in range(255, -1, -1):
        child = arr[d + 1]
        arr[d] = _por_node_hash(d, child, 0, child, 0)
    return tuple(arr)


_EMPTY_SUBTREE_HASHES = _build_empty_subtree_hashes()


def _fold_empty_range(hash32, sum_nah, key_int, from_depth, to_depth):
    cur_h = bytes(hash32)
    cur_s = int(sum_nah)
    for d in range(int(from_depth) - 1, int(to_depth) - 1, -1):
        emp_h = _EMPTY_SUBTREE_HASHES[d + 1]
        if (key_int >> (255 - d)) & 1:
            cur_h = _por_node_hash(d, emp_h, 0, cur_h, cur_s)
        else:
            cur_h = _por_node_hash(d, cur_h, cur_s, emp_h, 0)
    return cur_h


class _PorLeaf:
    __slots__ = ("is_leaf", "depth", "sample_key_int", "key32", "address", "sum_nah", "blind32", "node_hash32")

    def __init__(self, key32, key_int, address, sum_nah, blind32):
        self.is_leaf = True
        self.depth = 256
        self.sample_key_int = int(key_int)
        self.key32 = bytes(key32)
        self.address = str(address)
        self.sum_nah = int(sum_nah)
        self.blind32 = bytes(blind32)
        self.node_hash32 = _por_leaf_hash(self.key32, self.sum_nah, self.blind32)


class _PorBranch:
    __slots__ = (
        "is_leaf", "depth", "sample_key_int", "left", "right",
        "sum_nah", "left_edge_hash32", "right_edge_hash32", "node_hash32",
    )

    def __init__(self, depth, left_node, right_node):
        self.is_leaf = False
        self.depth = int(depth)
        self.sample_key_int = left_node.sample_key_int
        self.left = left_node
        self.right = right_node
        self.sum_nah = int(left_node.sum_nah) + int(right_node.sum_nah)
        self.left_edge_hash32 = _fold_empty_range(
            left_node.node_hash32, left_node.sum_nah,
            left_node.sample_key_int, left_node.depth, self.depth + 1,
        )
        self.right_edge_hash32 = _fold_empty_range(
            right_node.node_hash32, right_node.sum_nah,
            right_node.sample_key_int, right_node.depth, self.depth + 1,
        )
        self.node_hash32 = _por_node_hash(
            self.depth, self.left_edge_hash32, left_node.sum_nah,
            self.right_edge_hash32, right_node.sum_nah,
        )


def _trie_upsert(node, new_leaf):
    if node is None:
        return new_leaf, 1
    xor_v = new_leaf.sample_key_int ^ node.sample_key_int
    if xor_v == 0:
        return new_leaf, 0

    diff_d = 256 - xor_v.bit_length()
    if diff_d < node.depth:
        if (new_leaf.sample_key_int >> (255 - diff_d)) & 1:
            return _PorBranch(diff_d, node, new_leaf), 1
        return _PorBranch(diff_d, new_leaf, node), 1

    if (new_leaf.sample_key_int >> (255 - node.depth)) & 1:
        new_r, delta = _trie_upsert(node.right, new_leaf)
        return _PorBranch(node.depth, node.left, new_r), delta
    new_l, delta = _trie_upsert(node.left, new_leaf)
    return _PorBranch(node.depth, new_l, node.right), delta


def _trie_delete(node, target_key_int):
    if node is None:
        return None, 0
    xor_v = target_key_int ^ node.sample_key_int
    if xor_v == 0 and node.is_leaf:
        return None, -1
    if xor_v != 0 and (256 - xor_v.bit_length()) < node.depth:
        return node, 0
    if node.is_leaf:
        return node, 0

    if (target_key_int >> (255 - node.depth)) & 1:
        new_r, delta = _trie_delete(node.right, target_key_int)
        if delta == 0:
            return node, 0
        if new_r is None:
            return node.left, -1
        return _PorBranch(node.depth, node.left, new_r), -1

    new_l, delta = _trie_delete(node.left, target_key_int)
    if delta == 0:
        return node, 0
    if new_l is None:
        return node.right, -1
    return _PorBranch(node.depth, new_l, node.right), -1


def _trie_lookup_leaf(node, target_key_int):
    cur = node
    while cur is not None:
        xor_v = target_key_int ^ cur.sample_key_int
        if xor_v == 0 and cur.is_leaf:
            return cur
        if xor_v != 0 and (256 - xor_v.bit_length()) < cur.depth:
            return None
        if cur.is_leaf:
            return None
        cur = cur.right if ((target_key_int >> (255 - cur.depth)) & 1) else cur.left
    return None


def _trie_extract_path(root_node, target_key_int):
    """Extracts (matched_leaf_or_None, bottom_up_steps) from an immutable trie root."""
    if root_node is None:
        return None, []
    top_down_steps = []
    cur = root_node
    while cur is not None:
        xor_v = target_key_int ^ cur.sample_key_int
        if xor_v != 0:
            diff_d = 256 - xor_v.bit_length()
            if diff_d < cur.depth:
                sib_h = _fold_empty_range(
                    cur.node_hash32, cur.sum_nah, cur.sample_key_int, cur.depth, diff_d + 1
                )
                top_down_steps.append({
                    "depth": diff_d,
                    "sibling_hash_hex": sib_h.hex(),
                    "sibling_sum_nah": int(cur.sum_nah),
                })
                top_down_steps.reverse()
                return None, top_down_steps

        if cur.is_leaf:
            top_down_steps.reverse()
            return cur, top_down_steps

        if (target_key_int >> (255 - cur.depth)) & 1:
            top_down_steps.append({
                "depth": cur.depth,
                "sibling_hash_hex": cur.left_edge_hash32.hex(),
                "sibling_sum_nah": int(cur.left.sum_nah),
            })
            cur = cur.right
        else:
            top_down_steps.append({
                "depth": cur.depth,
                "sibling_hash_hex": cur.right_edge_hash32.hex(),
                "sibling_sum_nah": int(cur.right.sum_nah),
            })
            cur = cur.left

    top_down_steps.reverse()
    return None, top_down_steps


class _PorSnapshot:
    __slots__ = (
        "seq", "root_node", "leaf_count", "total_nah",
        "nonempty_root_hex", "cached_ts", "cached_meta",
    )

    def __init__(self, seq, root_node, leaf_count):
        self.seq = int(seq)
        self.root_node = root_node
        self.leaf_count = int(leaf_count)
        self.total_nah = int(root_node.sum_nah) if root_node is not None else 0
        self.nonempty_root_hex = (
            _fold_empty_range(
                root_node.node_hash32, root_node.sum_nah,
                root_node.sample_key_int, root_node.depth, 0,
            ).hex()
            if root_node is not None else ""
        )
        self.cached_ts = 0
        self.cached_meta = None


# === 2. INCREMENTAL MVCC 1-FOR-1 BACKING TREE & PUBLIC PROOF VERIFIER ===
class IncrementalPorMerkleTree:
    """Thread-safe MVCC Sparse Merkle-Sum 1-for-1 Vault backing tree with zero-wiping keys."""

    def __init__(
        self, rev_seed32, station_priv32, vault_address, initial_map=None,
        root_ts=None, initial_seq=1, vault_priv32=None, public_url="",
        allow_loopback_http=False,
    ):
        self._rev_seed32 = bytearray(rev_seed32)
        self._station_priv32 = bytearray(station_priv32)
        self._station_pubkey32 = xonly_pubkey_from_priv(self._station_priv32)
        self._vault_priv32 = bytearray(vault_priv32) if vault_priv32 is not None else None
        self.vault_address = normalize_p2tr_address(vault_address, "Vault address")
        self.allow_loopback_http = bool(allow_loopback_http)
        self.public_url = (
            normalize_peer_station_url(public_url, allow_loopback_http=self.allow_loopback_http)
            if str(public_url or "").strip() else ""
        )

        self._lock = threading.RLock()
        self._closed = False
        self._snapshots = collections.OrderedDict()
        self._staged = {}

        root_node = None
        leaf_cnt = 0
        for raw_addr, raw_amt in (initial_map or {}).items():
            amt = int(raw_amt or 0)
            if amt <= 0:
                continue
            clean_a = normalize_p2tr_address(raw_addr, "Wallet address")
            leaf = self._make_leaf(clean_a, amt)
            root_node, delta = _trie_upsert(root_node, leaf)
            leaf_cnt += delta

        init_s = max(1, int(initial_seq))
        snap = _PorSnapshot(init_s, root_node, leaf_cnt)
        self._sign_snapshot_meta(snap, root_ts=root_ts)
        self._snapshots[init_s] = snap
        self._head_seq = init_s

    def close(self):
        with self._lock:
            self._closed = True
            self._snapshots.clear()
            self._staged.clear()
            zero_wipe_bytes(self._rev_seed32)
            zero_wipe_bytes(self._station_priv32)
            if self._vault_priv32 is not None:
                zero_wipe_bytes(self._vault_priv32)

    def _derive_leaf_blind32(self, clean_addr):
        return hmac.new(
            self._rev_seed32,
            POR_LEAF_BLIND_TAG + b"|" + clean_addr.encode("ascii"),
            hashlib.sha256,
        ).digest()

    def _make_leaf(self, clean_addr, amount_nah):
        amt = parse_strict_int(amount_nah, "Account balance", 1, MAX_CIRCULATING_NAHS)
        k32 = _por_account_key32(clean_addr)
        k_int = int.from_bytes(k32, "big")
        blind32 = self._derive_leaf_blind32(clean_addr)
        return _PorLeaf(k32, k_int, clean_addr, amt, blind32)

    def _sign_snapshot_meta(self, snap, root_ts=None):
        eff_ts = int(time.time()) if root_ts is None else int(root_ts)
        if (
            snap.cached_meta is not None
            and snap.cached_ts > 0
            and abs(eff_ts - snap.cached_ts) <= POR_ROOT_MAX_CACHE_AGE_SEC
        ):
            return dict(snap.cached_meta)

        r_hex = (
            snap.nonempty_root_hex
            if snap.leaf_count > 0
            else compute_por_empty_root_hash(self.vault_address, eff_ts)
        )
        r_digest = compute_por_root_digest(
            self.vault_address, r_hex, snap.total_nah, snap.leaf_count, eff_ts
        )
        por_sig = schnorr_sign(r_digest, self._station_priv32).hex()
        v_bind_sig = ""
        if self._vault_priv32 is not None:
            v_bind_sig = sign_vault_bind_proof(
                self.public_url, self._station_pubkey32, self._vault_priv32,
                r_hex, eff_ts, allow_loopback_http=self.allow_loopback_http,
            )

        meta = {
            "por_seq": snap.seq,
            "vault_address": self.vault_address,
            "por_root_hex": r_hex,
            "por_total_liabilities_nah": snap.total_nah,
            "por_leaf_count": snap.leaf_count,
            "por_root_ts": eff_ts,
            "por_sig_hex": por_sig,
            "station_pubkey_hex": self._station_pubkey32.hex(),
        }
        if v_bind_sig:
            meta["vault_bind_sig_hex"] = v_bind_sig
        snap.cached_ts = eff_ts
        snap.cached_meta = meta
        return dict(meta)

    def total_liabilities(self):
        with self._lock:
            if self._closed or self._head_seq not in self._snapshots:
                return 0
            return int(self._snapshots[self._head_seq].total_nah)

    def leaf_count(self):
        with self._lock:
            if self._closed or self._head_seq not in self._snapshots:
                return 0
            return int(self._snapshots[self._head_seq].leaf_count)

    def stage_updates(self, updates_dict, next_seq=None):
        with self._lock:
            if self._closed:
                return None
            base = self._snapshots[self._head_seq]
            root_node = base.root_node
            leaf_cnt = base.leaf_count

            for raw_addr, raw_amt in (updates_dict or {}).items():
                clean_a = normalize_p2tr_address(raw_addr, "Wallet address")
                amt = int(raw_amt or 0)
                if amt < 0 or amt > MAX_CIRCULATING_NAHS:
                    raise ValueError("Account balance is outside valid nah supply bounds")
                if amt == 0:
                    k_int = int.from_bytes(_por_account_key32(clean_a), "big")
                    root_node, delta = _trie_delete(root_node, k_int)
                    leaf_cnt += delta
                else:
                    leaf = self._make_leaf(clean_a, amt)
                    root_node, delta = _trie_upsert(root_node, leaf)
                    leaf_cnt += delta

            seq = (self._head_seq + 1) if next_seq is None else int(next_seq)
            staged_snap = _PorSnapshot(seq, root_node, leaf_cnt)
            self._staged[seq] = staged_snap
            return {
                "seq": seq,
                "total_liabilities_nah": staged_snap.total_nah,
                "leaf_count": staged_snap.leaf_count,
            }

    def commit_staged(self, seq):
        with self._lock:
            if self._closed or seq is None:
                return False
            snap = self._staged.pop(int(seq), None)
            if snap is None:
                return False
            self._sign_snapshot_meta(snap)
            self._snapshots[snap.seq] = snap
            self._snapshots.move_to_end(snap.seq)
            self._head_seq = snap.seq
            while len(self._snapshots) > MVCC_MAX_SNAPSHOTS:
                oldest_k = next(iter(self._snapshots))
                if oldest_k == self._head_seq:
                    break
                self._snapshots.pop(oldest_k, None)
            return True

    def abort_staged(self, seq=None):
        with self._lock:
            if seq is None:
                self._staged.clear()
            else:
                self._staged.pop(int(seq), None)

    def root_metadata(self, root_ts=None):
        with self._lock:
            if self._closed:
                raise ValueError("Balance proof tree is closed")
            return self._sign_snapshot_meta(self._snapshots[self._head_seq], root_ts=root_ts)

    def get_root_for_seq(self, seq, root_ts=None):
        with self._lock:
            if self._closed:
                return None
            snap = self._snapshots.get(int(seq))
            if snap is None:
                return None
            return self._sign_snapshot_meta(snap, root_ts=root_ts)

    def find_seq_matching_total(self, expected_total_nah):
        want = int(expected_total_nah)
        with self._lock:
            if self._closed:
                return None
            for seq in reversed(self._snapshots):
                if int(self._snapshots[seq].total_nah) == want:
                    return int(seq)
            return None

    def find_seq_matching_account(self, address, expected_account_nah):
        clean_a = normalize_p2tr_address(address, "Wallet address")
        k_int = int.from_bytes(_por_account_key32(clean_a), "big")
        want = int(expected_account_nah)
        with self._lock:
            if self._closed:
                return None
            for seq in reversed(self._snapshots):
                leaf = _trie_lookup_leaf(self._snapshots[seq].root_node, k_int)
                bal = int(leaf.sum_nah) if leaf is not None else 0
                if bal == want:
                    return int(seq)
            return None

    def _build_proof_from_snap(self, snap, clean_addr, root_ts=None):
        with self._lock:
            meta = self._sign_snapshot_meta(snap, root_ts=root_ts)
        k32 = _por_account_key32(clean_addr)
        k_int = int.from_bytes(k32, "big")
        leaf, steps = _trie_extract_path(snap.root_node, k_int)
        liab = int(leaf.sum_nah) if leaf is not None else 0
        blind_hex = leaf.blind32.hex() if leaf is not None else ""
        return {
            **meta,
            "address": clean_addr,
            "liability_nah": liab,
            "leaf_key_hex": k32.hex(),
            "leaf_blind_hex": blind_hex,
            "steps": steps,
        }

    def extract_proof(self, address, root_ts=None):
        clean_a = normalize_p2tr_address(address, "Wallet address")
        with self._lock:
            if self._closed:
                raise ValueError("Balance proof tree is closed")
            snap = self._snapshots[self._head_seq]
        return self._build_proof_from_snap(snap, clean_a, root_ts=root_ts)

    def extract_proof_for_seq(self, seq, address, root_ts=None):
        clean_a = normalize_p2tr_address(address, "Wallet address")
        with self._lock:
            if self._closed:
                return None
            snap = self._snapshots.get(int(seq))
            if snap is None:
                return None
        return self._build_proof_from_snap(snap, clean_a, root_ts=root_ts)


def verify_por_merkle_sum_proof(
    proof, address, station_pubkey, vault_address="",
    expected_liability_nah=None, require_vault_bind=False,
    public_url="", allow_loopback_http=False, now_ts=None,
    max_proof_age_sec=PEER_ANNOUNCE_TTL_SEC,
):
    """Verifies Sparse Merkle-Sum inclusion/non-inclusion, root Schnorr sig, freshness & Vault binding."""
    try:
        if not isinstance(proof, dict):
            return False
        clean_a = normalize_p2tr_address(address, "Wallet address")
        if proof.get("address") and normalize_p2tr_address(proof["address"], "Proof address") != clean_a:
            return False

        st_pk32 = (
            bytes(station_pubkey)
            if isinstance(station_pubkey, (bytes, bytearray, memoryview))
            else parse_strict_hex(station_pubkey, 32, "Station account key")
        )
        v_raw = vault_address or proof.get("vault_address")
        clean_v = normalize_p2tr_address(v_raw, "Vault address")

        r_hex = parse_strict_hex(proof.get("por_root_hex"), 32, "Balance proof root").hex()
        tot_liab = parse_strict_int(proof.get("por_total_liabilities_nah"), "Total Pocket balances", 0, MAX_CIRCULATING_NAHS)
        leaf_cnt = parse_strict_int(proof.get("por_leaf_count"), "Account count", 0, 50_000_000)
        r_ts = parse_strict_int(proof.get("por_root_ts"), "Proof timestamp", 1, 10_000_000_000)
        r_sig = parse_strict_hex(proof.get("por_sig_hex"), 64, "Proof signature")
        liab = parse_strict_int(proof.get("liability_nah"), "Account balance", 0, MAX_CIRCULATING_NAHS)

        if expected_liability_nah is not None and liab != int(expected_liability_nah):
            return False
        if not verify_por_timestamp_fresh(r_ts, now_ts=now_ts, max_age_sec=max_proof_age_sec):
            return False
        if not schnorr_verify(compute_por_root_digest(clean_v, r_hex, tot_liab, leaf_cnt, r_ts), st_pk32, r_sig):
            return False

        if require_vault_bind:
            v_bind_sig = str(proof.get("vault_bind_sig_hex") or "").strip()
            if not verify_vault_bind_proof(
                public_url, st_pk32, clean_v, r_hex, r_ts, v_bind_sig,
                allow_loopback_http=allow_loopback_http,
            ):
                return False

        steps = proof.get("steps")
        if not isinstance(steps, list) or len(steps) > 256:
            return False

        if leaf_cnt == 0:
            if tot_liab != 0 or liab != 0 or len(steps) != 0 or proof.get("leaf_blind_hex"):
                return False
            return r_hex == compute_por_empty_root_hash(clean_v, r_ts)

        if tot_liab <= 0 or liab > tot_liab:
            return False
        if leaf_cnt == 1:
            if liab > 0 and (len(steps) != 0 or liab != tot_liab):
                return False
            if liab == 0 and len(steps) != 1:
                return False
        elif liab > 0 and len(steps) == 0:
            return False

        k32 = _por_account_key32(clean_a)
        if proof.get("leaf_key_hex") and parse_strict_hex(proof["leaf_key_hex"], 32, "Account proof key") != k32:
            return False
        k_int = int.from_bytes(k32, "big")

        if liab > 0:
            blind32 = parse_strict_hex(proof.get("leaf_blind_hex"), 32, "Balance privacy code")
            cur_h = _por_leaf_hash(k32, liab, blind32)
            cur_s = liab
        else:
            if proof.get("leaf_blind_hex"):
                return False
            cur_h = _EMPTY_SUBTREE_HASHES[256]
            cur_s = 0

        cur_depth = 256
        for st in steps:
            if not isinstance(st, dict):
                return False
            d = parse_strict_int(st.get("depth"), "Step depth", 0, 255)
            if d >= cur_depth:
                return False
            sib_h = parse_strict_hex(st.get("sibling_hash_hex"), 32, "Branch hash")
            sib_s = parse_strict_int(st.get("sibling_sum_nah"), "Branch sum", 1, MAX_CIRCULATING_NAHS)
            cur_h = _fold_empty_range(cur_h, cur_s, k_int, cur_depth, d + 1)
            if (k_int >> (255 - d)) & 1:
                cur_h = _por_node_hash(d, sib_h, sib_s, cur_h, cur_s)
            else:
                cur_h = _por_node_hash(d, cur_h, cur_s, sib_h, sib_s)
            cur_s += sib_s
            if cur_s > MAX_CIRCULATING_NAHS:
                return False
            cur_depth = d

        cur_h = _fold_empty_range(cur_h, cur_s, k_int, cur_depth, 0)
        return cur_s == tot_liab and cur_h.hex() == r_hex
    except ValueError:
        return False


# === 3. TIMECHAIN BREACH, DELAYED CSV & LOCKED-PAYMENT RECOVERY SWEEPS ===
def compute_proportional_boost_cap(
    stake_nah, min_economical_nahs=DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    max_urgent_boost_sats=DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, urgent=False,
):
    stake = max(0, int(stake_nah))
    if stake <= 0:
        return 0
    econ_fl = max(1, int(min_economical_nahs))
    if stake >= econ_fl:
        return MAX_SAFE_FEE_SATS
    urg_cap = max(0, int(max_urgent_boost_sats))
    if urgent:
        return urg_cap
    return (urg_cap * stake) // econ_fl


def estimate_guard_sweep_fee(
    feerate_sat_vb, est_vbytes, base_sats, internal_dest=True,
    min_total_fee_sats=0, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    rate = min(MAX_FEERATE_SAT_VB, max(0.1, float(min_relay_feerate), float(feerate_sat_vb)))
    req_fee = max(MIN_CLOSE_FEE_SATS, int(min_total_fee_sats), int(math.ceil(max(1, int(est_vbytes)) * rate)))
    carrier_fl = INTERNAL_CARRIER_SATS if internal_dest else EXTERNAL_CARRIER_SATS
    needs_boost = bool((int(base_sats) - req_fee) < carrier_fl)
    return req_fee, needs_boost


def should_allow_guard_boost(
    stake_nah, base_sats, req_fee_sats,
    min_economical_nahs=DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    max_urgent_boost_sats=DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS,
    is_breach=False, urgent_preimage=False, internal_dest=True,
):
    stake = max(0, int(stake_nah))
    if stake <= 0:
        return False
    urgent = bool(is_breach or urgent_preimage)
    cap = compute_proportional_boost_cap(
        stake, min_economical_nahs=min_economical_nahs,
        max_urgent_boost_sats=max_urgent_boost_sats, urgent=urgent,
    )
    if cap < MIN_CLOSE_FEE_SATS:
        return False
    carrier_fl = INTERNAL_CARRIER_SATS if internal_dest else EXTERNAL_CARRIER_SATS
    shortfall = max(0, int(req_fee_sats) - max(0, int(base_sats) - carrier_fl))
    return shortfall <= cap


def _plan_recovery_sweep_outputs(
    version, inputs, dummy_wits, locktime, base_sats, extra_sats, tot_nah,
    dest_spk, extra_spk, rate, min_total_fee_sats, internal_dest,
    max_boost_sats, min_relay_feerate,
):
    carrier_fl = INTERNAL_CARRIER_SATS if internal_dest else EXTERNAL_CARRIER_SATS
    relay_fl = max(0.1, float(min_relay_feerate))
    eff_rate = min(MAX_FEERATE_SAT_VB, max(relay_fl, float(rate)))
    tot_in_sats = int(base_sats) + int(extra_sats)
    max_vb_limit = MAX_TRUC_CHILD_VBYTES if int(version) == TRUC_TX_VERSION else 100_000

    def _build_outs(with_sat_chg, nah_sats_val, sat_chg_val):
        if tot_nah > 0:
            outs = [(0, b""), (nah_sats_val, dest_spk)]
            if with_sat_chg:
                outs.append((sat_chg_val, extra_spk))
            outs[0] = (0, build_nah_runestone_spk([(tot_nah, 1)], len(outs)))
            return outs
        return [(sat_chg_val, dest_spk)]

    # Try keeping a separate plain-BTC change output whenever an extra boost coin was attached
    if tot_nah > 0 and extra_sats > 0:
        probe_outs = _build_outs(True, carrier_fl, INTERNAL_CARRIER_SATS)
        vb2 = compute_tx_vsize(version, inputs, probe_outs, dummy_wits, locktime)
        if vb2 <= max_vb_limit:
            fee2 = max(MIN_CLOSE_FEE_SATS, int(min_total_fee_sats), int(math.ceil(vb2 * eff_rate)))
            chg2 = tot_in_sats - carrier_fl - fee2
            boost_drain2 = max(0, extra_sats - chg2)
            if chg2 >= INTERNAL_CARRIER_SATS and (max_boost_sats is None or boost_drain2 <= int(max_boost_sats)):
                final_outs = _build_outs(True, carrier_fl, chg2)
                verify_nah_conservation_gate(
                    final_outs, tot_nah, internal_spk=(dest_spk if internal_dest else None)
                )
                return (
                    final_outs, vb2, fee2,
                    {"vout": 1, "nah_amount": tot_nah, "sats_value": carrier_fl},
                    {"vout": 2, "sats_value": chg2},
                )

    # Single payout output (carrier-accreting any excess sats onto the nah carrier)
    probe1 = _build_outs(False, carrier_fl, carrier_fl)
    vb1 = compute_tx_vsize(version, inputs, probe1, dummy_wits, locktime)
    if vb1 > max_vb_limit:
        raise ValueError("Recovery sweep transaction exceeds the Bitcoin priority-sweep size limit")
    fee1 = max(MIN_CLOSE_FEE_SATS, int(min_total_fee_sats), int(math.ceil(vb1 * eff_rate)))
    rem1 = tot_in_sats - fee1
    if rem1 < carrier_fl:
        raise ValueError("Recovery output BTC balance does not cover network fee and minimum payout floor")
    if extra_sats > 0 and max_boost_sats is not None:
        # Any leftover sats piggybacked onto an internal Vault carrier remain owned by the Vault
        net_drain = extra_sats - (max(0, rem1 - carrier_fl) if internal_dest else 0)
        if net_drain > int(max_boost_sats):
            raise ValueError("Recovery priority fee bump exceeds maximum allowed fee-bump limit")

    final1 = _build_outs(False, rem1, rem1)
    if tot_nah > 0:
        verify_nah_conservation_gate(
            final1, tot_nah, internal_spk=(dest_spk if internal_dest else None)
        )
        return (
            final1, vb1, fee1,
            {"vout": 1, "nah_amount": tot_nah, "sats_value": rem1},
            None,
        )
    return final1, vb1, fee1, None, {"vout": 0, "sats_value": rem1}


def build_breach_penalty_sweep_tx(
    revoked_txid, targets, defender_priv32, rev_secret32, dest_pubkey32,
    feerate_sat_vb, min_total_fee_sats=0, extra_sat_utxo=None,
    extra_sat_priv32=None, internal_dest=True, max_boost_sats=None,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, parent_confirmed=False,
):
    """Builds a 0-wait keypath confiscation sweep (v3 on 0-conf TRUC parents; v2 once parent is confirmed) & wipes derived keys."""
    r_tx = parse_strict_hex(revoked_txid, 32, "Cancelled transaction ID").hex()
    if not targets:
        raise ValueError("At least one cancelled output is required for breach recovery")
    dest_spk = b"\x51\x20" + bytes(dest_pubkey32)
    tx_ver = 2 if bool(parent_confirmed) else TRUC_TX_VERSION

    breach_privs = []
    try:
        inputs = []
        base_sats, tot_nah = 0, 0
        for tgt in targets:
            vo_i = parse_strict_int(tgt["vout"], "Cancelled output number", 0, 65535)
            s_i = parse_strict_int(tgt["sats"], "Cancelled output BTC balance", INTERNAL_CARRIER_SATS, MAX_SAFE_FEE_SATS * 200)
            n_i = parse_strict_int(tgt.get("nah_amount", 0), "Cancelled output nah", 0, MAX_CIRCULATING_NAHS)
            spk_b = bytes.fromhex(str(tgt["spk_hex"]).strip())
            mr_b = parse_strict_hex(tgt["merkle_root_hex"], 32, "Recovery script summary")
            b_priv = derive_taproot_breach_privkey(defender_priv32, rev_secret32, mr_b)
            breach_privs.append(b_priv)
            if (b"\x51\x20" + xonly_pubkey_from_priv(b_priv)) != spk_b:
                raise ValueError("Derived breach recovery key does not match cancelled output address")
            inputs.append((r_tx, vo_i, s_i, spk_b, 0xFFFFFFFD))
            base_sats += s_i
            tot_nah += n_i

        extra_sats, extra_op, extra_spk = 0, "", dest_spk
        if extra_sat_utxo is not None:
            if extra_sat_priv32 is None:
                raise ValueError("Priority fee-bump coin signing key is required")
            e_tx = parse_strict_hex(extra_sat_utxo[0], 32, "Priority fee-bump coin transaction ID").hex()
            e_vo = parse_strict_int(extra_sat_utxo[1], "Priority fee-bump coin output number", 0, 65535)
            extra_sats = parse_strict_int(extra_sat_utxo[2], "Priority fee-bump coin BTC balance", INTERNAL_CARRIER_SATS)
            extra_spk = b"\x51\x20" + xonly_pubkey_from_priv(extra_sat_priv32)
            inputs.append((e_tx, e_vo, extra_sats, extra_spk, 0xFFFFFFFD))
            extra_op = f"{e_tx}:{e_vo}:{extra_sats}"

        dummy_wits = [[b"\x00" * 64] for _ in inputs]
        outputs, vsize, fee_sats, nah_out, sat_chg_out = _plan_recovery_sweep_outputs(
            tx_ver, inputs, dummy_wits, 0, base_sats, extra_sats,
            tot_nah, dest_spk, extra_spk, feerate_sat_vb, min_total_fee_sats,
            internal_dest, max_boost_sats, min_relay_feerate,
        )

        mid = TapSighashMidstate(tx_ver, inputs, outputs, 0)
        wits = []
        for idx, b_priv in enumerate(breach_privs):
            sh = compute_taproot_keypath_sighash(tx_ver, inputs, outputs, idx, 0, midstate=mid)
            wits.append([schnorr_sign(sh, b_priv)])
        if extra_sat_utxo is not None:
            sh_e = compute_taproot_keypath_sighash(tx_ver, inputs, outputs, len(breach_privs), 0, midstate=mid)
            wits.append([schnorr_sign(sh_e, extra_sat_priv32)])

        txid, raw_hex = serialize_tx(tx_ver, inputs, outputs, wits, 0)
        return {
            "txid": txid,
            "raw_hex": raw_hex,
            "vsize": vsize,
            "fee_sats": fee_sats,
            "spent_extra_sat_op": extra_op,
            "nah_output": nah_out,
            "sat_change_output": sat_chg_out,
        }
    finally:
        for bp in breach_privs:
            zero_wipe_bytes(bp)


def build_delayed_csv_sweep_tx(
    parent_txid, vout, out_sats, nah_amount, spk, leaf_script, ctrl_block,
    owner_priv32, dest_pubkey32, feerate_sat_vb, csv_blocks=CSV_EXIT_BLOCKS,
    min_total_fee_sats=0, extra_sat_utxo=None, extra_sat_priv32=None,
    internal_dest=True, max_boost_sats=None,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, tx_version=2,
):
    """Builds a BIP-68 CSV Tapscript delayed-output recovery sweep (v2 by default since parent is always confirmed)."""
    p_tx = parse_strict_hex(parent_txid, 32, "Account recovery transaction ID").hex()
    vo_i = parse_strict_int(vout, "Delayed output number", 0, 65535)
    s_i = parse_strict_int(out_sats, "Delayed output BTC balance", INTERNAL_CARRIER_SATS)
    n_i = parse_strict_int(nah_amount, "Delayed output nah", 0, MAX_CIRCULATING_NAHS)
    csv_i = parse_strict_int(csv_blocks, "Recovery delay blocks", 1, 65535)
    leaf_b, ctrl_b = bytes(leaf_script), bytes(ctrl_block)
    dest_spk = b"\x51\x20" + bytes(dest_pubkey32)
    ver_i = TRUC_TX_VERSION if int(tx_version) == TRUC_TX_VERSION else 2

    inputs = [(p_tx, vo_i, s_i, bytes(spk), csv_i)]
    dummy_wits = [[b"\x00" * 64, leaf_b, ctrl_b]]

    extra_sats, extra_op, extra_spk = 0, "", dest_spk
    if extra_sat_utxo is not None:
        if extra_sat_priv32 is None:
            raise ValueError("Priority fee-bump coin signing key is required")
        e_tx = parse_strict_hex(extra_sat_utxo[0], 32, "Priority fee-bump coin transaction ID").hex()
        e_vo = parse_strict_int(extra_sat_utxo[1], "Priority fee-bump coin output number", 0, 65535)
        extra_sats = parse_strict_int(extra_sat_utxo[2], "Priority fee-bump coin BTC balance", INTERNAL_CARRIER_SATS)
        extra_spk = b"\x51\x20" + xonly_pubkey_from_priv(extra_sat_priv32)
        inputs.append((e_tx, e_vo, extra_sats, extra_spk, 0xFFFFFFFD))
        dummy_wits.append([b"\x00" * 64])
        extra_op = f"{e_tx}:{e_vo}:{extra_sats}"

    outputs, vsize, fee_sats, nah_out, sat_chg_out = _plan_recovery_sweep_outputs(
        ver_i, inputs, dummy_wits, 0, s_i, extra_sats,
        n_i, dest_spk, extra_spk, feerate_sat_vb, min_total_fee_sats,
        internal_dest, max_boost_sats, min_relay_feerate,
    )

    mid = TapSighashMidstate(ver_i, inputs, outputs, 0)
    sh0 = compute_tapscript_sighash(ver_i, inputs, outputs, 0, leaf_b, 0, midstate=mid)
    wits = [[schnorr_sign(sh0, owner_priv32), leaf_b, ctrl_b]]
    if extra_sat_utxo is not None:
        sh1 = compute_taproot_keypath_sighash(ver_i, inputs, outputs, 1, 0, midstate=mid)
        wits.append([schnorr_sign(sh1, extra_sat_priv32)])

    txid, raw_hex = serialize_tx(ver_i, inputs, outputs, wits, 0)
    return {
        "txid": txid,
        "raw_hex": raw_hex,
        "vsize": vsize,
        "fee_sats": fee_sats,
        "spent_extra_sat_op": extra_op,
        "nah_output": nah_out,
        "sat_change_output": sat_chg_out,
    }


def build_htlc_sweep_tx(
    parent_txid, htlc_meta, mode, signer_priv32, dest_pubkey32,
    feerate_sat_vb, preimage32=b"", min_total_fee_sats=0,
    extra_sat_utxo=None, extra_sat_priv32=None, internal_dest=True,
    max_boost_sats=None, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    tx_version=2,
):
    """Builds a Tapscript locked-payment SUCCESS or TIMEOUT sweep (v2 by default since <1> OP_CSV requires a confirmed parent)."""
    p_tx = parse_strict_hex(parent_txid, 32, "Account recovery transaction ID").hex()
    m = str(mode or "").strip().upper()
    if m not in ("SUCCESS", "TIMEOUT"):
        raise ValueError("Locked-payment sweep mode must be SUCCESS or TIMEOUT")

    vo_i = parse_strict_int(htlc_meta["vout"], "Locked-payment output number", 0, 65535)
    s_i = parse_strict_int(htlc_meta["sats"], "Locked-payment BTC balance", INTERNAL_CARRIER_SATS)
    n_i = parse_strict_int(htlc_meta["nah_amount"], "Locked-payment nah", 1, MAX_CIRCULATING_NAHS)
    spk_b = bytes(htlc_meta["spk"])
    dest_spk = b"\x51\x20" + bytes(dest_pubkey32)
    ver_i = TRUC_TX_VERSION if int(tx_version) == TRUC_TX_VERSION else 2

    if m == "SUCCESS":
        pre_b = bytes(preimage32)
        if len(pre_b) != 32 or sha256(pre_b) != bytes(htlc_meta["payment_hash32"]):
            raise ValueError("Payment unlock code does not match locked-payment ID")
        leaf_b = bytes(htlc_meta["script_success"])
        ctrl_b = bytes(htlc_meta["ctrl_success"])
        seq0 = int(htlc_meta.get("claim_csv_blocks", 1))
        locktime = 0
        dummy_w0 = [b"\x00" * 64, pre_b, leaf_b, ctrl_b]
    else:
        pre_b = b""
        leaf_b = bytes(htlc_meta["script_timeout"])
        ctrl_b = bytes(htlc_meta["ctrl_timeout"])
        seq0 = int(htlc_meta.get("timeout_csv_blocks", 1))
        locktime = parse_strict_int(htlc_meta["cltv_expiry"], "Locked-payment timeout block")
        dummy_w0 = [b"\x00" * 64, leaf_b, ctrl_b]

    inputs = [(p_tx, vo_i, s_i, spk_b, seq0)]
    dummy_wits = [dummy_w0]

    extra_sats, extra_op, extra_spk = 0, "", dest_spk
    if extra_sat_utxo is not None:
        if extra_sat_priv32 is None:
            raise ValueError("Priority fee-bump coin signing key is required")
        e_tx = parse_strict_hex(extra_sat_utxo[0], 32, "Priority fee-bump coin transaction ID").hex()
        e_vo = parse_strict_int(extra_sat_utxo[1], "Priority fee-bump coin output number", 0, 65535)
        extra_sats = parse_strict_int(extra_sat_utxo[2], "Priority fee-bump coin BTC balance", INTERNAL_CARRIER_SATS)
        extra_spk = b"\x51\x20" + xonly_pubkey_from_priv(extra_sat_priv32)
        inputs.append((e_tx, e_vo, extra_sats, extra_spk, 0xFFFFFFFD))
        dummy_wits.append([b"\x00" * 64])
        extra_op = f"{e_tx}:{e_vo}:{extra_sats}"

    outputs, vsize, fee_sats, nah_out, sat_chg_out = _plan_recovery_sweep_outputs(
        ver_i, inputs, dummy_wits, locktime, s_i, extra_sats,
        n_i, dest_spk, extra_spk, feerate_sat_vb, min_total_fee_sats,
        internal_dest, max_boost_sats, min_relay_feerate,
    )

    mid = TapSighashMidstate(ver_i, inputs, outputs, locktime)
    sh0 = compute_tapscript_sighash(ver_i, inputs, outputs, 0, leaf_b, locktime, midstate=mid)
    sig0 = schnorr_sign(sh0, signer_priv32)
    wits = [[sig0, pre_b, leaf_b, ctrl_b]] if m == "SUCCESS" else [[sig0, leaf_b, ctrl_b]]
    if extra_sat_utxo is not None:
        sh1 = compute_taproot_keypath_sighash(ver_i, inputs, outputs, 1, locktime, midstate=mid)
        wits.append([schnorr_sign(sh1, extra_sat_priv32)])

    txid, raw_hex = serialize_tx(ver_i, inputs, outputs, wits, locktime)
    return {
        "txid": txid,
        "raw_hex": raw_hex,
        "vsize": vsize,
        "fee_sats": fee_sats,
        "spent_extra_sat_op": extra_op,
        "nah_output": nah_out,
        "sat_change_output": sat_chg_out,
    }


# === 4. SELF-FUNDING SPLITS, FANOUTS, CONSOLIDATIONS, SWEEPS & BEACONS ===
def _sign_vault_v2_tx(inputs, outputs, vault_priv32):
    mid = TapSighashMidstate(2, inputs, outputs, 0)
    wits = [
        [schnorr_sign(compute_taproot_keypath_sighash(2, inputs, outputs, i, 0, midstate=mid), vault_priv32)]
        for i in range(len(inputs))
    ]
    txid, raw_hex = serialize_tx(2, inputs, outputs, wits, 0)
    vsize = compute_tx_vsize(2, inputs, outputs, wits, 0)
    return txid, raw_hex, vsize


def select_beacon_sat_coin(
    free_sats, protected_sat_floor=VAULT_EMERGENCY_SATS,
    total_vault_bond_sats=None, min_peer_bond_sats=0, feerate_sat_vb=1.5,
):
    s_list = [dict(s) for s in (free_sats or ())]
    if not s_list:
        raise ValueError("No confirmed plain-BTC fee coins available in Vault to publish directory announcement")
    rate = min(MAX_FEERATE_SAT_VB, max(0.1, float(feerate_sat_vb)))
    est_drain = EXTERNAL_CARRIER_SATS + max(MIN_CLOSE_FEE_SATS, int(math.ceil(BEACON_EST_VBYTES * rate)))

    usable_tot = sum(int(s["sats_value"]) for s in s_list)
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    if (usable_tot - est_drain) < prot:
        raise ValueError(
            f"Vault plain-BTC reserve ({usable_tot:,} sats) needs at least {prot + est_drain:,} sats "
            f"before publishing a directory announcement"
        )
    min_bond = max(0, int(min_peer_bond_sats)) if total_vault_bond_sats is not None else 0
    if min_bond > 0 and (int(total_vault_bond_sats) - est_drain) < min_bond:
        raise ValueError(
            f"Vault confirmed BTC bond ({int(total_vault_bond_sats):,} sats) would dip below the "
            f"{min_bond:,}-sat directory bond floor"
        )

    for coin in sorted(s_list, key=lambda s: int(s["sats_value"])):
        c_val = int(coin["sats_value"])
        min_chg = compute_required_vault_sat_change(
            c_val, usable_tot, prot,
            total_vault_bond_sats=total_vault_bond_sats,
            min_peer_bond_sats=min_bond,
        )
        if c_val >= (est_drain + min_chg):
            return coin, min_chg

    raise ValueError(
        "No single Vault BTC fee coin is large enough to cover the directory announcement — "
        "wait for automatic fee-coin consolidation or send plain BTC sats to your Vault address"
    )


def build_l1_beacon_announce_tx(
    station_url, sat_coin, feerate_sat_vb, vault_priv32,
    min_vault_sat_change=0, allow_loopback_http=False,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    opret_spk = build_l1_beacon_opret_spk(station_url, allow_loopback_http=allow_loopback_http)
    vault_spk = b"\x51\x20" + xonly_pubkey_from_priv(vault_priv32)
    rate = min(MAX_FEERATE_SAT_VB, max(0.1, float(min_relay_feerate), float(feerate_sat_vb)))

    tx_low = parse_strict_hex(sat_coin["txid"], 32, "Fee-coin transaction ID").hex()
    vo_i = parse_strict_int(sat_coin["vout"], "Fee-coin output number", 0, 65535)
    in_sats = parse_strict_int(sat_coin["sats_value"], "Fee-coin BTC balance", INTERNAL_CARRIER_SATS)
    op = f"{tx_low}:{vo_i}"
    inputs = [(tx_low, vo_i, in_sats, vault_spk, 0xFFFFFFFD)]
    min_chg = max(0, int(min_vault_sat_change))

    probe_outs = [(0, opret_spk), (EXTERNAL_CARRIER_SATS, BEACON_SPK), (INTERNAL_CARRIER_SATS, vault_spk)]
    vb_chg = compute_tx_vsize(2, inputs, probe_outs, [[b"\x00" * 64]], 0)
    fee_chg = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb_chg * rate)))
    chg_sats = in_sats - EXTERNAL_CARRIER_SATS - fee_chg

    sat_chg_out = None
    if chg_sats >= max(INTERNAL_CARRIER_SATS, min_chg):
        outputs = [(0, opret_spk), (EXTERNAL_CARRIER_SATS, BEACON_SPK), (chg_sats, vault_spk)]
        sat_chg_out = {"vout": 2, "sats_value": chg_sats}
        eff_fee = fee_chg
    else:
        if min_chg > 0:
            raise ValueError("Selected Vault BTC fee coin cannot preserve protected Vault BTC reserve")
        outputs = [(0, opret_spk), (EXTERNAL_CARRIER_SATS, BEACON_SPK)]
        vb_no = compute_tx_vsize(2, inputs, outputs, [[b"\x00" * 64]], 0)
        fee_no = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb_no * rate)))
        if in_sats < (EXTERNAL_CARRIER_SATS + fee_no):
            raise ValueError("Selected Vault BTC fee coin does not cover directory announcement network fee")
        eff_fee = in_sats - EXTERNAL_CARRIER_SATS

    txid, raw_hex, vsize = _sign_vault_v2_tx(inputs, outputs, vault_priv32)
    return {
        "txid": txid,
        "raw_hex": raw_hex,
        "vsize": vsize,
        "fee_sats": eff_fee,
        "spent_outpoints": [op],
        "spent_sat_outpoint": op,
        "sat_change_output": sat_chg_out,
    }


def select_vault_split_plan(
    conf_vault, conf_sats, cfg, feerate_sat_vb, vault_priv32, total_vault_bond_sats=None
):
    """Splits a large Vault packet into <=7 explicit-edict parallel packets (<=83-byte Runestone)."""
    v_list = [dict(v) for v in (conf_vault or ())]
    target_pkts = max(1, int(cfg.target_vault_packets))
    if not v_list or len(v_list) >= target_pkts:
        return None, ""

    lump = max(v_list, key=lambda v: int(v["nah_amount"]))
    lump_nah = int(lump["nah_amount"])
    if lump_nah < cfg.effective_min_lump_split_nahs():
        return None, ""

    n_ways = min(MAX_SPLIT_PACKETS, target_pkts - len(v_list) + 1)
    min_per_pkt = max(100_000, int(cfg.min_l1_withdraw_nah))
    while n_ways > 1 and (lump_nah // n_ways) < min_per_pkt:
        n_ways -= 1
    if n_ways < 2:
        return None, ""

    relay_fl = cfg.relay_feerate_floor()
    rate = min(MAX_FEERATE_SAT_VB, max(0.1, relay_fl, float(feerate_sat_vb)))
    vault_spk = b"\x51\x20" + xonly_pubkey_from_priv(vault_priv32)
    prot_sats = cfg.protected_vault_sat_floor()
    s_list = [dict(s) for s in (conf_sats or ())]
    usable_tot = sum(int(s["sats_value"]) for s in s_list)
    min_bond = max(0, int(cfg.min_peer_bond_sats)) if total_vault_bond_sats is not None else 0

    base_amt = lump_nah // n_ways
    pkt_amts = [base_amt] * n_ways
    pkt_amts[0] += lump_nah - (base_amt * n_ways)
    carriers_needed = n_ways * INTERNAL_CARRIER_SATS
    lump_sats = int(lump["sats_value"])
    lump_tx, lump_vo = str(lump["txid"]).lower(), int(lump["vout"])

    # 1. Try self-funding directly from accreted carrier satoshis on the lump itself
    if lump_sats > carriers_needed:
        ins_self = [(lump_tx, lump_vo, lump_sats, vault_spk, 0xFFFFFFFD)]
        edicts_s = [(amt, i + 1) for i, amt in enumerate(pkt_amts)]
        outs_s = [(0, b"")] + [(INTERNAL_CARRIER_SATS, vault_spk) for _ in pkt_amts]
        outs_s[0] = (0, build_nah_runestone_spk(edicts_s, len(outs_s)))
        vb_s = compute_tx_vsize(2, ins_self, outs_s, [[b"\x00" * 64]], 0)
        fee_s = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb_s * rate)))
        rem_s = lump_sats - carriers_needed - fee_s
        if rem_s >= 0 and (min_bond <= 0 or (int(total_vault_bond_sats) - fee_s) >= min_bond):
            sat_chg_out = None
            first_sats = INTERNAL_CARRIER_SATS + rem_s
            if rem_s >= CARRIER_PEEL_STEADY_SATS:
                outs_p = list(outs_s) + [(rem_s, vault_spk)]
                outs_p[0] = (0, build_nah_runestone_spk(edicts_s, len(outs_p)))
                vb_p = compute_tx_vsize(2, ins_self, outs_p, [[b"\x00" * 64]], 0)
                fee_p = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb_p * rate)))
                chg_p = lump_sats - carriers_needed - fee_p
                if chg_p >= INTERNAL_CARRIER_SATS and (min_bond <= 0 or (int(total_vault_bond_sats) - fee_p) >= min_bond):
                    outs_s = list(outs_s) + [(chg_p, vault_spk)]
                    outs_s[0] = (0, build_nah_runestone_spk(edicts_s, len(outs_s)))
                    fee_s = fee_p
                    first_sats = INTERNAL_CARRIER_SATS
                    sat_chg_out = {"vout": len(outs_s) - 1, "sats_value": chg_p}
            if sat_chg_out is None and rem_s > 0:
                outs_s[1] = (first_sats, vault_spk)

            verify_nah_conservation_gate(outs_s, lump_nah, internal_spk=vault_spk)
            txid, raw_hex, vsize = _sign_vault_v2_tx(ins_self, outs_s, vault_priv32)
            split_pkts = [
                {"vout": i + 1, "nah_amount": amt, "sats_value": (first_sats if i == 0 else INTERNAL_CARRIER_SATS)}
                for i, amt in enumerate(pkt_amts)
            ]
            meta = json.dumps({"lump": pack_vault_input_meta(lump), "sats": []}, separators=(",", ":"))
            return {
                "txid": txid, "raw_hex": raw_hex, "vsize": vsize, "fee_sats": fee_s,
                "spent_outpoints": [lump["outpoint"]], "split_packets": split_pkts,
                "sat_change_output": sat_chg_out,
            }, meta

    # 2. Fund split using smallest sufficient plain-BTC fee coin so large reserve coins stay untouched
    for sat_c in sorted(s_list, key=lambda s: int(s["sats_value"])):
        s_val = int(sat_c["sats_value"])
        s_tx, s_vo = str(sat_c["txid"]).lower(), int(sat_c["vout"])
        ins = [
            (lump_tx, lump_vo, lump_sats, vault_spk, 0xFFFFFFFD),
            (s_tx, s_vo, s_val, vault_spk, 0xFFFFFFFD),
        ]
        edicts = [(amt, i + 1) for i, amt in enumerate(pkt_amts)]
        outs = [(0, b"")] + [(INTERNAL_CARRIER_SATS, vault_spk) for _ in pkt_amts] + [(INTERNAL_CARRIER_SATS, vault_spk)]
        outs[0] = (0, build_nah_runestone_spk(edicts, len(outs)))
        vb = compute_tx_vsize(2, ins, outs, [[b"\x00" * 64], [b"\x00" * 64]], 0)
        fee = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb * rate)))
        chg_sats = (lump_sats + s_val) - carriers_needed - fee
        if chg_sats < INTERNAL_CARRIER_SATS:
            continue
        if (usable_tot - s_val + chg_sats) < prot_sats:
            continue
        if min_bond > 0 and (int(total_vault_bond_sats) - fee) < min_bond:
            continue

        outs[-1] = (chg_sats, vault_spk)
        verify_nah_conservation_gate(outs, lump_nah, internal_spk=vault_spk)
        txid, raw_hex, vsize = _sign_vault_v2_tx(ins, outs, vault_priv32)
        split_pkts = [
            {"vout": i + 1, "nah_amount": amt, "sats_value": INTERNAL_CARRIER_SATS}
            for i, amt in enumerate(pkt_amts)
        ]
        meta = json.dumps({
            "lump": pack_vault_input_meta(lump),
            "sats": [pack_sat_input_meta(sat_c)],
        }, separators=(",", ":"))
        return {
            "txid": txid, "raw_hex": raw_hex, "vsize": vsize, "fee_sats": fee,
            "spent_outpoints": [lump["outpoint"], sat_c["outpoint"]],
            "split_packets": split_pkts,
            "sat_change_output": {"vout": len(outs) - 1, "sats_value": chg_sats},
        }, meta

    return None, ""


def select_sat_fanout_plan(conf_sats, cfg, feerate_sat_vb, vault_priv32, total_vault_bond_sats=None):
    """Fans out a single large plain-BTC coin into parallel target_sat_utxos fee coins."""
    s_list = [dict(s) for s in (conf_sats or ())]
    target_s = max(1, int(cfg.target_sat_utxos))
    if not s_list or len(s_list) >= target_s:
        return None, ""

    big_s = max(s_list, key=lambda s: int(s["sats_value"]))
    in_sats = int(big_s["sats_value"])
    n_ways = min(MAX_SPLIT_PACKETS, target_s - len(s_list) + 1)
    min_each = max(2_500, VAULT_EMERGENCY_SATS // max(1, target_s))
    while n_ways > 1 and (in_sats // n_ways) < min_each:
        n_ways -= 1
    if n_ways < 2:
        return None, ""

    relay_fl = cfg.relay_feerate_floor()
    rate = min(MAX_FEERATE_SAT_VB, max(0.1, relay_fl, float(feerate_sat_vb)))
    vault_spk = b"\x51\x20" + xonly_pubkey_from_priv(vault_priv32)
    usable_tot = sum(int(s["sats_value"]) for s in s_list)
    prot_sats = cfg.protected_vault_sat_floor()
    min_bond = max(0, int(cfg.min_peer_bond_sats)) if total_vault_bond_sats is not None else 0

    ins = [(str(big_s["txid"]).lower(), int(big_s["vout"]), in_sats, vault_spk, 0xFFFFFFFD)]
    probe_outs = [(INTERNAL_CARRIER_SATS, vault_spk) for _ in range(n_ways)]
    vb = compute_tx_vsize(2, ins, probe_outs, [[b"\x00" * 64]], 0)
    fee = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb * rate)))
    dist_sats = in_sats - fee
    if dist_sats < (n_ways * min_each):
        return None, ""
    if (usable_tot - fee) < prot_sats:
        return None, ""
    if min_bond > 0 and (int(total_vault_bond_sats) - fee) < min_bond:
        return None, ""

    base_s = dist_sats // n_ways
    amts = [base_s] * n_ways
    amts[0] += dist_sats - (base_s * n_ways)
    outputs = [(a, vault_spk) for a in amts]
    txid, raw_hex, vsize = _sign_vault_v2_tx(ins, outputs, vault_priv32)
    sat_outs = [{"vout": idx, "sats_value": a} for idx, a in enumerate(amts)]
    meta = json.dumps({"sats": [pack_sat_input_meta(big_s)]}, separators=(",", ":"))
    return {
        "txid": txid, "raw_hex": raw_hex, "vsize": vsize, "fee_sats": fee,
        "spent_outpoints": [big_s["outpoint"]], "sat_outputs": sat_outs,
    }, meta


def select_consolidation_plan(
    conf_vault, conf_sats, cfg, feerate_sat_vb, vault_priv32, total_vault_bond_sats=None
):
    """Self-funds deposit packet consolidations & merges small fee coins under a >=50% yield gate."""
    v_list = [dict(v) for v in (conf_vault or ())]
    s_list = [dict(s) for s in (conf_sats or ())]
    target_pkts = max(1, int(cfg.target_vault_packets))
    target_sats = max(1, int(cfg.target_sat_utxos))
    relay_fl = cfg.relay_feerate_floor()
    rate = min(MAX_FEERATE_SAT_VB, max(0.1, relay_fl, float(feerate_sat_vb)))
    vault_spk = b"\x51\x20" + xonly_pubkey_from_priv(vault_priv32)
    usable_tot = sum(int(s["sats_value"]) for s in s_list)
    prot_sats = cfg.protected_vault_sat_floor()
    min_bond = max(0, int(cfg.min_peer_bond_sats)) if total_vault_bond_sats is not None else 0

    # 1. Consolidate excess Vault nah packets (preferring self-funded carrier harvest)
    if len(v_list) > max(target_pkts + 1, 3):
        merge_cnt = min(MAX_CONSOLIDATE_INPUTS, len(v_list) - target_pkts + 1)
        if merge_cnt >= 2:
            picks = sorted(v_list, key=lambda v: (int(v["nah_amount"]), -int(v["sats_value"])))[:merge_cnt]
            tot_nah = sum(int(p["nah_amount"]) for p in picks)
            tot_in_sats = sum(int(p["sats_value"]) for p in picks)
            ins = [(str(p["txid"]).lower(), int(p["vout"]), int(p["sats_value"]), vault_spk, 0xFFFFFFFD) for p in picks]
            wits_d = [[b"\x00" * 64] for _ in ins]

            outs_2 = [(0, b""), (INTERNAL_CARRIER_SATS, vault_spk), (INTERNAL_CARRIER_SATS, vault_spk)]
            outs_2[0] = (0, build_nah_runestone_spk([(tot_nah, 1)], 3))
            vb_2 = compute_tx_vsize(2, ins, outs_2, wits_d, 0)
            fee_2 = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb_2 * rate)))
            rem_2 = tot_in_sats - INTERNAL_CARRIER_SATS - fee_2
            if rem_2 >= INTERNAL_CARRIER_SATS and (min_bond <= 0 or (int(total_vault_bond_sats) - fee_2) >= min_bond):
                outs_2[2] = (rem_2, vault_spk)
                verify_nah_conservation_gate(outs_2, tot_nah, internal_spk=vault_spk)
                txid, raw_hex, vsize = _sign_vault_v2_tx(ins, outs_2, vault_priv32)
                meta = json.dumps({
                    "nah_inputs": [pack_vault_input_meta(p) for p in picks], "sats": [],
                }, separators=(",", ":"))
                return {
                    "txid": txid, "raw_hex": raw_hex, "vsize": vsize, "fee_sats": fee_2,
                    "spent_outpoints": [p["outpoint"] for p in picks],
                    "merged_nah_packet": {"vout": 1, "nah_amount": tot_nah, "sats_value": INTERNAL_CARRIER_SATS},
                    "sat_change_output": {"vout": 2, "sats_value": rem_2},
                }, meta

            outs_1 = [(0, b""), (INTERNAL_CARRIER_SATS, vault_spk)]
            outs_1[0] = (0, build_nah_runestone_spk([(tot_nah, 1)], 2))
            vb_1 = compute_tx_vsize(2, ins, outs_1, wits_d, 0)
            fee_1 = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb_1 * rate)))
            rem_1 = tot_in_sats - fee_1
            if rem_1 >= INTERNAL_CARRIER_SATS and (min_bond <= 0 or (int(total_vault_bond_sats) - fee_1) >= min_bond):
                outs_1[1] = (rem_1, vault_spk)
                verify_nah_conservation_gate(outs_1, tot_nah, internal_spk=vault_spk)
                txid, raw_hex, vsize = _sign_vault_v2_tx(ins, outs_1, vault_priv32)
                meta = json.dumps({
                    "nah_inputs": [pack_vault_input_meta(p) for p in picks], "sats": [],
                }, separators=(",", ":"))
                return {
                    "txid": txid, "raw_hex": raw_hex, "vsize": vsize, "fee_sats": fee_1,
                    "spent_outpoints": [p["outpoint"] for p in picks],
                    "merged_nah_packet": {"vout": 1, "nah_amount": tot_nah, "sats_value": rem_1},
                    "sat_change_output": None,
                }, meta

    # 2. Consolidate excess plain-BTC fee coins only when net output retains >= 50% of input sats
    if len(s_list) > max(target_sats + 2, 4):
        merge_s_cnt = min(MAX_CONSOLIDATE_INPUTS, len(s_list) - target_sats + 1)
        if merge_s_cnt >= 2:
            s_picks = sorted(s_list, key=lambda s: int(s["sats_value"]))[:merge_s_cnt]
            in_s = sum(int(s["sats_value"]) for s in s_picks)
            ins_s = [(str(s["txid"]).lower(), int(s["vout"]), int(s["sats_value"]), vault_spk, 0xFFFFFFFD) for s in s_picks]
            outs_s = [(INTERNAL_CARRIER_SATS, vault_spk)]
            vb_s = compute_tx_vsize(2, ins_s, outs_s, [[b"\x00" * 64] for _ in ins_s], 0)
            fee_s = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb_s * rate)))
            out_s = in_s - fee_s
            if (
                out_s >= INTERNAL_CARRIER_SATS
                and (out_s * 2) >= in_s
                and (usable_tot - fee_s) >= prot_sats
                and (min_bond <= 0 or (int(total_vault_bond_sats) - fee_s) >= min_bond)
            ):
                outs_s[0] = (out_s, vault_spk)
                txid, raw_hex, vsize = _sign_vault_v2_tx(ins_s, outs_s, vault_priv32)
                meta = json.dumps({"sats": [pack_sat_input_meta(s) for s in s_picks]}, separators=(",", ":"))
                return {
                    "txid": txid, "raw_hex": raw_hex, "vsize": vsize, "fee_sats": fee_s,
                    "spent_outpoints": [s["outpoint"] for s in s_picks],
                    "sat_change_output": {"vout": 0, "sats_value": out_s},
                }, meta

    return None, ""


def select_cold_sweep_plan(
    conf_vault, conf_sats, tot_liab, pend_holds, cfg, feerate_sat_vb,
    vault_priv32, cold_pubkey32, total_vault_bond_sats=None,
):
    """Sweeps surplus Vault nah & BTC sats to Cold Wallet without collapsing parallel packets or fee UTXOs."""
    v_pool = [dict(v) for v in (conf_vault or ())]
    s_pool = [dict(s) for s in (conf_sats or ())]
    if not v_pool and not s_pool:
        return None, ""

    tot_v_nah = sum(int(v["nah_amount"]) for v in v_pool)
    tot_s_sats = sum(int(s["sats_value"]) for s in s_pool)
    prot_sats = cfg.protected_vault_sat_floor()
    cold_keep_sats = (
        cfg.cold_sweep_keep_sats()
        if hasattr(cfg, "cold_sweep_keep_sats") else prot_sats
    )
    target_pkts = max(1, int(cfg.target_vault_packets))

    min_bond_nahs = int(cfg.min_peer_bond_nahs) if total_vault_bond_sats is not None else 0
    min_bond_sats = max(0, int(cfg.min_peer_bond_sats)) if total_vault_bond_sats is not None else 0
    prot_base_nah = max(0, int(tot_liab)) + max(0, int(pend_holds))
    eff_keep_nahs = max(int(cfg.vault_keep_nahs), max(0, min_bond_nahs - prot_base_nah))

    # Never collapse active parallel Vault packets below min(len(v_pool), target_vault_packets) on sat-only sweeps
    max_carrier_only_pulls = min(MAX_TREASURY_SWEEP_INPUTS, max(1, len(v_pool) - target_pkts + 1))
    rich_carriers = sorted(
        [v for v in v_pool if int(v["sats_value"]) > INTERNAL_CARRIER_SATS],
        key=lambda v: int(v["sats_value"]) - INTERNAL_CARRIER_SATS,
        reverse=True,
    )
    pullable_carrier_excess = sum(
        int(v["sats_value"]) - INTERNAL_CARRIER_SATS
        for v in rich_carriers[:max_carrier_only_pulls]
    )

    surplus = compute_cold_sweep_surplus(
        tot_v_nah, tot_liab, pend_holds, tot_s_sats,
        eff_keep_nahs, cfg.cold_sweep_min_nahs,
        prot_sats, cfg.cold_sweep_min_sats,
        total_vault_bond_sats=total_vault_bond_sats,
        min_peer_bond_sats=min_bond_sats,
        min_nah_sweep_gas_sats=cfg.min_nah_sweep_gas_sats,
        excess_carrier_sats=pullable_carrier_excess,
        cold_keep_sats=cold_keep_sats,
    )
    if not surplus["should_sweep"]:
        return None, ""

    want_nah = int(surplus["sweep_nah"])
    want_sats = int(surplus["sweep_sats"])
    relay_fl = cfg.relay_feerate_floor()
    rate = min(MAX_FEERATE_SAT_VB, max(0.1, relay_fl, float(feerate_sat_vb)))
    vault_spk = b"\x51\x20" + xonly_pubkey_from_priv(vault_priv32)
    cold_spk = b"\x51\x20" + bytes(cold_pubkey32)

    plain_s_surplus = max(0, tot_s_sats - cold_keep_sats)
    est_single_nah_vb = 68 + 3 * P2TR_INPUT_EST_VBYTES + 3 * 43
    min_nah_gas_need = (
        EXTERNAL_CARRIER_SATS
        + max(2_500, int(math.ceil(est_single_nah_vb * rate)) + INTERNAL_CARRIER_SATS)
    )
    req_carrier_for_nah_gas = max(0, (prot_sats + min_nah_gas_need) - tot_s_sats)

    max_n_slots = MAX_TREASURY_SWEEP_INPUTS - (1 if s_pool else 0)
    nah_picks = []
    if want_nah > 0:
        single_gas_fit = None
        if req_carrier_for_nah_gas > 0:
            gas_fits = [
                v for v in v_pool
                if int(v["nah_amount"]) >= want_nah
                and max(0, int(v["sats_value"]) - INTERNAL_CARRIER_SATS) >= req_carrier_for_nah_gas
            ]
            if gas_fits:
                single_gas_fit = max(
                    gas_fits,
                    key=lambda x: (int(x["sats_value"]), int(x["nah_amount"])),
                )
        if single_gas_fit is not None:
            nah_picks.append(single_gas_fit)
        else:
            acc_n = 0
            for v in sorted(v_pool, key=lambda x: (int(x["nah_amount"]), int(x["sats_value"])), reverse=True):
                nah_picks.append(v)
                acc_n += int(v["nah_amount"])
                if acc_n >= want_nah or len(nah_picks) >= (MAX_TREASURY_SWEEP_INPUTS - 1):
                    break

        if req_carrier_for_nah_gas > 0:
            picked_ops = {v["outpoint"] for v in nah_picks}
            for rc in rich_carriers:
                cur_exc = sum(max(0, int(x["sats_value"]) - INTERNAL_CARRIER_SATS) for x in nah_picks)
                if cur_exc >= req_carrier_for_nah_gas or len(nah_picks) >= max_n_slots:
                    break
                if rc["outpoint"] not in picked_ops:
                    nah_picks.append(rc)
                    picked_ops.add(rc["outpoint"])

    swept_nah = min(want_nah, sum(int(v["nah_amount"]) for v in nah_picks)) if want_nah > 0 else 0
    if want_nah > 0 and swept_nah < int(cfg.cold_sweep_min_nahs):
        # Drop nah inputs so a sat-only sweep never merges parallel Vault nah packets unnecessarily
        swept_nah = 0
        nah_picks = []
        if want_sats <= 0:
            return None, ""

    if want_sats > 0 and plain_s_surplus < want_sats:
        picked_ops = {v["outpoint"] for v in nah_picks}
        for rc in rich_carriers[:max_carrier_only_pulls]:
            cur_exc = sum(max(0, int(x["sats_value"]) - INTERNAL_CARRIER_SATS) for x in nah_picks)
            if (plain_s_surplus + cur_exc) >= want_sats or len(nah_picks) >= max_n_slots:
                break
            if rc["outpoint"] not in picked_ops:
                nah_picks.append(rc)
                picked_ops.add(rc["outpoint"])

    picked_v_nah = sum(int(v["nah_amount"]) for v in nah_picks)
    picked_v_sats = sum(int(v["sats_value"]) for v in nah_picks)
    chg_nah = picked_v_nah - swept_nah

    v_nah_carrier = INTERNAL_CARRIER_SATS if chg_nah > 0 else 0
    cold_nah_carrier = EXTERNAL_CARRIER_SATS if swept_nah > 0 else 0
    picked_carrier_excess = max(0, picked_v_sats - v_nah_carrier)

    rem_in_slots = max(0, MAX_TREASURY_SWEEP_INPUTS - len(nah_picks))
    est_max_vb = 68 + (len(nah_picks) + 2) * P2TR_INPUT_EST_VBYTES + 4 * 43
    est_fee_buf = max(2_500, int(math.ceil(est_max_vb * rate)) + INTERNAL_CARRIER_SATS)
    min_gas_from_s = (
        max(0, (cold_nah_carrier + est_fee_buf) - picked_carrier_excess)
        if swept_nah > 0 else 0
    )
    if want_sats > 0:
        raw_s_need = max(0, (want_sats + cold_nah_carrier + est_fee_buf) - picked_carrier_excess)
        max_useful_s = (plain_s_surplus + INTERNAL_CARRIER_SATS) if plain_s_surplus > 0 else 0
        s_target_sats = max(min_gas_from_s, min(raw_s_need, max_useful_s))
    else:
        s_target_sats = min_gas_from_s

    sat_picks = []
    if rem_in_slots > 0 and s_pool and s_target_sats > 0:
        min_yield = int(math.ceil(P2TR_INPUT_EST_VBYTES * rate)) + 1
        for sc in sorted(s_pool, key=lambda x: int(x["sats_value"]), reverse=True):
            if int(sc["sats_value"]) < min_yield and len(sat_picks) >= 1:
                break
            sat_picks.append(sc)
            if len(sat_picks) >= rem_in_slots:
                break
            if sum(int(x["sats_value"]) for x in sat_picks) >= s_target_sats:
                break

    if not nah_picks and not sat_picks:
        return None, ""

    picked_s_sats = sum(int(s["sats_value"]) for s in sat_picks)
    unpicked_s_sats = tot_s_sats - picked_s_sats

    inputs = []
    spent_ops = []
    for v in nah_picks:
        inputs.append((str(v["txid"]).lower(), int(v["vout"]), int(v["sats_value"]), vault_spk, 0xFFFFFFFD))
        spent_ops.append(v["outpoint"])
    for sc in sat_picks:
        inputs.append((str(sc["txid"]).lower(), int(sc["vout"]), int(sc["sats_value"]), vault_spk, 0xFFFFFFFD))
        spent_ops.append(sc["outpoint"])

    has_rs = (picked_v_nah > 0)

    def _try_layout(include_cold_sats, include_vault_sat_chg):
        keep_floor_here = cold_keep_sats if include_cold_sats else prot_sats
        min_sat_chg_here = max(0, keep_floor_here - unpicked_s_sats)

        outs, edicts = [], []
        if has_rs:
            outs.append((0, b""))
        if swept_nah > 0:
            vo_cn = len(outs)
            outs.append((EXTERNAL_CARRIER_SATS, cold_spk))
            edicts.append((swept_nah, vo_cn))
        vo_vn = -1
        if chg_nah > 0:
            vo_vn = len(outs)
            outs.append((INTERNAL_CARRIER_SATS, vault_spk))
            edicts.append((chg_nah, vo_vn))
        vo_cs = -1
        if include_cold_sats:
            vo_cs = len(outs)
            outs.append((EXTERNAL_CARRIER_SATS, cold_spk))
        vo_vs = -1
        if include_vault_sat_chg:
            vo_vs = len(outs)
            outs.append((INTERNAL_CARRIER_SATS, vault_spk))
        if not outs or (has_rs and len(outs) == 1):
            return None
        if has_rs:
            outs[0] = (0, build_nah_runestone_spk(edicts, len(outs)))

        vb = compute_tx_vsize(2, inputs, outs, [[b"\x00" * 64] for _ in inputs], 0)
        fee = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb * rate)))
        avail = (picked_v_sats + picked_s_sats) - cold_nah_carrier - v_nah_carrier - fee
        if avail < min_sat_chg_here:
            return None

        req_bond_keep = (
            max(0, min_bond_sats - (int(total_vault_bond_sats) - (picked_v_sats + picked_s_sats) + v_nah_carrier))
            if min_bond_sats > 0 else 0
        )
        eff_min_v_keep = max(min_sat_chg_here, req_bond_keep)
        if not include_vault_sat_chg and eff_min_v_keep > 0:
            return None

        if include_cold_sats:
            max_cs_here = min(want_sats, avail - (max(INTERNAL_CARRIER_SATS, eff_min_v_keep) if include_vault_sat_chg else 0))
            if max_cs_here < max(EXTERNAL_CARRIER_SATS, int(cfg.cold_sweep_min_sats)):
                return None
            rem_v = avail - max_cs_here
            if include_vault_sat_chg:
                if rem_v < max(INTERNAL_CARRIER_SATS, eff_min_v_keep):
                    return None
                outs[vo_cs] = (max_cs_here, cold_spk)
                outs[vo_vs] = (rem_v, vault_spk)
                v_sat_out = {"vout": vo_vs, "sats_value": rem_v}
                v_nah_sats = INTERNAL_CARRIER_SATS
            else:
                outs[vo_cs] = (max_cs_here + rem_v, cold_spk)
                max_cs_here += rem_v
                v_sat_out = None
                v_nah_sats = INTERNAL_CARRIER_SATS
            swept_s_here = max_cs_here
        else:
            if swept_nah <= 0:
                return None
            if include_vault_sat_chg:
                if avail < max(INTERNAL_CARRIER_SATS, eff_min_v_keep):
                    return None
                outs[vo_vs] = (avail, vault_spk)
                v_sat_out = {"vout": vo_vs, "sats_value": avail}
                v_nah_sats = INTERNAL_CARRIER_SATS
            else:
                v_sat_out = None
                if vo_vn >= 0 and avail > 0:
                    v_nah_sats = INTERNAL_CARRIER_SATS + avail
                    outs[vo_vn] = (v_nah_sats, vault_spk)
                else:
                    fee += avail
                    v_nah_sats = INTERNAL_CARRIER_SATS
            swept_s_here = 0

        if has_rs:
            verify_nah_conservation_gate(outs, picked_v_nah, internal_spk=vault_spk)
        v_nah_out = (
            {"vout": vo_vn, "nah_amount": chg_nah, "sats_value": v_nah_sats}
            if vo_vn >= 0 else None
        )
        return outs, fee, swept_s_here, v_nah_out, v_sat_out

    chosen = None
    for inc_cs in ((True, False) if want_sats > 0 else (False,)):
        for inc_vs in (True, False):
            chosen = _try_layout(inc_cs, inc_vs)
            if chosen is not None:
                break
        if chosen is not None:
            break
    if chosen is None:
        return None, ""

    outputs, eff_fee, swept_sats, nah_chg_out, sat_chg_out = chosen
    txid, raw_hex, vsize = _sign_vault_v2_tx(inputs, outputs, vault_priv32)
    meta = json.dumps({
        "nah_inputs": [pack_vault_input_meta(v) for v in nah_picks],
        "sats": [pack_sat_input_meta(s) for s in sat_picks],
    }, separators=(",", ":"))
    return {
        "txid": txid,
        "raw_hex": raw_hex,
        "vsize": vsize,
        "fee_sats": eff_fee,
        "spent_outpoints": spent_ops,
        "swept_nah": swept_nah,
        "swept_sats": swept_sats,
        "cold_nah_carrier_sats": cold_nah_carrier,
        "nah_change_output": nah_chg_out,
        "sat_change_output": sat_chg_out,
    }, meta


def plan_evacuation_sweep_batch(
    conf_vault, conf_sats, protected_nah, keep_sats, feerate_sat_vb,
    vault_priv32, cold_pubkey32, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    """Plans one <=12-input offline Cold evacuation batch while preserving user Pocket backing."""
    v_pool = [dict(v) for v in (conf_vault or ())]
    s_pool = [dict(s) for s in (conf_sats or ())]
    if not v_pool and not s_pool:
        return None, ""

    tot_v_nah = sum(int(v["nah_amount"]) for v in v_pool)
    tot_s_sats = sum(int(s["sats_value"]) for s in s_pool)
    prot_nah = max(0, int(protected_nah))
    req_keep_sats = max(0, int(keep_sats))
    avail_nah = max(0, tot_v_nah - prot_nah)

    rate = min(MAX_FEERATE_SAT_VB, max(0.1, float(min_relay_feerate), float(feerate_sat_vb)))
    vault_spk = b"\x51\x20" + xonly_pubkey_from_priv(vault_priv32)
    cold_spk = b"\x51\x20" + bytes(cold_pubkey32)

    nah_picks = []
    if avail_nah > 0:
        max_v_ins = (MAX_TREASURY_SWEEP_INPUTS - 1) if s_pool else MAX_TREASURY_SWEEP_INPUTS
        acc_n = 0
        for v in sorted(v_pool, key=lambda x: (int(x["nah_amount"]), int(x["sats_value"])), reverse=True):
            nah_picks.append(v)
            acc_n += int(v["nah_amount"])
            if len(nah_picks) >= max_v_ins or acc_n >= avail_nah:
                break
    else:
        min_carrier_yield = INTERNAL_CARRIER_SATS + int(math.ceil(P2TR_INPUT_EST_VBYTES * rate)) + 1
        for v in sorted(v_pool, key=lambda x: int(x["sats_value"]), reverse=True):
            if int(v["sats_value"]) < min_carrier_yield:
                break
            nah_picks.append(v)
            if len(nah_picks) >= (MAX_TREASURY_SWEEP_INPUTS - (1 if s_pool else 0)):
                break

    rem_slots = max(0, MAX_TREASURY_SWEEP_INPUTS - len(nah_picks))
    sat_picks = sorted(s_pool, key=lambda x: int(x["sats_value"]), reverse=True)[:rem_slots]
    if not nah_picks and not sat_picks:
        return None, ""

    picked_v_nah = sum(int(v["nah_amount"]) for v in nah_picks)
    unpicked_v_nah = tot_v_nah - picked_v_nah
    min_chg_nah = max(0, prot_nah - unpicked_v_nah)
    swept_nah = max(0, picked_v_nah - min_chg_nah)
    chg_nah = picked_v_nah - swept_nah

    picked_v_sats = sum(int(v["sats_value"]) for v in nah_picks)
    picked_s_sats = sum(int(s["sats_value"]) for s in sat_picks)
    unpicked_s_sats = tot_s_sats - picked_s_sats
    min_sat_chg = max(0, req_keep_sats - unpicked_s_sats)
    if min_sat_chg > 0 and min_sat_chg < INTERNAL_CARRIER_SATS:
        min_sat_chg = INTERNAL_CARRIER_SATS

    inputs, spent_ops = [], []
    for v in nah_picks:
        inputs.append((str(v["txid"]).lower(), int(v["vout"]), int(v["sats_value"]), vault_spk, 0xFFFFFFFD))
        spent_ops.append(v["outpoint"])
    for sc in sat_picks:
        inputs.append((str(sc["txid"]).lower(), int(sc["vout"]), int(sc["sats_value"]), vault_spk, 0xFFFFFFFD))
        spent_ops.append(sc["outpoint"])

    has_rs = (picked_v_nah > 0)
    v_nah_carrier = INTERNAL_CARRIER_SATS if chg_nah > 0 else 0
    cold_nah_base = EXTERNAL_CARRIER_SATS if swept_nah > 0 else 0

    for inc_cs in (True, False):
        for inc_vs in ((True,) if min_sat_chg > 0 else (False,)):
            if not inc_cs and swept_nah <= 0:
                continue
            outs, edicts = [], []
            if has_rs:
                outs.append((0, b""))
            vo_cn = -1
            if swept_nah > 0:
                vo_cn = len(outs)
                outs.append((EXTERNAL_CARRIER_SATS, cold_spk))
                edicts.append((swept_nah, vo_cn))
            vo_vn = -1
            if chg_nah > 0:
                vo_vn = len(outs)
                outs.append((INTERNAL_CARRIER_SATS, vault_spk))
                edicts.append((chg_nah, vo_vn))
            vo_cs = -1
            if inc_cs:
                vo_cs = len(outs)
                outs.append((EXTERNAL_CARRIER_SATS, cold_spk))
            vo_vs = -1
            if inc_vs:
                vo_vs = len(outs)
                outs.append((min_sat_chg, vault_spk))
            if has_rs:
                outs[0] = (0, build_nah_runestone_spk(edicts, len(outs)))

            vb = compute_tx_vsize(2, inputs, outs, [[b"\x00" * 64] for _ in inputs], 0)
            fee = max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb * rate)))
            avail = (picked_v_sats + picked_s_sats) - cold_nah_base - v_nah_carrier - (min_sat_chg if inc_vs else 0) - fee
            if avail < (EXTERNAL_CARRIER_SATS if inc_cs else 0):
                continue

            cold_nah_carrier = cold_nah_base
            swept_sats = 0
            v_sat_val = min_sat_chg if inc_vs else 0
            if inc_cs:
                swept_sats = avail
                outs[vo_cs] = (swept_sats, cold_spk)
            elif avail > 0:
                if vo_cn >= 0 and not inc_vs:
                    cold_nah_carrier += avail
                    outs[vo_cn] = (cold_nah_carrier, cold_spk)
                elif inc_vs:
                    v_sat_val += avail
                    outs[vo_vs] = (v_sat_val, vault_spk)
                else:
                    fee += avail

            if has_rs:
                verify_nah_conservation_gate(outs, picked_v_nah, internal_spk=vault_spk)
            txid, raw_hex, vsize = _sign_vault_v2_tx(inputs, outs, vault_priv32)
            meta = json.dumps({
                "nah_inputs": [pack_vault_input_meta(v) for v in nah_picks],
                "sats": [pack_sat_input_meta(s) for s in sat_picks],
            }, separators=(",", ":"))
            return {
                "txid": txid,
                "raw_hex": raw_hex,
                "vsize": vsize,
                "fee_sats": fee,
                "spent_outpoints": spent_ops,
                "swept_nah": swept_nah,
                "swept_sats": swept_sats,
                "cold_nah_carrier_sats": cold_nah_carrier,
                "nah_change_output": (
                    {"vout": vo_vn, "nah_amount": chg_nah, "sats_value": INTERNAL_CARRIER_SATS}
                    if vo_vn >= 0 else None
                ),
                "sat_change_output": (
                    {"vout": vo_vs, "sats_value": v_sat_val}
                    if inc_vs else None
                ),
            }, meta

    return None, ""


__all__ = [
    "BEACON_EST_VBYTES", "CSV_SWEEP_SINGLE_VBYTES", "HTLC_SWEEP_SINGLE_VBYTES",
    "IncrementalPorMerkleTree", "MVCC_MAX_SNAPSHOTS",
    "build_breach_penalty_sweep_tx", "build_delayed_csv_sweep_tx",
    "build_htlc_sweep_tx", "build_l1_beacon_announce_tx",
    "compute_proportional_boost_cap", "estimate_guard_sweep_fee",
    "plan_evacuation_sweep_batch", "select_beacon_sat_coin",
    "select_cold_sweep_plan", "select_consolidation_plan",
    "select_sat_fanout_plan", "select_vault_split_plan",
    "should_allow_guard_boost", "verify_por_merkle_sum_proof",
]


if __name__ == "__main__":
    print(f"nah_back_vault.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
