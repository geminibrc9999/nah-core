#!/usr/bin/env python3
"""
nah_back_vault.py (v8.0 — MVCC 1-for-1 Backing Tree, L1 Ceremonies, Sweeps & Treasury)
Vault solvency proof engine, Bitcoin L1 ceremony/deposit/withdrawal builders,
timechain recovery sweeps, and hands-off treasury planners for the nah Station:
  1. Copy-on-write 256-bit MVCC Sparse Merkle-Sum tree with blinded leaves,
     non-inclusion proofs, hot-reloadable public URL binding, and Vault-key
     ownership signatures.
  2. BIP-431 v3 0-wait 0-conf keypath breach confiscation, TRUC-safe v2 breach,
     CSV delayed-output, and locked-payment Tapscript sweeps, plus edict-order
     recycled output extraction.
  3. Vault packet selection, 64-input single-midstate deposit verification,
     carrier-accreting L1 ceremonies and withdrawals, and exact-fee bond-safe
     zero-BTC sponsored withdrawals.
  4. Self-funding 83-byte-standard packet splits, fee-coin fanouts, yield-gated
     consolidations, non-cannibalizing Cold sweeps, beacons, and evacuations.
Requires Files 1 and 2 (nah_back_keys, nah_back_rules).
"""

import collections
import json
import math
import threading
import time

from nah_back_keys import (
    BEACON_SPK, CARRIER_PEEL_STEADY_SATS, CSV_EXIT_BLOCKS,
    DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS,
    MAX_CONSOLIDATE_INPUTS, MAX_L1_EXIT_FEE_SATS, MAX_SAFE_FEE_SATS,
    MAX_SPLIT_PACKETS, MAX_TREASURY_SWEEP_INPUTS, MAX_TRUC_CHILD_VBYTES,
    MAX_USER_SAT_INPUTS_PER_WITHDRAW, MAX_VAULT_INPUTS_PER_WITHDRAW,
    MAX_WITHDRAW_CHANGE_PACKETS, MIN_CLOSE_FEE_SATS, MIN_RELAY_FEERATE_SAT_VB,
    MIN_WITHDRAW_FEE_SATS, PEER_ANNOUNCE_TTL_SEC, POR_LEAF_BLIND_TAG,
    POR_LEAF_HASH_TAG, POR_NODE_HASH_TAG, POR_ROOT_MAX_CACHE_AGE_SEC,
    STATION_VERSION, TRUC_TX_VERSION, TapSighashMidstate,
    USER_FEE_JITTER_RATIO, VAULT_EMERGENCY_SATS, build_nah_runestone_spk,
    compute_taproot_keypath_sighash, compute_tapscript_sighash,
    compute_tx_vsize, derive_taproot_breach_privkey, hmac_sha256,
    normalize_p2tr_address, p2tr_spk, parse_raw_segwit_tx, parse_strict_hex,
    parse_strict_int, schnorr_sign, schnorr_verify, serialize_tx, sha256,
    tagged_hash, validate_standard_l1_funding_envelope,
    verify_funding_runestone_safe, verify_nah_conservation_gate,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    allocate_capped_runestone_outputs, build_l1_beacon_opret_spk,
    clamp_feerate, compute_cold_sweep_surplus, compute_por_empty_root_hash,
    compute_por_root_digest, compute_required_vault_sat_change,
    normalize_optional_peer_url, pack_sat_input_meta, pack_vault_input_meta,
    sign_vault_bind_proof, validate_ceremony_fee_sats,
    verify_por_root_envelope,
)

# ==============================================================================
# IMMUTABLE MERKLE-SUM, CEREMONY & RECOVERY SWEEP VBYTE CONSTANTS
# ==============================================================================
MVCC_MAX_SNAPSHOTS = 64
P2TR_INPUT_EST_VBYTES = 58
P2TR_OUTPUT_EST_VBYTES = 43
RUNESTONE_EST_VBYTES = 46
TX_OVERHEAD_EST_VBYTES = 11
CSV_SWEEP_SINGLE_VBYTES = 156
HTLC_SWEEP_SINGLE_VBYTES = 212
BEACON_EST_VBYTES = 172


def _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32):
    return (
        clamp_feerate(feerate_sat_vb, min_relay_feerate),
        p2tr_spk(xonly_pubkey_from_priv(vault_priv32)),
    )


def _bond_sats_ok(total_vault_bond_sats, min_peer_bond_sats, sat_loss):
    if total_vault_bond_sats is None:
        return True
    min_bond = max(0, int(min_peer_bond_sats))
    return min_bond <= 0 or (int(total_vault_bond_sats) - int(sat_loss)) >= min_bond


def assert_min_relay_fee(paid_fee_sats, vsize, min_relay_feerate, label):
    min_req = int(math.ceil(int(vsize) * clamp_feerate(min_relay_feerate)))
    if int(paid_fee_sats) < min_req:
        raise ValueError(
            f"{label} network fee ({int(paid_fee_sats)} sats) is below the minimum Bitcoin network fee ({min_req} sats)"
        )


def serialize_unsigned_keypath_tx(version, inputs, outputs):
    txid, unsigned_hex = serialize_tx(version, inputs, outputs, None, 0)
    vsize = compute_tx_vsize(version, inputs, outputs, [[b"\x00" * 64] for _ in inputs], 0)
    return txid, unsigned_hex, vsize


def pack_keypath_coin_inputs(coins, spk, seq=0xFFFFFFFD):
    """Packs coin dicts into ([(txid_low, vout, sats_value, spk_bytes, seq), ...], [outpoint, ...])."""
    spk_b = bytes(spk)
    seq_i = int(seq)
    inputs, spent_ops = [], []
    for c in (coins or ()):
        tx_l, vo_i = str(c["txid"]).lower(), int(c["vout"])
        op = str(c["outpoint"]).strip().lower() if c.get("outpoint") else f"{tx_l}:{vo_i}"
        inputs.append((tx_l, vo_i, int(c["sats_value"]), spk_b, seq_i))
        spent_ops.append(op)
    return inputs, spent_ops


def sign_vault_keypath_tx(version, inputs, outputs, vault_priv32, start_index=0):
    """Signs all Vault keypath inputs from start_index onward and returns (txid, raw_hex, vsize)."""
    mid = TapSighashMidstate(version, inputs, outputs, 0)
    wits = [[] for _ in range(int(start_index))]
    for idx in range(int(start_index), len(inputs)):
        sh32 = compute_taproot_keypath_sighash(version, inputs, outputs, idx, 0, midstate=mid)
        wits.append([schnorr_sign(sh32, vault_priv32)])
    txid, raw_hex = serialize_tx(version, inputs, outputs, wits, 0)
    vsize = compute_tx_vsize(version, inputs, outputs, wits, 0)
    return txid, raw_hex, vsize


# === 1. SPARSE MERKLE-SUM PRIMITIVES & INCREMENTAL MVCC BACKING TREE ===
def _por_key_pair(clean_addr):
    k32 = tagged_hash(POR_LEAF_HASH_TAG, b"KEY|", clean_addr.encode("ascii"))
    return k32, int.from_bytes(k32, "big")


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
        return (node.left, -1) if new_r is None else (_PorBranch(node.depth, node.left, new_r), -1)
    new_l, delta = _trie_delete(node.left, target_key_int)
    if delta == 0:
        return node, 0
    return (node.right, -1) if new_l is None else (_PorBranch(node.depth, new_l, node.right), -1)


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
        self.public_url = normalize_optional_peer_url(public_url, self.allow_loopback_http)

        self._lock = threading.RLock()
        self._closed = False
        self._snapshots = collections.OrderedDict()
        self._staged = {}

        root_node, leaf_cnt = None, 0
        for raw_addr, raw_amt in (initial_map or {}).items():
            amt = int(raw_amt or 0)
            if amt > 0:
                clean_a = normalize_p2tr_address(raw_addr, "Wallet address")
                root_node, delta = _trie_upsert(root_node, self._make_leaf(clean_a, amt))
                leaf_cnt += delta

        init_s = max(1, int(initial_seq))
        snap = _PorSnapshot(init_s, root_node, leaf_cnt)
        self._sign_snapshot_meta(snap, root_ts=root_ts)
        self._snapshots[init_s] = snap
        self._head_seq = init_s

    def set_public_url(self, public_url, allow_loopback_http=None):
        """Updates public_url on config hot-reload and refreshes cached Vault-bind signatures."""
        with self._lock:
            if self._closed:
                return
            if allow_loopback_http is not None:
                self.allow_loopback_http = bool(allow_loopback_http)
            norm_u = normalize_optional_peer_url(public_url, self.allow_loopback_http)
            if norm_u != self.public_url:
                self.public_url = norm_u
                for snap in self._snapshots.values():
                    snap.cached_meta = None
                    snap.cached_ts = 0

    def close(self):
        with self._lock:
            self._closed = True
            self._snapshots.clear()
            self._staged.clear()
            zero_wipe_bytes(self._rev_seed32)
            zero_wipe_bytes(self._station_priv32)
            if self._vault_priv32 is not None:
                zero_wipe_bytes(self._vault_priv32)

    def _make_leaf(self, clean_addr, amount_nah):
        amt = parse_strict_int(amount_nah, "Account balance", 1, MAX_CIRCULATING_NAHS)
        k32, k_int = _por_key_pair(clean_addr)
        blind32 = hmac_sha256(
            self._rev_seed32, POR_LEAF_BLIND_TAG + b"|" + clean_addr.encode("ascii")
        )
        return _PorLeaf(k32, k_int, clean_addr, amt, blind32)

    def _get_snap(self, seq=None):
        with self._lock:
            if self._closed:
                if seq is None:
                    raise ValueError("Balance proof tree is closed")
                return None
            return self._snapshots[self._head_seq] if seq is None else self._snapshots.get(int(seq))

    def _find_seq(self, predicate):
        with self._lock:
            if self._closed:
                return None
            for seq in reversed(self._snapshots):
                if predicate(self._snapshots[seq]):
                    return int(seq)
            return None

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
        meta = {
            "por_seq": snap.seq,
            "vault_address": self.vault_address,
            "por_root_hex": r_hex,
            "por_total_liabilities_nah": snap.total_nah,
            "por_leaf_count": snap.leaf_count,
            "por_root_ts": eff_ts,
            "por_sig_hex": schnorr_sign(r_digest, self._station_priv32).hex(),
            "station_pubkey_hex": self._station_pubkey32.hex(),
        }
        if self._vault_priv32 is not None:
            meta["vault_bind_sig_hex"] = sign_vault_bind_proof(
                self.public_url, self._station_pubkey32, self._vault_priv32,
                r_hex, eff_ts, allow_loopback_http=self.allow_loopback_http,
            )
        snap.cached_ts = eff_ts
        snap.cached_meta = meta
        return dict(meta)

    def stage_updates(self, updates_dict, next_seq=None):
        with self._lock:
            if self._closed:
                return None
            base = self._snapshots[self._head_seq]
            root_node, leaf_cnt = base.root_node, base.leaf_count

            for raw_addr, raw_amt in (updates_dict or {}).items():
                clean_a = normalize_p2tr_address(raw_addr, "Wallet address")
                amt = int(raw_amt or 0)
                if amt < 0 or amt > MAX_CIRCULATING_NAHS:
                    raise ValueError("Account balance is outside valid nah supply bounds")
                if amt == 0:
                    _, k_int = _por_key_pair(clean_a)
                    root_node, delta = _trie_delete(root_node, k_int)
                else:
                    root_node, delta = _trie_upsert(root_node, self._make_leaf(clean_a, amt))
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

    def get_root_for_seq(self, seq, root_ts=None):
        with self._lock:
            snap = self._get_snap(seq)
            return None if snap is None else self._sign_snapshot_meta(snap, root_ts=root_ts)

    def root_metadata(self, root_ts=None):
        return self.get_root_for_seq(None, root_ts=root_ts)

    def find_seq_matching_total(self, expected_total_nah):
        want = int(expected_total_nah)
        return self._find_seq(lambda snap: int(snap.total_nah) == want)

    def find_seq_matching_account(self, address, expected_account_nah):
        _, k_int = _por_key_pair(normalize_p2tr_address(address, "Wallet address"))
        want = int(expected_account_nah)
        return self._find_seq(
            lambda snap: (lambda leaf: (int(leaf.sum_nah) if leaf is not None else 0) == want)(
                _trie_extract_path(snap.root_node, k_int)[0]
            )
        )

    def extract_proof_for_seq(self, seq, address, root_ts=None):
        clean_addr = normalize_p2tr_address(address, "Wallet address")
        with self._lock:
            snap = self._get_snap(seq)
            if snap is None:
                return None
            meta = self._sign_snapshot_meta(snap, root_ts=root_ts)
        k32, k_int = _por_key_pair(clean_addr)
        leaf, steps = _trie_extract_path(snap.root_node, k_int)
        return {
            **meta,
            "address": clean_addr,
            "liability_nah": (int(leaf.sum_nah) if leaf is not None else 0),
            "leaf_key_hex": k32.hex(),
            "leaf_blind_hex": (leaf.blind32.hex() if leaf is not None else ""),
            "steps": steps,
        }

    def extract_proof(self, address, root_ts=None):
        return self.extract_proof_for_seq(None, address, root_ts=root_ts)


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

        clean_v = normalize_p2tr_address((vault_address or proof.get("vault_address")), "Vault address")
        r_hex, tot_liab, leaf_cnt, r_ts = verify_por_root_envelope(
            proof, station_pubkey, clean_v,
            require_vault_bind=require_vault_bind,
            public_url=public_url,
            allow_loopback_http=allow_loopback_http,
            now_ts=now_ts,
            max_age_sec=max_proof_age_sec,
        )
        liab = parse_strict_int(proof.get("liability_nah"), "Account balance", 0, MAX_CIRCULATING_NAHS)
        if expected_liability_nah is not None and liab != int(expected_liability_nah):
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
            if (liab > 0 and (len(steps) != 0 or liab != tot_liab)) or (liab == 0 and len(steps) != 1):
                return False
        elif liab > 0 and len(steps) == 0:
            return False

        k32, k_int = _por_key_pair(clean_a)
        if proof.get("leaf_key_hex") and parse_strict_hex(proof["leaf_key_hex"], 32, "Account proof key") != k32:
            return False

        if liab > 0:
            blind32 = parse_strict_hex(proof.get("leaf_blind_hex"), 32, "Balance privacy code")
            cur_h, cur_s = _por_leaf_hash(k32, liab, blind32), liab
        else:
            if proof.get("leaf_blind_hex"):
                return False
            cur_h, cur_s = _EMPTY_SUBTREE_HASHES[256], 0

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


# === 2. TIMECHAIN BREACH, DELAYED CSV, HTLC SWEEPS & RECYCLED EXTRACTION ===
def compute_proportional_boost_cap(
    stake_nah, min_economical_nahs=DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    max_urgent_boost_sats=DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, urgent=False,
):
    stake = max(0, int(stake_nah))
    if stake <= 0 and not urgent:
        return 0
    econ_fl = max(1, int(min_economical_nahs))
    if stake >= econ_fl:
        return MAX_SAFE_FEE_SATS
    urg_cap = max(0, int(max_urgent_boost_sats))
    return urg_cap if urgent else ((urg_cap * stake) // econ_fl)


def estimate_guard_sweep_fee(
    feerate_sat_vb, est_vbytes, min_total_fee_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    rate = clamp_feerate(feerate_sat_vb, min_relay_feerate)
    return max(MIN_CLOSE_FEE_SATS, int(min_total_fee_sats), int(math.ceil(max(1, int(est_vbytes)) * rate)))


def should_allow_guard_boost(
    stake_nah, base_sats, req_fee_sats,
    min_economical_nahs=DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    max_urgent_boost_sats=DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS,
    is_breach=False, urgent_preimage=False, internal_dest=True,
    extra_input_fee_sats=0,
):
    if int(stake_nah) <= 0:
        return False
    cap = compute_proportional_boost_cap(
        stake_nah, min_economical_nahs=min_economical_nahs,
        max_urgent_boost_sats=max_urgent_boost_sats,
        urgent=bool(is_breach or urgent_preimage),
    )
    if cap < MIN_CLOSE_FEE_SATS:
        return False
    carrier_fl = INTERNAL_CARRIER_SATS if internal_dest else EXTERNAL_CARRIER_SATS
    total_req_fee = int(req_fee_sats) + max(0, int(extra_input_fee_sats))
    shortfall = max(0, total_req_fee - max(0, int(base_sats) - carrier_fl))
    return shortfall <= cap


def _append_boost_sat_input(inputs, dummy_wits, extra_sat_utxo, extra_sat_priv32, default_spk):
    if extra_sat_utxo is None:
        return 0, "", default_spk
    if extra_sat_priv32 is None:
        raise ValueError("Priority fee-bump coin signing key is required")
    e_tx = parse_strict_hex(extra_sat_utxo[0], 32, "Priority fee-bump coin transaction ID").hex()
    e_vo = parse_strict_int(extra_sat_utxo[1], "Priority fee-bump coin output number", 0, 65535)
    extra_sats = parse_strict_int(extra_sat_utxo[2], "Priority fee-bump coin BTC balance", INTERNAL_CARRIER_SATS)
    extra_spk = p2tr_spk(xonly_pubkey_from_priv(extra_sat_priv32))
    inputs.append((e_tx, e_vo, extra_sats, extra_spk, 0xFFFFFFFD))
    dummy_wits.append([b"\x00" * 64])
    return extra_sats, f"{e_tx}:{e_vo}:{extra_sats}", extra_spk


def _plan_recovery_sweep_outputs(
    version, inputs, dummy_wits, locktime, base_sats, extra_sats, tot_nah,
    dest_spk, extra_spk, rate, min_total_fee_sats, internal_dest,
    max_boost_sats, min_relay_feerate,
):
    carrier_fl = INTERNAL_CARRIER_SATS if internal_dest else EXTERNAL_CARRIER_SATS
    eff_rate = clamp_feerate(rate, min_relay_feerate)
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

    probe1 = _build_outs(False, carrier_fl, carrier_fl)
    vb1 = compute_tx_vsize(version, inputs, probe1, dummy_wits, locktime)
    if vb1 > max_vb_limit:
        raise ValueError("Recovery sweep transaction exceeds the Bitcoin priority-sweep size limit")
    fee1 = max(MIN_CLOSE_FEE_SATS, int(min_total_fee_sats), int(math.ceil(vb1 * eff_rate)))
    rem1 = tot_in_sats - fee1
    if rem1 < carrier_fl:
        raise ValueError("Recovery output BTC balance does not cover network fee and minimum payout floor")
    if extra_sats > 0 and max_boost_sats is not None:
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


def _sign_and_pack_recovery_sweep(
    ver_i, inputs, dummy_wits, locktime, base_sats, tot_nah, dest_spk,
    feerate_sat_vb, min_total_fee_sats, extra_sat_utxo, extra_sat_priv32,
    internal_dest, max_boost_sats, min_relay_feerate, primary_wits_fn,
):
    extra_sats, extra_op, extra_spk = _append_boost_sat_input(
        inputs, dummy_wits, extra_sat_utxo, extra_sat_priv32, dest_spk
    )
    outputs, vsize, fee_sats, nah_out, sat_chg_out = _plan_recovery_sweep_outputs(
        ver_i, inputs, dummy_wits, locktime, base_sats, extra_sats,
        tot_nah, dest_spk, extra_spk, feerate_sat_vb, min_total_fee_sats,
        internal_dest, max_boost_sats, min_relay_feerate,
    )
    mid = TapSighashMidstate(ver_i, inputs, outputs, locktime)
    wits = list(primary_wits_fn(outputs, mid))
    if extra_op:
        sh_e = compute_taproot_keypath_sighash(ver_i, inputs, outputs, len(wits), locktime, midstate=mid)
        wits.append([schnorr_sign(sh_e, extra_sat_priv32)])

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


def _build_single_tapscript_sweep(
    parent_txid, vo_i, s_i, n_i, spk, seq0, locktime, leaf_b, wit_tail,
    signer_priv32, dest_pubkey32, feerate_sat_vb, min_total_fee_sats,
    extra_sat_utxo, extra_sat_priv32, internal_dest, max_boost_sats,
    min_relay_feerate, tx_version,
):
    p_tx = parse_strict_hex(parent_txid, 32, "Account recovery transaction ID").hex()
    ver_i = TRUC_TX_VERSION if int(tx_version) == TRUC_TX_VERSION else 2
    inputs = [(p_tx, int(vo_i), int(s_i), bytes(spk), int(seq0))]
    dummy_wits = [[b"\x00" * 64, *wit_tail]]
    return _sign_and_pack_recovery_sweep(
        ver_i, inputs, dummy_wits, int(locktime), int(s_i), int(n_i),
        p2tr_spk(dest_pubkey32), feerate_sat_vb, min_total_fee_sats,
        extra_sat_utxo, extra_sat_priv32, internal_dest, max_boost_sats,
        min_relay_feerate,
        lambda outs, mid: [[
            schnorr_sign(
                compute_tapscript_sighash(ver_i, inputs, outs, 0, leaf_b, int(locktime), midstate=mid),
                signer_priv32,
            ),
            *wit_tail,
        ]],
    )


def build_breach_penalty_sweep_tx(
    revoked_txid, targets, defender_priv32, rev_secret32, dest_pubkey32,
    feerate_sat_vb, min_total_fee_sats=0, extra_sat_utxo=None,
    extra_sat_priv32=None, internal_dest=True, max_boost_sats=None,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, parent_confirmed=False,
):
    """Builds a 0-wait keypath confiscation sweep (v3 on 0-conf TRUC parents; v2 once confirmed) & wipes derived keys."""
    r_tx = parse_strict_hex(revoked_txid, 32, "Cancelled transaction ID").hex()
    if not targets:
        raise ValueError("At least one cancelled output is required for breach recovery")
    dest_spk = p2tr_spk(dest_pubkey32)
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
            if p2tr_spk(xonly_pubkey_from_priv(b_priv)) != spk_b:
                raise ValueError("Derived breach recovery key does not match cancelled output address")
            inputs.append((r_tx, vo_i, s_i, spk_b, 0xFFFFFFFD))
            base_sats += s_i
            tot_nah += n_i

        dummy_wits = [[b"\x00" * 64] for _ in inputs]
        return _sign_and_pack_recovery_sweep(
            tx_ver, inputs, dummy_wits, 0, base_sats, tot_nah, dest_spk,
            feerate_sat_vb, min_total_fee_sats, extra_sat_utxo, extra_sat_priv32,
            internal_dest, max_boost_sats, min_relay_feerate,
            lambda outs, mid: [
                [schnorr_sign(compute_taproot_keypath_sighash(tx_ver, inputs, outs, idx, 0, midstate=mid), b_priv)]
                for idx, b_priv in enumerate(breach_privs)
            ],
        )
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
    """Builds a BIP-68 CSV Tapscript delayed-output recovery sweep."""
    vo_i = parse_strict_int(vout, "Delayed output number", 0, 65535)
    s_i = parse_strict_int(out_sats, "Delayed output BTC balance", INTERNAL_CARRIER_SATS)
    n_i = parse_strict_int(nah_amount, "Delayed output nah", 0, MAX_CIRCULATING_NAHS)
    csv_i = parse_strict_int(csv_blocks, "Recovery delay blocks", 1, 65535)
    leaf_b, ctrl_b = bytes(leaf_script), bytes(ctrl_block)
    return _build_single_tapscript_sweep(
        parent_txid, vo_i, s_i, n_i, spk, csv_i, 0, leaf_b, (leaf_b, ctrl_b),
        owner_priv32, dest_pubkey32, feerate_sat_vb, min_total_fee_sats,
        extra_sat_utxo, extra_sat_priv32, internal_dest, max_boost_sats,
        min_relay_feerate, tx_version,
    )


def build_htlc_sweep_tx(
    parent_txid, htlc_meta, mode, signer_priv32, dest_pubkey32,
    feerate_sat_vb, preimage32=b"", min_total_fee_sats=0,
    extra_sat_utxo=None, extra_sat_priv32=None, internal_dest=True,
    max_boost_sats=None, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    tx_version=2,
):
    """Builds a Tapscript locked-payment SUCCESS or TIMEOUT sweep."""
    m = str(mode or "").strip().upper()
    if m not in ("SUCCESS", "TIMEOUT"):
        raise ValueError("Locked-payment sweep mode must be SUCCESS or TIMEOUT")

    vo_i = parse_strict_int(htlc_meta["vout"], "Locked-payment output number", 0, 65535)
    s_i = parse_strict_int(htlc_meta["sats"], "Locked-payment BTC balance", INTERNAL_CARRIER_SATS)
    n_i = parse_strict_int(htlc_meta["nah_amount"], "Locked-payment nah", 1, MAX_CIRCULATING_NAHS)

    if m == "SUCCESS":
        pre_b = bytes(preimage32)
        if len(pre_b) != 32 or sha256(pre_b) != bytes(htlc_meta["payment_hash32"]):
            raise ValueError("Payment unlock code does not match locked-payment ID")
        leaf_b, ctrl_b = bytes(htlc_meta["script_success"]), bytes(htlc_meta["ctrl_success"])
        seq0, locktime, wit_tail = int(htlc_meta.get("claim_csv_blocks", 1)), 0, (pre_b, leaf_b, ctrl_b)
    else:
        leaf_b, ctrl_b = bytes(htlc_meta["script_timeout"]), bytes(htlc_meta["ctrl_timeout"])
        seq0 = int(htlc_meta.get("timeout_csv_blocks", 1))
        locktime = parse_strict_int(htlc_meta["cltv_expiry"], "Locked-payment timeout block")
        wit_tail = (leaf_b, ctrl_b)

    return _build_single_tapscript_sweep(
        parent_txid, vo_i, s_i, n_i, htlc_meta["spk"], seq0, locktime,
        leaf_b, wit_tail, signer_priv32, dest_pubkey32, feerate_sat_vb,
        min_total_fee_sats, extra_sat_utxo, extra_sat_priv32, internal_dest,
        max_boost_sats, min_relay_feerate, tx_version,
    )


def extract_recycled_outputs_from_raw_tx(raw_tx_hex, vault_spk, max_nah_cap, exact_input_nah=True):
    """Extracts recycled Vault nah & plain-BTC outputs in exact ord edict order."""
    parsed = parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=True)
    outs = parsed["outputs"]
    v_spk = bytes(vault_spk)
    cap_n = max(0, int(max_nah_cap))

    rs = allocate_capped_runestone_outputs(
        outs, cap_n, exact_input_nah=exact_input_nah, taint_open_when_zero=False
    )
    tainted = rs["tainted_vouts"]

    rem_cap = cap_n
    v_nah_out, v_sat_out = None, None
    for idx, (sats_v, spk_b) in enumerate(outs):
        sats_i = int(sats_v)
        if bytes(spk_b) != v_spk or sats_i < INTERNAL_CARRIER_SATS or spk_b == BEACON_SPK:
            continue
        raw_amt = int(rs["alloc"].get(idx, 0))
        credited = raw_amt if exact_input_nah else min(rem_cap, raw_amt)
        if not exact_input_nah and credited > 0:
            rem_cap = max(0, rem_cap - credited)

        if credited > 0:
            if v_nah_out is None or credited > int(v_nah_out["nah_amount"]):
                v_nah_out = {"vout": idx, "nah_amount": min(cap_n, credited), "sats_value": sats_i}
        elif raw_amt == 0 and idx not in tainted:
            if v_sat_out is None or sats_i > int(v_sat_out["sats_value"]):
                v_sat_out = {"vout": idx, "sats_value": sats_i}

    return v_nah_out, v_sat_out


# === 3. VAULT PACKET SELECTOR, L1 CEREMONIES, DEPOSITS & WITHDRAWALS ===
def select_vault_packets(
    rows, required_nah, max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW, raise_on_shortfall=True
):
    """Selects 1 smallest sufficient confirmed-preferred Vault packet or top-down greedy packets."""
    req = parse_strict_int(required_nah, "Required Vault nah", 1, MAX_CIRCULATING_NAHS)
    cap = max(1, int(max_inputs))
    pool = list(rows or ())
    if not pool:
        if not raise_on_shortfall:
            return []
        raise ValueError("Station Vault liquidity is temporarily busy — retry in a few seconds")

    singles = [r for r in pool if int(r["nah_amount"]) >= req]
    if singles:
        singles.sort(key=lambda r: (-int(r["confirmed_l1"]), int(r["nah_amount"]), -int(r["sats_value"])))
        return [singles[0]]

    pool.sort(key=lambda r: (int(r["confirmed_l1"]), int(r["nah_amount"]), int(r["sats_value"])), reverse=True)
    picked, acc = [], 0
    for r in pool:
        picked.append(r)
        acc += int(r["nah_amount"])
        if acc >= req or len(picked) >= cap:
            break
    if acc < req:
        if not raise_on_shortfall:
            return []
        raise ValueError(
            "Station Vault packets are fragmented or busy — try a smaller amount or wait for automatic Vault consolidation"
        )
    return picked


def assert_ceremony_fee_meets_network(
    paid_fee_sats, vsize, half_hr_rate, min_mempool_rate=MIN_RELAY_FEERATE_SAT_VB,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, floor_sats=MIN_CLOSE_FEE_SATS,
    action_label="transaction",
):
    """Enforces the live jitter-buffered Bitcoin network fee floor across user-funded L1 ceremonies."""
    paid = int(paid_fee_sats)
    vb = max(1, int(vsize))
    relay_fl = clamp_feerate(min_relay_feerate)
    mem_fl = max(relay_fl, float(min_mempool_rate or relay_fl))
    jitter_rate = max(mem_fl, float(half_hr_rate) * USER_FEE_JITTER_RATIO)
    req_fee = max(int(floor_sats), int(math.ceil(vb * jitter_rate)))
    if paid < req_fee:
        raise ValueError(
            f"Bitcoin network fees rose while you were reviewing this {action_label} "
            f"(quoted {paid} sats, current minimum {req_fee} sats) — refresh your quote and confirm again"
        )
    return req_fee


def _plan_vault_nah_change_packets(v_list, target_nah, allow_multi_change=False):
    v_in_nah = sum(int(v["nah_amount"]) for v in v_list)
    v_in_sats = sum(int(v["sats_value"]) for v in v_list)
    rem = v_in_nah - int(target_nah)
    max_pkts = (
        min(MAX_WITHDRAW_CHANGE_PACKETS, max(1, len(v_list)), max(1, v_in_sats // INTERNAL_CARRIER_SATS))
        if allow_multi_change else 1
    )
    if rem <= 0:
        chg_amts = []
    elif max_pkts >= 2 and rem >= 200_000:
        chg_amts = [rem // 2, rem - (rem // 2)]
    else:
        chg_amts = [rem]
    return v_in_nah, v_in_sats, chg_amts, len(chg_amts) * INTERNAL_CARRIER_SATS


def require_vault_nah_change_packets(v_list, target_nah, *, allow_multi_change, shortfall_label):
    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = _plan_vault_nah_change_packets(
        v_list, target_nah, allow_multi_change=allow_multi_change
    )
    if v_in_nah < int(target_nah):
        raise ValueError(f"Selected Station Vault coins do not cover {shortfall_label}")
    if v_in_sats < v_nah_carriers:
        raise ValueError("Vault coin BTC balance is below 330-sat safety floor")
    return v_in_nah, v_in_sats, chg_amts, v_nah_carriers


def pack_ceremony_inputs(primary_list, primary_spk, secondary_list, secondary_spk):
    p_ins, p_ops = pack_keypath_coin_inputs(primary_list, primary_spk)
    s_ins, s_ops = pack_keypath_coin_inputs(secondary_list, secondary_spk)
    return (p_ins + s_ins), p_ops, s_ops


def _append_vault_nah_change_outputs(outputs, edicts, chg_amts, vault_spk):
    v_chg_outs = []
    for c_amt in chg_amts:
        vo_c = len(outputs)
        outputs.append((INTERNAL_CARRIER_SATS, vault_spk))
        edicts.append((int(c_amt), vo_c))
        v_chg_outs.append({
            "vout": vo_c,
            "nah_amount": int(c_amt),
            "sats_value": INTERNAL_CARRIER_SATS,
        })
    return v_chg_outs


def _accrete_first_nah_carrier(outputs, v_chg_outs, extra_sats, vault_spk):
    vo_first = int(v_chg_outs[0]["vout"])
    new_carrier = INTERNAL_CARRIER_SATS + int(extra_sats)
    outputs[vo_first] = (new_carrier, vault_spk)
    v_chg_outs[0]["sats_value"] = new_carrier


def finalize_user_funded_ceremony_tx(
    inputs, v_cnt, outputs, edicts, chg_amts, v_recycle_sats, u_rem_sats,
    fee_i, st_fee, peel_min, user_spk, vault_spk, expected_total_nah,
    min_relay_feerate, fee_label,
):
    v_chg_outs = _append_vault_nah_change_outputs(outputs, edicts, chg_amts, vault_spk)
    v_sat_out = None
    user_paid_fee = int(fee_i) + (0 if int(u_rem_sats) >= EXTERNAL_CARRIER_SATS else int(u_rem_sats))
    eff_fee = user_paid_fee

    if v_chg_outs:
        if v_recycle_sats >= peel_min:
            vo_vs = len(outputs)
            outputs.append((v_recycle_sats, vault_spk))
            v_sat_out = {"vout": vo_vs, "sats_value": v_recycle_sats}
        elif v_recycle_sats > 0:
            _accrete_first_nah_carrier(outputs, v_chg_outs, v_recycle_sats, vault_spk)
    elif v_recycle_sats >= INTERNAL_CARRIER_SATS:
        vo_vs = len(outputs)
        outputs.append((v_recycle_sats, vault_spk))
        v_sat_out = {"vout": vo_vs, "sats_value": v_recycle_sats}
    else:
        eff_fee += v_recycle_sats

    if int(u_rem_sats) >= EXTERNAL_CARRIER_SATS:
        outputs.append((int(u_rem_sats), user_spk))

    outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))
    verify_nah_conservation_gate(outputs, expected_total_nah, internal_spk=vault_spk)

    mid = TapSighashMidstate(2, inputs, outputs, 0)
    sh_all = [
        compute_taproot_keypath_sighash(2, inputs, outputs, i, 0, midstate=mid).hex()
        for i in range(len(inputs))
    ]
    txid, unsigned_hex, vsize = serialize_unsigned_keypath_tx(2, inputs, outputs)
    assert_min_relay_fee(user_paid_fee, vsize, min_relay_feerate, fee_label)

    return {
        "txid": txid,
        "unsigned_hex": unsigned_hex,
        "inputs": inputs,
        "outputs": outputs,
        "vsize": vsize,
        "effective_fee_sats": eff_fee,
        "user_paid_fee_sats": user_paid_fee,
        "station_fee_sats": int(st_fee),
        "sighashes_vault": sh_all[:v_cnt],
        "sighashes_user": sh_all[v_cnt:],
        "vault_nah_change_outputs": v_chg_outs,
        "vault_sat_recycle_output": v_sat_out,
    }


def assemble_vault_and_user_signed_tx(
    raw_inputs, raw_outputs, sh_vault, sh_user, raw_user_sigs,
    vault_priv32, expected_txid, *, sig_label, mismatch_err,
    pk_user32=None, vault_pubkey32=None,
):
    if not isinstance(raw_user_sigs, list) or len(raw_user_sigs) != len(sh_user) or not sh_user:
        raise ValueError(f"Expected {len(sh_user)} {sig_label[0].lower() + sig_label[1:]}s")
    ins = [
        (t, int(v), int(val), bytes.fromhex(spk_h), int(sq))
        for t, v, val, spk_h, sq in raw_inputs
    ]
    outs = [(int(val), bytes.fromhex(spk_h)) for val, spk_h in raw_outputs]
    v_cnt = len(sh_vault)
    if (v_cnt + len(sh_user)) != len(ins):
        raise ValueError("Prepared transaction input count does not match signature summaries")
    vault_spk = p2tr_spk(vault_pubkey32) if vault_pubkey32 is not None else None

    u_wits = []
    for idx, (sig_h, sh_h) in enumerate(zip(raw_user_sigs, sh_user)):
        sig64 = parse_strict_hex(sig_h, 64, sig_label)
        if pk_user32 is not None:
            exp_pk32 = bytes(pk_user32)
        else:
            u_spk = ins[v_cnt + idx][3]
            if len(u_spk) != 34 or u_spk[:2] != b"\x51\x20" or u_spk == vault_spk:
                raise ValueError("Invalid withdrawal BTC fee-coin address")
            exp_pk32 = u_spk[2:]
        if not schnorr_verify(bytes.fromhex(sh_h), exp_pk32, sig64):
            raise ValueError(f"{sig_label} failed verification")
        u_wits.append([sig64])

    v_wits = [[schnorr_sign(bytes.fromhex(sh_h), vault_priv32)] for sh_h in sh_vault]
    txid, raw_hex = serialize_tx(2, ins, outs, v_wits + u_wits, 0)
    if txid != str(expected_txid).strip().lower():
        raise ValueError(mismatch_err)
    return txid, raw_hex


def will_ceremony_peel_sats(
    rail, vault_nah_list=(), target_nah=0, station_fee_sats=0,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    """Predicts whether a carrier-accreting ceremony will peel a standalone plain-BTC Vault output."""
    r = str(rail or "").strip().upper()
    peel_min = max(INTERNAL_CARRIER_SATS, int(peel_threshold_sats))
    st_f = max(0, int(station_fee_sats))

    if r == "COOP_CLOSE":
        return bool(int(target_nah) > 0 and st_f >= peel_min)
    if r not in ("DUAL_OPEN", "POCKET_WITHDRAW"):
        return False
    v_list = list(vault_nah_list or ())
    if not v_list:
        return False
    _, v_in_sats, chg_amts, v_nah_carriers = _plan_vault_nah_change_packets(
        v_list, max(0, int(target_nah)), allow_multi_change=(r == "POCKET_WITHDRAW")
    )
    if not chg_amts:
        return False
    return (max(0, v_in_sats - v_nah_carriers) + st_f) >= peel_min


def estimate_l1_ceremony_fee_quote(
    rail, feerate_sat_vb, vault_input_count=1, user_input_count=1,
    has_station_nah=True, station_fee_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, peel_sat_output=False,
):
    """Budgets exact vbytes per ceremony rail under satoshi piggybacking."""
    r = str(rail or "").strip().upper()
    v_ins = max(1, int(vault_input_count))
    u_ins = max(1, int(user_input_count))
    st_f = max(0, int(station_fee_sats))
    peel = 1 if bool(peel_sat_output) else 0
    rate = clamp_feerate(feerate_sat_vb, min_relay_feerate, default=1.5)

    if r == "DUAL_OPEN":
        n_ins, n_outs, floor_s = v_ins + u_ins, 4 + peel, MIN_CLOSE_FEE_SATS
    elif r == "POCKET_WITHDRAW":
        chg_pkts = 2 if v_ins >= 2 else 1
        n_ins, n_outs, floor_s = v_ins + u_ins, 2 + chg_pkts + peel, MIN_WITHDRAW_FEE_SATS
    elif r == "SPONSORED_WITHDRAW":
        chg_pkts = 2 if v_ins >= 2 else 1
        n_ins, n_outs, floor_s = v_ins + u_ins, 3 + chg_pkts, MIN_WITHDRAW_FEE_SATS
    elif r == "COOP_CLOSE":
        n_ins = 1
        if has_station_nah:
            n_outs = 2 + (1 if (peel and st_f >= INTERNAL_CARRIER_SATS) else 0)
        else:
            n_outs = 1 + (1 if st_f >= INTERNAL_CARRIER_SATS else 0)
        floor_s = MIN_CLOSE_FEE_SATS
    elif r == "REFUND":
        n_ins, n_outs, floor_s = 1, 1, MIN_CLOSE_FEE_SATS
    else:
        n_ins, n_outs, floor_s = u_ins, 3, MIN_CLOSE_FEE_SATS

    est_vb = (
        TX_OVERHEAD_EST_VBYTES
        + n_ins * P2TR_INPUT_EST_VBYTES
        + n_outs * P2TR_OUTPUT_EST_VBYTES
        + RUNESTONE_EST_VBYTES
    )
    return {
        "estimated_vsize": est_vb,
        "feerate_sat_vb": round(rate, 3),
        "recommended_fee_sats": max(floor_s, int(math.ceil(est_vb * rate))),
    }


def verify_and_extract_l1_deposit_tx(
    raw_hex, dep_vout, amount_nah, vault_pubkey32,
    current_height=0, current_time=0, parsed_tx=None,
):
    parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
    validate_standard_l1_funding_envelope(
        parsed, current_height=current_height, current_time=current_time,
        label="Deposit transaction",
    )
    vo = parse_strict_int(dep_vout, "Deposit output number", 0, len(parsed["outputs"]) - 1)
    amt = parse_strict_int(amount_nah, "Deposit amount", 1, MAX_CIRCULATING_NAHS)
    sats_v, spk_b = parsed["outputs"][vo]
    if bytes(spk_b) != p2tr_spk(vault_pubkey32):
        raise ValueError("Deposit output does not pay this Station's Vault address")
    if int(sats_v) < INTERNAL_CARRIER_SATS:
        raise ValueError(f"Deposit output BTC balance ({sats_v} sats) must be at least {INTERNAL_CARRIER_SATS} sats")
    verify_funding_runestone_safe(parsed["outputs"], vo, amt)
    return {
        "txid": parsed["txid"],
        "vout": vo,
        "amount_nah": amt,
        "sats_value": int(sats_v),
        "inputs": parsed["inputs"],
        "input0_txid": parsed["inputs"][0][0],
        "input0_vout": int(parsed["inputs"][0][1]),
    }


def find_verified_deposit_owner_input(raw_tx_hex, pk_depositor32, prevouts, parsed_tx=None):
    """Scans up to 64 inputs with one shared BIP-341 midstate to prove wallet coin ownership."""
    parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=False)
    ins_raw = parsed["inputs"]
    if len(prevouts) != len(ins_raw):
        raise ValueError("Deposit input coin count mismatch")
    target_spk = p2tr_spk(pk_depositor32)
    full_ins = [
        (in_tx, int(in_vo), int(prevouts[i][0]), bytes(prevouts[i][1]), int(seq))
        for i, (in_tx, in_vo, seq) in enumerate(ins_raw)
    ]
    mid = TapSighashMidstate(parsed["version"], full_ins, parsed["outputs"], parsed["locktime"])

    for idx, (in_tx, in_vo, _, spk_b, _) in enumerate(full_ins):
        if spk_b != target_spk:
            continue
        wit = parsed["witnesses"][idx]
        if len(wit) != 1 or len(wit[0]) not in (64, 65):
            continue
        if len(wit[0]) == 64:
            sig64, ht = wit[0], 0x00
        elif wit[0][64] == 0x01:
            sig64, ht = wit[0][:64], 0x01
        else:
            continue
        sh32 = compute_taproot_keypath_sighash(
            parsed["version"], full_ins, parsed["outputs"], idx,
            parsed["locktime"], hash_type=ht, midstate=mid,
        )
        if schnorr_verify(sh32, bytes(pk_depositor32), sig64):
            return idx, in_tx, int(in_vo)

    raise ValueError("Deposit transaction must spend at least one coin signed by your wallet address")


def build_vault_withdraw_tx(
    v_list, verified_u_sats, pk_user32, vault_pubkey32,
    amount_nah, fee_sats, station_fee_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    amt = parse_strict_int(amount_nah, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
    fee_i = parse_strict_int(fee_sats, "Bitcoin network fee", MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS)
    st_fee = validate_ceremony_fee_sats(station_fee_sats, "Bitcoin withdrawal service fee", MAX_L1_EXIT_FEE_SATS)
    peel_min = max(INTERNAL_CARRIER_SATS, int(peel_threshold_sats))

    user_spk = p2tr_spk(pk_user32)
    vault_spk = p2tr_spk(vault_pubkey32)
    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = require_vault_nah_change_packets(
        v_list, amt, allow_multi_change=True, shortfall_label="withdrawal amount"
    )
    u_in_sats = sum(int(u["sats_value"]) for u in verified_u_sats)

    v_recycle_sats = (v_in_sats - v_nah_carriers) + st_fee
    u_rem_sats = u_in_sats - EXTERNAL_CARRIER_SATS - st_fee - fee_i
    if u_rem_sats < 0:
        raise ValueError("Selected BTC fee coins do not cover withdrawal output and network fees")

    inputs, _, _ = pack_ceremony_inputs(v_list, vault_spk, verified_u_sats, user_spk)
    outputs = [(0, b""), (EXTERNAL_CARRIER_SATS, user_spk)]
    return finalize_user_funded_ceremony_tx(
        inputs, len(v_list), outputs, [(amt, 1)], chg_amts, v_recycle_sats,
        u_rem_sats, fee_i, st_fee, peel_min, user_spk, vault_spk,
        v_in_nah, min_relay_feerate, "Withdrawal",
    )


def verify_and_assemble_signed_withdrawal(w_snap, body, vault_priv32, vault_pubkey32):
    if not isinstance(body, dict):
        raise ValueError("Withdrawal confirmation must be a JSON object")
    return assemble_vault_and_user_signed_tx(
        json.loads(w_snap["inputs_json"]),
        json.loads(w_snap["outputs_json"]),
        json.loads(w_snap["sighashes_vault_json"] or "[]"),
        json.loads(w_snap["sighashes_user_json"] or "[]"),
        body.get("user_sat_sigs_hex"),
        vault_priv32,
        w_snap["txid"],
        sig_label="BTC fee-coin signature",
        mismatch_err="Assembled withdrawal transaction ID does not match prepared withdrawal",
        vault_pubkey32=vault_pubkey32,
    )


def select_sponsored_sat_inputs(
    free_sats, vault_nah_list, feerate_sat_vb,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    protected_sat_floor=VAULT_EMERGENCY_SATS,
    total_vault_bond_sats=None, min_peer_bond_sats=0,
):
    if not free_sats:
        return []
    rate = clamp_feerate(feerate_sat_vb, min_relay_feerate)
    v_cnt = max(1, len(vault_nah_list or ()))
    min_yield_sats = int(math.ceil(P2TR_INPUT_EST_VBYTES * rate)) + 1
    viable = [dict(s) for s in free_sats if int(s["sats_value"]) >= max(INTERNAL_CARRIER_SATS, min_yield_sats)]
    if not viable:
        return []

    usable_tot = sum(int(s["sats_value"]) for s in free_sats)
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))

    def _fits(cand_list):
        est = estimate_l1_ceremony_fee_quote(
            "SPONSORED_WITHDRAW", rate, vault_input_count=v_cnt,
            user_input_count=len(cand_list), min_relay_feerate=min_relay_feerate,
        )
        net_drain = EXTERNAL_CARRIER_SATS + int(est["recommended_fee_sats"])
        if (usable_tot - net_drain) < prot or not _bond_sats_ok(
            total_vault_bond_sats, min_peer_bond_sats, net_drain
        ):
            return False
        pk_s = sum(int(c["sats_value"]) for c in cand_list)
        req_chg = compute_required_vault_sat_change(
            pk_s, usable_tot, prot,
            total_vault_bond_sats=total_vault_bond_sats,
            min_peer_bond_sats=min_peer_bond_sats,
        )
        return pk_s >= (net_drain + req_chg)

    for single in sorted(viable, key=lambda s: int(s["sats_value"])):
        if _fits([single]):
            return [single]

    picked = []
    for coin in sorted(viable, key=lambda s: int(s["sats_value"]), reverse=True):
        picked.append(coin)
        if _fits(picked):
            return picked
        if len(picked) >= MAX_USER_SAT_INPUTS_PER_WITHDRAW:
            break
    return []


def _plan_sponsored_withdraw_unsigned(
    v_list, sat_pick, user_spk, vault_spk, amount_nah, feerate_sat_vb,
    min_vault_sat_change=0, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    amt = parse_strict_int(amount_nah, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
    rate = clamp_feerate(feerate_sat_vb, min_relay_feerate)

    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = require_vault_nah_change_packets(
        v_list, amt, allow_multi_change=True, shortfall_label="withdrawal amount"
    )
    s_in_sats = sum(int(s["sats_value"]) for s in sat_pick)

    inputs, spent_nah_ops, spent_sat_ops = pack_ceremony_inputs(
        v_list, vault_spk, sat_pick, vault_spk
    )
    base_outs = [(0, b""), (EXTERNAL_CARRIER_SATS, user_spk)]
    edicts = [(amt, 1)]
    v_chg_outs = _append_vault_nah_change_outputs(base_outs, edicts, chg_amts, vault_spk)

    avail_for_fee_and_chg = (v_in_sats - v_nah_carriers) + s_in_sats - EXTERNAL_CARRIER_SATS
    min_chg = max(0, int(min_vault_sat_change))
    dummy_wits = [[b"\x00" * 64] for _ in inputs]

    outs_with_chg = list(base_outs) + [(INTERNAL_CARRIER_SATS, vault_spk)]
    outs_with_chg[0] = (0, build_nah_runestone_spk(edicts, len(outs_with_chg)))
    vb_chg = compute_tx_vsize(2, inputs, outs_with_chg, dummy_wits, 0)
    fee_chg = max(MIN_WITHDRAW_FEE_SATS, int(math.ceil(vb_chg * rate)))
    rem_chg = avail_for_fee_and_chg - fee_chg

    v_sat_out = None
    if rem_chg >= max(INTERNAL_CARRIER_SATS, min_chg):
        outputs = list(base_outs) + [(rem_chg, vault_spk)]
        outputs[0] = outs_with_chg[0]
        v_sat_out = {"vout": len(outputs) - 1, "sats_value": rem_chg}
        eff_fee, vsize = fee_chg, vb_chg
    else:
        if min_chg > 0:
            raise ValueError("Not enough spare BTC fee sats above protected Vault reserve")
        outputs = list(base_outs)
        outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))
        vb_no = compute_tx_vsize(2, inputs, outputs, dummy_wits, 0)
        fee_no = max(MIN_WITHDRAW_FEE_SATS, int(math.ceil(vb_no * rate)))
        if avail_for_fee_and_chg < fee_no:
            raise ValueError("Not enough spare BTC fee sats to cover network fee")
        leftover_sats = avail_for_fee_and_chg - fee_no
        if leftover_sats > 0 and v_chg_outs:
            _accrete_first_nah_carrier(outputs, v_chg_outs, leftover_sats, vault_spk)
            eff_fee = fee_no
        else:
            eff_fee = avail_for_fee_and_chg
        vsize = vb_no

    verify_nah_conservation_gate(outputs, v_in_nah, internal_spk=vault_spk)
    return {
        "inputs": inputs,
        "outputs": outputs,
        "vsize": vsize,
        "effective_fee_sats": eff_fee,
        "spent_nah_outpoints": spent_nah_ops,
        "spent_sat_outpoints": spent_sat_ops,
        "vault_nah_change_outputs": v_chg_outs,
        "vault_sat_change_output": v_sat_out,
    }


def estimate_exact_sponsored_withdraw_fee_sats(
    v_list, sat_pick, vault_pubkey32, amount_nah, feerate_sat_vb,
    usable_sats=0, protected_sat_floor=VAULT_EMERGENCY_SATS,
    total_vault_bond_sats=None, min_peer_bond_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    """Computes exact unsigned SPONSORED_WITHDRAW vsize & miner fee so quotes match execution."""
    if not v_list or not sat_pick or int(amount_nah or 0) <= 0:
        return None
    picked_sats = sum(int(s["sats_value"]) for s in sat_pick)
    min_chg = compute_required_vault_sat_change(
        picked_sats, usable_sats, protected_sat_floor,
        total_vault_bond_sats=total_vault_bond_sats,
        min_peer_bond_sats=min_peer_bond_sats,
    )
    vault_spk = p2tr_spk(vault_pubkey32)
    try:
        plan = _plan_sponsored_withdraw_unsigned(
            v_list, sat_pick, vault_spk, vault_spk, amount_nah, feerate_sat_vb,
            min_vault_sat_change=min_chg, min_relay_feerate=min_relay_feerate,
        )
    except ValueError:
        return None
    return {
        "estimated_vsize": int(plan["vsize"]),
        "recommended_fee_sats": int(plan["effective_fee_sats"]),
        "min_vault_sat_change": min_chg,
    }


def build_sponsored_withdraw_tx(
    v_list, sat_pick, pk_user32, vault_pubkey32, amount_nah, feerate_sat_vb,
    vault_priv32, min_vault_sat_change=0, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    plan = _plan_sponsored_withdraw_unsigned(
        v_list, sat_pick, p2tr_spk(pk_user32), p2tr_spk(vault_pubkey32),
        amount_nah, feerate_sat_vb,
        min_vault_sat_change=min_vault_sat_change,
        min_relay_feerate=min_relay_feerate,
    )
    txid, raw_hex, _ = sign_vault_keypath_tx(2, plan["inputs"], plan["outputs"], vault_priv32)
    return {
        "txid": txid,
        "raw_hex": raw_hex,
        "vsize": int(plan["vsize"]),
        "effective_fee_sats": int(plan["effective_fee_sats"]),
        "spent_nah_outpoints": plan["spent_nah_outpoints"],
        "spent_sat_outpoints": plan["spent_sat_outpoints"],
        "vault_nah_change_outputs": plan["vault_nah_change_outputs"],
        "vault_sat_change_output": plan["vault_sat_change_output"],
    }


# === 4. SELF-FUNDING SPLITS, FANOUTS, CONSOLIDATIONS, SWEEPS & BEACONS ===
def pack_treasury_meta_json(nah_inputs=None, sat_inputs=(), *, lump=None):
    """Packs Vault nah and plain-BTC input metadata into vault_txs.parent_meta_json."""
    obj = {}
    if lump is not None:
        obj["lump"] = pack_vault_input_meta(lump)
    elif nah_inputs is not None:
        obj["nah_inputs"] = [pack_vault_input_meta(v) for v in nah_inputs]
    obj["sats"] = [pack_sat_input_meta(s) for s in (sat_inputs or ())]
    return json.dumps(obj, separators=(",", ":"))


def _estimate_v2_keypath_fee(inputs, outputs, rate):
    vb = compute_tx_vsize(2, inputs, outputs, [[b"\x00" * 64] for _ in inputs], 0)
    return max(MIN_CLOSE_FEE_SATS, int(math.ceil(vb * rate)))


def _split_even_with_lead_remainder(total, n_ways):
    base, rem = divmod(int(total), int(n_ways))
    amts = [base] * int(n_ways)
    amts[0] += rem
    return amts


def _pick_greedy_nah_packets(v_pool, target_nah, max_inputs):
    picks, acc_n = [], 0
    cap = max(1, int(max_inputs))
    for v in sorted(v_pool, key=lambda x: (int(x["nah_amount"]), int(x["sats_value"])), reverse=True):
        picks.append(v)
        acc_n += int(v["nah_amount"])
        if acc_n >= int(target_nah) or len(picks) >= cap:
            break
    return picks


def _sign_and_pack_vault_v2_plan(inputs, outputs, spent_ops, fee_sats, vault_priv32, **extra):
    txid, raw_hex, vsize = sign_vault_keypath_tx(2, inputs, outputs, vault_priv32)
    return {
        "txid": txid,
        "raw_hex": raw_hex,
        "vsize": vsize,
        "fee_sats": int(fee_sats),
        "spent_outpoints": list(spent_ops),
        **extra,
    }


def _unpack_sweep_pools(conf_vault, conf_sats):
    v_pool = [dict(v) for v in (conf_vault or ())]
    s_pool = [dict(s) for s in (conf_sats or ())]
    return (
        v_pool, s_pool,
        sum(int(v["nah_amount"]) for v in v_pool),
        sum(int(s["sats_value"]) for s in s_pool),
    )


def _pack_picked_sweep_state(nah_picks, sat_picks, swept_nah, tot_s_sats, vault_spk):
    picked_v_nah = sum(int(v["nah_amount"]) for v in nah_picks)
    picked_v_sats = sum(int(v["sats_value"]) for v in nah_picks)
    picked_s_sats = sum(int(s["sats_value"]) for s in sat_picks)
    chg_nah = picked_v_nah - int(swept_nah)
    v_nah_carrier = INTERNAL_CARRIER_SATS if chg_nah > 0 else 0
    inputs, spent_ops = pack_keypath_coin_inputs((*nah_picks, *sat_picks), vault_spk)
    return (
        picked_v_nah, picked_v_sats, picked_s_sats,
        int(tot_s_sats) - picked_s_sats, chg_nah, v_nah_carrier,
        inputs, spent_ops,
    )


def _build_cold_sweep_probe(
    inputs, picked_v_nah, swept_nah, chg_nah, cold_spk, vault_spk,
    include_cold_sats, include_vault_sat_chg, rate,
):
    has_rs = picked_v_nah > 0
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
    fee = _estimate_v2_keypath_fee(inputs, outs, rate)
    return outs, fee, vo_cn, vo_vn, vo_cs, vo_vs


def _finalize_cold_sweep_tx(
    inputs, outputs, spent_ops, nah_picks, sat_picks, picked_v_nah,
    swept_nah, chg_nah, swept_sats, cold_nah_carrier, eff_fee,
    vo_vn, v_nah_sats, vo_vs, v_sat_val, vault_spk, vault_priv32,
):
    if picked_v_nah > 0:
        verify_nah_conservation_gate(outputs, picked_v_nah, internal_spk=vault_spk)
    plan = _sign_and_pack_vault_v2_plan(
        inputs, outputs, spent_ops, eff_fee, vault_priv32,
        swept_nah=swept_nah,
        swept_sats=swept_sats,
        cold_nah_carrier_sats=cold_nah_carrier,
        nah_change_output=(
            {"vout": vo_vn, "nah_amount": chg_nah, "sats_value": v_nah_sats}
            if vo_vn >= 0 else None
        ),
        sat_change_output=(
            {"vout": vo_vs, "sats_value": v_sat_val}
            if vo_vs >= 0 else None
        ),
    )
    return plan, pack_treasury_meta_json(nah_picks, sat_picks)


def select_beacon_sat_coin(
    free_sats, protected_sat_floor=VAULT_EMERGENCY_SATS,
    total_vault_bond_sats=None, min_peer_bond_sats=0, feerate_sat_vb=1.5,
):
    s_list = [dict(s) for s in (free_sats or ())]
    if not s_list:
        raise ValueError("No confirmed plain-BTC fee coins available in Vault to publish directory announcement")
    rate = clamp_feerate(feerate_sat_vb)
    est_drain = EXTERNAL_CARRIER_SATS + max(MIN_CLOSE_FEE_SATS, int(math.ceil(BEACON_EST_VBYTES * rate)))

    usable_tot = sum(int(s["sats_value"]) for s in s_list)
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))
    if (usable_tot - est_drain) < prot:
        raise ValueError(
            f"Vault plain-BTC reserve ({usable_tot:,} sats) needs at least {prot + est_drain:,} sats "
            f"before publishing a directory announcement"
        )
    if not _bond_sats_ok(total_vault_bond_sats, min_peer_bond_sats, est_drain):
        raise ValueError(
            f"Vault confirmed BTC bond ({int(total_vault_bond_sats):,} sats) would dip below the "
            f"{max(0, int(min_peer_bond_sats)):,}-sat directory bond floor"
        )

    for coin in sorted(s_list, key=lambda s: int(s["sats_value"])):
        c_val = int(coin["sats_value"])
        min_chg = compute_required_vault_sat_change(
            c_val, usable_tot, prot,
            total_vault_bond_sats=total_vault_bond_sats,
            min_peer_bond_sats=min_peer_bond_sats,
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
    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32)

    tx_low = parse_strict_hex(sat_coin["txid"], 32, "Fee-coin transaction ID").hex()
    vo_i = parse_strict_int(sat_coin["vout"], "Fee-coin output number", 0, 65535)
    in_sats = parse_strict_int(sat_coin["sats_value"], "Fee-coin BTC balance", INTERNAL_CARRIER_SATS)
    inputs = [(tx_low, vo_i, in_sats, vault_spk, 0xFFFFFFFD)]
    min_chg = max(0, int(min_vault_sat_change))

    probe_outs = [(0, opret_spk), (EXTERNAL_CARRIER_SATS, BEACON_SPK), (INTERNAL_CARRIER_SATS, vault_spk)]
    fee_chg = _estimate_v2_keypath_fee(inputs, probe_outs, rate)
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
        fee_no = _estimate_v2_keypath_fee(inputs, outputs, rate)
        if in_sats < (EXTERNAL_CARRIER_SATS + fee_no):
            raise ValueError("Selected Vault BTC fee coin does not cover directory announcement network fee")
        eff_fee = in_sats - EXTERNAL_CARRIER_SATS

    return _sign_and_pack_vault_v2_plan(
        inputs, outputs, (f"{tx_low}:{vo_i}",), eff_fee, vault_priv32,
        sat_change_output=sat_chg_out,
    )


def select_vault_split_plan(
    conf_vault, conf_sats, cfg, feerate_sat_vb, vault_priv32, total_vault_bond_sats=None
):
    """Splits a large Vault packet into <=7 explicit-edict parallel packets (<=83-byte Runestone)."""
    v_list, s_list, _, usable_tot = _unpack_sweep_pools(conf_vault, conf_sats)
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

    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, cfg.relay_feerate_floor(), vault_priv32)
    prot_sats = cfg.protected_vault_sat_floor()
    pkt_amts = _split_even_with_lead_remainder(lump_nah, n_ways)
    edicts = [(amt, i + 1) for i, amt in enumerate(pkt_amts)]
    carriers_needed = n_ways * INTERNAL_CARRIER_SATS
    lump_sats = int(lump["sats_value"])

    def _finish_split(ins, outs, spent_ops, fee_s, first_sats, sat_chg_out, sat_inputs=()):
        verify_nah_conservation_gate(outs, lump_nah, internal_spk=vault_spk)
        split_pkts = [
            {"vout": i + 1, "nah_amount": amt, "sats_value": (first_sats if i == 0 else INTERNAL_CARRIER_SATS)}
            for i, amt in enumerate(pkt_amts)
        ]
        plan = _sign_and_pack_vault_v2_plan(
            ins, outs, spent_ops, fee_s, vault_priv32,
            split_packets=split_pkts, sat_change_output=sat_chg_out,
        )
        return plan, pack_treasury_meta_json(sat_inputs=sat_inputs, lump=lump)

    if lump_sats > carriers_needed:
        ins_self, spent_self = pack_keypath_coin_inputs((lump,), vault_spk)
        outs_s = [(0, b"")] + [(INTERNAL_CARRIER_SATS, vault_spk) for _ in pkt_amts]
        outs_s[0] = (0, build_nah_runestone_spk(edicts, len(outs_s)))
        fee_s = _estimate_v2_keypath_fee(ins_self, outs_s, rate)
        rem_s = lump_sats - carriers_needed - fee_s
        if rem_s >= 0 and _bond_sats_ok(total_vault_bond_sats, cfg.min_peer_bond_sats, fee_s):
            sat_chg_out = None
            first_sats = INTERNAL_CARRIER_SATS + rem_s
            if rem_s >= CARRIER_PEEL_STEADY_SATS:
                outs_p = list(outs_s) + [(rem_s, vault_spk)]
                outs_p[0] = (0, build_nah_runestone_spk(edicts, len(outs_p)))
                fee_p = _estimate_v2_keypath_fee(ins_self, outs_p, rate)
                chg_p = lump_sats - carriers_needed - fee_p
                if chg_p >= INTERNAL_CARRIER_SATS and _bond_sats_ok(total_vault_bond_sats, cfg.min_peer_bond_sats, fee_p):
                    outs_s = list(outs_s) + [(chg_p, vault_spk)]
                    outs_s[0] = (0, build_nah_runestone_spk(edicts, len(outs_s)))
                    fee_s, first_sats = fee_p, INTERNAL_CARRIER_SATS
                    sat_chg_out = {"vout": len(outs_s) - 1, "sats_value": chg_p}
            if sat_chg_out is None and rem_s > 0:
                outs_s[1] = (first_sats, vault_spk)
            return _finish_split(ins_self, outs_s, spent_self, fee_s, first_sats, sat_chg_out)

    for sat_c in sorted(s_list, key=lambda s: int(s["sats_value"])):
        s_val = int(sat_c["sats_value"])
        ins, spent_ops = pack_keypath_coin_inputs((lump, sat_c), vault_spk)
        outs = [(0, b"")] + [(INTERNAL_CARRIER_SATS, vault_spk) for _ in pkt_amts] + [(INTERNAL_CARRIER_SATS, vault_spk)]
        outs[0] = (0, build_nah_runestone_spk(edicts, len(outs)))
        fee = _estimate_v2_keypath_fee(ins, outs, rate)
        chg_sats = (lump_sats + s_val) - carriers_needed - fee
        if (
            chg_sats < INTERNAL_CARRIER_SATS
            or (usable_tot - s_val + chg_sats) < prot_sats
            or not _bond_sats_ok(total_vault_bond_sats, cfg.min_peer_bond_sats, fee)
        ):
            continue
        outs[-1] = (chg_sats, vault_spk)
        return _finish_split(
            ins, outs, spent_ops, fee, INTERNAL_CARRIER_SATS,
            {"vout": len(outs) - 1, "sats_value": chg_sats}, sat_inputs=(sat_c,),
        )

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

    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, cfg.relay_feerate_floor(), vault_priv32)
    usable_tot = sum(int(s["sats_value"]) for s in s_list)

    ins, spent_ops = pack_keypath_coin_inputs((big_s,), vault_spk)
    probe_outs = [(INTERNAL_CARRIER_SATS, vault_spk) for _ in range(n_ways)]
    fee = _estimate_v2_keypath_fee(ins, probe_outs, rate)
    dist_sats = in_sats - fee
    if (
        dist_sats < (n_ways * min_each)
        or (usable_tot - fee) < cfg.protected_vault_sat_floor()
        or not _bond_sats_ok(total_vault_bond_sats, cfg.min_peer_bond_sats, fee)
    ):
        return None, ""

    amts = _split_even_with_lead_remainder(dist_sats, n_ways)
    outputs = [(a, vault_spk) for a in amts]
    sat_outs = [{"vout": idx, "sats_value": a} for idx, a in enumerate(amts)]
    plan = _sign_and_pack_vault_v2_plan(
        ins, outputs, spent_ops, fee, vault_priv32, sat_outputs=sat_outs
    )
    return plan, pack_treasury_meta_json(sat_inputs=(big_s,))


def select_consolidation_plan(
    conf_vault, conf_sats, cfg, feerate_sat_vb, vault_priv32, total_vault_bond_sats=None
):
    """Self-funds deposit packet consolidations & merges small fee coins under a >=50% yield gate."""
    v_list, s_list, _, usable_tot = _unpack_sweep_pools(conf_vault, conf_sats)
    target_pkts = max(1, int(cfg.target_vault_packets))
    target_sats = max(1, int(cfg.target_sat_utxos))
    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, cfg.relay_feerate_floor(), vault_priv32)
    prot_sats = cfg.protected_vault_sat_floor()

    if len(v_list) > max(target_pkts + 1, 3):
        merge_cnt = min(MAX_CONSOLIDATE_INPUTS, len(v_list) - target_pkts + 1)
        if merge_cnt >= 2:
            picks = sorted(v_list, key=lambda v: (int(v["nah_amount"]), -int(v["sats_value"])))[:merge_cnt]
            tot_nah = sum(int(p["nah_amount"]) for p in picks)
            tot_in_sats = sum(int(p["sats_value"]) for p in picks)
            ins, spent_ops = pack_keypath_coin_inputs(picks, vault_spk)

            for with_sat_chg in (True, False):
                outs_m = [(0, b""), (INTERNAL_CARRIER_SATS, vault_spk)]
                if with_sat_chg:
                    outs_m.append((INTERNAL_CARRIER_SATS, vault_spk))
                outs_m[0] = (0, build_nah_runestone_spk([(tot_nah, 1)], len(outs_m)))
                fee_m = _estimate_v2_keypath_fee(ins, outs_m, rate)
                rem_m = tot_in_sats - (INTERNAL_CARRIER_SATS if with_sat_chg else 0) - fee_m
                if rem_m >= INTERNAL_CARRIER_SATS and _bond_sats_ok(
                    total_vault_bond_sats, cfg.min_peer_bond_sats, fee_m
                ):
                    if with_sat_chg:
                        outs_m[2] = (rem_m, vault_spk)
                        nah_sats_m, sat_chg_m = INTERNAL_CARRIER_SATS, {"vout": 2, "sats_value": rem_m}
                    else:
                        outs_m[1] = (rem_m, vault_spk)
                        nah_sats_m, sat_chg_m = rem_m, None
                    verify_nah_conservation_gate(outs_m, tot_nah, internal_spk=vault_spk)
                    plan = _sign_and_pack_vault_v2_plan(
                        ins, outs_m, spent_ops, fee_m, vault_priv32,
                        merged_nah_packet={"vout": 1, "nah_amount": tot_nah, "sats_value": nah_sats_m},
                        sat_change_output=sat_chg_m,
                    )
                    return plan, pack_treasury_meta_json(nah_inputs=picks)

    if len(s_list) > max(target_sats + 2, 4):
        merge_s_cnt = min(MAX_CONSOLIDATE_INPUTS, len(s_list) - target_sats + 1)
        if merge_s_cnt >= 2:
            s_picks = sorted(s_list, key=lambda s: int(s["sats_value"]))[:merge_s_cnt]
            in_s = sum(int(s["sats_value"]) for s in s_picks)
            ins_s, spent_s_ops = pack_keypath_coin_inputs(s_picks, vault_spk)
            outs_s = [(INTERNAL_CARRIER_SATS, vault_spk)]
            fee_s = _estimate_v2_keypath_fee(ins_s, outs_s, rate)
            out_s = in_s - fee_s
            if (
                out_s >= INTERNAL_CARRIER_SATS
                and (out_s * 2) >= in_s
                and (usable_tot - fee_s) >= prot_sats
                and _bond_sats_ok(total_vault_bond_sats, cfg.min_peer_bond_sats, fee_s)
            ):
                outs_s[0] = (out_s, vault_spk)
                plan = _sign_and_pack_vault_v2_plan(
                    ins_s, outs_s, spent_s_ops, fee_s, vault_priv32,
                    sat_change_output={"vout": 0, "sats_value": out_s},
                )
                return plan, pack_treasury_meta_json(sat_inputs=s_picks)

    return None, ""


def select_cold_sweep_plan(
    conf_vault, conf_sats, tot_liab, pend_holds, cfg, feerate_sat_vb,
    vault_priv32, cold_pubkey32, total_vault_bond_sats=None,
):
    """Sweeps surplus Vault nah & BTC sats to Cold Wallet without collapsing parallel packets or fee UTXOs."""
    v_pool, s_pool, tot_v_nah, tot_s_sats = _unpack_sweep_pools(conf_vault, conf_sats)
    if not v_pool and not s_pool:
        return None, ""

    prot_sats = cfg.protected_vault_sat_floor()
    cold_keep_sats = cfg.cold_sweep_keep_sats()
    target_pkts = max(1, int(cfg.target_vault_packets))

    min_bond_nahs = int(cfg.min_peer_bond_nahs) if total_vault_bond_sats is not None else 0
    min_bond_sats = max(0, int(cfg.min_peer_bond_sats)) if total_vault_bond_sats is not None else 0
    prot_base_nah = max(0, int(tot_liab)) + max(0, int(pend_holds))
    eff_keep_nahs = max(int(cfg.vault_keep_nahs), max(0, min_bond_nahs - prot_base_nah))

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
    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, cfg.relay_feerate_floor(), vault_priv32)
    cold_spk = p2tr_spk(cold_pubkey32)

    plain_s_surplus = max(0, tot_s_sats - cold_keep_sats)
    est_single_nah_vb = 68 + 3 * P2TR_INPUT_EST_VBYTES + 3 * P2TR_OUTPUT_EST_VBYTES
    min_nah_gas_need = (
        EXTERNAL_CARRIER_SATS
        + max(2_500, int(math.ceil(est_single_nah_vb * rate)) + INTERNAL_CARRIER_SATS)
    )
    req_carrier_for_nah_gas = max(0, (prot_sats + min_nah_gas_need) - tot_s_sats)

    max_n_slots = MAX_TREASURY_SWEEP_INPUTS - (1 if s_pool else 0)
    nah_picks = []

    def _top_up_rich_carriers(candidates, needed_excess):
        if needed_excess <= 0:
            return
        picked_ops = {v["outpoint"] for v in nah_picks}
        cur_exc = sum(max(0, int(x["sats_value"]) - INTERNAL_CARRIER_SATS) for x in nah_picks)
        for rc in candidates:
            if cur_exc >= needed_excess or len(nah_picks) >= max_n_slots:
                break
            if rc["outpoint"] not in picked_ops:
                nah_picks.append(rc)
                picked_ops.add(rc["outpoint"])
                cur_exc += max(0, int(rc["sats_value"]) - INTERNAL_CARRIER_SATS)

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
                    gas_fits, key=lambda x: (int(x["sats_value"]), int(x["nah_amount"]))
                )
        if single_gas_fit is not None:
            nah_picks.append(single_gas_fit)
        else:
            nah_picks = _pick_greedy_nah_packets(v_pool, want_nah, MAX_TREASURY_SWEEP_INPUTS - 1)
        _top_up_rich_carriers(rich_carriers, req_carrier_for_nah_gas)

    swept_nah = min(want_nah, sum(int(v["nah_amount"]) for v in nah_picks)) if want_nah > 0 else 0
    if want_nah > 0 and swept_nah < int(cfg.cold_sweep_min_nahs):
        swept_nah, nah_picks = 0, []
        if want_sats <= 0:
            return None, ""

    if want_sats > 0 and plain_s_surplus < want_sats:
        _top_up_rich_carriers(
            rich_carriers[:max_carrier_only_pulls], want_sats - plain_s_surplus
        )

    init_v_nah = sum(int(v["nah_amount"]) for v in nah_picks)
    init_v_sats = sum(int(v["sats_value"]) for v in nah_picks)
    init_carrier = INTERNAL_CARRIER_SATS if (init_v_nah - swept_nah) > 0 else 0
    cold_nah_carrier = EXTERNAL_CARRIER_SATS if swept_nah > 0 else 0
    picked_carrier_excess = max(0, init_v_sats - init_carrier)

    rem_in_slots = max(0, MAX_TREASURY_SWEEP_INPUTS - len(nah_picks))
    est_max_vb = 68 + (len(nah_picks) + 2) * P2TR_INPUT_EST_VBYTES + 4 * P2TR_OUTPUT_EST_VBYTES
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
            if len(sat_picks) >= rem_in_slots or sum(int(x["sats_value"]) for x in sat_picks) >= s_target_sats:
                break

    if not nah_picks and not sat_picks:
        return None, ""

    (
        picked_v_nah, picked_v_sats, picked_s_sats, unpicked_s_sats,
        chg_nah, v_nah_carrier, inputs, spent_ops,
    ) = _pack_picked_sweep_state(nah_picks, sat_picks, swept_nah, tot_s_sats, vault_spk)

    def _try_layout(include_cold_sats, include_vault_sat_chg):
        probe = _build_cold_sweep_probe(
            inputs, picked_v_nah, swept_nah, chg_nah, cold_spk, vault_spk,
            include_cold_sats, include_vault_sat_chg, rate,
        )
        if probe is None:
            return None
        outs, fee, _, vo_vn, vo_cs, vo_vs = probe

        keep_floor_here = cold_keep_sats if include_cold_sats else prot_sats
        min_sat_chg_here = max(0, keep_floor_here - unpicked_s_sats)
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

        v_nah_sats, v_sat_val = INTERNAL_CARRIER_SATS, 0
        if include_cold_sats:
            max_cs_here = min(
                want_sats,
                avail - (max(INTERNAL_CARRIER_SATS, eff_min_v_keep) if include_vault_sat_chg else 0),
            )
            if max_cs_here < max(EXTERNAL_CARRIER_SATS, int(cfg.cold_sweep_min_sats)):
                return None
            rem_v = avail - max_cs_here
            if include_vault_sat_chg:
                if rem_v < max(INTERNAL_CARRIER_SATS, eff_min_v_keep):
                    return None
                outs[vo_cs], outs[vo_vs] = (max_cs_here, cold_spk), (rem_v, vault_spk)
                v_sat_val = rem_v
            else:
                max_cs_here += rem_v
                outs[vo_cs] = (max_cs_here, cold_spk)
            swept_s_here = max_cs_here
        else:
            if swept_nah <= 0:
                return None
            if include_vault_sat_chg:
                if avail < max(INTERNAL_CARRIER_SATS, eff_min_v_keep):
                    return None
                outs[vo_vs], v_sat_val = (avail, vault_spk), avail
            elif vo_vn >= 0 and avail > 0:
                v_nah_sats = INTERNAL_CARRIER_SATS + avail
                outs[vo_vn] = (v_nah_sats, vault_spk)
            else:
                fee += avail
            swept_s_here = 0

        return outs, fee, swept_s_here, vo_vn, v_nah_sats, vo_vs, v_sat_val

    for inc_cs in ((True, False) if want_sats > 0 else (False,)):
        for inc_vs in (True, False):
            chosen = _try_layout(inc_cs, inc_vs)
            if chosen is not None:
                outputs, eff_fee, swept_sats, vo_vn, v_nah_sats, vo_vs, v_sat_val = chosen
                return _finalize_cold_sweep_tx(
                    inputs, outputs, spent_ops, nah_picks, sat_picks, picked_v_nah,
                    swept_nah, chg_nah, swept_sats, cold_nah_carrier, eff_fee,
                    vo_vn, v_nah_sats, vo_vs, v_sat_val, vault_spk, vault_priv32,
                )

    return None, ""


def plan_evacuation_sweep_batch(
    conf_vault, conf_sats, protected_nah, keep_sats, feerate_sat_vb,
    vault_priv32, cold_pubkey32, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    """Plans one <=12-input offline Cold evacuation batch while preserving user Pocket backing."""
    v_pool, s_pool, tot_v_nah, tot_s_sats = _unpack_sweep_pools(conf_vault, conf_sats)
    if not v_pool and not s_pool:
        return None, ""

    prot_nah = max(0, int(protected_nah))
    req_keep_sats = max(0, int(keep_sats))
    avail_nah = max(0, tot_v_nah - prot_nah)

    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32)
    cold_spk = p2tr_spk(cold_pubkey32)

    nah_picks = []
    if avail_nah > 0:
        max_v_ins = (MAX_TREASURY_SWEEP_INPUTS - 1) if s_pool else MAX_TREASURY_SWEEP_INPUTS
        nah_picks = _pick_greedy_nah_packets(v_pool, avail_nah, max_v_ins)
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

    picked_v_nah_raw = sum(int(v["nah_amount"]) for v in nah_picks)
    min_chg_nah = max(0, prot_nah - (tot_v_nah - picked_v_nah_raw))
    swept_nah = max(0, picked_v_nah_raw - min_chg_nah)

    (
        picked_v_nah, picked_v_sats, picked_s_sats, unpicked_s_sats,
        chg_nah, v_nah_carrier, inputs, spent_ops,
    ) = _pack_picked_sweep_state(nah_picks, sat_picks, swept_nah, tot_s_sats, vault_spk)

    min_sat_chg = max(0, req_keep_sats - unpicked_s_sats)
    if 0 < min_sat_chg < INTERNAL_CARRIER_SATS:
        min_sat_chg = INTERNAL_CARRIER_SATS
    cold_nah_base = EXTERNAL_CARRIER_SATS if swept_nah > 0 else 0

    for inc_cs in (True, False):
        for inc_vs in ((True,) if min_sat_chg > 0 else (False,)):
            if not inc_cs and swept_nah <= 0:
                continue
            probe = _build_cold_sweep_probe(
                inputs, picked_v_nah, swept_nah, chg_nah, cold_spk, vault_spk,
                inc_cs, inc_vs, rate,
            )
            if probe is None:
                continue
            outs, fee, vo_cn, vo_vn, vo_cs, vo_vs = probe
            avail = (
                (picked_v_sats + picked_s_sats)
                - cold_nah_base - v_nah_carrier
                - (min_sat_chg if inc_vs else 0) - fee
            )
            if avail < (EXTERNAL_CARRIER_SATS if inc_cs else 0):
                continue

            cold_nah_carrier, swept_sats = cold_nah_base, 0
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
                else:
                    fee += avail
            if inc_vs:
                outs[vo_vs] = (v_sat_val, vault_spk)

            return _finalize_cold_sweep_tx(
                inputs, outs, spent_ops, nah_picks, sat_picks, picked_v_nah,
                swept_nah, chg_nah, swept_sats, cold_nah_carrier, fee,
                vo_vn, INTERNAL_CARRIER_SATS, vo_vs, v_sat_val,
                vault_spk, vault_priv32,
            )

    return None, ""


__all__ = [
    "BEACON_EST_VBYTES", "CSV_SWEEP_SINGLE_VBYTES", "HTLC_SWEEP_SINGLE_VBYTES",
    "IncrementalPorMerkleTree", "MVCC_MAX_SNAPSHOTS", "P2TR_INPUT_EST_VBYTES",
    "P2TR_OUTPUT_EST_VBYTES", "RUNESTONE_EST_VBYTES", "TX_OVERHEAD_EST_VBYTES",
    "assemble_vault_and_user_signed_tx", "assert_ceremony_fee_meets_network",
    "assert_min_relay_fee", "build_breach_penalty_sweep_tx",
    "build_delayed_csv_sweep_tx", "build_htlc_sweep_tx",
    "build_l1_beacon_announce_tx", "build_sponsored_withdraw_tx",
    "build_vault_withdraw_tx", "compute_proportional_boost_cap",
    "estimate_exact_sponsored_withdraw_fee_sats",
    "estimate_guard_sweep_fee", "estimate_l1_ceremony_fee_quote",
    "extract_recycled_outputs_from_raw_tx",
    "finalize_user_funded_ceremony_tx", "find_verified_deposit_owner_input",
    "pack_ceremony_inputs", "pack_keypath_coin_inputs",
    "pack_treasury_meta_json", "plan_evacuation_sweep_batch",
    "require_vault_nah_change_packets", "select_beacon_sat_coin",
    "select_cold_sweep_plan", "select_consolidation_plan",
    "select_sat_fanout_plan", "select_sponsored_sat_inputs",
    "select_vault_packets", "select_vault_split_plan",
    "serialize_unsigned_keypath_tx", "should_allow_guard_boost",
    "sign_vault_keypath_tx", "verify_and_assemble_signed_withdrawal",
    "verify_and_extract_l1_deposit_tx", "verify_por_merkle_sum_proof",
    "will_ceremony_peel_sats",
]


if __name__ == "__main__":
    print(f"nah_back_vault.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
