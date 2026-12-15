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
import math
import threading

from nah_back_keys import (
    BEACON_SPK, CARRIER_PEEL_STEADY_SATS, CSV_EXIT_BLOCKS,
    DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS,
    MAX_CONSOLIDATE_INPUTS, MAX_L1_EXIT_FEE_SATS, MAX_SAFE_FEE_SATS,
    MAX_SATS_SUPPLY, MAX_SPLIT_PACKETS, MAX_TREASURY_SWEEP_INPUTS,
    MAX_TRUC_CHILD_VBYTES, MAX_USER_SAT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_INPUTS_PER_WITHDRAW, MAX_WITHDRAW_CHANGE_PACKETS,
    MIN_CLOSE_FEE_SATS, MIN_RELAY_FEERATE_SAT_VB, MIN_WITHDRAW_FEE_SATS,
    PEER_ANNOUNCE_TTL_SEC, POR_LEAF_BLIND_TAG, POR_LEAF_HASH_TAG,
    POR_NODE_HASH_TAG, POR_ROOT_MAX_CACHE_AGE_SEC, STATION_VERSION,
    TRUC_TX_VERSION, TapSighashMidstate, USER_FEE_JITTER_RATIO,
    VAULT_EMERGENCY_SATS, build_nah_runestone_spk,
    compute_taproot_keypath_sighash, compute_tapscript_sighash,
    compute_tx_vsize, derive_taproot_breach_privkey, hmac_sha256,
    normalize_p2tr_address, p2tr_spk, parse_raw_segwit_tx, parse_strict_hex,
    parse_strict_int, schnorr_sign, schnorr_verify, serialize_tx, tagged_hash,
    validate_standard_l1_funding_envelope, verify_funding_runestone_safe,
    verify_nah_conservation_gate, xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    allocate_capped_runestone_outputs, build_l1_beacon_opret_spk,
    check_vault_sat_spend_floors, clamp_feerate, compact_json,
    compute_cold_sweep_surplus, compute_por_empty_root_hash,
    compute_por_root_digest, compute_required_vault_sat_change, json_loads_or,
    normalize_optional_peer_url, pack_sat_input_meta, pack_vault_input_meta,
    sign_vault_bind_proof, unix_ts, validate_ceremony_fee_sats,
    vault_bond_sats_ok, verify_htlc_preimage, verify_por_root_envelope,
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


def _coin_sats(c):
    return int(c["sats_value"])


def _coin_nah(c):
    return int(c["nah_amount"])


def _sum_sats(coins):
    return sum(int(c["sats_value"]) for c in coins)


def _sum_nah(coins):
    return sum(int(c["nah_amount"]) for c in coins)


def _nah_out_meta(vout, nah_amount, sats_value):
    return {"vout": int(vout), "nah_amount": int(nah_amount), "sats_value": int(sats_value)}


def _sat_out_meta(vout, sats_value):
    return {"vout": int(vout), "sats_value": int(sats_value)}


def _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32):
    return (
        clamp_feerate(feerate_sat_vb, min_relay_feerate),
        p2tr_spk(xonly_pubkey_from_priv(vault_priv32)),
    )


def _p2tr_input_yield_floor(rate):
    return int(math.ceil(P2TR_INPUT_EST_VBYTES * rate)) + 1


def _max_bond_fee_cap(total_vault_bond_sats, min_peer_bond_sats):
    if total_vault_bond_sats is None or int(min_peer_bond_sats or 0) <= 0:
        return None
    return int(total_vault_bond_sats) - int(min_peer_bond_sats)


def _max_nah_sweep_slots(s_pool):
    return MAX_TREASURY_SWEEP_INPUTS - (1 if s_pool else 0)


def _sweep_fee_buf(n_ins, n_outs, rate):
    vb = 68 + int(n_ins) * P2TR_INPUT_EST_VBYTES + int(n_outs) * P2TR_OUTPUT_EST_VBYTES
    return max(2_500, int(math.ceil(vb * rate)) + INTERNAL_CARRIER_SATS)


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
    spk_b, seq_i = bytes(spk), int(seq)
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


def _estimate_v2_keypath_vsize_and_fee(inputs, outputs, rate, min_fee_sats=MIN_CLOSE_FEE_SATS):
    vb = compute_tx_vsize(2, inputs, outputs, [[b"\x00" * 64] for _ in inputs], 0)
    return vb, max(int(min_fee_sats), int(math.ceil(vb * rate)))


def _estimate_v2_keypath_fee(inputs, outputs, rate, min_fee_sats=MIN_CLOSE_FEE_SATS):
    return _estimate_v2_keypath_vsize_and_fee(inputs, outputs, rate, min_fee_sats)[1]


# === 1. SPARSE MERKLE-SUM PRIMITIVES & INCREMENTAL MVCC BACKING TREE ===
def _key_bit(key_int, depth):
    return (int(key_int) >> (255 - int(depth))) & 1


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


def _combine_por_pair(depth, key_int, own_h, own_s, sib_h, sib_s):
    if _key_bit(key_int, depth):
        return _por_node_hash(depth, sib_h, sib_s, own_h, own_s)
    return _por_node_hash(depth, own_h, own_s, sib_h, sib_s)


def _build_empty_subtree_hashes():
    arr = [b""] * 257
    arr[256] = tagged_hash(POR_LEAF_HASH_TAG, b"EMPTY")
    for d in range(255, -1, -1):
        child = arr[d + 1]
        arr[d] = _por_node_hash(d, child, 0, child, 0)
    return tuple(arr)


_EMPTY_SUBTREE_HASHES = _build_empty_subtree_hashes()


def _fold_empty_range(hash32, sum_nah, key_int, from_depth, to_depth):
    cur_h, cur_s = bytes(hash32), int(sum_nah)
    for d in range(int(from_depth) - 1, int(to_depth) - 1, -1):
        cur_h = _combine_por_pair(d, key_int, cur_h, cur_s, _EMPTY_SUBTREE_HASHES[d + 1], 0)
    return cur_h


def _fold_node_to(node, to_depth):
    return _fold_empty_range(
        node.node_hash32, node.sum_nah, node.sample_key_int, node.depth, to_depth
    )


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
        self.left_edge_hash32 = _fold_node_to(left_node, self.depth + 1)
        self.right_edge_hash32 = _fold_node_to(right_node, self.depth + 1)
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
        l_n, r_n = (node, new_leaf) if _key_bit(new_leaf.sample_key_int, diff_d) else (new_leaf, node)
        return _PorBranch(diff_d, l_n, r_n), 1
    if _key_bit(new_leaf.sample_key_int, node.depth):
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
    if (xor_v != 0 and (256 - xor_v.bit_length()) < node.depth) or node.is_leaf:
        return node, 0
    go_right = bool(_key_bit(target_key_int, node.depth))
    child, keep = (node.right, node.left) if go_right else (node.left, node.right)
    new_child, delta = _trie_delete(child, target_key_int)
    if delta == 0:
        return node, 0
    if new_child is None:
        return keep, -1
    l_n, r_n = (keep, new_child) if go_right else (new_child, keep)
    return _PorBranch(node.depth, l_n, r_n), -1


def _trie_extract_path(root_node, target_key_int):
    """Extracts (matched_leaf_or_None, bottom_up_steps) from an immutable trie root."""
    top_down_steps, cur, matched = [], root_node, None
    while cur is not None:
        xor_v = target_key_int ^ cur.sample_key_int
        if xor_v != 0:
            diff_d = 256 - xor_v.bit_length()
            if diff_d < cur.depth:
                top_down_steps.append({
                    "depth": diff_d,
                    "sibling_hash_hex": _fold_node_to(cur, diff_d + 1).hex(),
                    "sibling_sum_nah": int(cur.sum_nah),
                })
                break
        if cur.is_leaf:
            matched = cur
            break
        go_right = bool(_key_bit(target_key_int, cur.depth))
        sib_h, sib_s, cur = (
            (cur.left_edge_hash32, cur.left.sum_nah, cur.right)
            if go_right
            else (cur.right_edge_hash32, cur.right.sum_nah, cur.left)
        )
        top_down_steps.append({
            "depth": top_down_steps[-1]["depth"] if False else (cur_d := cur.depth if False else None),
        }) if False else top_down_steps.append({
            "depth": int(sib_d),
            "sibling_hash_hex": sib_h.hex(),
            "sibling_sum_nah": int(sib_s),
        }) if False else None
    return matched, top_down_steps
