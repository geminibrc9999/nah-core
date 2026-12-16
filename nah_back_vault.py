#!/usr/bin/env python3
"""nah_back_vault.py (v8.0 — MVCC PoR Tree, Recovery Sweeps, L1 Ceremonies & Vault Treasury)
256-bit Sparse Merkle-Sum PoR tree, breach/CSV/HTLC/1P1C sweeps, L1 ceremonies & treasury planners."""

import collections
import contextlib
import math
import threading

from nah_back_keys import (
    BEACON_SPK, BIP125_MIN_RBF_DELTA, CARRIER_PEEL_STEADY_SATS,
    COMMIT_BASE_FEE_SATS, CSV_EXIT_BLOCKS, DEFAULT_COLD_ADDRESS,
    EXTERNAL_CARRIER_SATS, HTLC_URGENT_BOOST_LEAD_BLOCKS,
    INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS, MAX_CHANNEL_FUNDING_SATS,
    MAX_CIRCULATING_NAHS, MAX_CONSOLIDATE_INPUTS, MAX_DUAL_OPEN_FEE_SATS,
    MAX_L1_EXIT_FEE_SATS, MAX_P2A_SAT_INPUTS, MAX_SAFE_FEE_SATS,
    MAX_SATS_SUPPLY, MAX_SPLIT_PACKETS, MAX_TREASURY_SWEEP_INPUTS,
    MAX_TRUC_CHILD_VBYTES, MAX_USER_SAT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_INPUTS_PER_WITHDRAW, MAX_WITHDRAW_CHANGE_PACKETS,
    MIN_CHANNEL_SATS, MIN_CLOSE_FEE_SATS, MIN_RELAY_FEERATE_SAT_VB,
    MIN_WITHDRAW_FEE_SATS, P2A_ANCHOR_SATS, P2A_SPK, PEER_ANNOUNCE_TTL_SEC,
    POR_LEAF_BLIND_TAG, POR_LEAF_HASH_TAG, POR_NODE_HASH_TAG,
    POR_ROOT_MAX_CACHE_AGE_SEC, STATION_VERSION, SURGE_BASE_BPS,
    TRUC_TX_VERSION, TapSighashMidstate, USER_FEE_JITTER_RATIO,
    VAULT_EMERGENCY_SATS, append_nah_output, append_unique_urls,
    build_l1_beacon_opret_spk, build_nah_runestone_spk, clean_hex64,
    compact_json, compute_keypath_sighashes, compute_por_empty_root_hash,
    compute_por_root_digest, compute_taproot_keypath_sighash,
    compute_tapscript_sighash, compute_tx_vsize, decode_p2tr_address,
    derive_2of2_funding_output, derive_taproot_breach_privkey,
    finalize_2of2_spend_tx, hmac_sha256, init_optional_nah_outputs,
    json_loads_or, nah_out_meta, normalize_optional_peer_url,
    normalize_p2tr_address, p2tr_spk, parse_2of2_funding_and_balances,
    parse_raw_segwit_tx, parse_strict_hex, parse_strict_int,
    require_json_dict, sat_out_meta, schnorr_sign, schnorr_verify,
    serialize_tx, serialize_unsigned_keypath_tx, sign_vault_bind_proof,
    tagged_hash, unix_ts, verify_htlc_preimage, verify_l1_funding_output_tx,
    verify_nah_conservation_gate, verify_por_root_envelope,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS, DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    allocate_capped_runestone_outputs, cfg_or_default,
    check_vault_sat_spend_floors, clamp_carrier_fee_sats, clamp_feerate,
    compute_cold_sweep_surplus, compute_fee_summary,
    compute_required_vault_sat_change, compute_sponsored_exit_quote,
    pack_sat_input_meta, pack_vault_input_meta, parse_change_candidates_json,
    parse_packed_sat_ops, unpack_treasury_meta_json,
    validate_ceremony_fee_sats, vault_bond_sats_ok,
)

# ==============================================================================
# IMMUTABLE MERKLE-SUM, CEREMONY & RECOVERY SWEEP VBYTE CONSTANTS
# ==============================================================================
MVCC_MAX_SNAPSHOTS = 512
P2TR_INPUT_EST_VBYTES = 58
P2TR_OUTPUT_EST_VBYTES = 43
RUNESTONE_EST_VBYTES = 46
TX_OVERHEAD_EST_VBYTES = 11
CSV_SWEEP_SINGLE_VBYTES = 156
HTLC_SWEEP_SINGLE_VBYTES = 212
BEACON_EST_VBYTES = 172

_LIFETIME_METRIC_KEYS = (
    "lifetime_transfers_count", "lifetime_volume_nah", "lifetime_earned_fee_nah",
    "lifetime_earned_fee_sats", "lifetime_vault_miner_fees_sats",
    "total_cold_swept_nahs", "total_cold_swept_sats",
)


def _coin_sats(c):
    return int(c["sats_value"])


def _coin_nah(c):
    return int(c["nah_amount"])


def _sum_sats(coins):
    return sum(int(c["sats_value"]) for c in coins)


def _sum_nah(coins):
    return sum(int(c["nah_amount"]) for c in coins)


def sat_row_tuple(row):
    return (str(row["txid"]).lower(), int(row["vout"]), int(row["sats_value"]))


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


def _parse_fee_coin_triple(raw_txid, raw_vout, raw_sats, label):
    return (
        parse_strict_hex(raw_txid, 32, f"{label} transaction ID").hex(),
        parse_strict_int(raw_vout, f"{label} output number", 0, 65535),
        parse_strict_int(raw_sats, f"{label} BTC balance", INTERNAL_CARRIER_SATS),
    )


def validate_vault_coin_outpoint(txid, vout, sats_value, label):
    sats_i = int(sats_value)
    if sats_i < INTERNAL_CARRIER_SATS:
        return None
    tx_low = parse_strict_hex(txid, 32, f"{label} transaction ID").hex()
    vo_i = parse_strict_int(vout, f"{label} output number", 0, 65535)
    return f"{tx_low}:{vo_i}", tx_low, vo_i, sats_i


def resolve_vault_coin_state(
    confirmed_l1, origin_id, reset_lock, is_demote, existing_row, *,
    mempool_depth=0, trusted_internal=1,
):
    conf_i = 1 if int(confirmed_l1) else 0
    eff_conf = (
        conf_i if existing_row is None
        else (0 if is_demote else (1 if (conf_i or int(existing_row["confirmed_l1"]) == 1) else 0))
    )
    eff_orig = "" if eff_conf else str(origin_id or "")
    eff_lock = 0 if (existing_row is None or reset_lock) else int(existing_row["locked_until"])
    eff_depth = 0 if eff_conf else max(0, int(mempool_depth))
    eff_trust = 1 if (eff_conf or int(trusted_internal)) else 0
    return eff_conf, eff_orig, eff_lock, eff_depth, eff_trust


def _accumulate_coins(sorted_coins, max_count, val_fn, *, target=0, min_after_first=0):
    cap, tgt, min_af = int(max_count), int(target), int(min_after_first)
    if cap <= 0:
        return [], 0
    picks, acc = [], 0
    for c in sorted_coins:
        v = int(val_fn(c))
        if min_af > 0 and v < min_af and picks:
            break
        picks.append(c)
        acc += v
        if len(picks) >= cap or (tgt > 0 and acc >= tgt):
            break
    return picks, acc


def assert_min_relay_fee(paid_fee_sats, vsize, min_relay_feerate, label):
    min_req = int(math.ceil(int(vsize) * clamp_feerate(min_relay_feerate)))
    if int(paid_fee_sats) < min_req:
        raise ValueError(
            f"{label} network fee ({int(paid_fee_sats)} sats) is below the minimum Bitcoin network fee ({min_req} sats)"
        )


def pack_keypath_coin_inputs(coins, spk, seq=0xFFFFFFFD):
    spk_b, seq_i = bytes(spk), int(seq)
    inputs, spent_ops = [], []
    for c in (coins or ()):
        tx_l, vo_i = str(c["txid"]).lower(), int(c["vout"])
        op = str(c["outpoint"]).strip().lower() if c.get("outpoint") else f"{tx_l}:{vo_i}"
        inputs.append((tx_l, vo_i, int(c["sats_value"]), spk_b, seq_i))
        spent_ops.append(op)
    return inputs, spent_ops


def sign_vault_keypath_tx(version, inputs, outputs, vault_priv32, start_index=0):
    wits = [[] for _ in range(int(start_index))] + [
        [schnorr_sign(sh32, vault_priv32)]
        for sh32 in compute_keypath_sighashes(version, inputs, outputs, start_index=start_index)
    ]
    txid, raw_hex = serialize_tx(version, inputs, outputs, wits, 0)
    return txid, raw_hex, compute_tx_vsize(version, inputs, outputs, wits, 0)


def _estimate_v2_keypath_vsize_and_fee(inputs, outputs, rate, min_fee_sats=MIN_CLOSE_FEE_SATS):
    _, _, vb = serialize_unsigned_keypath_tx(2, inputs, outputs)
    return vb, max(int(min_fee_sats), int(math.ceil(vb * rate)))


# === 1. SPARSE MERKLE-SUM PRIMITIVES & INCREMENTAL MVCC BACKING TREE ===
def format_por_account_breakdown(pocket_nahs, outbound_escrow_nah, inbound_ch_to_pocket_nah):
    p_nah = max(0, int(pocket_nahs))
    out_esc = max(0, int(outbound_escrow_nah))
    ch_in = max(0, int(inbound_ch_to_pocket_nah))
    return {
        "pocket_nahs": p_nah,
        "outbound_pocket_htlc_nah": out_esc,
        "inbound_channel_to_pocket_htlc_nah": ch_in,
        "por_account_liability_nah": p_nah + out_esc + ch_in,
    }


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
    __slots__ = ("is_leaf", "depth", "sample_key_int", "key32", "sum_nah", "blind32", "node_hash32")

    def __init__(self, key32, key_int, sum_nah, blind32):
        self.is_leaf = True
        self.depth = 256
        self.sample_key_int = int(key_int)
        self.key32 = bytes(key32)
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
        d = cur.depth
        go_right = bool(_key_bit(target_key_int, d))
        sib_h = cur.left_edge_hash32 if go_right else cur.right_edge_hash32
        sib_s = cur.left.sum_nah if go_right else cur.right.sum_nah
        top_down_steps.append({
            "depth": d,
            "sibling_hash_hex": sib_h.hex(),
            "sibling_sum_nah": int(sib_s),
        })
        cur = cur.right if go_right else cur.left
    top_down_steps.reverse()
    return matched, top_down_steps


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
        self.nonempty_root_hex = _fold_node_to(root_node, 0).hex() if root_node is not None else ""
        self.cached_ts = 0
        self.cached_meta = None


class IncrementalPorMerkleTree:
    """Thread-safe MVCC Sparse Merkle-Sum 1-for-1 Vault backing tree with lazy root signing."""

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
        if root_ts is not None:
            self._sign_snapshot_meta(snap, root_ts=root_ts)
        self._snapshots[init_s] = snap
        self._head_seq = init_s

    def set_public_url(self, public_url, allow_loopback_http=None):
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
            zero_wipe_bytes(self._rev_seed32, self._station_priv32, self._vault_priv32)

    def _make_leaf(self, clean_addr, amount_nah):
        amt = parse_strict_int(amount_nah, "Account balance", 1, MAX_CIRCULATING_NAHS)
        k32, k_int = _por_key_pair(clean_addr)
        blind32 = hmac_sha256(self._rev_seed32, POR_LEAF_BLIND_TAG + b"|" + clean_addr.encode("ascii"))
        return _PorLeaf(k32, k_int, amt, blind32)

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
        eff_ts = unix_ts(root_ts)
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
            lambda snap: (
                int(leaf.sum_nah) if (leaf := _trie_extract_path(snap.root_node, k_int)[0]) is not None else 0
            ) == want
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


def resolve_por_tree_view(
    tree, seq, build_map_fn, rev_seed32, station_priv32, vault_address, *,
    address="", expected_nah=None, now_ts=None, vault_priv32=None,
    public_url="", allow_loopback_http=False,
):
    """Resolves a consistent MVCC root snapshot or account proof, falling back to an ephemeral build."""
    clean_a = normalize_p2tr_address(address, "Wallet address") if address else ""
    val_key = "liability_nah" if clean_a else "por_total_liabilities_nah"

    if tree is not None:
        fetch_fn = (
            (lambda s: tree.extract_proof_for_seq(s, clean_a, root_ts=now_ts))
            if clean_a else (lambda s: tree.get_root_for_seq(s, root_ts=now_ts))
        )
        res = fetch_fn(seq)
        if res is not None and (expected_nah is None or int(res[val_key]) == int(expected_nah)):
            return res
        if expected_nah is not None:
            hit_seq = (
                tree.find_seq_matching_account(clean_a, expected_nah)
                if clean_a else tree.find_seq_matching_total(expected_nah)
            )
            if hit_seq is not None and (hit_res := fetch_fn(hit_seq)) is not None:
                return hit_res

    eph_tree = IncrementalPorMerkleTree(
        rev_seed32, station_priv32, vault_address=vault_address,
        initial_map=build_map_fn(), root_ts=now_ts, initial_seq=seq,
        vault_priv32=vault_priv32, public_url=public_url,
        allow_loopback_http=allow_loopback_http,
    )
    try:
        return (
            eph_tree.extract_proof(clean_a, root_ts=now_ts)
            if clean_a else eph_tree.root_metadata(root_ts=now_ts)
        )
    finally:
        eph_tree.close()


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
            blind32 = parse_strict_hex(proof["leaf_blind_hex"], 32, "Balance privacy code")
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
            cur_h = _combine_por_pair(d, k_int, cur_h, cur_s, sib_h, sib_s)
            cur_s += sib_s
            if cur_s > MAX_CIRCULATING_NAHS:
                return False
            cur_depth = d

        return cur_s == tot_liab and _fold_empty_range(cur_h, cur_s, k_int, cur_depth, 0).hex() == r_hex
    except ValueError:
        return False


# === 2. BREACH, DELAYED CSV, HTLC SWEEPS, 1P1C CHILD & GUARD BOOST PLANNERS ===
def _parse_sweep_output_triple(vout, sats, nah_amount, label, *, min_nah=0, max_sats=None):
    return (
        parse_strict_int(vout, f"{label} output number", 0, 65535),
        parse_strict_int(sats, f"{label} output BTC balance", INTERNAL_CARRIER_SATS, max_sats),
        parse_strict_int(nah_amount, f"{label} output nah", min_nah, MAX_CIRCULATING_NAHS),
    )


def extract_breach_recovery_targets(raw_rev_json):
    """Unpacks revoked DELAYED/HTLC confiscation targets & any direct Station output."""
    rev_items = (
        json_loads_or(raw_rev_json, [])
        if isinstance(raw_rev_json, str)
        else list(raw_rev_json or ())
    )
    all_targets = [
        it for it in rev_items
        if isinstance(it, dict) and it.get("kind") in ("DELAYED", "HTLC")
    ]
    direct_st = next(
        (it for it in rev_items if isinstance(it, dict) and it.get("kind") == "DIRECT_STATION"),
        None,
    )
    direct_coin = (
        (int(direct_st["vout"]), int(direct_st.get("nah_amount", 0)), int(direct_st["sats"]))
        if direct_st is not None else None
    )
    return all_targets, direct_coin


def unpack_1p1c_child_commit_plan(child_plan, active_ops=()):
    """Resolves packed sat outpoints, newly spent ops, dropped coins & change metadata for a 1P1C child."""
    packed_ops = ",".join(child_plan["spent_sat_outpoints"])
    parsed_curr = parse_packed_sat_ops(packed_ops)
    used_sat_ops = [f"{t}:{v}" for t, v, _ in parsed_curr]
    dropped_tuples = list({(t, v, s) for t, v, s in (active_ops or ())} - set(parsed_curr))
    sat_chg = sat_out_meta(child_plan["change_vout"], child_plan["change_sats"])
    return packed_ops, used_sat_ops, dropped_tuples, sat_chg


def resolve_onchain_htlc_sweep_mode(
    hm, pre_hex, parent_confs, eff_tip, *, upstream_deadline_near=False
):
    """Evaluates Tapscript CSV/CLTV maturity for an on-chain commitment HTLC output."""
    h_dir, h_cltv = hm["direction"], int(hm["cltv_expiry"])
    p_confs, tip = int(parent_confs), int(eff_tip)
    clean_pre = str(pre_hex or "").strip().lower()
    if h_dir == "USER_TO_STATION":
        if not clean_pre or p_confs < int(hm.get("claim_csv_blocks", 1)):
            return None
        return (
            "SUCCESS",
            bytes.fromhex(clean_pre),
            bool((tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= h_cltv),
        )
    if tip < h_cltv or p_confs < int(hm.get("timeout_csv_blocks", 1)):
        return None
    return ("TIMEOUT", b"", bool(upstream_deadline_near))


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
    return max(0, total_req_fee - max(0, int(base_sats) - carrier_fl)) <= cap


def filter_reserve_safe_sats(conf_sats, cfg, *, urgent, stake_nah):
    c = cfg_or_default(cfg)
    pool = list(conf_sats or ())
    if urgent or int(stake_nah) >= int(c.min_economical_sweep_nahs):
        return pool
    return [] if _sum_sats(pool) <= c.protected_vault_sat_floor() else pool


def pick_boost_sat_tuple(pool, req_fee_sats):
    need = max(INTERNAL_CARRIER_SATS, int(req_fee_sats) + INTERNAL_CARRIER_SATS)
    for s in sorted((pool or ()), key=_coin_sats):
        if _coin_sats(s) >= need:
            return sat_row_tuple(s)
    return sat_row_tuple(max(pool, key=_coin_sats)) if pool else None


def compute_1p1c_bidding_cap(
    parent_vsize, stake_nah, feerate_sat_vb,
    min_economical_nahs=DEFAULT_MIN_ECONOMICAL_SWEEP_NAHS,
    max_urgent_boost_sats=DEFAULT_MAX_URGENT_SUBFLOOR_BOOST_SATS,
    urgent=False, foreign_p2a_in_mempool=False, has_rbf=False,
):
    cap = compute_proportional_boost_cap(
        stake_nah,
        min_economical_nahs=min_economical_nahs,
        max_urgent_boost_sats=max_urgent_boost_sats,
        urgent=urgent,
    )
    if cap <= 0:
        return 0
    rate = clamp_feerate(feerate_sat_vb) * (2.0 if foreign_p2a_in_mempool else 1.0)
    need_fee = max(
        MIN_CLOSE_FEE_SATS,
        int(math.ceil((max(100, int(parent_vsize)) + 240) * rate)) - COMMIT_BASE_FEE_SATS,
    )
    if has_rbf:
        need_fee += BIP125_MIN_RBF_DELTA
    return min(cap, need_fee)


def plan_optimal_1p1c_child(
    tx_parent, vault_priv32, feerate_sat_vb, max_bid_sats, min_fee_sats,
    prev_child_fee_sats, active_sat_ops, free_sat_utxos, is_rbf,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    """Builds a cap-bounded BIP-431 v3 1P1C priority fee-bump child (<=1,000 vB)."""
    cap_bid = max(0, int(max_bid_sats))
    if cap_bid < MIN_CLOSE_FEE_SATS:
        return None

    relay_fl = clamp_feerate(min_relay_feerate)
    eff_rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, relay_fl, vault_priv32)
    p_txid, p_vsize = str(tx_parent["txid"]).lower(), int(tx_parent["vsize"])
    p2a_vo, p2a_sats = int(tx_parent["p2a_vout"]), int(tx_parent.get("p2a_sats", P2A_ANCHOR_SATS))

    active_list = [(str(t).lower(), int(v), int(val)) for t, v, val in (active_sat_ops or ())]
    active_keys = {f"{t}:{v}" for t, v, _ in active_list}
    fresh_pool = [
        sat_row_tuple(s)
        for s in sorted((free_sat_utxos or ()), key=_coin_sats)
        if f"{str(s['txid']).lower()}:{int(s['vout'])}" not in active_keys
    ]

    candidate_sets = []
    if active_list:
        candidate_sets.append(active_list[:MAX_P2A_SAT_INPUTS])
        if len(active_list) < MAX_P2A_SAT_INPUTS:
            candidate_sets.extend([active_list[0], fc] for fc in fresh_pool)
    candidate_sets.extend([fc] for fc in fresh_pool)
    if len(fresh_pool) >= 2:
        candidate_sets.append([fresh_pool[-1], fresh_pool[-2]])

    dummy_outs = [(INTERNAL_CARRIER_SATS, vault_spk)]
    for coins in candidate_sets:
        inputs = [(p_txid, p2a_vo, p2a_sats, P2A_SPK, 0xFFFFFFFD)] + [
            (c_tx, c_vo, c_val, vault_spk, 0xFFFFFFFD) for c_tx, c_vo, c_val in coins
        ]
        c_vb = compute_tx_vsize(
            TRUC_TX_VERSION, inputs, dummy_outs, [[]] + [[b"\x00" * 64] for _ in coins], 0
        )
        if c_vb > MAX_TRUC_CHILD_VBYTES:
            continue

        pkg_target = int(math.ceil((p_vsize + c_vb) * eff_rate)) - COMMIT_BASE_FEE_SATS
        child_min = max(MIN_CLOSE_FEE_SATS, int(min_fee_sats), int(math.ceil(c_vb * relay_fl)))
        if is_rbf:
            child_min = max(child_min, int(prev_child_fee_sats) + BIP125_MIN_RBF_DELTA)
        if child_min > cap_bid:
            continue

        target_fee = min(cap_bid, max(child_min, pkg_target))
        chg_sats = (p2a_sats + sum(c[2] for c in coins)) - target_fee
        if chg_sats < INTERNAL_CARRIER_SATS:
            continue

        c_txid, raw_hex, _ = sign_vault_keypath_tx(
            TRUC_TX_VERSION, inputs, [(chg_sats, vault_spk)], vault_priv32, start_index=1
        )
        return {
            "child_txid": c_txid,
            "raw_child_tx_hex": raw_hex,
            "vsize": c_vb,
            "fee_sats": target_fee,
            "change_vout": 0,
            "change_sats": chg_sats,
            "spent_sat_outpoints": [f"{c[0]}:{c[1]}:{c[2]}" for c in coins],
        }
    return None


def plan_capped_1p1c_boost(
    tx_parent, stake_nah, rate, conf_sats, vault_priv32, cfg, *,
    urgent=False, foreign_p2a=False, has_rbf=False, prev_child_fee=0, active_ops=(),
):
    c = cfg_or_default(cfg)
    max_bid = compute_1p1c_bidding_cap(
        tx_parent["vsize"], stake_nah, rate,
        min_economical_nahs=c.min_economical_sweep_nahs,
        max_urgent_boost_sats=c.max_urgent_subfloor_boost_sats,
        urgent=urgent, foreign_p2a_in_mempool=foreign_p2a, has_rbf=has_rbf,
    )
    if max_bid < MIN_CLOSE_FEE_SATS or (has_rbf and max_bid < (int(prev_child_fee) + BIP125_MIN_RBF_DELTA)):
        return None
    free_sats = filter_reserve_safe_sats(conf_sats, c, urgent=urgent, stake_nah=stake_nah)
    return plan_optimal_1p1c_child(
        tx_parent, vault_priv32, rate, max_bid, MIN_CLOSE_FEE_SATS,
        prev_child_fee, active_ops, free_sats, is_rbf=has_rbf,
        min_relay_feerate=c.relay_feerate_floor(),
    )


def _append_boost_sat_input(inputs, dummy_wits, extra_sat_utxo, extra_sat_priv32, default_spk):
    if extra_sat_utxo is None:
        return 0, "", default_spk
    if extra_sat_priv32 is None:
        raise ValueError("Priority fee-bump coin signing key is required")
    e_tx, e_vo, extra_sats = _parse_fee_coin_triple(
        extra_sat_utxo[0], extra_sat_utxo[1], extra_sat_utxo[2], "Priority fee-bump coin"
    )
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
    int_spk = dest_spk if internal_dest else None
    tot_in_sats = int(base_sats) + int(extra_sats)
    max_vb_limit = MAX_TRUC_CHILD_VBYTES if int(version) == TRUC_TX_VERSION else 100_000

    def _build_outs(with_sat_chg, nah_sats_val, sat_chg_val):
        if tot_nah > 0:
            outs, edicts = init_optional_nah_outputs(True)
            append_nah_output(outs, edicts, nah_sats_val, dest_spk, tot_nah)
            if with_sat_chg:
                append_nah_output(outs, edicts, sat_chg_val, extra_spk, 0)
            outs[0] = (0, build_nah_runestone_spk(edicts, len(outs)))
            return outs
        return [(sat_chg_val, dest_spk)]

    if tot_nah > 0 and extra_sats > 0:
        probe_outs = _build_outs(True, carrier_fl, INTERNAL_CARRIER_SATS)
        vb2 = compute_tx_vsize(version, inputs, probe_outs, dummy_wits, locktime)
        if vb2 <= max_vb_limit:
            fee2 = estimate_guard_sweep_fee(rate, vb2, min_total_fee_sats, min_relay_feerate)
            chg2 = tot_in_sats - carrier_fl - fee2
            if chg2 >= INTERNAL_CARRIER_SATS and (
                max_boost_sats is None or max(0, extra_sats - chg2) <= int(max_boost_sats)
            ):
                final_outs = _build_outs(True, carrier_fl, chg2)
                verify_nah_conservation_gate(final_outs, tot_nah, internal_spk=int_spk)
                return final_outs, vb2, fee2, nah_out_meta(1, tot_nah, carrier_fl), sat_out_meta(2, chg2)

    probe1 = _build_outs(False, carrier_fl, carrier_fl)
    vb1 = compute_tx_vsize(version, inputs, probe1, dummy_wits, locktime)
    if vb1 > max_vb_limit:
        raise ValueError("Recovery sweep transaction exceeds the Bitcoin priority-sweep size limit")
    fee1 = estimate_guard_sweep_fee(rate, vb1, min_total_fee_sats, min_relay_feerate)
    rem1 = tot_in_sats - fee1
    if rem1 < carrier_fl:
        raise ValueError("Recovery output BTC balance does not cover network fee and minimum payout floor")
    if extra_sats > 0 and max_boost_sats is not None:
        net_drain = extra_sats - (max(0, rem1 - carrier_fl) if internal_dest else 0)
        if net_drain > int(max_boost_sats):
            raise ValueError("Recovery priority fee bump exceeds maximum allowed fee-bump limit")

    final1 = _build_outs(False, rem1, rem1)
    if tot_nah > 0:
        verify_nah_conservation_gate(final1, tot_nah, internal_spk=int_spk)
        return final1, vb1, fee1, nah_out_meta(1, tot_nah, rem1), None
    return final1, vb1, fee1, None, sat_out_meta(0, rem1)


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
    return _sign_and_pack_recovery_sweep(
        ver_i, inputs, [[b"\x00" * 64, *wit_tail]], int(locktime), int(s_i), int(n_i),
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
    """Builds a 0-wait keypath confiscation sweep (v3 on 0-conf TRUC parents; v2 once confirmed) & wipes keys."""
    r_tx = parse_strict_hex(revoked_txid, 32, "Cancelled transaction ID").hex()
    if not targets:
        raise ValueError("At least one cancelled output is required for breach recovery")
    dest_spk = p2tr_spk(dest_pubkey32)
    tx_ver = 2 if bool(parent_confirmed) else TRUC_TX_VERSION

    breach_privs = []
    try:
        inputs = []
        base_sats = tot_nah = 0
        for tgt in targets:
            vo_i, s_i, n_i = _parse_sweep_output_triple(
                tgt["vout"], tgt["sats"], tgt.get("nah_amount", 0),
                "Cancelled", max_sats=MAX_SAFE_FEE_SATS * 200,
            )
            spk_b = bytes.fromhex(str(tgt["spk_hex"]).strip())
            mr_b = parse_strict_hex(tgt["merkle_root_hex"], 32, "Recovery script summary")
            b_priv = derive_taproot_breach_privkey(defender_priv32, rev_secret32, mr_b)
            breach_privs.append(b_priv)
            if p2tr_spk(xonly_pubkey_from_priv(b_priv)) != spk_b:
                raise ValueError("Derived breach recovery key does not match cancelled output address")
            inputs.append((r_tx, vo_i, s_i, spk_b, 0xFFFFFFFD))
            base_sats += s_i
            tot_nah += n_i

        return _sign_and_pack_recovery_sweep(
            tx_ver, inputs, [[b"\x00" * 64] for _ in inputs], 0, base_sats, tot_nah,
            dest_spk, feerate_sat_vb, min_total_fee_sats, extra_sat_utxo,
            extra_sat_priv32, internal_dest, max_boost_sats, min_relay_feerate,
            lambda outs, mid: [
                [schnorr_sign(sh32, b_priv)]
                for sh32, b_priv in zip(
                    compute_keypath_sighashes(
                        tx_ver, inputs, outs, end_index=len(breach_privs), midstate=mid
                    ),
                    breach_privs,
                )
            ],
        )
    finally:
        zero_wipe_bytes(*breach_privs)


def build_delayed_csv_sweep_tx(
    parent_txid, vout, out_sats, nah_amount, spk, leaf_script, ctrl_block,
    owner_priv32, dest_pubkey32, feerate_sat_vb, csv_blocks=CSV_EXIT_BLOCKS,
    min_total_fee_sats=0, extra_sat_utxo=None, extra_sat_priv32=None,
    internal_dest=True, max_boost_sats=None,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, tx_version=2,
):
    vo_i, s_i, n_i = _parse_sweep_output_triple(vout, out_sats, nah_amount, "Delayed")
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
    m = str(mode or "").strip().upper()
    if m not in ("SUCCESS", "TIMEOUT"):
        raise ValueError("Locked-payment sweep mode must be SUCCESS or TIMEOUT")

    vo_i, s_i, n_i = _parse_sweep_output_triple(
        htlc_meta["vout"], htlc_meta["sats"], htlc_meta["nah_amount"],
        "Locked-payment", min_nah=1,
    )
    if m == "SUCCESS":
        _, pre_b = verify_htlc_preimage(htlc_meta["payment_hash32"], preimage32)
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


def plan_managed_recovery_sweep_tx(
    feerate_sat_vb, min_fee, est_vbytes, stake_nah, base_sats,
    existing_ops, builder_fn, vault_priv32, cfg, *,
    is_breach=False, urgent_preimage=False, pick_sat_fn=None,
):
    """Attempts a self-funded recovery sweep first, falling back to a cap-checked Vault fee boost."""
    c = cfg_or_default(cfg)
    relay_fl = c.relay_feerate_floor()

    def _call_builder(extra_u=None, max_b=None):
        return builder_fn(
            feerate_sat_vb,
            min_total_fee_sats=min_fee,
            extra_sat_utxo=extra_u,
            extra_sat_priv32=(vault_priv32 if extra_u is not None else None),
            internal_dest=True,
            max_boost_sats=max_b,
            min_relay_feerate=relay_fl,
        )

    if not existing_ops:
        with contextlib.suppress(ValueError):
            return _call_builder(), None, "", ""

    req_fee = estimate_guard_sweep_fee(
        feerate_sat_vb, est_vbytes, min_total_fee_sats=min_fee, min_relay_feerate=relay_fl
    )
    urgent_here = bool(is_breach or urgent_preimage)
    newly_locked_op = ""
    if existing_ops:
        extra_utxo = existing_ops[0]
    else:
        eff_r = clamp_feerate(feerate_sat_vb, relay_fl)
        extra_in_fee = int(math.ceil(P2TR_INPUT_EST_VBYTES * eff_r))
        if not should_allow_guard_boost(
            stake_nah, base_sats, req_fee,
            min_economical_nahs=c.min_economical_sweep_nahs,
            max_urgent_boost_sats=c.max_urgent_subfloor_boost_sats,
            is_breach=is_breach, urgent_preimage=urgent_preimage,
            internal_dest=True, extra_input_fee_sats=extra_in_fee,
        ):
            return None, None, "", "DEFERRED_UNECONOMICAL"
        extra_utxo = pick_sat_fn(req_fee + extra_in_fee, urgent_here) if pick_sat_fn is not None else None
        if extra_utxo is None:
            return None, None, "", "DEFERRED_LOW_SATS"
        newly_locked_op = f"{extra_utxo[0]}:{extra_utxo[1]}"

    max_boost = compute_proportional_boost_cap(
        stake_nah,
        min_economical_nahs=c.min_economical_sweep_nahs,
        max_urgent_boost_sats=c.max_urgent_subfloor_boost_sats,
        urgent=urgent_here,
    )
    try:
        return _call_builder(extra_utxo, max_boost), extra_utxo, newly_locked_op, ""
    except ValueError:
        return None, None, "", "DEFERRED_LOW_SATS"


def extract_recycled_outputs_from_raw_tx(raw_tx_hex, vault_spk, max_nah_cap, exact_input_nah=True):
    """Extracts recycled Vault nah & plain-BTC outputs in exact ord edict order."""
    parsed = parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=True)
    outs = parsed["outputs"]
    v_spk, cap_n = bytes(vault_spk), max(0, int(max_nah_cap))

    rs = allocate_capped_runestone_outputs(
        outs, cap_n, exact_input_nah=exact_input_nah, taint_open_when_zero=False
    )
    tainted, rem_cap = rs["tainted_vouts"], cap_n
    v_nah_out = v_sat_out = None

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
                v_nah_out = nah_out_meta(idx, min(cap_n, credited), sats_i)
        elif raw_amt == 0 and idx not in tainted:
            if v_sat_out is None or sats_i > int(v_sat_out["sats_value"]):
                v_sat_out = sat_out_meta(idx, sats_i)

    return v_nah_out, v_sat_out


# === 3. VAULT PACKET SELECTOR, L1 CEREMONIES, OPENS, CLOSES & WITHDRAWALS ===
def select_vault_packets(
    rows, required_nah, max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW, raise_on_shortfall=True
):
    req = parse_strict_int(required_nah, "Required Vault nah", 1, MAX_CIRCULATING_NAHS)
    cap, pool = max(1, int(max_inputs)), list(rows or ())
    if not pool:
        if not raise_on_shortfall:
            return []
        raise ValueError("Station Vault liquidity is temporarily busy — retry in a few seconds")

    singles = [r for r in pool if _coin_nah(r) >= req]
    if singles:
        singles.sort(key=lambda r: (-int(r["confirmed_l1"]), _coin_nah(r), -_coin_sats(r)))
        return [singles[0]]

    pool.sort(key=lambda r: (int(r["confirmed_l1"]), _coin_nah(r), _coin_sats(r)), reverse=True)
    picked, acc = _accumulate_coins(pool, cap, _coin_nah, target=req)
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
    paid, vb = int(paid_fee_sats), max(1, int(vsize))
    relay_fl = clamp_feerate(min_relay_feerate)
    mem_fl = max(relay_fl, float(min_mempool_rate or relay_fl))
    req_fee = max(int(floor_sats), int(math.ceil(vb * max(mem_fl, float(half_hr_rate) * USER_FEE_JITTER_RATIO))))
    if paid < req_fee:
        raise ValueError(
            f"Bitcoin network fees rose while you were reviewing this {action_label} "
            f"(quoted {paid} sats, current minimum {req_fee} sats) — refresh your quote and confirm again"
        )
    return req_fee


def _plan_vault_nah_change_packets(v_list, target_nah, allow_multi_change=False):
    v_in_nah, v_in_sats = _sum_nah(v_list), _sum_sats(v_list)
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


def pack_ceremony_io(plan_dict):
    return (
        [[t, int(v), int(val), bytes(spk).hex(), int(sq)] for t, v, val, spk, sq in plan_dict["inputs"]],
        [[int(val), bytes(spk).hex()] for val, spk in plan_dict["outputs"]],
    )


def _append_vault_nah_change_outputs(outputs, edicts, chg_amts, vault_spk):
    return [
        nah_out_meta(
            append_nah_output(outputs, edicts, INTERNAL_CARRIER_SATS, vault_spk, c_amt),
            c_amt, INTERNAL_CARRIER_SATS,
        )
        for c_amt in chg_amts
    ]


def _accrete_first_nah_carrier(outputs, v_chg_outs, extra_sats, vault_spk):
    vo_first = int(v_chg_outs[0]["vout"])
    new_carrier = INTERNAL_CARRIER_SATS + int(extra_sats)
    outputs[vo_first] = (new_carrier, vault_spk)
    v_chg_outs[0]["sats_value"] = new_carrier


def _plan_two_pass_vault_sat_change_v2(
    inputs, base_outs, vault_spk, avail_sats, rate, *,
    min_fee_sats=MIN_CLOSE_FEE_SATS, min_vault_sat_change=0,
    min_peel_sats=INTERNAL_CARRIER_SATS, max_fee_sats=None,
    edicts=None, v_chg_outs=(), reserve_err="Vault BTC reserve shortfall",
    fee_err="Vault BTC fee shortfall",
):
    avail = int(avail_sats)
    min_chg = max(0, int(min_vault_sat_change))
    peel_fl = max(INTERNAL_CARRIER_SATS, min_chg, int(min_peel_sats))

    def _make_outs(extra_sat_val=None):
        outs = list(base_outs)
        if extra_sat_val is not None:
            outs.append((int(extra_sat_val), vault_spk))
        if edicts is not None:
            outs[0] = (0, build_nah_runestone_spk(edicts, len(outs)))
        return outs

    probe_chg = _make_outs(INTERNAL_CARRIER_SATS)
    vb_chg, fee_chg = _estimate_v2_keypath_vsize_and_fee(inputs, probe_chg, rate, min_fee_sats)
    rem_chg = avail - fee_chg
    if rem_chg >= peel_fl and (max_fee_sats is None or fee_chg <= int(max_fee_sats)):
        outputs = list(probe_chg)
        outputs[-1] = (rem_chg, vault_spk)
        return outputs, vb_chg, fee_chg, sat_out_meta(len(outputs) - 1, rem_chg)

    if min_chg > 0:
        raise ValueError(reserve_err)
    outputs = _make_outs(None)
    vb_no, fee_no = _estimate_v2_keypath_vsize_and_fee(inputs, outputs, rate, min_fee_sats)
    if avail < fee_no:
        raise ValueError(fee_err)
    leftover = avail - fee_no
    if leftover > 0 and v_chg_outs:
        _accrete_first_nah_carrier(outputs, v_chg_outs, leftover, vault_spk)
        eff_fee = fee_no
    else:
        eff_fee = avail
    if max_fee_sats is not None and eff_fee > int(max_fee_sats):
        raise ValueError(fee_err)
    return outputs, vb_no, eff_fee, None


def _plan_runestone_vault_outputs_v2(
    inputs, chg_amts, vault_spk, avail_sats, rate, total_in_nah, *,
    lead_out=None, min_fee_sats=MIN_CLOSE_FEE_SATS, min_vault_sat_change=0,
    min_peel_sats=INTERNAL_CARRIER_SATS, max_fee_sats=None,
    reserve_err="Vault BTC reserve shortfall", fee_err="Vault BTC fee shortfall",
):
    base_outs, edicts = init_optional_nah_outputs(True)
    if lead_out is not None:
        append_nah_output(base_outs, edicts, lead_out[0], lead_out[1], lead_out[2])
    v_chg_outs = _append_vault_nah_change_outputs(base_outs, edicts, chg_amts, vault_spk)
    outputs, vsize, eff_fee, v_sat_out = _plan_two_pass_vault_sat_change_v2(
        inputs, base_outs, vault_spk, avail_sats, rate,
        min_fee_sats=min_fee_sats,
        min_vault_sat_change=min_vault_sat_change,
        min_peel_sats=min_peel_sats,
        max_fee_sats=max_fee_sats,
        edicts=edicts, v_chg_outs=v_chg_outs,
        reserve_err=reserve_err, fee_err=fee_err,
    )
    verify_nah_conservation_gate(outputs, total_in_nah, internal_spk=vault_spk)
    return outputs, vsize, eff_fee, v_chg_outs, v_sat_out


def build_user_funded_vault_ceremony_tx(
    v_list, u_inputs, pk_user32, vault_pubkey32, *,
    vault_target_nah, primary_out_sats, primary_out_spk,
    fee_sats, min_fee_sats, station_fee_sats, max_station_fee_sats,
    station_fee_label, shortfall_label, user_sats_err, fee_label,
    allow_multi_change=False, include_user_nah=False, user_nah_deposit=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    """Shared carrier-accreting builder for user-fee-funded Vault withdrawals & shared 2-of-2 opens."""
    fee_i = parse_strict_int(fee_sats, "Bitcoin network fee", min_fee_sats, MAX_SAFE_FEE_SATS)
    st_fee = validate_ceremony_fee_sats(station_fee_sats, station_fee_label, max_station_fee_sats)
    peel_min = max(INTERNAL_CARRIER_SATS, int(peel_threshold_sats))
    user_spk, vault_spk = p2tr_spk(pk_user32), p2tr_spk(vault_pubkey32)

    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = require_vault_nah_change_packets(
        v_list, vault_target_nah, allow_multi_change=allow_multi_change,
        shortfall_label=shortfall_label,
    )
    u_in_sats = _sum_sats(u_inputs)
    u_dep_nah = int(user_nah_deposit) if include_user_nah else 0
    u_in_nah = sum(int(u.get("nah_amount", 0)) for u in u_inputs) if include_user_nah else 0
    if include_user_nah and u_in_nah < u_dep_nah:
        raise ValueError("Selected wallet coins do not cover your nah deposit")

    u_chg_nah = u_in_nah - u_dep_nah
    u_rem_sats = u_in_sats - int(primary_out_sats) - (EXTERNAL_CARRIER_SATS if u_chg_nah > 0 else 0) - st_fee - fee_i
    if u_rem_sats < 0:
        raise ValueError(user_sats_err)

    inputs, _, _ = pack_ceremony_inputs(v_list, vault_spk, u_inputs, user_spk)
    outputs, edicts = init_optional_nah_outputs(True)
    append_nah_output(outputs, edicts, primary_out_sats, bytes(primary_out_spk), u_dep_nah + int(vault_target_nah))
    if u_chg_nah > 0:
        append_nah_output(outputs, edicts, EXTERNAL_CARRIER_SATS, user_spk, u_chg_nah)

    v_chg_outs = _append_vault_nah_change_outputs(outputs, edicts, chg_amts, vault_spk)
    v_recycle_sats = (v_in_sats - v_nah_carriers) + st_fee
    user_paid_fee = fee_i + (0 if u_rem_sats >= EXTERNAL_CARRIER_SATS else u_rem_sats)
    eff_fee, v_sat_out = user_paid_fee, None

    if v_recycle_sats >= (peel_min if v_chg_outs else INTERNAL_CARRIER_SATS):
        v_sat_out = sat_out_meta(len(outputs), v_recycle_sats)
        outputs.append((v_recycle_sats, vault_spk))
    elif v_chg_outs:
        if v_recycle_sats > 0:
            _accrete_first_nah_carrier(outputs, v_chg_outs, v_recycle_sats, vault_spk)
    else:
        eff_fee += v_recycle_sats

    if u_rem_sats >= EXTERNAL_CARRIER_SATS:
        outputs.append((u_rem_sats, user_spk))

    outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))
    verify_nah_conservation_gate(outputs, v_in_nah + u_in_nah, internal_spk=vault_spk)

    sh_all = [sh.hex() for sh in compute_keypath_sighashes(2, inputs, outputs)]
    txid, unsigned_hex, vsize = serialize_unsigned_keypath_tx(2, inputs, outputs)
    assert_min_relay_fee(user_paid_fee, vsize, min_relay_feerate, fee_label)

    v_cnt = len(v_list)
    return {
        "txid": txid,
        "unsigned_hex": unsigned_hex,
        "inputs": inputs,
        "outputs": outputs,
        "vsize": vsize,
        "effective_fee_sats": eff_fee,
        "user_paid_fee_sats": user_paid_fee,
        "station_fee_sats": st_fee,
        "sighashes_vault": sh_all[:v_cnt],
        "sighashes_user": sh_all[v_cnt:],
        "vault_nah_change_outputs": v_chg_outs,
        "vault_sat_recycle_output": v_sat_out,
    }


def build_dual_funding_open_tx(
    verified_u_ins, v_list, pk_user32, channel_pubkey32, vault_pubkey32,
    u_nah, g_nah, ch_sats, fee_sats, station_fee_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    u_nah_i = parse_strict_int(u_nah, "Your nah deposit", 0, MAX_CIRCULATING_NAHS)
    g_nah_i = parse_strict_int(g_nah, "Requested receiving room", 1, MAX_CIRCULATING_NAHS)
    ch_sats_i = parse_strict_int(ch_sats, "Account BTC deposit", MIN_CHANNEL_SATS, MAX_CHANNEL_FUNDING_SATS)
    _, funding_spk, _ = derive_2of2_funding_output(pk_user32, channel_pubkey32)

    res = build_user_funded_vault_ceremony_tx(
        v_list, verified_u_ins, pk_user32, vault_pubkey32,
        vault_target_nah=g_nah_i,
        primary_out_sats=ch_sats_i,
        primary_out_spk=funding_spk,
        fee_sats=fee_sats,
        min_fee_sats=MIN_CLOSE_FEE_SATS,
        station_fee_sats=station_fee_sats,
        max_station_fee_sats=MAX_DUAL_OPEN_FEE_SATS,
        station_fee_label="Account opening service fee",
        shortfall_label="requested receiving room",
        user_sats_err="Selected wallet coins do not cover account BTC deposit plus fees",
        fee_label="Account open",
        allow_multi_change=False,
        include_user_nah=True,
        user_nah_deposit=u_nah_i,
        min_relay_feerate=min_relay_feerate,
        peel_threshold_sats=peel_threshold_sats,
    )
    v_chg_outs = res.pop("vault_nah_change_outputs")
    res["sighashes_station"] = res.pop("sighashes_vault")
    res["vault_nah_change_output"] = v_chg_outs[0] if v_chg_outs else None
    return res


def build_cooperative_close_tx(
    funding_txid, funding_vout, funding_sats, pk_user32, channel_pubkey32,
    vault_pubkey32, user_nah, station_nah, fee_sats, station_fee_sats=0,
    allow_mismatched_refund=False, internal_station_payout=True,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    f_tx, f_vo, f_sats, u_nah, st_nah = parse_2of2_funding_and_balances(
        funding_txid, funding_vout, funding_sats, user_nah, station_nah,
        INTERNAL_CARRIER_SATS, "Account BTC balance",
    )
    fee_i = parse_strict_int(fee_sats, "Bitcoin network fee", MIN_CLOSE_FEE_SATS, MAX_SAFE_FEE_SATS)
    st_fee = validate_ceremony_fee_sats(station_fee_sats, "Account close service fee", MAX_L1_EXIT_FEE_SATS)
    peel_min = max(INTERNAL_CARRIER_SATS, int(peel_threshold_sats))

    tot_nah = u_nah + st_nah
    if tot_nah == 0 and not allow_mismatched_refund:
        raise ValueError("Account nah balance must be greater than zero")

    _, funding_spk, _ = derive_2of2_funding_output(pk_user32, channel_pubkey32)
    user_spk, vault_spk = p2tr_spk(pk_user32), p2tr_spk(vault_pubkey32)

    st_nah_sats = ((INTERNAL_CARRIER_SATS if internal_station_payout else EXTERNAL_CARRIER_SATS) if st_nah > 0 else 0)
    st_fee_sats = clamp_carrier_fee_sats(st_fee)
    min_u_sats = EXTERNAL_CARRIER_SATS if (u_nah > 0 or st_nah == 0) else 0
    u_sats = f_sats - st_nah_sats - st_fee_sats - fee_i
    if u_sats < min_u_sats:
        raise ValueError("Account BTC balance does not cover close network fee and minimum payout floor")

    outputs, edicts = init_optional_nah_outputs(tot_nah > 0)
    eff_fee = fee_i
    if u_sats >= EXTERNAL_CARRIER_SATS:
        append_nah_output(outputs, edicts, u_sats, user_spk, u_nah)
    else:
        eff_fee += u_sats

    v_nah_out = v_sat_out = None
    piggyback_close_fee = bool(internal_station_payout and st_nah > 0 and 0 < st_fee_sats < peel_min)
    if st_nah > 0:
        out_st_sats = st_nah_sats + (st_fee_sats if piggyback_close_fee else 0)
        vo_sn = append_nah_output(outputs, edicts, out_st_sats, vault_spk, st_nah)
        v_nah_out = nah_out_meta(vo_sn, st_nah, out_st_sats)

    if st_fee_sats > 0 and not piggyback_close_fee:
        vo_sf = append_nah_output(outputs, edicts, st_fee_sats, vault_spk, 0)
        v_sat_out = sat_out_meta(vo_sf, st_fee_sats)

    base_tx = finalize_2of2_spend_tx(
        2, f_tx, f_vo, f_sats, funding_spk, outputs, edicts,
        tot_nah, (vault_spk if internal_station_payout else None),
    )
    assert_min_relay_fee(eff_fee, base_tx["vsize"], min_relay_feerate, "Close")

    return {
        **base_tx,
        "effective_fee_sats": eff_fee,
        "station_fee_sats": st_fee_sats,
        "vault_nah_recycle_output": v_nah_out,
        "vault_sat_fee_output": v_sat_out,
    }


def assemble_vault_and_user_signed_tx(
    raw_inputs, raw_outputs, sh_vault, sh_user, raw_user_sigs,
    vault_priv32, expected_txid, *, sig_label, mismatch_err,
    pk_user32=None, vault_pubkey32=None,
):
    if not isinstance(raw_user_sigs, list) or len(raw_user_sigs) != len(sh_user) or not sh_user:
        raise ValueError(f"Expected {len(sh_user)} {sig_label[0].lower() + sig_label[1:]}s")
    ins = [(t, int(v), int(val), bytes.fromhex(spk_h), int(sq)) for t, v, val, spk_h, sq in raw_inputs]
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
    return bool(chg_amts) and (max(0, v_in_sats - v_nah_carriers) + st_f) >= peel_min


def estimate_l1_ceremony_fee_quote(
    rail, feerate_sat_vb, vault_input_count=1, user_input_count=1,
    has_station_nah=True, station_fee_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, peel_sat_output=False,
):
    r = str(rail or "").strip().upper()
    v_ins, u_ins = max(1, int(vault_input_count)), max(1, int(user_input_count))
    st_f, peel = max(0, int(station_fee_sats)), (1 if bool(peel_sat_output) else 0)
    rate = clamp_feerate(feerate_sat_vb, min_relay_feerate, default=1.5)

    if r == "DUAL_OPEN":
        n_ins, n_outs, floor_s = v_ins + u_ins, 4 + peel, MIN_CLOSE_FEE_SATS
    elif r in ("POCKET_WITHDRAW", "SPONSORED_WITHDRAW"):
        chg_pkts = 2 if v_ins >= 2 else 1
        extra_outs = (2 + peel) if r == "POCKET_WITHDRAW" else 3
        n_ins, n_outs, floor_s = v_ins + u_ins, extra_outs + chg_pkts, MIN_WITHDRAW_FEE_SATS
    elif r == "COOP_CLOSE":
        n_ins, floor_s = 1, MIN_CLOSE_FEE_SATS
        if has_station_nah:
            n_outs = 2 + (1 if (peel and st_f >= INTERNAL_CARRIER_SATS) else 0)
        else:
            n_outs = 1 + (1 if st_f >= INTERNAL_CARRIER_SATS else 0)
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


def quote_peeled_ceremony(
    rail, half_rate, relay_fl, peel_min, summary_nah, *,
    v_list=(), target_nah=0, st_fee=0, u_ins=1, has_station_nah=True,
):
    peels = will_ceremony_peel_sats(
        rail, v_list, target_nah=target_nah,
        station_fee_sats=st_fee, peel_threshold_sats=peel_min,
    )
    est = estimate_l1_ceremony_fee_quote(
        rail, half_rate,
        vault_input_count=max(1, len(v_list)),
        user_input_count=u_ins,
        has_station_nah=has_station_nah,
        station_fee_sats=st_fee,
        min_relay_feerate=relay_fl,
        peel_sat_output=peels,
    )
    return {
        **est,
        "station_fee_sats": int(st_fee),
        "fee_summary": compute_fee_summary(
            summary_nah, 0, est["recommended_fee_sats"], st_fee, rail
        ),
    }


def verify_and_extract_l1_deposit_tx(
    raw_hex, dep_vout, amount_nah, vault_pubkey32,
    current_height=0, current_time=0, parsed_tx=None,
):
    amt = parse_strict_int(amount_nah, "Deposit amount", 1, MAX_CIRCULATING_NAHS)
    parsed, vo, sats_i = verify_l1_funding_output_tx(
        raw_hex, dep_vout, p2tr_spk(vault_pubkey32),
        expected_nah=amt, min_sats=INTERNAL_CARRIER_SATS,
        current_height=current_height, current_time=current_time,
        parsed_tx=parsed_tx, label="Deposit transaction",
        vout_label="Deposit output number",
        spk_err="Deposit output does not pay this Station's Vault address",
    )
    return {
        "txid": parsed["txid"],
        "vout": vo,
        "amount_nah": amt,
        "sats_value": sats_i,
        "inputs": parsed["inputs"],
        "input0_txid": parsed["inputs"][0][0],
        "input0_vout": int(parsed["inputs"][0][1]),
    }


def find_verified_deposit_owner_input(
    raw_tx_hex, pk_depositor32, prevouts, parsed_tx=None, *,
    forbidden_input_spks=(), input_nahs=None, expected_nah=0,
):
    """Rejects Station-owned or hijacked multi-party PSBT inputs & verifies depositor Schnorr sig."""
    parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=False)
    ins_raw = parsed["inputs"]
    if len(prevouts) != len(ins_raw):
        raise ValueError("Deposit input coin count mismatch")
    forbidden_set = {P2A_SPK, BEACON_SPK} | {
        bytes(s) for s in (forbidden_input_spks or ()) if s
    }
    target_spk = p2tr_spk(pk_depositor32)
    full_ins, distinct_spks = [], set()
    for i, (in_tx, in_vo, seq) in enumerate(ins_raw):
        p_sats, p_spk = int(prevouts[i][0]), bytes(prevouts[i][1])
        if p_spk in forbidden_set:
            raise ValueError(
                f"Deposit transaction input {in_tx}:{int(in_vo)} belongs to the Station Vault or a 2-of-2 account"
            )
        distinct_spks.add(p_spk)
        full_ins.append((in_tx, int(in_vo), p_sats, p_spk, int(seq)))
    mid = TapSighashMidstate(parsed["version"], full_ins, parsed["outputs"], parsed["locktime"])

    verified_hits = []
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
            verified_hits.append((idx, in_tx, int(in_vo)))

    if not verified_hits:
        raise ValueError("Deposit transaction must spend at least one coin signed by your wallet address")
    if len(distinct_spks) > 1:
        if input_nahs is None or len(input_nahs) != len(full_ins):
            raise ValueError(
                "Multi-party deposit transaction requires confirmed nah input verification"
            )
        signed_nah = sum(max(0, int(input_nahs[i])) for i, _, _ in verified_hits)
        if signed_nah < max(1, int(expected_nah or 1)):
            raise ValueError(
                "Multi-party deposit must be registered by the wallet funding the deposited nah amount"
            )
    return verified_hits[0]


def build_vault_withdraw_tx(
    v_list, verified_u_sats, pk_user32, vault_pubkey32,
    amount_nah, fee_sats, station_fee_sats=0,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    amt = parse_strict_int(amount_nah, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
    return build_user_funded_vault_ceremony_tx(
        v_list, verified_u_sats, pk_user32, vault_pubkey32,
        vault_target_nah=amt,
        primary_out_sats=EXTERNAL_CARRIER_SATS,
        primary_out_spk=p2tr_spk(pk_user32),
        fee_sats=fee_sats,
        min_fee_sats=MIN_WITHDRAW_FEE_SATS,
        station_fee_sats=station_fee_sats,
        max_station_fee_sats=MAX_L1_EXIT_FEE_SATS,
        station_fee_label="Bitcoin withdrawal service fee",
        shortfall_label="withdrawal amount",
        user_sats_err="Selected BTC fee coins do not cover withdrawal output and network fees",
        fee_label="Withdrawal",
        allow_multi_change=True,
        min_relay_feerate=min_relay_feerate,
        peel_threshold_sats=peel_threshold_sats,
    )


def verify_and_assemble_signed_withdrawal(w_snap, body, vault_priv32, vault_pubkey32):
    require_json_dict(body, "Withdrawal confirmation")
    return assemble_vault_and_user_signed_tx(
        json_loads_or(w_snap["inputs_json"], []),
        json_loads_or(w_snap["outputs_json"], []),
        json_loads_or(w_snap["sighashes_vault_json"], []),
        json_loads_or(w_snap["sighashes_user_json"], []),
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
    min_coin_sats = max(INTERNAL_CARRIER_SATS, _p2tr_input_yield_floor(rate))
    viable = [dict(s) for s in free_sats if _coin_sats(s) >= min_coin_sats]
    if not viable:
        return []

    usable_tot = _sum_sats(free_sats)

    def _fits(cand_list):
        est = estimate_l1_ceremony_fee_quote(
            "SPONSORED_WITHDRAW", rate, vault_input_count=v_cnt,
            user_input_count=len(cand_list), min_relay_feerate=min_relay_feerate,
        )
        return check_vault_sat_spend_floors(
            EXTERNAL_CARRIER_SATS + int(est["recommended_fee_sats"]),
            usable_tot, protected_sat_floor,
            picked_sats=_sum_sats(cand_list),
            total_vault_bond_sats=total_vault_bond_sats,
            min_peer_bond_sats=min_peer_bond_sats,
        )[0]

    for single in sorted(viable, key=_coin_sats):
        if _fits([single]):
            return [single]

    picked = []
    for coin in sorted(viable, key=_coin_sats, reverse=True):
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
    inputs, spent_nah_ops, spent_sat_ops = pack_ceremony_inputs(
        v_list, vault_spk, sat_pick, vault_spk
    )
    avail_for_fee_and_chg = (v_in_sats - v_nah_carriers) + _sum_sats(sat_pick) - EXTERNAL_CARRIER_SATS
    outputs, vsize, eff_fee, v_chg_outs, v_sat_out = _plan_runestone_vault_outputs_v2(
        inputs, chg_amts, vault_spk, avail_for_fee_and_chg, rate, v_in_nah,
        lead_out=(EXTERNAL_CARRIER_SATS, user_spk, amt),
        min_fee_sats=MIN_WITHDRAW_FEE_SATS,
        min_vault_sat_change=min_vault_sat_change,
        reserve_err="Not enough spare BTC fee sats above protected Vault reserve",
        fee_err="Not enough spare BTC fee sats to cover network fee",
    )
    return {
        "inputs": inputs,
        "outputs": outputs,
        "vsize": int(vsize),
        "effective_fee_sats": int(eff_fee),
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
    if not v_list or not sat_pick or int(amount_nah or 0) <= 0:
        return None
    min_chg = compute_required_vault_sat_change(
        _sum_sats(sat_pick), usable_sats, protected_sat_floor,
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
        "estimated_vsize": plan["vsize"],
        "recommended_fee_sats": plan["effective_fee_sats"],
        "min_vault_sat_change": min_chg,
    }


def price_sponsored_vault_exit(
    free_sats, v_list, vault_pubkey32, amt, half_rate, cfg, *,
    surge_bps=SURGE_BASE_BPS, total_vault_bond_sats=None, strict_errors=False,
):
    """Selects spare Vault fee inputs & computes exact zero-BTC withdrawal nah pricing."""
    c = cfg_or_default(cfg)
    relay_fl = c.relay_feerate_floor()
    prot_fl = c.protected_vault_sat_floor()
    exit_fee = c.effective_pocket_exit_fee_sats()
    min_bond_s = int(c.min_peer_bond_sats) if total_vault_bond_sats is not None else 0
    u_tot_sats = _sum_sats(free_sats)

    can_try = bool(
        int(c.sponsored_nah_per_ksat) > 0
        and float(half_rate) <= float(c.sponsored_max_feerate)
        and v_list
    )
    sat_pick = (
        select_sponsored_sat_inputs(
            free_sats, v_list, half_rate,
            min_relay_feerate=relay_fl,
            protected_sat_floor=prot_fl,
            total_vault_bond_sats=total_vault_bond_sats,
            min_peer_bond_sats=min_bond_s,
        )
        if can_try else []
    )
    if strict_errors and not sat_pick:
        raise ValueError(
            "Station spare BTC fee reserve is temporarily low — attach a BTC fee coin or retry shortly"
        )

    exact_est = (
        estimate_exact_sponsored_withdraw_fee_sats(
            v_list, sat_pick, vault_pubkey32, amt, half_rate,
            usable_sats=u_tot_sats,
            protected_sat_floor=prot_fl,
            total_vault_bond_sats=total_vault_bond_sats,
            min_peer_bond_sats=min_bond_s,
            min_relay_feerate=relay_fl,
        )
        if sat_pick else None
    )
    if strict_errors and exact_est is None:
        raise ValueError("Station spare BTC fee reserve cannot cover this zero-BTC withdrawal right now")

    rec_fee = (
        int(exact_est["recommended_fee_sats"])
        if exact_est is not None
        else int(estimate_l1_ceremony_fee_quote(
            "SPONSORED_WITHDRAW", half_rate,
            vault_input_count=max(1, len(v_list)),
            user_input_count=1,
            min_relay_feerate=relay_fl,
        )["recommended_fee_sats"])
    )
    spons_q = compute_sponsored_exit_quote(
        rec_fee, exit_fee,
        (c.sponsored_nah_per_ksat if exact_est is not None else 0),
        u_tot_sats, prot_fl,
        surge_bps=surge_bps,
        picked_sats=_sum_sats(sat_pick),
        total_vault_bond_sats=total_vault_bond_sats,
        min_peer_bond_sats=min_bond_s,
    )
    if strict_errors and not spons_q["available"]:
        raise ValueError("Zero-BTC withdrawal is temporarily unavailable to protect Station Vault reserves")
    return sat_pick, exact_est, rec_fee, spons_q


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
    txid, raw_hex, _ = sign_vault_keypath_tx(
        2, plan.pop("inputs"), plan.pop("outputs"), vault_priv32
    )
    return {"txid": txid, "raw_hex": raw_hex, **plan}


# === 4. SELF-FUNDING SPLITS, FANOUTS, CONSOLIDATIONS, SWEEPS & BEACONS ===
def pack_treasury_meta_json(nah_inputs=(), sat_inputs=()):
    return compact_json({
        "nah_inputs": [pack_vault_input_meta(v) for v in (nah_inputs or ())],
        "sats": [pack_sat_input_meta(s) for s in (sat_inputs or ())],
    })


def unpack_vault_tx_commit_plan(plan):
    tx_l = str(plan["txid"]).strip().lower()
    spent_ops = list(plan.get("spent_outpoints") or ())
    nah_outs = list(plan.get("split_packets") or ()) + [
        plan[k] for k in ("nah_change_output", "merged_nah_packet") if isinstance(plan.get(k), dict)
    ]
    swept_n = max(0, int(plan.get("swept_nah", 0)))
    swept_s = max(0, int(plan.get("swept_sats", 0))) + max(0, int(plan.get("cold_nah_carrier_sats", 0)))
    fee_s = max(0, int(plan.get("fee_sats", 0)))
    return {
        "txid": tx_l,
        "raw_hex": str(plan.get("raw_hex", "")),
        "spent_ops": spent_ops,
        "parent_outpoint": (spent_ops[0] if spent_ops else ""),
        "nah_outputs": nah_outs,
        "sat_change_output": plan.get("sat_change_output"),
        "sat_outputs": list(plan.get("sat_outputs") or ()),
        "swept_nah": swept_n,
        "swept_sats": swept_s,
        "fee_sats": fee_s,
    }


def extract_busy_vault_outpoints(
    withdrawal_rows, open_draft_jsons, mempool_vtx_rows, packed_boost_strs=()
):
    """Collects lowercase outpoints reserved across in-flight withdrawals, opens, upkeep & boosts."""
    busy = set()

    def _add_op(raw_op):
        s = str(raw_op or "").strip().lower()
        if s:
            busy.add(s)

    for r in (withdrawal_rows or ()):
        for col in r:
            for op in json_loads_or(col, ()):
                _add_op(op)

    for raw_d in (open_draft_jsons or ()):
        d = json_loads_or(raw_d, None)
        if isinstance(d, dict):
            v_ops = d.get("vault_outpoints")
            if v_ops:
                for op in v_ops:
                    _add_op(op)
            else:
                for m in (d.get("vault_inputs_meta") or ()):
                    if isinstance(m, dict):
                        _add_op(m.get("outpoint"))

    for r in (mempool_vtx_rows or ()):
        if r[0] and ":" in r[0]:
            _add_op(r[0])
        nah_metas, sat_metas = unpack_treasury_meta_json(r[1])
        for it in (*nah_metas, *sat_metas):
            _add_op(it.get("outpoint"))

    for raw_col in (packed_boost_strs or ()):
        for s_tx, s_vo, _ in parse_packed_sat_ops(raw_col):
            busy.add(f"{s_tx}:{s_vo}")
    return busy


def any_candidate_json_matches_txid(raw_jsons, target_txid):
    clean_tx = clean_hex64(target_txid)
    if not clean_tx:
        return False
    return any(
        c["txid"] == clean_tx
        for raw_j in (raw_jsons or ())
        for c in parse_change_candidates_json(raw_j)
    )


def collect_reorg_channel_txids(ch_row, rev_rows):
    txids = set()
    for col in ("closing_txid", "station_delayed_swept_txid", "htlc_swept_txid"):
        tx_l = clean_hex64(ch_row[col])
        if tx_l:
            txids.add(tx_l)
    for col in ("closing_sat_change_json", "station_delayed_changes_json", "htlc_changes_json"):
        txids.update(c["txid"] for c in parse_change_candidates_json(ch_row[col]))
    for rev in (rev_rows or ()):
        r_tx = clean_hex64(rev[0])
        if r_tx:
            txids.add(r_tx)
        txids.update(c["txid"] for c in parse_change_candidates_json(rev[1]))
    return txids


def interleave_bond_utxo_hints(v_ops, s_ops, limit=MAX_BOND_UTXO_HINTS):
    cap = max(1, min(MAX_BOND_UTXO_HINTS, int(limit)))
    v_list = list(v_ops or ())
    half = (cap + 1) // 2
    return append_unique_urls(v_list[:half], (*(s_ops or ()), *v_list[half:]), max_total=cap)


def pack_station_dashboard_stats(
    *, eff_v, tot_l, u_sats, mem_sats, acc_sats, b_sats, conf_v_cnt, s_cnt,
    act_ch, ch_st_nahs, active_pockets, new_pocket_floor_nah, ver_peers,
    act_bridges, por_headroom, tr_30d, vtx_miner_30d, spons_row, m_row,
    surge_bps, st_code, st_note, initial_funding_needed, bond_hints,
    vault_address="",
):
    miner_30d = (
        int(vtx_miner_30d)
        + int(spons_row[0]) * EXTERNAL_CARRIER_SATS
        + int(spons_row[1])
    )
    out = {
        "vault_nahs": int(eff_v),
        "pocket_liabilities_nahs": int(tot_l),
        "free_unallocated_nahs": max(0, int(eff_v) - int(tot_l)),
        "channel_station_nahs": int(ch_st_nahs),
        "usable_sats": int(u_sats),
        "trusted_mempool_sats": int(mem_sats),
        "accreted_carrier_sats": int(acc_sats),
        "confirmed_bond_sats": int(b_sats),
        "confirmed_vault_packets": int(conf_v_cnt),
        "confirmed_sat_utxos": int(s_cnt),
        "active_channels": int(act_ch),
        "active_pockets": int(active_pockets),
        "effective_new_pocket_floor_nah": new_pocket_floor_nah,
        "verified_peer_stations": int(ver_peers),
        "active_bridge_quotes": int(act_bridges),
        "por_lease_headroom": dict(por_headroom),
        "transfers_30d_count": int(tr_30d[0]),
        "volume_30d_nah": int(tr_30d[1]),
        "earned_operator_fees_30d_nah": int(tr_30d[2]),
        "earned_ceremony_sats_30d": int(tr_30d[3]),
        "vault_miner_fees_30d_sats": miner_30d,
        **{k: (int(m_row[k]) if m_row else 0) for k in _LIFETIME_METRIC_KEYS},
        "announced_beacon_url": str(m_row["announced_beacon_url"] or "") if m_row else "",
        "sponsored_surge_bps": int(surge_bps),
        "status": str(st_code),
        "status_note": str(st_note),
        "initial_funding_needed": bool(initial_funding_needed),
        "bond_utxo_hints": list(bond_hints),
    }
    if vault_address:
        out["vault_address"] = str(vault_address)
    return out


def split_even_with_lead_remainder(total, n_ways):
    base, rem = divmod(int(total), int(n_ways))
    amts = [base] * int(n_ways)
    amts[0] += rem
    return amts


def _pick_split_lump_and_ways(pool, target_count, key_fn, min_lump, min_each):
    target = max(1, int(target_count))
    if not pool or len(pool) >= target:
        return None, 0
    lump = max(pool, key=key_fn)
    val = key_fn(lump)
    if val < int(min_lump):
        return None, 0
    ways = min(MAX_SPLIT_PACKETS, target - len(pool) + 1, val // max(1, int(min_each)))
    return (lump, ways) if ways >= 2 else (None, 0)


def _pick_greedy_nah_packets(v_pool, target_nah, max_inputs):
    return _accumulate_coins(
        sorted(v_pool, key=lambda x: (_coin_nah(x), _coin_sats(x)), reverse=True),
        max(1, int(max_inputs)), _coin_nah, target=max(1, int(target_nah)),
    )[0]


def _pick_top_sat_coins(s_pool, max_slots, *, min_yield=0, target_sats=0):
    if max_slots <= 0 or not s_pool:
        return []
    return _accumulate_coins(
        sorted(s_pool, key=_coin_sats, reverse=True),
        max_slots, _coin_sats, target=target_sats, min_after_first=min_yield,
    )[0]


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
    return v_pool, s_pool, _sum_nah(v_pool), _sum_sats(s_pool)


def _try_build_vault_nah_reshape_tx(
    input_coins, pkt_amts, vault_spk, vault_priv32, rate, *,
    min_vault_sat_change=0, min_peel_sats=INTERNAL_CARRIER_SATS,
    max_fee_sats=None, single_packet_key="",
):
    tot_nah = sum(int(a) for a in pkt_amts)
    tot_in_sats = _sum_sats(input_coins)
    carriers_needed = len(pkt_amts) * INTERNAL_CARRIER_SATS
    if tot_in_sats <= carriers_needed:
        return None
    ins, spent_ops = pack_keypath_coin_inputs(input_coins, vault_spk)
    try:
        outs, _, fee, pkts, sat_chg = _plan_runestone_vault_outputs_v2(
            ins, pkt_amts, vault_spk, tot_in_sats - carriers_needed, rate, tot_nah,
            min_vault_sat_change=min_vault_sat_change,
            min_peel_sats=min_peel_sats,
            max_fee_sats=max_fee_sats,
        )
    except ValueError:
        return None
    pkt_kw = {single_packet_key: pkts[0]} if single_packet_key else {"split_packets": pkts}
    return _sign_and_pack_vault_v2_plan(
        ins, outs, spent_ops, fee, vault_priv32,
        sat_change_output=sat_chg, **pkt_kw,
    )


def _try_build_vault_sat_reshape_tx(
    sat_inputs, n_ways, min_dist_sats, usable_tot, cfg,
    rate, vault_spk, vault_priv32, total_vault_bond_sats,
):
    ins, spent_ops = pack_keypath_coin_inputs(sat_inputs, vault_spk)
    _, fee = _estimate_v2_keypath_vsize_and_fee(
        ins, [(INTERNAL_CARRIER_SATS, vault_spk)] * int(n_ways), rate
    )
    dist_sats = _sum_sats(sat_inputs) - fee
    if dist_sats < int(min_dist_sats):
        return None, ""
    if not check_vault_sat_spend_floors(
        fee, usable_tot, cfg.protected_vault_sat_floor(),
        total_vault_bond_sats=total_vault_bond_sats,
        min_peer_bond_sats=cfg.min_peer_bond_sats,
    )[0]:
        return None, ""
    amts = split_even_with_lead_remainder(dist_sats, n_ways)
    outputs = [(a, vault_spk) for a in amts]
    out_kw = (
        {"sat_change_output": sat_out_meta(0, dist_sats)}
        if int(n_ways) == 1
        else {"sat_outputs": [sat_out_meta(idx, a) for idx, a in enumerate(amts)]}
    )
    return (
        _sign_and_pack_vault_v2_plan(ins, outputs, spent_ops, fee, vault_priv32, **out_kw),
        pack_treasury_meta_json(sat_inputs=sat_inputs),
    )


def _build_cold_sweep_probe(
    inputs, picked_v_nah, swept_nah, chg_nah, cold_spk, vault_spk,
    include_cold_sats, include_vault_sat_chg, rate,
):
    has_rs = picked_v_nah > 0
    outs, edicts = init_optional_nah_outputs(has_rs)
    vo_cn = append_nah_output(outs, edicts, EXTERNAL_CARRIER_SATS, cold_spk, swept_nah) if swept_nah > 0 else -1
    vo_vn = append_nah_output(outs, edicts, INTERNAL_CARRIER_SATS, vault_spk, chg_nah) if chg_nah > 0 else -1
    vo_cs = append_nah_output(outs, edicts, EXTERNAL_CARRIER_SATS, cold_spk, 0) if include_cold_sats else -1
    vo_vs = append_nah_output(outs, edicts, INTERNAL_CARRIER_SATS, vault_spk, 0) if include_vault_sat_chg else -1
    if not outs or (has_rs and len(outs) == 1):
        return None
    if has_rs:
        outs[0] = (0, build_nah_runestone_spk(edicts, len(outs)))
    return outs, _estimate_v2_keypath_vsize_and_fee(inputs, outs, rate)[1], vo_cn, vo_vn, vo_cs, vo_vs


def _try_resolve_sweep_layout(
    inputs, nah_picks, sat_picks, spent_ops, picked_v_nah,
    picked_tot_sats, swept_nah, chg_nah, v_nah_carrier,
    cold_spk, vault_spk, vault_priv32, rate, *,
    inc_cs, inc_vs, eff_min_v_keep, cap_cs_sats, min_cs_sats,
    accrete_leftover_to_cold=False,
):
    if (not inc_cs and swept_nah <= 0) or (not inc_vs and eff_min_v_keep > 0):
        return None
    probe = _build_cold_sweep_probe(
        inputs, picked_v_nah, swept_nah, chg_nah, cold_spk, vault_spk,
        inc_cs, inc_vs, rate,
    )
    if probe is None:
        return None
    outs, fee, vo_cn, vo_vn, vo_cs, vo_vs = probe

    cold_nah_carrier = EXTERNAL_CARRIER_SATS if swept_nah > 0 else 0
    avail = int(picked_tot_sats) - cold_nah_carrier - v_nah_carrier - fee
    if avail < eff_min_v_keep:
        return None

    req_vs_floor = max(INTERNAL_CARRIER_SATS, eff_min_v_keep)
    v_nah_sats, v_sat_val, swept_sats = INTERNAL_CARRIER_SATS, 0, 0

    if inc_cs:
        cs_val = min(int(cap_cs_sats), avail - (req_vs_floor if inc_vs else 0))
        if cs_val < int(min_cs_sats):
            return None
        rem_v = avail - cs_val
        if inc_vs:
            if rem_v < req_vs_floor:
                return None
            outs[vo_cs], outs[vo_vs] = (cs_val, cold_spk), (rem_v, vault_spk)
            v_sat_val = rem_v
        else:
            cs_val += rem_v
            outs[vo_cs] = (cs_val, cold_spk)
        swept_sats = cs_val
    elif inc_vs:
        if avail < req_vs_floor:
            return None
        outs[vo_vs], v_sat_val = (avail, vault_spk), avail
    elif avail > 0:
        if accrete_leftover_to_cold and vo_cn >= 0:
            cold_nah_carrier += avail
            outs[vo_cn] = (cold_nah_carrier, cold_spk)
        elif not accrete_leftover_to_cold and vo_vn >= 0:
            v_nah_sats = INTERNAL_CARRIER_SATS + avail
            outs[vo_vn] = (v_nah_sats, vault_spk)
        else:
            fee += avail

    if picked_v_nah > 0:
        verify_nah_conservation_gate(outs, picked_v_nah, internal_spk=vault_spk)
    plan = _sign_and_pack_vault_v2_plan(
        inputs, outs, spent_ops, fee, vault_priv32,
        swept_nah=swept_nah,
        swept_sats=swept_sats,
        cold_nah_carrier_sats=cold_nah_carrier,
        nah_change_output=(nah_out_meta(vo_vn, chg_nah, v_nah_sats) if vo_vn >= 0 else None),
        sat_change_output=(sat_out_meta(vo_vs, v_sat_val) if vo_vs >= 0 else None),
    )
    return plan, pack_treasury_meta_json(nah_picks, sat_picks)


def _resolve_picked_sweep_tx(
    nah_picks, sat_picks, swept_nah, tot_s_sats,
    cold_spk, vault_spk, vault_priv32, rate, *,
    cap_cs_sats, min_cs_sats, accrete_leftover_to_cold, layouts_fn,
):
    picked_v_nah = _sum_nah(nah_picks)
    picked_s_sats = _sum_sats(sat_picks)
    picked_tot_sats = _sum_sats(nah_picks) + picked_s_sats
    unpicked_s_sats = int(tot_s_sats) - picked_s_sats
    chg_nah = picked_v_nah - int(swept_nah)
    v_nah_carrier = INTERNAL_CARRIER_SATS if chg_nah > 0 else 0
    inputs, spent_ops = pack_keypath_coin_inputs((*nah_picks, *sat_picks), vault_spk)

    for inc_cs, inc_vs, eff_min_v_keep in layouts_fn(picked_tot_sats, unpicked_s_sats, v_nah_carrier):
        res = _try_resolve_sweep_layout(
            inputs, nah_picks, sat_picks, spent_ops, picked_v_nah,
            picked_tot_sats, swept_nah, chg_nah, v_nah_carrier,
            cold_spk, vault_spk, vault_priv32, rate,
            inc_cs=inc_cs, inc_vs=inc_vs,
            eff_min_v_keep=eff_min_v_keep,
            cap_cs_sats=cap_cs_sats, min_cs_sats=min_cs_sats,
            accrete_leftover_to_cold=accrete_leftover_to_cold,
        )
        if res is not None:
            return res
    return None, ""


def select_beacon_sat_coin(
    free_sats, protected_sat_floor=VAULT_EMERGENCY_SATS,
    total_vault_bond_sats=None, min_peer_bond_sats=0, feerate_sat_vb=1.5,
):
    _, s_list, _, usable_tot = _unpack_sweep_pools((), free_sats)
    if not s_list:
        raise ValueError("No confirmed plain-BTC fee coins available in Vault to publish directory announcement")
    rate = clamp_feerate(feerate_sat_vb)
    est_drain = EXTERNAL_CARRIER_SATS + max(MIN_CLOSE_FEE_SATS, int(math.ceil(BEACON_EST_VBYTES * rate)))
    prot = max(VAULT_EMERGENCY_SATS, int(protected_sat_floor))

    if (usable_tot - est_drain) < prot:
        raise ValueError(
            f"Vault plain-BTC reserve ({usable_tot:,} sats) needs at least {prot + est_drain:,} sats "
            f"before publishing a directory announcement"
        )
    if not vault_bond_sats_ok(total_vault_bond_sats, min_peer_bond_sats, est_drain):
        raise ValueError(
            f"Vault confirmed BTC bond ({int(total_vault_bond_sats):,} sats) would dip below the "
            f"{max(0, int(min_peer_bond_sats)):,}-sat directory bond floor"
        )

    for coin in sorted(s_list, key=_coin_sats):
        c_val = _coin_sats(coin)
        if c_val > 0:
            ok, min_chg = check_vault_sat_spend_floors(
                est_drain, usable_tot, prot,
                picked_sats=c_val,
                total_vault_bond_sats=total_vault_bond_sats,
                min_peer_bond_sats=min_peer_bond_sats,
            )
            if ok:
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

    tx_low, vo_i, in_sats = _parse_fee_coin_triple(
        sat_coin["txid"], sat_coin["vout"], sat_coin["sats_value"], "Fee-coin"
    )
    inputs = [(tx_low, vo_i, in_sats, vault_spk, 0xFFFFFFFD)]
    base_outs = [(0, opret_spk), (EXTERNAL_CARRIER_SATS, BEACON_SPK)]

    outputs, _, eff_fee, sat_chg_out = _plan_two_pass_vault_sat_change_v2(
        inputs, base_outs, vault_spk, in_sats - EXTERNAL_CARRIER_SATS, rate,
        min_fee_sats=MIN_CLOSE_FEE_SATS,
        min_vault_sat_change=min_vault_sat_change,
        reserve_err="Selected Vault BTC fee coin cannot preserve protected Vault BTC reserve",
        fee_err="Selected Vault BTC fee coin does not cover directory announcement network fee",
    )
    return _sign_and_pack_vault_v2_plan(
        inputs, outputs, (f"{tx_low}:{vo_i}",), eff_fee, vault_priv32,
        sat_change_output=sat_chg_out,
    )


def select_vault_split_plan(
    conf_vault, conf_sats, cfg, feerate_sat_vb, vault_priv32, total_vault_bond_sats=None
):
    """Splits a large Vault packet into <=7 explicit-edict parallel packets (<=83-byte Runestone)."""
    v_list, s_list, _, usable_tot = _unpack_sweep_pools(conf_vault, conf_sats)
    min_per_pkt = max(100_000, int(cfg.min_l1_withdraw_nah))
    lump, n_ways = _pick_split_lump_and_ways(
        v_list, cfg.target_vault_packets, _coin_nah,
        cfg.effective_min_lump_split_nahs(), min_per_pkt,
    )
    if lump is None:
        return None, ""

    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, cfg.relay_feerate_floor(), vault_priv32)
    prot_sats = cfg.protected_vault_sat_floor()
    bond_fee_cap = _max_bond_fee_cap(total_vault_bond_sats, cfg.min_peer_bond_sats)
    pkt_amts = split_even_with_lead_remainder(_coin_nah(lump), n_ways)

    self_plan = _try_build_vault_nah_reshape_tx(
        (lump,), pkt_amts, vault_spk, vault_priv32, rate,
        min_peel_sats=CARRIER_PEEL_STEADY_SATS, max_fee_sats=bond_fee_cap,
    )
    if self_plan is not None:
        return self_plan, pack_treasury_meta_json((lump,))

    for sat_c in sorted(s_list, key=_coin_sats):
        min_chg = max(INTERNAL_CARRIER_SATS, prot_sats - (usable_tot - _coin_sats(sat_c)))
        plan = _try_build_vault_nah_reshape_tx(
            (lump, sat_c), pkt_amts, vault_spk, vault_priv32, rate,
            min_vault_sat_change=min_chg, max_fee_sats=bond_fee_cap,
        )
        if plan is not None:
            return plan, pack_treasury_meta_json((lump,), (sat_c,))

    return None, ""


def select_sat_fanout_plan(conf_sats, cfg, feerate_sat_vb, vault_priv32, total_vault_bond_sats=None):
    _, s_list, _, usable_tot = _unpack_sweep_pools((), conf_sats)
    min_each = max(2_500, VAULT_EMERGENCY_SATS // max(1, int(cfg.target_sat_utxos)))
    big_s, n_ways = _pick_split_lump_and_ways(
        s_list, cfg.target_sat_utxos, _coin_sats, min_each * 2, min_each
    )
    if big_s is None:
        return None, ""

    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, cfg.relay_feerate_floor(), vault_priv32)
    return _try_build_vault_sat_reshape_tx(
        (big_s,), n_ways, n_ways * min_each, usable_tot, cfg,
        rate, vault_spk, vault_priv32, total_vault_bond_sats,
    )


def select_consolidation_plan(
    conf_vault, conf_sats, cfg, feerate_sat_vb, vault_priv32, total_vault_bond_sats=None
):
    """Self-funds deposit packet consolidations & merges small fee coins under a >=50% yield gate."""
    v_list, s_list, _, usable_tot = _unpack_sweep_pools(conf_vault, conf_sats)
    target_pkts = max(1, int(cfg.target_vault_packets))
    target_sats = max(1, int(cfg.target_sat_utxos))
    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, cfg.relay_feerate_floor(), vault_priv32)
    bond_fee_cap = _max_bond_fee_cap(total_vault_bond_sats, cfg.min_peer_bond_sats)

    if len(v_list) > max(target_pkts + 1, 3):
        merge_cnt = min(MAX_CONSOLIDATE_INPUTS, len(v_list) - target_pkts + 1)
        picks = sorted(v_list, key=lambda v: (_coin_nah(v), -_coin_sats(v)))[:merge_cnt]
        plan = _try_build_vault_nah_reshape_tx(
            picks, (_sum_nah(picks),), vault_spk, vault_priv32, rate,
            max_fee_sats=bond_fee_cap, single_packet_key="merged_nah_packet",
        )
        if plan is not None:
            return plan, pack_treasury_meta_json(picks)

    if len(s_list) > max(target_sats + 2, 4):
        merge_s_cnt = min(MAX_CONSOLIDATE_INPUTS, len(s_list) - target_sats + 1)
        s_picks = sorted(s_list, key=_coin_sats)[:merge_s_cnt]
        min_yield_out = max(INTERNAL_CARRIER_SATS, (_sum_sats(s_picks) + 1) // 2)
        return _try_build_vault_sat_reshape_tx(
            s_picks, 1, min_yield_out, usable_tot, cfg,
            rate, vault_spk, vault_priv32, total_vault_bond_sats,
        )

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
        [v for v in v_pool if _coin_sats(v) > INTERNAL_CARRIER_SATS],
        key=lambda v: _coin_sats(v) - INTERNAL_CARRIER_SATS,
        reverse=True,
    )
    pullable_carrier_excess = sum(
        _coin_sats(v) - INTERNAL_CARRIER_SATS for v in rich_carriers[:max_carrier_only_pulls]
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

    want_nah, want_sats = int(surplus["sweep_nah"]), int(surplus["sweep_sats"])
    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, cfg.relay_feerate_floor(), vault_priv32)
    cold_spk = p2tr_spk(cold_pubkey32)

    plain_s_surplus = max(0, tot_s_sats - cold_keep_sats)
    min_nah_gas_need = EXTERNAL_CARRIER_SATS + _sweep_fee_buf(3, 3, rate)
    req_carrier_for_nah_gas = max(0, (prot_sats + min_nah_gas_need) - tot_s_sats)

    max_n_slots = _max_nah_sweep_slots(s_pool)
    nah_picks = []

    def _top_up_rich_carriers(candidates, needed_excess):
        if needed_excess <= 0:
            return
        picked_ops = {v["outpoint"] for v in nah_picks}
        cur_exc = sum(max(0, _coin_sats(x) - INTERNAL_CARRIER_SATS) for x in nah_picks)
        for rc in candidates:
            if cur_exc >= needed_excess or len(nah_picks) >= max_n_slots:
                break
            if rc["outpoint"] not in picked_ops:
                nah_picks.append(rc)
                picked_ops.add(rc["outpoint"])
                cur_exc += max(0, _coin_sats(rc) - INTERNAL_CARRIER_SATS)

    if want_nah > 0:
        gas_fits = [
            v for v in v_pool
            if req_carrier_for_nah_gas > 0
            and _coin_nah(v) >= want_nah
            and max(0, _coin_sats(v) - INTERNAL_CARRIER_SATS) >= req_carrier_for_nah_gas
        ]
        if gas_fits:
            nah_picks.append(max(gas_fits, key=lambda x: (_coin_sats(x), _coin_nah(x))))
        else:
            nah_picks = _pick_greedy_nah_packets(v_pool, want_nah, MAX_TREASURY_SWEEP_INPUTS - 1)
        _top_up_rich_carriers(rich_carriers, req_carrier_for_nah_gas)

    swept_nah = min(want_nah, _sum_nah(nah_picks)) if want_nah > 0 else 0
    if want_nah > 0 and swept_nah < int(cfg.cold_sweep_min_nahs):
        swept_nah, nah_picks = 0, []
        if want_sats <= 0:
            return None, ""

    if want_sats > 0 and plain_s_surplus < want_sats:
        _top_up_rich_carriers(rich_carriers[:max_carrier_only_pulls], want_sats - plain_s_surplus)

    init_carrier = INTERNAL_CARRIER_SATS if (_sum_nah(nah_picks) - swept_nah) > 0 else 0
    cold_nah_carrier = EXTERNAL_CARRIER_SATS if swept_nah > 0 else 0
    picked_carrier_excess = max(0, _sum_sats(nah_picks) - init_carrier)

    rem_in_slots = max(0, MAX_TREASURY_SWEEP_INPUTS - len(nah_picks))
    est_fee_buf = _sweep_fee_buf(len(nah_picks) + 2, 4, rate)
    min_gas_from_s = max(0, (cold_nah_carrier + est_fee_buf) - picked_carrier_excess) if swept_nah > 0 else 0
    if want_sats > 0:
        raw_s_need = max(0, (want_sats + cold_nah_carrier + est_fee_buf) - picked_carrier_excess)
        max_useful_s = (plain_s_surplus + INTERNAL_CARRIER_SATS) if plain_s_surplus > 0 else 0
        s_target_sats = max(min_gas_from_s, min(raw_s_need, max_useful_s))
    else:
        s_target_sats = min_gas_from_s

    sat_picks = (
        _pick_top_sat_coins(
            s_pool, rem_in_slots,
            min_yield=_p2tr_input_yield_floor(rate),
            target_sats=s_target_sats,
        )
        if s_target_sats > 0 else []
    )
    if not nah_picks and not sat_picks:
        return None, ""

    def _cold_layouts(picked_tot_sats, unpicked_s_sats, v_nah_carrier):
        req_bond_keep = (
            max(0, min_bond_sats - (int(total_vault_bond_sats) - picked_tot_sats + v_nah_carrier))
            if min_bond_sats > 0 else 0
        )
        for inc_cs in ((True, False) if want_sats > 0 else (False,)):
            keep_fl = cold_keep_sats if inc_cs else prot_sats
            eff_keep = max(max(0, keep_fl - unpicked_s_sats), req_bond_keep)
            for inc_vs in (True, False):
                yield inc_cs, inc_vs, eff_keep

    return _resolve_picked_sweep_tx(
        nah_picks, sat_picks, swept_nah, tot_s_sats,
        cold_spk, vault_spk, vault_priv32, rate,
        cap_cs_sats=want_sats,
        min_cs_sats=max(EXTERNAL_CARRIER_SATS, int(cfg.cold_sweep_min_sats)),
        accrete_leftover_to_cold=False,
        layouts_fn=_cold_layouts,
    )


def plan_next_treasury_upkeep(
    conf_vault, conf_sats, tot_liab, dual_hold, econ_rate, cfg,
    vault_priv32, *, total_vault_bond_sats=None,
):
    """Evaluates SPLIT -> SAT_FANOUT -> CONSOLIDATE -> COLD_SWEEP in priority order."""
    c = cfg_or_default(cfg)
    rate = float(econ_rate)
    auto_cap, boot_cap = float(c.auto_split_max_feerate), float(c.bootstrap_split_max_feerate)

    def _within_split_cap(pool):
        return bool(pool) and rate <= (boot_cap if len(pool) == 1 else auto_cap)

    cold_addr = str(c.cold_address or "").strip().lower()
    cold_pk32 = (
        decode_p2tr_address(cold_addr)
        if (cold_addr and cold_addr != DEFAULT_COLD_ADDRESS and rate <= float(c.cold_sweep_max_feerate))
        else None
    )

    for tx_kind, enabled, planner_fn in (
        ("SPLIT", _within_split_cap(conf_vault), lambda: select_vault_split_plan(
            conf_vault, conf_sats, c, rate, vault_priv32, total_vault_bond_sats=total_vault_bond_sats
        )),
        ("SAT_FANOUT", _within_split_cap(conf_sats), lambda: select_sat_fanout_plan(
            conf_sats, c, rate, vault_priv32, total_vault_bond_sats=total_vault_bond_sats
        )),
        ("CONSOLIDATE", rate <= auto_cap, lambda: select_consolidation_plan(
            conf_vault, conf_sats, c, rate, vault_priv32, total_vault_bond_sats=total_vault_bond_sats
        )),
        ("COLD_SWEEP", cold_pk32 is not None, lambda: select_cold_sweep_plan(
            conf_vault, conf_sats, tot_liab, dual_hold, c, rate,
            vault_priv32, cold_pk32, total_vault_bond_sats=total_vault_bond_sats,
        )),
    ):
        if enabled:
            plan, meta_j = planner_fn()
            if plan is not None:
                return tx_kind, plan, meta_j
    return "", None, ""


def plan_evacuation_sweep_batch(
    conf_vault, conf_sats, protected_nah, keep_sats, feerate_sat_vb,
    vault_priv32, cold_pubkey32, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    """Plans one <=12-input offline Cold evacuation batch while preserving user Pocket backing."""
    v_pool, s_pool, tot_v_nah, tot_s_sats = _unpack_sweep_pools(conf_vault, conf_sats)
    if not v_pool and not s_pool:
        return None, ""

    prot_nah, req_keep_sats = max(0, int(protected_nah)), max(0, int(keep_sats))
    avail_nah = max(0, tot_v_nah - prot_nah)

    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32)
    cold_spk = p2tr_spk(cold_pubkey32)
    max_n_slots = _max_nah_sweep_slots(s_pool)

    nah_picks = []
    if avail_nah > 0:
        nah_picks = _pick_greedy_nah_packets(v_pool, avail_nah, max_n_slots)
    else:
        min_carrier_yield = INTERNAL_CARRIER_SATS + _p2tr_input_yield_floor(rate)
        nah_picks = [
            v for v in sorted(v_pool, key=_coin_sats, reverse=True)
            if _coin_sats(v) >= min_carrier_yield
        ][:max_n_slots]

    sat_picks = _pick_top_sat_coins(s_pool, max(0, MAX_TREASURY_SWEEP_INPUTS - len(nah_picks)))
    if not nah_picks and not sat_picks:
        return None, ""

    picked_v_nah_raw = _sum_nah(nah_picks)
    min_chg_nah = max(0, prot_nah - (tot_v_nah - picked_v_nah_raw))
    swept_nah = max(0, picked_v_nah_raw - min_chg_nah)

    def _evac_layouts(_picked_tot_sats, unpicked_s_sats, _v_nah_carrier):
        min_sat_chg = max(0, req_keep_sats - unpicked_s_sats)
        if 0 < min_sat_chg < INTERNAL_CARRIER_SATS:
            min_sat_chg = INTERNAL_CARRIER_SATS
        inc_vs = min_sat_chg > 0
        for inc_cs in (True, False):
            yield inc_cs, inc_vs, min_sat_chg

    return _resolve_picked_sweep_tx(
        nah_picks, sat_picks, swept_nah, tot_s_sats,
        cold_spk, vault_spk, vault_priv32, rate,
        cap_cs_sats=MAX_SATS_SUPPLY,
        min_cs_sats=EXTERNAL_CARRIER_SATS,
        accrete_leftover_to_cold=True,
        layouts_fn=_evac_layouts,
    )


if __name__ == "__main__":
    print(f"nah_back_vault.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
