#!/usr/bin/env python3
"""nah_back_bank.py (v8.0 — MVCC Sparse Merkle-Sum PoR Tree, L1 Deposit/Withdrawal/Treasury Planners & StationDB)"""

import collections
import contextlib
import math
import os
import secrets
import sqlite3
import threading
import urllib.request

try:
    import fcntl
except ImportError:
    fcntl = None

from nah_back_keys import (
    AUTH_MAX_FUTURE_SKEW_SEC, BEACON_SPK, CARRIER_PEEL_STEADY_SATS,
    DEFAULT_COLD_ADDRESS, DEFAULT_MIN_NAH_SWEEP_GAS_SATS,
    DEFAULT_PEERS_PAGE_LIMIT, DEFAULT_SPONSORED_MAX_FEERATE,
    DEPOSIT_LOCK_TTL_SECONDS, EVICTION_PENALTY_SECONDS,
    EXPIRED_PREP_COOLDOWN_SECONDS, EXTERNAL_CARRIER_SATS,
    INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS, MAX_CIRCULATING_NAHS,
    MAX_CONSOLIDATE_INPUTS, MAX_L1_EXIT_FEE_SATS, MAX_SAFE_FEE_SATS,
    MAX_SATS_SUPPLY, MAX_SPLIT_PACKETS, MAX_TREASURY_SWEEP_INPUTS,
    MAX_USER_SAT_INPUTS_PER_WITHDRAW, MAX_VAULT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_MEMPOOL_DEPTH, MAX_WITHDRAW_CHANGE_PACKETS,
    MICRO_RECEIPT_RETENTION_SECONDS, MIN_RELAY_FEERATE_SAT_VB,
    MIN_VAULT_FEE_SATS, MIN_WITHDRAW_FEE_SATS, PEER_ANNOUNCE_TTL_SEC,
    PEER_MAX_CONSEC_FAILS, PEER_MIN_REANNOUNCE_SECONDS,
    PEER_STALE_MAX_AGE_SECONDS, POR_LEAF_BLIND_TAG, POR_LEAF_HASH_TAG,
    POR_NODE_HASH_TAG, POR_ROOT_MAX_CACHE_AGE_SEC, RUNE_BLOCK,
    SQLITE_SCHEMA_VERSION, STATION_VERSION, SURGE_BASE_BPS,
    TERMINAL_RETENTION_SECONDS, TapSighashMidstate, USER_FEE_JITTER_RATIO,
    VAULT_EMERGENCY_SATS, _eff_min_bond_sats,
    allocate_runestone_nah_outputs, append_nah_output, append_unique_urls,
    assert_not_symlink, build_l1_beacon_opret_spk, build_nah_runestone_spk,
    cfg_or_default, check_vault_sat_spend_floors, chmod_0600_quietly,
    clamp_feerate, clean_hex64, close_quietly, coerce_bytes32, compact_json,
    compute_dynamic_pocket_floor_nah, compute_fee_summary,
    compute_keypath_sighashes, compute_por_empty_root_hash,
    compute_por_root_digest, compute_required_vault_sat_change,
    compute_sponsored_exit_quote, compute_taproot_keypath_sighash,
    decay_sponsored_surge_bps, decode_p2tr_address,
    extract_raw_tx_input_ops, extract_utxo_txid_vout,
    format_transfer_record, hmac_sha256, json_loads_or,
    normalize_optional_peer_url, normalize_p2tr_address, outpoint_dict,
    p2tr_spk, parse_raw_segwit_tx, parse_strict_hex, parse_strict_int,
    rank_and_paginate_peer_candidates, ratchet_sponsored_surge_bps,
    require_json_dict, resolve_safe_path, row_get, schnorr_sign,
    schnorr_verify, serialize_tx, serialize_unsigned_keypath_tx,
    sign_ephemeral_receipt, sign_vault_bind_proof, tagged_hash, unix_ts,
    validate_ceremony_fee_sats, validate_pocket_balance_transition,
    vault_bond_sats_ok, verify_nah_conservation_gate,
    verify_por_root_envelope, xonly_pubkey_from_priv, zero_wipe_bytes,
)

MVCC_MAX_SNAPSHOTS = 512
READONLY_POOL_MAX = 8
P2TR_INPUT_EST_VBYTES, P2TR_OUTPUT_EST_VBYTES = 58, 43
RUNESTONE_EST_VBYTES, TX_OVERHEAD_EST_VBYTES = 46, 11
BEACON_EST_VBYTES = 172

_LIFETIME_METRIC_KEYS = (
    "lifetime_transfers_count", "lifetime_volume_nah", "lifetime_earned_fee_nah",
    "lifetime_earned_fee_sats", "lifetime_vault_miner_fees_sats",
    "total_cold_swept_nahs", "total_cold_swept_sats",
)


# === 1. SPARSE MERKLE-SUM PRIMITIVES & INCREMENTAL MVCC 1-FOR-1 BACKING TREE ===
def _key_bit(key_int, depth):
    return (int(key_int) >> (255 - int(depth))) & 1


def _por_key_pair(clean_addr):
    k32 = tagged_hash(POR_LEAF_HASH_TAG, b"KEY|", clean_addr.encode("ascii"))
    return k32, int.from_bytes(k32, "big")


def _por_leaf_hash(key32, liability_nah, blind32):
    return tagged_hash(POR_LEAF_HASH_TAG, b"LEAF|", bytes(key32), int(liability_nah).to_bytes(8, "big"), bytes(blind32))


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
        arr[d] = _por_node_hash(d, arr[d + 1], 0, arr[d + 1], 0)
    return tuple(arr)


_EMPTY_SUBTREE_HASHES = _build_empty_subtree_hashes()


def _fold_empty_range(hash32, sum_nah, key_int, from_depth, to_depth):
    cur_h, cur_s = bytes(hash32), int(sum_nah)
    for d in range(int(from_depth) - 1, int(to_depth) - 1, -1):
        cur_h = _combine_por_pair(d, key_int, cur_h, cur_s, _EMPTY_SUBTREE_HASHES[d + 1], 0)
    return cur_h


def _fold_node_to(node, to_depth):
    return _fold_empty_range(node.node_hash32, node.sum_nah, node.sample_key_int, node.depth, to_depth)


class _PorLeaf:
    __slots__ = ("is_leaf", "depth", "sample_key_int", "key32", "sum_nah", "blind32", "node_hash32")

    def __init__(self, key32, key_int, sum_nah, blind32):
        self.is_leaf, self.depth = True, 256
        self.sample_key_int, self.key32 = int(key_int), bytes(key32)
        self.sum_nah, self.blind32 = int(sum_nah), bytes(blind32)
        self.node_hash32 = _por_leaf_hash(self.key32, self.sum_nah, self.blind32)


class _PorBranch:
    __slots__ = (
        "is_leaf", "depth", "sample_key_int", "left", "right",
        "sum_nah", "left_edge_hash32", "right_edge_hash32", "node_hash32",
    )

    def __init__(self, depth, left_node, right_node):
        self.is_leaf, self.depth = False, int(depth)
        self.sample_key_int = left_node.sample_key_int
        self.left, self.right = left_node, right_node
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
    if (xor_v := new_leaf.sample_key_int ^ node.sample_key_int) == 0:
        return new_leaf, 0
    if (diff_d := 256 - xor_v.bit_length()) < node.depth:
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
        if (xor_v := target_key_int ^ cur.sample_key_int) != 0 and (diff_d := 256 - xor_v.bit_length()) < cur.depth:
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
        top_down_steps.append({"depth": d, "sibling_hash_hex": sib_h.hex(), "sibling_sum_nah": int(sib_s)})
        cur = cur.right if go_right else cur.left
    top_down_steps.reverse()
    return matched, top_down_steps


class _PorSnapshot:
    __slots__ = ("seq", "root_node", "leaf_count", "total_nah", "nonempty_root_hex", "cached_ts", "cached_meta")

    def __init__(self, seq, root_node, leaf_count):
        self.seq, self.root_node, self.leaf_count = int(seq), root_node, int(leaf_count)
        self.total_nah = int(root_node.sum_nah) if root_node is not None else 0
        self.nonempty_root_hex = _fold_node_to(root_node, 0).hex() if root_node is not None else ""
        self.cached_ts, self.cached_meta = 0, None


class IncrementalPorMerkleTree:
    def __init__(
        self, blind_seed32, station_priv32, vault_address, initial_map=None,
        root_ts=None, initial_seq=1, vault_priv32=None, public_url="", allow_loopback_http=False,
    ):
        self._blind_seed32 = bytearray(blind_seed32)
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
            if (amt := int(raw_amt or 0)) > 0:
                root_node, delta = _trie_upsert(root_node, self._make_leaf(normalize_p2tr_address(raw_addr, "Wallet address"), amt))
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
                    snap.cached_meta, snap.cached_ts = None, 0

    def close(self):
        with self._lock:
            self._closed = True
            self._snapshots.clear()
            self._staged.clear()
            zero_wipe_bytes(self._blind_seed32, self._station_priv32, self._vault_priv32)

    def _make_leaf(self, clean_addr, amount_nah):
        amt = parse_strict_int(amount_nah, "Pocket balance", 1, MAX_CIRCULATING_NAHS)
        k32, k_int = _por_key_pair(clean_addr)
        blind32 = hmac_sha256(self._blind_seed32, POR_LEAF_BLIND_TAG + b"|" + clean_addr.encode("ascii"))
        return _PorLeaf(k32, k_int, amt, blind32)

    def _get_snap(self, seq=None):
        if self._closed:
            if seq is None:
                raise ValueError("Balance proof tree is closed")
            return None
        return self._snapshots[self._head_seq] if seq is None else self._snapshots.get(int(seq))

    def _sign_snapshot_meta(self, snap, root_ts=None):
        eff_ts = unix_ts(root_ts)
        if snap.cached_meta is not None and snap.cached_ts > 0 and abs(eff_ts - snap.cached_ts) <= POR_ROOT_MAX_CACHE_AGE_SEC:
            return dict(snap.cached_meta)

        r_hex = snap.nonempty_root_hex if snap.leaf_count > 0 else compute_por_empty_root_hash(self.vault_address, eff_ts)
        r_digest = compute_por_root_digest(self.vault_address, r_hex, snap.total_nah, snap.leaf_count, eff_ts)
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
        snap.cached_ts, snap.cached_meta = eff_ts, meta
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
                if not (0 <= amt <= MAX_CIRCULATING_NAHS):
                    raise ValueError("Pocket balance is outside valid nah supply bounds")
                if amt == 0:
                    root_node, delta = _trie_delete(root_node, _por_key_pair(clean_a)[1])
                else:
                    root_node, delta = _trie_upsert(root_node, self._make_leaf(clean_a, amt))
                leaf_cnt += delta

            seq = (self._head_seq + 1) if next_seq is None else int(next_seq)
            staged_snap = self._staged[seq] = _PorSnapshot(seq, root_node, leaf_cnt)
            return {"seq": seq, "total_liabilities_nah": staged_snap.total_nah, "leaf_count": staged_snap.leaf_count}

    def commit_staged(self, seq):
        with self._lock:
            if self._closed or seq is None or (snap := self._staged.pop(int(seq), None)) is None:
                return False
            self._snapshots[snap.seq] = snap
            self._snapshots.move_to_end(snap.seq)
            self._head_seq = snap.seq
            while len(self._snapshots) > MVCC_MAX_SNAPSHOTS:
                if (oldest_k := next(iter(self._snapshots))) == self._head_seq:
                    break
                self._snapshots.pop(oldest_k, None)
            return True

    def abort_staged(self, seq=None):
        with self._lock:
            if seq is None:
                self._staged.clear()
            else:
                self._staged.pop(int(seq), None)

    def get_root(self, root_ts=None, seq=None):
        with self._lock:
            return None if (snap := self._get_snap(seq)) is None else self._sign_snapshot_meta(snap, root_ts=root_ts)

    def extract_proof(self, address, root_ts=None, seq=None):
        clean_addr = normalize_p2tr_address(address, "Wallet address")
        with self._lock:
            if (snap := self._get_snap(seq)) is None:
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

    def find_matching_seq(self, expected_nah, address=""):
        want = int(expected_nah)
        k_int = _por_key_pair(normalize_p2tr_address(address, "Wallet address"))[1] if address else None
        with self._lock:
            if self._closed:
                return None
            for seq in reversed(self._snapshots):
                snap = self._snapshots[seq]
                val = (
                    (int(leaf.sum_nah) if (leaf := _trie_extract_path(snap.root_node, k_int)[0]) is not None else 0)
                    if k_int is not None else int(snap.total_nah)
                )
                if val == want:
                    return int(seq)
            return None


def verify_por_merkle_sum_proof(
    proof, address, station_pubkey, vault_address="",
    expected_liability_nah=None, require_vault_bind=False,
    public_url="", allow_loopback_http=False, now_ts=None,
    max_proof_age_sec=PEER_ANNOUNCE_TTL_SEC,
):
    try:
        if not isinstance(proof, dict):
            return False
        clean_a = normalize_p2tr_address(address, "Wallet address")
        if proof.get("address") and normalize_p2tr_address(proof["address"], "Proof address") != clean_a:
            return False

        clean_v = normalize_p2tr_address((vault_address or proof.get("vault_address")), "Vault address")
        r_hex, tot_liab, leaf_cnt, _ = verify_por_root_envelope(
            proof, station_pubkey, clean_v,
            require_vault_bind=require_vault_bind, public_url=public_url,
            allow_loopback_http=allow_loopback_http, now_ts=now_ts, max_age_sec=max_proof_age_sec,
        )
        liab = parse_strict_int(proof.get("liability_nah"), "Pocket balance", 0, MAX_CIRCULATING_NAHS)
        if expected_liability_nah is not None and liab != int(expected_liability_nah):
            return False

        steps = proof.get("steps")
        if not isinstance(steps, list) or len(steps) > 256:
            return False

        k32, k_int = _por_key_pair(clean_a)
        if proof.get("leaf_key_hex") and parse_strict_hex(proof["leaf_key_hex"], 32, "Pocket proof key") != k32:
            return False

        if leaf_cnt == 0:
            return liab == 0 and not steps and not proof.get("leaf_blind_hex")
        if liab > tot_liab:
            return False
        if leaf_cnt == 1:
            if (liab > 0 and (len(steps) != 0 or liab != tot_liab)) or (liab == 0 and len(steps) != 1):
                return False
        elif liab > 0 and not steps:
            return False

        if liab > 0:
            cur_h = _por_leaf_hash(k32, liab, parse_strict_hex(proof["leaf_blind_hex"], 32, "Balance privacy code"))
            cur_s = liab
        else:
            if proof.get("leaf_blind_hex"):
                return False
            cur_h, cur_s = _EMPTY_SUBTREE_HASHES[256], 0

        cur_depth = 256
        for st in steps:
            if not isinstance(st, dict):
                return False
            if (d := parse_strict_int(st.get("depth"), "Step depth", 0, 255)) >= cur_depth:
                return False
            sib_h = parse_strict_hex(st.get("sibling_hash_hex"), 32, "Branch hash")
            sib_s = parse_strict_int(st.get("sibling_sum_nah"), "Branch sum", 1, MAX_CIRCULATING_NAHS)
            cur_h = _combine_por_pair(d, k_int, _fold_empty_range(cur_h, cur_s, k_int, cur_depth, d + 1), cur_s, sib_h, sib_s)
            cur_s += sib_s
            if cur_s > MAX_CIRCULATING_NAHS:
                return False
            cur_depth = d

        return cur_s == tot_liab and _fold_empty_range(cur_h, cur_s, k_int, cur_depth, 0).hex() == r_hex
    except ValueError:
        return False


# === 2. VAULT META HELPERS, L1 DEPOSIT VERIFIERS & POCKET WITHDRAWAL BUILDERS ===
def nah_out_meta(vout, nah_amount, sats_value):
    return {"vout": int(vout), "nah_amount": int(nah_amount), "sats_value": int(sats_value)}


def sat_out_meta(vout, sats_value):
    return {"vout": int(vout), "sats_value": int(sats_value)}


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


def pack_treasury_meta_json(nah_inputs=(), sat_inputs=()):
    return compact_json({
        "nah_inputs": [pack_vault_input_meta(v) for v in (nah_inputs or ())],
        "sats": [pack_sat_input_meta(s) for s in (sat_inputs or ())],
    })


def unpack_treasury_meta_json(raw_json):
    if not isinstance(pm := json_loads_or(raw_json, None), dict):
        return [], []
    return (
        [it for it in (pm.get("nah_inputs") or ()) if isinstance(it, dict)],
        [it for it in (pm.get("sats") or ()) if isinstance(it, dict)],
    )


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


def _coin_sats(c):
    return int(c["sats_value"])


def _coin_nah(c):
    return int(c["nah_amount"])


def _sum_sats(coins):
    return sum(int(c["sats_value"]) for c in coins)


def _sum_nah(coins):
    return sum(int(c["nah_amount"]) for c in coins)


def _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32):
    return clamp_feerate(feerate_sat_vb, min_relay_feerate), p2tr_spk(xonly_pubkey_from_priv(vault_priv32))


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


def _parse_vault_coin_triple(raw_txid, raw_vout, raw_sats, label):
    return (
        parse_strict_hex(raw_txid, 32, f"{label} transaction ID").hex(),
        parse_strict_int(raw_vout, f"{label} output number", 0, 65535),
        parse_strict_int(raw_sats, f"{label} BTC balance", INTERNAL_CARRIER_SATS),
    )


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
        inputs.append((tx_l, vo_i, int(c["sats_value"]), spk_b, seq_i))
        spent_ops.append(str(c["outpoint"]).strip().lower() if c.get("outpoint") else f"{tx_l}:{vo_i}")
    return inputs, spent_ops


def sign_vault_keypath_tx(inputs, outputs, vault_priv32):
    wits = [[schnorr_sign(sh32, vault_priv32)] for sh32 in compute_keypath_sighashes(2, inputs, outputs)]
    return serialize_tx(2, inputs, outputs, wits, 0)


def _estimate_v2_keypath_vsize_and_fee(inputs, outputs, rate, min_fee_sats=MIN_VAULT_FEE_SATS):
    _, _, vb = serialize_unsigned_keypath_tx(2, inputs, outputs)
    return vb, max(int(min_fee_sats), int(math.ceil(vb * rate)))


def select_vault_packets(rows, required_nah, max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW, raise_on_shortfall=True):
    req = parse_strict_int(required_nah, "Required Vault nah", 1, MAX_CIRCULATING_NAHS)
    cap, pool = max(1, int(max_inputs)), list(rows or ())
    if not pool:
        if not raise_on_shortfall:
            return []
        raise ValueError("Station Vault liquidity is temporarily busy — retry in a few seconds")

    if singles := [r for r in pool if _coin_nah(r) >= req]:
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
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, floor_sats=MIN_WITHDRAW_FEE_SATS,
    action_label="Bitcoin withdrawal",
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


def _plan_vault_nah_change_packets(v_list, target_nah):
    v_in_nah, v_in_sats = _sum_nah(v_list), _sum_sats(v_list)
    rem = v_in_nah - int(target_nah)
    max_pkts = min(MAX_WITHDRAW_CHANGE_PACKETS, max(1, len(v_list)), max(1, v_in_sats // INTERNAL_CARRIER_SATS))
    chg_amts = [] if rem <= 0 else ([rem // 2, rem - (rem // 2)] if (max_pkts >= 2 and rem >= 200_000) else [rem])
    return v_in_nah, v_in_sats, chg_amts, len(chg_amts) * INTERNAL_CARRIER_SATS


def require_vault_nah_change_packets(v_list, target_nah):
    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = _plan_vault_nah_change_packets(v_list, target_nah)
    if v_in_nah < int(target_nah):
        raise ValueError("Selected Station Vault coins do not cover withdrawal amount")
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
            append_nah_output(outputs, edicts, INTERNAL_CARRIER_SATS, vault_spk, c_amt), c_amt, INTERNAL_CARRIER_SATS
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
    min_fee_sats=MIN_VAULT_FEE_SATS, min_vault_sat_change=0,
    min_peel_sats=INTERNAL_CARRIER_SATS, max_fee_sats=None,
    edicts=None, v_chg_outs=(), reserve_err="Vault BTC reserve shortfall",
    fee_err="Vault BTC fee shortfall",
):
    avail, min_chg = int(avail_sats), max(0, int(min_vault_sat_change))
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
    if (leftover := avail - fee_no) > 0 and v_chg_outs:
        _accrete_first_nah_carrier(outputs, v_chg_outs, leftover, vault_spk)
        eff_fee = fee_no
    else:
        eff_fee = avail
    if max_fee_sats is not None and eff_fee > int(max_fee_sats):
        raise ValueError(fee_err)
    return outputs, vb_no, eff_fee, None


def _plan_runestone_vault_outputs_v2(
    inputs, chg_amts, vault_spk, avail_sats, rate, total_in_nah, *,
    lead_out=None, min_fee_sats=MIN_VAULT_FEE_SATS, min_vault_sat_change=0,
    min_peel_sats=INTERNAL_CARRIER_SATS, max_fee_sats=None,
    reserve_err="Vault BTC reserve shortfall", fee_err="Vault BTC fee shortfall",
):
    base_outs, edicts = [(0, b"")], []
    if lead_out is not None:
        append_nah_output(base_outs, edicts, lead_out[0], lead_out[1], lead_out[2])
    v_chg_outs = _append_vault_nah_change_outputs(base_outs, edicts, chg_amts, vault_spk)
    outputs, vsize, eff_fee, v_sat_out = _plan_two_pass_vault_sat_change_v2(
        inputs, base_outs, vault_spk, avail_sats, rate,
        min_fee_sats=min_fee_sats, min_vault_sat_change=min_vault_sat_change,
        min_peel_sats=min_peel_sats, max_fee_sats=max_fee_sats,
        edicts=edicts, v_chg_outs=v_chg_outs, reserve_err=reserve_err, fee_err=fee_err,
    )
    verify_nah_conservation_gate(outputs, total_in_nah, internal_spk=vault_spk)
    return outputs, vsize, eff_fee, v_chg_outs, v_sat_out


def verify_and_extract_l1_deposit_tx(
    raw_hex, dep_vout, amount_nah, vault_pubkey32, current_height=0, current_time=0, parsed_tx=None
):
    amt = parse_strict_int(amount_nah, "Deposit amount", 1, MAX_CIRCULATING_NAHS)
    parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
    if not isinstance(parsed, dict):
        raise ValueError("Deposit transaction could not be read")
    if (ver := int(parsed.get("version", 0))) not in (1, 2):
        raise ValueError("Deposit transaction must use standard Bitcoin format (version 1 or 2)")
    ins, outs = list(parsed.get("inputs") or ()), list(parsed.get("outputs") or ())
    if not (1 <= len(ins) <= 64) or not (1 <= len(outs) <= 64):
        raise ValueError("Deposit transaction must have between 1 and 64 inputs and outputs")
    if int(parsed.get("vsize", 0)) > 100_000:
        raise ValueError("Deposit transaction exceeds standard Bitcoin size limit")
    if ver >= 2 and any(int(seq) < 0x80000000 and (int(seq) & 0x007FFFFF) != 0 for _, _, seq in ins):
        raise ValueError("Deposit transaction cannot include block-delay locks on input coins")

    lt = int(parsed.get("locktime", 0))
    if lt > 0 and any(int(seq) < 0xFFFFFFFF for _, _, seq in ins):
        if lt < 500_000_000:
            if (cur_h := int(current_height or 0)) < RUNE_BLOCK:
                raise ValueError(f"Deposit transaction uses a block-height lock ({lt}) while current Bitcoin block height is unknown")
            if lt > cur_h:
                raise ValueError(f"Deposit transaction unlock block ({lt}) is ahead of current Bitcoin block ({cur_h})")
        elif lt > ((int(current_time) if int(current_time or 0) > 0 else unix_ts()) + AUTH_MAX_FUTURE_SKEW_SEC):
            raise ValueError(f"Deposit transaction unlock time ({lt}) is in the future")

    vo = parse_strict_int(dep_vout, "Deposit output number", 0, len(outs) - 1)
    sats_i, spk_b = int(outs[vo][0]), bytes(outs[vo][1])
    if spk_b != p2tr_spk(vault_pubkey32):
        raise ValueError("Deposit output does not pay this Station's Vault address")
    if sats_i < INTERNAL_CARRIER_SATS:
        raise ValueError(f"Deposit output BTC balance ({sats_i} sats) must be at least {INTERNAL_CARRIER_SATS} sats")

    res = allocate_runestone_nah_outputs(outs, input_nah=None)
    if res["status"] == "CENOTAPH":
        raise ValueError("Transaction contains a damaged nah token instruction that would permanently burn funds")
    if res["status"] == "NONE":
        if vo not in res["open_vouts"]:
            raise ValueError("This transaction sends nah only to its first output, not the selected output")
    elif vo in res["open_vouts"]:
        if (fixed := int(res["alloc"].get(vo, 0))) > amt:
            raise ValueError(f"Transaction sends more than {amt:,} nah to output #{vo}")
        if (cap_extra := res["open_caps"].get(vo)) is not None and (fixed + int(cap_extra)) < amt:
            raise ValueError(f"Transaction sends at most {fixed + int(cap_extra):,} nah to output #{vo}, expected {amt:,} nah")
    elif (fixed := int(res["alloc"].get(vo, 0))) != amt:
        raise ValueError(f"Transaction sends {fixed:,} nah to output #{vo}, expected {amt:,} nah")

    return {
        "txid": parsed["txid"], "vout": vo, "amount_nah": amt, "sats_value": sats_i,
        "inputs": ins, "input0_txid": ins[0][0], "input0_vout": int(ins[0][1]),
    }


def find_verified_deposit_owner_input(
    raw_tx_hex, pk_depositor32, prevouts, parsed_tx=None, *,
    forbidden_input_spks=(), input_nahs=None, expected_nah=0,
):
    parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=False)
    ins_raw = parsed["inputs"]
    if len(prevouts) != len(ins_raw):
        raise ValueError("Deposit input coin count mismatch")
    forbidden_set = {BEACON_SPK} | {bytes(s) for s in (forbidden_input_spks or ()) if s}
    target_spk = p2tr_spk(pk_depositor32)
    full_ins, distinct_spks = [], set()
    for i, (in_tx, in_vo, seq) in enumerate(ins_raw):
        p_sats, p_spk = int(prevouts[i][0]), bytes(prevouts[i][1])
        if p_spk in forbidden_set:
            raise ValueError(f"Deposit transaction input {in_tx}:{int(in_vo)} belongs to the Station Vault or Station signing key")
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
            parsed["version"], full_ins, parsed["outputs"], idx, parsed["locktime"], hash_type=ht, midstate=mid
        )
        if schnorr_verify(sh32, bytes(pk_depositor32), sig64):
            verified_hits.append((idx, in_tx, int(in_vo)))

    if not verified_hits:
        raise ValueError("Deposit transaction must spend at least one coin signed by your wallet address")
    if len(distinct_spks) > 1:
        if input_nahs is None or len(input_nahs) != len(full_ins):
            raise ValueError("Multi-party deposit transaction requires confirmed nah input verification")
        if sum(max(0, int(input_nahs[i])) for i, _, _ in verified_hits) < max(1, int(expected_nah or 1)):
            raise ValueError("Multi-party deposit must be registered by the wallet funding the deposited nah amount")
    return verified_hits[0]


def build_vault_withdraw_tx(
    v_list, verified_u_sats, pk_user32, vault_pubkey32,
    amount_nah, fee_sats, station_fee_sats=0, *,
    recipient_pubkey32=None, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
    peel_threshold_sats=CARRIER_PEEL_STEADY_SATS,
):
    amt = parse_strict_int(amount_nah, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
    fee_i = parse_strict_int(fee_sats, "Bitcoin network fee", MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS)
    st_fee = validate_ceremony_fee_sats(station_fee_sats, "Bitcoin withdrawal service fee", MAX_L1_EXIT_FEE_SATS)
    peel_min = max(INTERNAL_CARRIER_SATS, int(peel_threshold_sats))

    eff_recip_pk32 = pk_user32 if recipient_pubkey32 is None else coerce_bytes32(recipient_pubkey32, "Recipient public key")
    user_spk, recip_spk, vault_spk = p2tr_spk(pk_user32), p2tr_spk(eff_recip_pk32), p2tr_spk(vault_pubkey32)

    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = require_vault_nah_change_packets(v_list, amt)
    u_rem_sats = _sum_sats(verified_u_sats) - EXTERNAL_CARRIER_SATS - st_fee - fee_i
    if u_rem_sats < 0:
        raise ValueError("Selected BTC fee coins do not cover withdrawal output and network fees")

    inputs, _, _ = pack_ceremony_inputs(v_list, vault_spk, verified_u_sats, user_spk)
    outputs, edicts = [(0, b"")], []
    append_nah_output(outputs, edicts, EXTERNAL_CARRIER_SATS, recip_spk, amt)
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
    verify_nah_conservation_gate(outputs, v_in_nah, internal_spk=vault_spk)

    sh_all = [sh.hex() for sh in compute_keypath_sighashes(2, inputs, outputs)]
    txid, unsigned_hex, vsize = serialize_unsigned_keypath_tx(2, inputs, outputs)
    assert_min_relay_fee(user_paid_fee, vsize, min_relay_feerate, "Withdrawal")

    v_cnt = len(v_list)
    return {
        "txid": txid, "unsigned_hex": unsigned_hex, "inputs": inputs, "outputs": outputs,
        "vsize": vsize, "effective_fee_sats": eff_fee, "user_paid_fee_sats": user_paid_fee,
        "station_fee_sats": st_fee, "sighashes_vault": sh_all[:v_cnt], "sighashes_user": sh_all[v_cnt:],
        "vault_nah_change_outputs": v_chg_outs, "vault_sat_recycle_output": v_sat_out,
    }


def verify_and_assemble_signed_withdrawal(w_snap, body, vault_priv32, vault_pubkey32):
    require_json_dict(body, "Withdrawal confirmation")
    raw_inputs = json_loads_or(w_snap["inputs_json"], [])
    raw_outputs = json_loads_or(w_snap["outputs_json"], [])
    sh_vault = json_loads_or(w_snap["sighashes_vault_json"], [])
    sh_user = json_loads_or(w_snap["sighashes_user_json"], [])
    raw_user_sigs = body.get("user_sat_sigs_hex")

    if not isinstance(raw_user_sigs, list) or len(raw_user_sigs) != len(sh_user) or not sh_user:
        raise ValueError(f"Expected {len(sh_user)} BTC fee-coin signatures")
    ins = [(t, int(v), int(val), bytes.fromhex(spk_h), int(sq)) for t, v, val, spk_h, sq in raw_inputs]
    outs = [(int(val), bytes.fromhex(spk_h)) for val, spk_h in raw_outputs]
    v_cnt = len(sh_vault)
    if (v_cnt + len(sh_user)) != len(ins):
        raise ValueError("Prepared transaction input count does not match signature summaries")
    vault_spk = p2tr_spk(vault_pubkey32)

    u_wits = []
    for idx, (sig_h, sh_h) in enumerate(zip(raw_user_sigs, sh_user)):
        sig64 = parse_strict_hex(sig_h, 64, "BTC fee-coin signature")
        u_spk = ins[v_cnt + idx][3]
        if len(u_spk) != 34 or u_spk[:2] != b"\x51\x20" or u_spk == vault_spk:
            raise ValueError("Invalid withdrawal BTC fee-coin address")
        if not schnorr_verify(bytes.fromhex(sh_h), u_spk[2:], sig64):
            raise ValueError("BTC fee-coin signature failed verification")
        u_wits.append([sig64])

    v_wits = [[schnorr_sign(bytes.fromhex(sh_h), vault_priv32)] for sh_h in sh_vault]
    txid, raw_hex = serialize_tx(2, ins, outs, v_wits + u_wits, 0)
    if txid != str(w_snap["txid"]).strip().lower():
        raise ValueError("Assembled withdrawal transaction ID does not match prepared withdrawal")
    return txid, raw_hex


def estimate_l1_ceremony_fee_quote(
    rail, feerate_sat_vb, vault_input_count=1, user_input_count=1,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, peel_sat_output=False,
):
    r = str(rail or "POCKET_WITHDRAW").strip().upper()
    v_ins, u_ins = max(1, int(vault_input_count)), max(1, int(user_input_count))
    rate = clamp_feerate(feerate_sat_vb, min_relay_feerate, default=1.5)
    n_outs = ((2 + int(bool(peel_sat_output))) if r == "POCKET_WITHDRAW" else 3) + (2 if v_ins >= 2 else 1)
    est_vb = TX_OVERHEAD_EST_VBYTES + (v_ins + u_ins) * P2TR_INPUT_EST_VBYTES + n_outs * P2TR_OUTPUT_EST_VBYTES + RUNESTONE_EST_VBYTES
    return {
        "estimated_vsize": est_vb,
        "feerate_sat_vb": round(rate, 3),
        "recommended_fee_sats": max(MIN_WITHDRAW_FEE_SATS, int(math.ceil(est_vb * rate))),
    }


def quote_peeled_ceremony(half_rate, relay_fl, peel_min, target_nah, *, v_list=(), st_fee=0, u_ins=1):
    eff_peel, st_f, amt = max(INTERNAL_CARRIER_SATS, int(peel_min)), max(0, int(st_fee)), max(0, int(target_nah))
    peels = False
    if v_list:
        _, v_in_sats, chg_amts, v_nah_carriers = _plan_vault_nah_change_packets(v_list, amt)
        peels = bool(chg_amts) and (max(0, v_in_sats - v_nah_carriers) + st_f) >= eff_peel
    est = estimate_l1_ceremony_fee_quote(
        "POCKET_WITHDRAW", half_rate, vault_input_count=max(1, len(v_list)),
        user_input_count=u_ins, min_relay_feerate=relay_fl, peel_sat_output=peels,
    )
    return {
        **est,
        "station_fee_sats": int(st_fee),
        "fee_summary": compute_fee_summary(amt, 0, est["recommended_fee_sats"], st_fee, "POCKET_WITHDRAW"),
    }


def _plan_sponsored_withdraw_unsigned(
    v_list, sat_pick, recip_spk, vault_spk, amount_nah, feerate_sat_vb,
    min_vault_sat_change=0, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    amt = parse_strict_int(amount_nah, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
    rate = clamp_feerate(feerate_sat_vb, min_relay_feerate)

    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = require_vault_nah_change_packets(v_list, amt)
    inputs, spent_nah_ops, spent_sat_ops = pack_ceremony_inputs(v_list, vault_spk, sat_pick, vault_spk)
    avail_for_fee_and_chg = (v_in_sats - v_nah_carriers) + _sum_sats(sat_pick) - EXTERNAL_CARRIER_SATS
    outputs, vsize, eff_fee, v_chg_outs, v_sat_out = _plan_runestone_vault_outputs_v2(
        inputs, chg_amts, vault_spk, avail_for_fee_and_chg, rate, v_in_nah,
        lead_out=(EXTERNAL_CARRIER_SATS, recip_spk, amt),
        min_fee_sats=MIN_WITHDRAW_FEE_SATS, min_vault_sat_change=min_vault_sat_change,
        reserve_err="Not enough spare BTC fee sats above protected Vault reserve",
        fee_err="Not enough spare BTC fee sats to cover network fee",
    )
    return {
        "inputs": inputs, "outputs": outputs, "vsize": int(vsize), "effective_fee_sats": int(eff_fee),
        "spent_nah_outpoints": spent_nah_ops, "spent_sat_outpoints": spent_sat_ops,
        "vault_nah_change_outputs": v_chg_outs, "vault_sat_change_output": v_sat_out,
    }


def price_sponsored_vault_exit(
    free_sats, v_list, vault_pubkey32, amt, half_rate, cfg, *,
    surge_bps=SURGE_BASE_BPS, total_vault_bond_sats=None, strict_errors=False,
):
    c = cfg_or_default(cfg)
    relay_fl = clamp_feerate(c.min_relay_feerate)
    rate = clamp_feerate(half_rate, relay_fl)
    exit_fee = int(c.l1_exit_fee_sats)
    min_bond_s = int(c.min_peer_bond_sats) if total_vault_bond_sats is not None else 0
    u_tot_sats, v_cnt = _sum_sats(free_sats), max(1, len(v_list or ()))

    sat_pick = []
    if int(c.sponsored_nah_per_ksat) > 0 and float(half_rate) <= float(c.sponsored_max_feerate) and v_list and free_sats:
        min_coin_sats = max(INTERNAL_CARRIER_SATS, _p2tr_input_yield_floor(rate))
        viable = [dict(s) for s in free_sats if _coin_sats(s) >= min_coin_sats]

        def _fits(cand_list):
            est = estimate_l1_ceremony_fee_quote(
                "SPONSORED_WITHDRAW", rate, vault_input_count=v_cnt,
                user_input_count=len(cand_list), min_relay_feerate=relay_fl,
            )
            return check_vault_sat_spend_floors(
                EXTERNAL_CARRIER_SATS + int(est["recommended_fee_sats"]),
                u_tot_sats, VAULT_EMERGENCY_SATS,
                picked_sats=_sum_sats(cand_list),
                total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=min_bond_s,
            )[0]

        for single in sorted(viable, key=_coin_sats):
            if _fits([single]):
                sat_pick = [single]
                break
        if not sat_pick:
            cand = []
            for coin in sorted(viable, key=_coin_sats, reverse=True):
                cand.append(coin)
                if _fits(cand):
                    sat_pick = cand
                    break
                if len(cand) >= MAX_USER_SAT_INPUTS_PER_WITHDRAW:
                    break

    if strict_errors and not sat_pick:
        raise ValueError("Station spare BTC fee reserve is temporarily low — attach a BTC fee coin or retry shortly")

    exact_est = None
    if sat_pick and int(amt or 0) > 0:
        min_chg = compute_required_vault_sat_change(
            _sum_sats(sat_pick), u_tot_sats, VAULT_EMERGENCY_SATS,
            total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=min_bond_s,
        )
        vault_spk = p2tr_spk(vault_pubkey32)
        with contextlib.suppress(ValueError):
            plan = _plan_sponsored_withdraw_unsigned(
                v_list, sat_pick, vault_spk, vault_spk, amt, rate,
                min_vault_sat_change=min_chg, min_relay_feerate=relay_fl,
            )
            exact_est = {
                "estimated_vsize": plan["vsize"],
                "recommended_fee_sats": plan["effective_fee_sats"],
                "min_vault_sat_change": min_chg,
            }

    if strict_errors and exact_est is None:
        raise ValueError("Station spare BTC fee reserve cannot cover this zero-BTC withdrawal right now")

    rec_fee = (
        int(exact_est["recommended_fee_sats"])
        if exact_est is not None
        else int(estimate_l1_ceremony_fee_quote(
            "SPONSORED_WITHDRAW", half_rate, vault_input_count=v_cnt, user_input_count=1, min_relay_feerate=relay_fl
        )["recommended_fee_sats"])
    )
    spons_q = compute_sponsored_exit_quote(
        rec_fee, exit_fee, (c.sponsored_nah_per_ksat if exact_est is not None else 0),
        u_tot_sats, VAULT_EMERGENCY_SATS, surge_bps=surge_bps,
        picked_sats=_sum_sats(sat_pick),
        total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=min_bond_s,
    )
    if strict_errors and not spons_q["available"]:
        raise ValueError("Zero-BTC withdrawal is temporarily unavailable to protect Station Vault reserves")
    return sat_pick, exact_est, rec_fee, spons_q


def build_sponsored_withdraw_tx(
    v_list, sat_pick, pk_recipient32, vault_pubkey32, amount_nah, feerate_sat_vb,
    vault_priv32, min_vault_sat_change=0, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    plan = _plan_sponsored_withdraw_unsigned(
        v_list, sat_pick, p2tr_spk(pk_recipient32), p2tr_spk(vault_pubkey32),
        amount_nah, feerate_sat_vb,
        min_vault_sat_change=min_vault_sat_change, min_relay_feerate=min_relay_feerate,
    )
    txid, raw_hex = sign_vault_keypath_tx(plan.pop("inputs"), plan.pop("outputs"), vault_priv32)
    return {"txid": txid, "raw_hex": raw_hex, **plan}


# === 3. SELF-FUNDING SPLITS, FANOUTS, CONSOLIDATIONS, BEACONS & COLD SWEEPS ===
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
    return {"should_sweep": bool(sweep_nah > 0 or sweep_sats > 0), "sweep_nah": sweep_nah, "sweep_sats": sweep_sats}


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
    if (val := key_fn(lump)) < int(min_lump):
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
    txid, raw_hex = sign_vault_keypath_tx(inputs, outputs, vault_priv32)
    return {"txid": txid, "raw_hex": raw_hex, "fee_sats": int(fee_sats), "spent_outpoints": list(spent_ops), **extra}


def _unpack_sweep_pools(conf_vault, conf_sats):
    v_pool, s_pool = [dict(v) for v in (conf_vault or ())], [dict(s) for s in (conf_sats or ())]
    return v_pool, s_pool, _sum_nah(v_pool), _sum_sats(s_pool)


def _try_build_vault_nah_reshape_tx(
    input_coins, pkt_amts, vault_spk, vault_priv32, rate, *,
    min_vault_sat_change=0, min_peel_sats=INTERNAL_CARRIER_SATS,
    max_fee_sats=None, single_packet_key="",
):
    tot_nah, tot_in_sats = sum(int(a) for a in pkt_amts), _sum_sats(input_coins)
    carriers_needed = len(pkt_amts) * INTERNAL_CARRIER_SATS
    if tot_in_sats <= carriers_needed:
        return None
    ins, spent_ops = pack_keypath_coin_inputs(input_coins, vault_spk)
    try:
        outs, _, fee, pkts, sat_chg = _plan_runestone_vault_outputs_v2(
            ins, pkt_amts, vault_spk, tot_in_sats - carriers_needed, rate, tot_nah,
            min_vault_sat_change=min_vault_sat_change, min_peel_sats=min_peel_sats, max_fee_sats=max_fee_sats,
        )
    except ValueError:
        return None
    pkt_kw = {single_packet_key: pkts[0]} if single_packet_key else {"split_packets": pkts}
    return _sign_and_pack_vault_v2_plan(ins, outs, spent_ops, fee, vault_priv32, sat_change_output=sat_chg, **pkt_kw)


def _try_build_vault_sat_reshape_tx(
    sat_inputs, n_ways, min_dist_sats, usable_tot, cfg, rate, vault_spk, vault_priv32, total_vault_bond_sats
):
    ins, spent_ops = pack_keypath_coin_inputs(sat_inputs, vault_spk)
    _, fee = _estimate_v2_keypath_vsize_and_fee(ins, [(INTERNAL_CARRIER_SATS, vault_spk)] * int(n_ways), rate)
    if (dist_sats := _sum_sats(sat_inputs) - fee) < int(min_dist_sats):
        return None, ""
    if not check_vault_sat_spend_floors(
        fee, usable_tot, VAULT_EMERGENCY_SATS,
        total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=cfg.min_peer_bond_sats,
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
    inputs, picked_v_nah, swept_nah, chg_nah, cold_spk, vault_spk, include_cold_sats, include_vault_sat_chg, rate
):
    has_rs = picked_v_nah > 0
    outs, edicts = ([(0, b"")] if has_rs else []), []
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
    inc_cs, inc_vs, eff_min_v_keep, cap_cs_sats, min_cs_sats, accrete_leftover_to_cold=False,
):
    if (not inc_cs and swept_nah <= 0) or (not inc_vs and eff_min_v_keep > 0):
        return None
    probe = _build_cold_sweep_probe(inputs, picked_v_nah, swept_nah, chg_nah, cold_spk, vault_spk, inc_cs, inc_vs, rate)
    if probe is None:
        return None
    outs, fee, vo_cn, vo_vn, vo_cs, vo_vs = probe

    cold_nah_carrier = EXTERNAL_CARRIER_SATS if swept_nah > 0 else 0
    if (avail := int(picked_tot_sats) - cold_nah_carrier - v_nah_carrier - fee) < eff_min_v_keep:
        return None

    req_vs_floor = max(INTERNAL_CARRIER_SATS, eff_min_v_keep)
    v_nah_sats, v_sat_val, swept_sats = INTERNAL_CARRIER_SATS, 0, 0

    if inc_cs:
        if (cs_val := min(int(cap_cs_sats), avail - (req_vs_floor if inc_vs else 0))) < int(min_cs_sats):
            return None
        rem_v = avail - cs_val
        if inc_vs:
            if rem_v < req_vs_floor:
                return None
            outs[vo_cs], outs[vo_vs], v_sat_val = (cs_val, cold_spk), (rem_v, vault_spk), rem_v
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
        swept_nah=swept_nah, swept_sats=swept_sats, cold_nah_carrier_sats=cold_nah_carrier,
        nah_change_output=(nah_out_meta(vo_vn, chg_nah, v_nah_sats) if vo_vn >= 0 else None),
        sat_change_output=(sat_out_meta(vo_vs, v_sat_val) if vo_vs >= 0 else None),
    )
    return plan, pack_treasury_meta_json(nah_picks, sat_picks)


def _resolve_picked_sweep_tx(
    nah_picks, sat_picks, swept_nah, tot_s_sats,
    cold_spk, vault_spk, vault_priv32, rate, *,
    cap_cs_sats, min_cs_sats, accrete_leftover_to_cold, layouts_fn,
):
    picked_v_nah, picked_s_sats = _sum_nah(nah_picks), _sum_sats(sat_picks)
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
            inc_cs=inc_cs, inc_vs=inc_vs, eff_min_v_keep=eff_min_v_keep,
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
    s_list = [dict(s) for s in (free_sats or ())]
    if not s_list:
        raise ValueError("No confirmed plain-BTC fee coins available in Vault to publish directory announcement")
    usable_tot = _sum_sats(s_list)
    est_drain = EXTERNAL_CARRIER_SATS + max(MIN_VAULT_FEE_SATS, int(math.ceil(BEACON_EST_VBYTES * clamp_feerate(feerate_sat_vb))))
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
        if (c_val := _coin_sats(coin)) > 0:
            ok, min_chg = check_vault_sat_spend_floors(
                est_drain, usable_tot, prot,
                picked_sats=c_val, total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=min_peer_bond_sats,
            )
            if ok:
                return coin, min_chg

    raise ValueError(
        "No single Vault BTC fee coin is large enough to cover the directory announcement — "
        "wait for automatic fee-coin consolidation or send plain BTC sats to your Vault address"
    )


def build_l1_beacon_announce_tx(
    station_url, sat_coin, feerate_sat_vb, vault_priv32,
    min_vault_sat_change=0, allow_loopback_http=False, min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB,
):
    opret_spk = build_l1_beacon_opret_spk(station_url, allow_loopback_http=allow_loopback_http)
    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32)
    tx_low, vo_i, in_sats = _parse_vault_coin_triple(sat_coin["txid"], sat_coin["vout"], sat_coin["sats_value"], "Fee-coin")
    inputs = [(tx_low, vo_i, in_sats, vault_spk, 0xFFFFFFFD)]
    outputs, _, eff_fee, sat_chg_out = _plan_two_pass_vault_sat_change_v2(
        inputs, [(0, opret_spk), (EXTERNAL_CARRIER_SATS, BEACON_SPK)],
        vault_spk, in_sats - EXTERNAL_CARRIER_SATS, rate,
        min_fee_sats=MIN_VAULT_FEE_SATS, min_vault_sat_change=min_vault_sat_change,
        reserve_err="Selected Vault BTC fee coin cannot preserve protected Vault BTC reserve",
        fee_err="Selected Vault BTC fee coin does not cover directory announcement network fee",
    )
    return _sign_and_pack_vault_v2_plan(
        inputs, outputs, (f"{tx_low}:{vo_i}",), eff_fee, vault_priv32, sat_change_output=sat_chg_out
    )


def _plan_vault_split(v_list, s_list, usable_tot, cfg, rate, vault_spk, vault_priv32, bond_fee_cap):
    lump, n_ways = _pick_split_lump_and_ways(
        v_list, cfg.target_vault_packets, _coin_nah,
        cfg.effective_min_lump_split_nahs(), max(100_000, int(cfg.min_l1_withdraw_nah)),
    )
    if lump is None:
        return None, ""

    pkt_amts = split_even_with_lead_remainder(_coin_nah(lump), n_ways)
    self_plan = _try_build_vault_nah_reshape_tx(
        (lump,), pkt_amts, vault_spk, vault_priv32, rate,
        min_peel_sats=CARRIER_PEEL_STEADY_SATS, max_fee_sats=bond_fee_cap,
    )
    if self_plan is not None:
        return self_plan, pack_treasury_meta_json((lump,))

    for sat_c in sorted(s_list, key=_coin_sats):
        min_chg = max(INTERNAL_CARRIER_SATS, VAULT_EMERGENCY_SATS - (usable_tot - _coin_sats(sat_c)))
        plan = _try_build_vault_nah_reshape_tx(
            (lump, sat_c), pkt_amts, vault_spk, vault_priv32, rate,
            min_vault_sat_change=min_chg, max_fee_sats=bond_fee_cap,
        )
        if plan is not None:
            return plan, pack_treasury_meta_json((lump,), (sat_c,))
    return None, ""


def _plan_sat_fanout(s_list, usable_tot, cfg, rate, vault_spk, vault_priv32, total_vault_bond_sats):
    min_each = max(2_500, VAULT_EMERGENCY_SATS // max(1, int(cfg.target_sat_utxos)))
    big_s, n_ways = _pick_split_lump_and_ways(s_list, cfg.target_sat_utxos, _coin_sats, min_each * 2, min_each)
    if big_s is None:
        return None, ""
    return _try_build_vault_sat_reshape_tx(
        (big_s,), n_ways, n_ways * min_each, usable_tot, cfg, rate, vault_spk, vault_priv32, total_vault_bond_sats
    )


def _plan_consolidation(
    v_list, s_list, usable_tot, cfg, rate, vault_spk, vault_priv32, bond_fee_cap, total_vault_bond_sats
):
    target_pkts, target_sats = max(1, int(cfg.target_vault_packets)), max(1, int(cfg.target_sat_utxos))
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
        return _try_build_vault_sat_reshape_tx(
            s_picks, 1, max(INTERNAL_CARRIER_SATS, (_sum_sats(s_picks) + 1) // 2),
            usable_tot, cfg, rate, vault_spk, vault_priv32, total_vault_bond_sats,
        )
    return None, ""


def _plan_cold_sweep(
    v_pool, s_pool, tot_v_nah, tot_s_sats, tot_liab, cfg,
    rate, vault_spk, vault_priv32, cold_pubkey32, total_vault_bond_sats,
):
    cold_keep_sats = max(VAULT_EMERGENCY_SATS, int(cfg.vault_keep_sats))
    target_pkts = max(1, int(cfg.target_vault_packets))
    min_bond_nahs = int(cfg.min_peer_bond_nahs) if total_vault_bond_sats is not None else 0
    min_bond_sats = max(0, int(cfg.min_peer_bond_sats)) if total_vault_bond_sats is not None else 0
    eff_keep_nahs = max(int(cfg.vault_keep_nahs), max(0, min_bond_nahs - max(0, int(tot_liab))))

    max_carrier_pulls = min(MAX_TREASURY_SWEEP_INPUTS, max(1, len(v_pool) - target_pkts + 1))
    rich_carriers = sorted(
        [v for v in v_pool if _coin_sats(v) > INTERNAL_CARRIER_SATS],
        key=lambda v: _coin_sats(v) - INTERNAL_CARRIER_SATS,
        reverse=True,
    )
    surplus = compute_cold_sweep_surplus(
        tot_v_nah, tot_liab, tot_s_sats,
        eff_keep_nahs, cfg.cold_sweep_min_nahs, VAULT_EMERGENCY_SATS, cfg.cold_sweep_min_sats,
        total_vault_bond_sats=total_vault_bond_sats, min_peer_bond_sats=min_bond_sats,
        min_nah_sweep_gas_sats=cfg.min_nah_sweep_gas_sats,
        excess_carrier_sats=sum(_coin_sats(v) - INTERNAL_CARRIER_SATS for v in rich_carriers[:max_carrier_pulls]),
        cold_keep_sats=cold_keep_sats,
    )
    if not surplus["should_sweep"]:
        return None, ""

    want_nah, want_sats = int(surplus["sweep_nah"]), int(surplus["sweep_sats"])
    plain_s_surplus = max(0, tot_s_sats - cold_keep_sats)
    req_carrier_gas = max(0, (VAULT_EMERGENCY_SATS + EXTERNAL_CARRIER_SATS + _sweep_fee_buf(3, 3, rate)) - tot_s_sats)
    max_n_slots, nah_picks = _max_nah_sweep_slots(s_pool), []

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
            if req_carrier_gas > 0 and _coin_nah(v) >= want_nah and max(0, _coin_sats(v) - INTERNAL_CARRIER_SATS) >= req_carrier_gas
        ]
        if gas_fits:
            nah_picks.append(max(gas_fits, key=lambda x: (_coin_sats(x), _coin_nah(x))))
        else:
            nah_picks = _pick_greedy_nah_packets(v_pool, want_nah, MAX_TREASURY_SWEEP_INPUTS - 1)
        _top_up_rich_carriers(rich_carriers, req_carrier_gas)

    swept_nah = min(want_nah, _sum_nah(nah_picks)) if want_nah > 0 else 0
    if want_nah > 0 and swept_nah < int(cfg.cold_sweep_min_nahs):
        swept_nah, nah_picks = 0, []
        if want_sats <= 0:
            return None, ""

    if want_sats > 0 and plain_s_surplus < want_sats:
        _top_up_rich_carriers(rich_carriers[:max_carrier_pulls], want_sats - plain_s_surplus)

    init_carrier = INTERNAL_CARRIER_SATS if (_sum_nah(nah_picks) - swept_nah) > 0 else 0
    cold_nah_carrier = EXTERNAL_CARRIER_SATS if swept_nah > 0 else 0
    picked_carrier_excess = max(0, _sum_sats(nah_picks) - init_carrier)
    est_fee_buf = _sweep_fee_buf(len(nah_picks) + 2, 4, rate)
    min_gas_from_s = max(0, (cold_nah_carrier + est_fee_buf) - picked_carrier_excess) if swept_nah > 0 else 0
    s_target_sats = (
        max(
            min_gas_from_s,
            min(
                max(0, (want_sats + cold_nah_carrier + est_fee_buf) - picked_carrier_excess),
                (plain_s_surplus + INTERNAL_CARRIER_SATS) if plain_s_surplus > 0 else 0,
            ),
        )
        if want_sats > 0 else min_gas_from_s
    )

    sat_picks = (
        _pick_top_sat_coins(
            s_pool, max(0, MAX_TREASURY_SWEEP_INPUTS - len(nah_picks)),
            min_yield=_p2tr_input_yield_floor(rate), target_sats=s_target_sats,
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
            eff_keep = max(max(0, (cold_keep_sats if inc_cs else VAULT_EMERGENCY_SATS) - unpicked_s_sats), req_bond_keep)
            for inc_vs in (True, False):
                yield inc_cs, inc_vs, eff_keep

    return _resolve_picked_sweep_tx(
        nah_picks, sat_picks, swept_nah, tot_s_sats,
        p2tr_spk(cold_pubkey32), vault_spk, vault_priv32, rate,
        cap_cs_sats=want_sats,
        min_cs_sats=max(EXTERNAL_CARRIER_SATS, int(cfg.cold_sweep_min_sats)),
        accrete_leftover_to_cold=False, layouts_fn=_cold_layouts,
    )


def plan_next_treasury_upkeep(
    conf_vault, conf_sats, tot_liab, econ_rate, cfg, vault_priv32, *, total_vault_bond_sats=None
):
    v_pool, s_pool, tot_v_nah, tot_s_sats = _unpack_sweep_pools(conf_vault, conf_sats)
    if not v_pool and not s_pool:
        return "", None, ""

    c, raw_rate = cfg_or_default(cfg), float(econ_rate)
    rate, vault_spk = _vault_rate_and_spk(raw_rate, c.min_relay_feerate, vault_priv32)
    bond_fee_cap = _max_bond_fee_cap(total_vault_bond_sats, c.min_peer_bond_sats)
    auto_cap, boot_cap = float(c.auto_split_max_feerate), float(c.bootstrap_split_max_feerate)
    within_split_cap = lambda pool: bool(pool) and raw_rate <= (boot_cap if len(pool) == 1 else auto_cap)

    cold_addr = str(c.cold_address or "").strip().lower()
    cold_pk32 = (
        decode_p2tr_address(cold_addr)
        if (cold_addr and cold_addr != DEFAULT_COLD_ADDRESS and raw_rate <= float(c.cold_sweep_max_feerate))
        else None
    )

    for tx_kind, enabled, planner_fn in (
        ("SPLIT", within_split_cap(v_pool), lambda: _plan_vault_split(
            v_pool, s_pool, tot_s_sats, c, rate, vault_spk, vault_priv32, bond_fee_cap
        )),
        ("SAT_FANOUT", within_split_cap(s_pool), lambda: _plan_sat_fanout(
            s_pool, tot_s_sats, c, rate, vault_spk, vault_priv32, total_vault_bond_sats
        )),
        ("CONSOLIDATE", raw_rate <= auto_cap, lambda: _plan_consolidation(
            v_pool, s_pool, tot_s_sats, c, rate, vault_spk, vault_priv32, bond_fee_cap, total_vault_bond_sats
        )),
        ("COLD_SWEEP", cold_pk32 is not None, lambda: _plan_cold_sweep(
            v_pool, s_pool, tot_v_nah, tot_s_sats, tot_liab, c,
            rate, vault_spk, vault_priv32, cold_pk32, total_vault_bond_sats,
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
    v_pool, s_pool, tot_v_nah, tot_s_sats = _unpack_sweep_pools(conf_vault, conf_sats)
    if not v_pool and not s_pool:
        return None, ""

    prot_nah, req_keep_sats = max(0, int(protected_nah)), max(0, int(keep_sats))
    avail_nah = max(0, tot_v_nah - prot_nah)
    rate, vault_spk = _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32)
    max_n_slots = _max_nah_sweep_slots(s_pool)

    if avail_nah > 0:
        nah_picks = _pick_greedy_nah_packets(v_pool, avail_nah, max_n_slots)
    else:
        min_carrier_yield = INTERNAL_CARRIER_SATS + _p2tr_input_yield_floor(rate)
        nah_picks = [v for v in sorted(v_pool, key=_coin_sats, reverse=True) if _coin_sats(v) >= min_carrier_yield][:max_n_slots]

    sat_picks = _pick_top_sat_coins(s_pool, max(0, MAX_TREASURY_SWEEP_INPUTS - len(nah_picks)))
    if not nah_picks and not sat_picks:
        return None, ""

    picked_v_nah_raw = _sum_nah(nah_picks)
    swept_nah = max(0, picked_v_nah_raw - max(0, prot_nah - (tot_v_nah - picked_v_nah_raw)))

    def _evac_layouts(_picked_tot_sats, unpicked_s_sats, _v_nah_carrier):
        min_sat_chg = max(0, req_keep_sats - unpicked_s_sats)
        if 0 < min_sat_chg < INTERNAL_CARRIER_SATS:
            min_sat_chg = INTERNAL_CARRIER_SATS
        for inc_cs in (True, False):
            yield inc_cs, (min_sat_chg > 0), min_sat_chg

    return _resolve_picked_sweep_tx(
        nah_picks, sat_picks, swept_nah, tot_s_sats,
        p2tr_spk(cold_pubkey32), vault_spk, vault_priv32, rate,
        cap_cs_sats=MAX_SATS_SUPPLY, min_cs_sats=EXTERNAL_CARRIER_SATS,
        accrete_leftover_to_cold=True, layouts_fn=_evac_layouts,
    )


# === 4. STATIONDB WAL/RO SQLITE ENGINE, O(1) POR SYNC, LEDGER & ROLLBACKS ===
_not_confirming_dep_sql = lambda a: (
    f"NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = {a}.outpoint AND d.status = 'CONFIRMING_L1')"
)
NOT_CONFIRMING_S_DEPOSIT_SQL = _not_confirming_dep_sql("s")
CONFIRMED_VAULT_V_SQL = f"v.confirmed_l1 = 1 AND {_not_confirming_dep_sql('v')}"
EFFECTIVE_VAULT_V_SQL = (
    f"(v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= {MAX_VAULT_MEMPOOL_DEPTH})) "
    f"AND {_not_confirming_dep_sql('v')}"
)
_BACKING_VAULT_V_SQL = (
    f"(v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= {MAX_VAULT_MEMPOOL_DEPTH}) "
    f"OR EXISTS (SELECT 1 FROM pending_withdrawals pw WHERE pw.withdrawal_id = v.origin_id "
    f"AND pw.status IN ('BROADCASTING', 'COMPLETED') AND pw.txid = v.txid)) "
    f"AND {_not_confirming_dep_sql('v')}"
)
_TRUSTED_MEMPOOL_SAT_SQL = (
    "(EXISTS (SELECT 1 FROM vault_txs vt WHERE vt.vtx_id = s.origin_id AND vt.status = 'MEMPOOL') "
    "OR EXISTS (SELECT 1 FROM pending_withdrawals pw WHERE pw.withdrawal_id = s.origin_id "
    "AND pw.is_sponsored = 1 AND pw.status IN ('BROADCASTING', 'COMPLETED')))"
)
_CONFIRMED_SAT_S_SQL = f"s.confirmed_l1 = 1 AND {NOT_CONFIRMING_S_DEPOSIT_SQL}"
_EFFECTIVE_SAT_S_SQL = f"(s.confirmed_l1 = 1 OR {_TRUSTED_MEMPOOL_SAT_SQL}) AND {NOT_CONFIRMING_S_DEPOSIT_SQL}"

_VERIFIED_PEER_SQL = (
    "por_solvent = 1 AND fail_count < ? AND confirmed_bond_nahs >= ? "
    "AND confirmed_bond_sats >= ? AND free_unallocated_nahs >= 0 AND verified_at >= ?"
)
_ACTIVITY_TABLES = ("l1_deposits", "pockets", "pending_withdrawals", "transfers")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS station_metrics (id INTEGER PRIMARY KEY CHECK (id = 1), por_seq INTEGER NOT NULL DEFAULT 1, nonzero_pockets_count INTEGER NOT NULL DEFAULT 0, total_pocket_nah_balance INTEGER NOT NULL DEFAULT 0, sponsored_surge_bps INTEGER NOT NULL DEFAULT 10000, sponsored_surge_updated_at INTEGER NOT NULL DEFAULT 0, announced_beacon_url TEXT NOT NULL DEFAULT '', lifetime_transfers_count INTEGER NOT NULL DEFAULT 0, lifetime_volume_nah INTEGER NOT NULL DEFAULT 0, lifetime_earned_fee_nah INTEGER NOT NULL DEFAULT 0, lifetime_earned_fee_sats INTEGER NOT NULL DEFAULT 0, lifetime_vault_miner_fees_sats INTEGER NOT NULL DEFAULT 0, total_cold_swept_nahs INTEGER NOT NULL DEFAULT 0, total_cold_swept_sats INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS por_dirty_addrs (address TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS vault_utxos (outpoint TEXT PRIMARY KEY, txid TEXT NOT NULL, vout INTEGER NOT NULL, nah_amount INTEGER NOT NULL, sats_value INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0, mempool_depth INTEGER NOT NULL DEFAULT 0, trusted_internal INTEGER NOT NULL DEFAULT 1, confirmed_l1 INTEGER NOT NULL DEFAULT 0, origin_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_vault_utxos_origin ON vault_utxos(origin_id);
CREATE INDEX IF NOT EXISTS idx_vault_utxos_txid ON vault_utxos(txid);
CREATE TABLE IF NOT EXISTS sat_utxos (outpoint TEXT PRIMARY KEY, txid TEXT NOT NULL, vout INTEGER NOT NULL, sats_value INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0, confirmed_l1 INTEGER NOT NULL DEFAULT 0, origin_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_sat_utxos_origin ON sat_utxos(origin_id);
CREATE INDEX IF NOT EXISTS idx_sat_utxos_txid ON sat_utxos(txid);
CREATE TABLE IF NOT EXISTS spent_outpoints (outpoint TEXT PRIMARY KEY, spent_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_spent_outpoints_ts ON spent_outpoints(spent_at);
CREATE TABLE IF NOT EXISTS user_outpoint_locks (outpoint TEXT PRIMARY KEY, user_address TEXT NOT NULL, withdrawal_id TEXT NOT NULL DEFAULT '', verified_owner INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_user_locks_wd ON user_outpoint_locks(withdrawal_id);
CREATE TABLE IF NOT EXISTS pockets (address TEXT PRIMARY KEY, nah_balance INTEGER NOT NULL DEFAULT 0, next_nonce INTEGER NOT NULL DEFAULT 1, cooldown_until INTEGER NOT NULL DEFAULT 0, withdraw_cooldown_until INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS l1_deposits (deposit_id TEXT PRIMARY KEY, outpoint TEXT NOT NULL UNIQUE, txid TEXT NOT NULL, vout INTEGER NOT NULL, depositor_address TEXT NOT NULL, amount_nah INTEGER NOT NULL, sats_value INTEGER NOT NULL, raw_tx_hex TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_l1_deposits_addr_st ON l1_deposits(depositor_address, status);
CREATE INDEX IF NOT EXISTS idx_l1_deposits_status ON l1_deposits(status);
CREATE TABLE IF NOT EXISTS pending_withdrawals (withdrawal_id TEXT PRIMARY KEY, user_address TEXT NOT NULL, recipient_address TEXT NOT NULL DEFAULT '', amount_nah INTEGER NOT NULL, operator_fee_nah INTEGER NOT NULL DEFAULT 0, fee_sats INTEGER NOT NULL, station_fee_sats INTEGER NOT NULL DEFAULT 0, is_sponsored INTEGER NOT NULL DEFAULT 0, user_sat_outpoints_json TEXT NOT NULL DEFAULT '[]', vault_sat_inputs_meta_json TEXT NOT NULL DEFAULT '[]', vault_inputs_meta_json TEXT NOT NULL DEFAULT '[]', vault_nah_changes_json TEXT NOT NULL DEFAULT '[]', vault_sat_recycle_json TEXT NOT NULL DEFAULT '', vault_next_depth INTEGER NOT NULL DEFAULT 1, txid TEXT NOT NULL, inputs_json TEXT NOT NULL DEFAULT '[]', outputs_json TEXT NOT NULL DEFAULT '[]', sighashes_vault_json TEXT NOT NULL DEFAULT '[]', sighashes_user_json TEXT NOT NULL DEFAULT '[]', raw_tx_hex TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_pending_w_addr_st ON pending_withdrawals(user_address, status);
CREATE INDEX IF NOT EXISTS idx_pending_w_status ON pending_withdrawals(status);
CREATE INDEX IF NOT EXISTS idx_pending_w_txid ON pending_withdrawals(txid);
CREATE TABLE IF NOT EXISTS transfers (seq INTEGER PRIMARY KEY AUTOINCREMENT, transfer_id TEXT NOT NULL UNIQUE, sender TEXT NOT NULL, recipient TEXT NOT NULL, amount_nah INTEGER NOT NULL, operator_fee_nah INTEGER NOT NULL DEFAULT 0, station_fee_sats INTEGER NOT NULL DEFAULT 0, rail TEXT NOT NULL, receipt_sig_hex TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_transfers_sender ON transfers(sender, seq DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_recip ON transfers(recipient, seq DESC);
CREATE INDEX IF NOT EXISTS idx_transfers_created ON transfers(created_at);
CREATE TABLE IF NOT EXISTS vault_txs (vtx_id TEXT PRIMARY KEY, tx_kind TEXT NOT NULL, txid TEXT NOT NULL, raw_tx_hex TEXT NOT NULL DEFAULT '', parent_meta_json TEXT NOT NULL DEFAULT '', swept_nah INTEGER NOT NULL DEFAULT 0, swept_sats INTEGER NOT NULL DEFAULT 0, fee_sats INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_vault_txs_status ON vault_txs(status);
CREATE INDEX IF NOT EXISTS idx_vault_txs_txid ON vault_txs(txid);
CREATE TABLE IF NOT EXISTS peer_stations (station_url TEXT PRIMARY KEY, station_pubkey_hex TEXT NOT NULL UNIQUE, station_address TEXT NOT NULL, vault_address TEXT NOT NULL UNIQUE, send_fee_ppm INTEGER NOT NULL, l1_exit_fee_sats INTEGER NOT NULL, sponsored_nah_per_ksat INTEGER NOT NULL DEFAULT 0, sponsored_max_feerate REAL NOT NULL DEFAULT 25.0, free_unallocated_nahs INTEGER NOT NULL DEFAULT 0, confirmed_bond_nahs INTEGER NOT NULL DEFAULT 0, confirmed_bond_sats INTEGER NOT NULL DEFAULT 0, por_solvent INTEGER NOT NULL DEFAULT 1, latency_ms REAL NOT NULL DEFAULT 50.0, is_sticky INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0, last_announce_ts INTEGER NOT NULL DEFAULT 0, verified_at INTEGER NOT NULL DEFAULT 0, last_seen_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_peers_seen ON peer_stations(last_seen_at ASC);
CREATE TRIGGER IF NOT EXISTS trg_pockets_ai AFTER INSERT ON pockets BEGIN UPDATE station_metrics SET nonzero_pockets_count = nonzero_pockets_count + (NEW.nah_balance > 0), total_pocket_nah_balance = total_pocket_nah_balance + MAX(0, NEW.nah_balance) WHERE id = 1; INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT NEW.address WHERE NEW.nah_balance > 0; END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_au AFTER UPDATE OF nah_balance ON pockets WHEN OLD.nah_balance != NEW.nah_balance BEGIN UPDATE station_metrics SET nonzero_pockets_count = MAX(0, nonzero_pockets_count + (NEW.nah_balance > 0) - (OLD.nah_balance > 0)), total_pocket_nah_balance = MAX(0, total_pocket_nah_balance + NEW.nah_balance - OLD.nah_balance) WHERE id = 1; INSERT OR IGNORE INTO por_dirty_addrs (address) VALUES (NEW.address); END;
CREATE TRIGGER IF NOT EXISTS trg_pockets_ad AFTER DELETE ON pockets BEGIN UPDATE station_metrics SET nonzero_pockets_count = MAX(0, nonzero_pockets_count - (OLD.nah_balance > 0)), total_pocket_nah_balance = MAX(0, total_pocket_nah_balance - OLD.nah_balance) WHERE id = 1; INSERT OR IGNORE INTO por_dirty_addrs (address) SELECT OLD.address WHERE OLD.nah_balance > 0; END;
"""


def _op_str(item):
    return str(item.get("outpoint", "") if isinstance(item, dict) else item).strip().lower()


def _peer_filter_params(cfg, now_ts):
    c = cfg_or_default(cfg)
    return (
        PEER_MAX_CONSEC_FAILS, int(c.min_peer_bond_nahs),
        int(c.min_peer_bond_sats), int(now_ts) - PEER_STALE_MAX_AGE_SECONDS,
    )


def sql_int_ro(cur, sql, params=()):
    row = cur.execute(sql, params).fetchone()
    return int(row[0] or 0) if row is not None else 0


def _row_by_pk_ro(cur, table, pk_col, raw_val, *, lower=True):
    key = str(raw_val or "").strip()
    if lower:
        key = key.lower()
    return cur.execute(f"SELECT * FROM {table} WHERE {pk_col} = ?", (key,)).fetchone() if key else None


def _pk_getter(table, pk_col, *, lower=True):
    return staticmethod(lambda cur, val: _row_by_pk_ro(cur, table, pk_col, val, lower=lower))


def _any_sql_hit(cur, probes):
    return any(cur.execute(sql, params).fetchone() is not None for sql, params in probes)


def _is_vault_coin_outpoint_ro(cur, op):
    return _any_sql_hit(cur, (
        ("SELECT 1 FROM vault_utxos WHERE outpoint = ? LIMIT 1", (op,)),
        ("SELECT 1 FROM sat_utxos WHERE outpoint = ? LIMIT 1", (op,)),
    ))


def _user_outpoint_conflict_ro(cur, outpoint, now_ts, caller_addr=""):
    tx_low, vo_i = extract_utxo_txid_vout(outpoint)
    if not tx_low or vo_i < 0:
        return "", "INVALID"
    op = f"{tx_low}:{vo_i}"
    if _is_vault_coin_outpoint_ro(cur, op) or _any_sql_hit(cur, (
        ("SELECT 1 FROM spent_outpoints WHERE outpoint = ? LIMIT 1", (op,)),
        ("SELECT 1 FROM l1_deposits WHERE outpoint = ? AND status != 'FAILED' LIMIT 1", (op,)),
    )):
        return op, "BUSY"

    lk = _row_by_pk_ro(cur, "user_outpoint_locks", "outpoint", op)
    if lk is not None and int(lk["locked_until"]) > int(now_ts):
        if int(lk["verified_owner"]) == 1 or (caller_addr and lk["user_address"] == caller_addr.strip().lower()):
            return op, "BUSY"
    return op, ""


def _origin_match_clause(origin_id, txid=""):
    orig, tx_l = str(origin_id or ""), str(txid or "").strip().lower()
    return ("(origin_id = ? OR txid = ?)", (orig, tx_l)) if tx_l else ("origin_id = ?", (orig,))


def _upsert_vault_coin_db(
    cur, table, txid, vout, sats_value, confirmed_l1, origin_id,
    now_ts, skip_if_spent, reset_lock, label, *,
    nah_amount=None, mempool_depth=0, trusted_internal=1,
):
    if int(sats_value) < INTERNAL_CARRIER_SATS:
        return False
    tx_low, vo_i, sats_i = _parse_vault_coin_triple(txid, vout, sats_value, label)
    op = f"{tx_low}:{vo_i}"
    if skip_if_spent and cur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ?", (op,)).fetchone():
        return False
    if nah_amount is None and cur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ?", (op,)).fetchone():
        return False

    ex = cur.execute(f"SELECT locked_until, confirmed_l1 FROM {table} WHERE outpoint = ?", (op,)).fetchone()
    conf_i = 1 if int(confirmed_l1) else 0
    eff_conf = conf_i if ex is None else (1 if (conf_i or int(ex["confirmed_l1"]) == 1) else 0)
    eff_orig = "" if eff_conf else str(origin_id or "")
    eff_lock = 0 if (ex is None or reset_lock) else int(ex["locked_until"])
    eff_depth = 0 if eff_conf else max(0, int(mempool_depth))
    eff_trust = 1 if (eff_conf or int(trusted_internal)) else 0
    ts = int(now_ts)

    if nah_amount is not None:
        cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op,))
        cur.execute(
            "INSERT INTO vault_utxos (outpoint, txid, vout, nah_amount, sats_value, "
            "locked_until, mempool_depth, trusted_internal, confirmed_l1, origin_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?) "
            "ON CONFLICT(outpoint) DO UPDATE SET nah_amount = excluded.nah_amount, "
            "sats_value = excluded.sats_value, locked_until = ?, mempool_depth = excluded.mempool_depth, "
            "trusted_internal = excluded.trusted_internal, confirmed_l1 = excluded.confirmed_l1, "
            "origin_id = excluded.origin_id",
            (op, tx_low, vo_i, int(nah_amount), sats_i, eff_depth, eff_trust, eff_conf, eff_orig, ts, eff_lock),
        )
    else:
        cur.execute(
            "INSERT INTO sat_utxos (outpoint, txid, vout, sats_value, locked_until, confirmed_l1, origin_id, created_at) "
            "VALUES (?, ?, ?, ?, 0, ?, ?, ?) "
            "ON CONFLICT(outpoint) DO UPDATE SET sats_value = excluded.sats_value, "
            "locked_until = ?, confirmed_l1 = excluded.confirmed_l1, origin_id = excluded.origin_id",
            (op, tx_low, vo_i, sats_i, eff_conf, eff_orig, ts, eff_lock),
        )
    return True


def _exec_sql(conn, sql, params=()):
    with contextlib.closing(conn.cursor()) as cur:
        cur.execute(sql, params)


def _exec_pragmas(conn, *stmts):
    with contextlib.closing(conn.cursor()) as cur:
        for sql in stmts:
            cur.execute(sql).fetchall()


def _open_sqlite_with_pragmas(target, timeout, *pragmas, uri=False, row_factory=True):
    eff_to = max(1.0, float(timeout))
    conn = sqlite3.connect(target, uri=uri, timeout=eff_to, isolation_level=None, check_same_thread=False)
    try:
        if row_factory:
            conn.row_factory = sqlite3.Row
        _exec_pragmas(conn, f"PRAGMA busy_timeout = {int(eff_to * 1000)}", *pragmas)
        return conn
    except BaseException:
        conn.close()
        raise


@contextlib.contextmanager
def _yield_snapshot_cursor(conn, use_snap=True, end_err_flag=None):
    if use_snap:
        _exec_sql(conn, "BEGIN DEFERRED")
    cur = conn.cursor()
    try:
        yield cur
    finally:
        cur.close()
        if use_snap:
            try:
                _exec_sql(conn, "END")
            except sqlite3.Error:
                if end_err_flag is not None:
                    end_err_flag[0] = True


def _read_user_version(conn):
    with contextlib.closing(conn.cursor()) as cur:
        return sql_int_ro(cur, "PRAGMA user_version")


def _assert_schema_version(uv):
    if int(uv) not in (0, SQLITE_SCHEMA_VERSION):
        raise ValueError(
            f"Station database format ({int(uv)}) does not match Station v{STATION_VERSION} ({SQLITE_SCHEMA_VERSION})"
        )


def _try_lock_db_fd(lk_path, create=False):
    assert_not_symlink(lk_path)
    flags = os.O_RDWR | (os.O_CREAT if create else 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lk_path, flags, 0o600) if create else os.open(lk_path, flags)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except OSError:
        os.close(fd)
        return None


def _unlock_and_close_fd(fd):
    if fd is None:
        return
    if fcntl is not None:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
    with contextlib.suppress(OSError):
        os.close(fd)


def _assert_db_files_not_symlink(db_path, include_lock=False):
    abs_p = resolve_safe_path(db_path)
    for sfx in (("-wal", "-shm", ".lock") if include_lock else ("-wal", "-shm")):
        if os.path.exists(side := abs_p + sfx):
            assert_not_symlink(side)
    return abs_p


def _try_passive_offline_wal_recovery(abs_db, timeout=5.0):
    if not os.path.exists(wal_p := abs_db + "-wal"):
        return False
    assert_not_symlink(wal_p)
    lk_p, lk_fd = abs_db + ".lock", None
    try:
        if fcntl is not None and os.path.exists(lk_p):
            if (lk_fd := _try_lock_db_fd(lk_p, create=False)) is None:
                return False
        if not os.access(abs_db, os.W_OK):
            return False
        with contextlib.closing(_open_sqlite_with_pragmas(
            abs_db, timeout, "SELECT 1 FROM sqlite_master LIMIT 1", "PRAGMA wal_checkpoint(PASSIVE)", row_factory=False
        )):
            return True
    except Exception:
        return False
    finally:
        _unlock_and_close_fd(lk_fd)


def open_readonly_sqlite_conn(db_path, timeout=5.0):
    abs_p = _assert_db_files_not_symlink(db_path, include_lock=False)
    if not os.path.exists(abs_p):
        raise ValueError(f"Database file not found ({abs_p})")
    uri, eff_to = f"file:{urllib.request.pathname2url(abs_p)}?mode=ro", max(1.0, float(timeout))
    open_once = lambda: _open_sqlite_with_pragmas(
        uri, eff_to, "PRAGMA query_only = ON", "PRAGMA temp_store = MEMORY", "SELECT 1 FROM sqlite_master LIMIT 1", uri=True
    )
    try:
        return open_once()
    except sqlite3.OperationalError:
        if _try_passive_offline_wal_recovery(abs_p, timeout=eff_to):
            return open_once()
        raise


class StationDB:
    def __init__(self, db_path, read_only=False, cfg=None):
        raw_p = str(db_path or ":memory:").strip()
        self.is_memory = raw_p == ":memory:"
        self.read_only = bool(read_only and not self.is_memory)
        self.db_path = ":memory:" if self.is_memory else _assert_db_files_not_symlink(raw_p, include_lock=True)
        self.cfg = cfg_or_default(cfg)

        self._write_lock = threading.RLock()
        self._tx_local = threading.local()
        self._ro_pool_lock = threading.Lock()
        self._ro_pool = []
        self._lock_fd = None
        self._por_tree = None
        self._closed = False

        if self.read_only:
            self._conn = open_readonly_sqlite_conn(self.db_path, timeout=8.0)
            try:
                _assert_schema_version(_read_user_version(self._conn))
            except BaseException:
                close_quietly(self._conn)
                raise
            return

        if not self.is_memory:
            os.makedirs(os.path.dirname(self.db_path) or ".", mode=0o700, exist_ok=True)
            self._acquire_exclusive_lock_file()

        try:
            wal_pragmas = ("PRAGMA journal_mode = WAL", "PRAGMA synchronous = FULL") if not self.is_memory else ()
            if not self.is_memory and os.path.exists(self.db_path):
                chmod_0600_quietly(self.db_path)
            self._conn = _open_sqlite_with_pragmas(
                self.db_path, 15.0, *wal_pragmas, "PRAGMA foreign_keys = ON", "PRAGMA temp_store = MEMORY"
            )
            if not self.is_memory:
                chmod_0600_quietly(self.db_path)
            self._init_or_verify_schema()
        except BaseException:
            close_quietly(getattr(self, "_conn", None))
            self._release_exclusive_lock_file()
            raise

    def _cfg(self, cfg=None):
        return cfg_or_default(self.cfg if cfg is None else cfg)

    def _acquire_exclusive_lock_file(self):
        if fcntl is None or self.is_memory:
            return
        if (fd := _try_lock_db_fd(self.db_path + ".lock", create=True)) is None:
            raise ValueError(f"Another Station server process is already using {self.db_path}")
        self._lock_fd = fd

    def _release_exclusive_lock_file(self):
        fd, self._lock_fd = self._lock_fd, None
        _unlock_and_close_fd(fd)

    def _init_or_verify_schema(self):
        uv = _read_user_version(self._conn)
        with contextlib.closing(self._conn.cursor()) as cur:
            if cur.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'station_metrics'").fetchone():
                _assert_schema_version(uv)
            cur.executescript(_SCHEMA_SQL)
            cur.execute(f"PRAGMA user_version = {SQLITE_SCHEMA_VERSION}").fetchall()

        with self.write_tx() as cur:
            cur.execute("INSERT OR IGNORE INTO station_metrics (id) VALUES (1)")
            cnt, tot = cur.execute("SELECT COUNT(*), COALESCE(SUM(nah_balance), 0) FROM pockets WHERE nah_balance > 0").fetchone()
            cur.execute(
                "UPDATE station_metrics SET nonzero_pockets_count = ?, total_pocket_nah_balance = ? WHERE id = 1",
                (int(cnt), int(tot or 0)),
            )
            cur.execute("DELETE FROM por_dirty_addrs")

    def update_config(self, new_cfg):
        c = self.cfg = cfg_or_default(new_cfg)
        if self._por_tree is not None:
            self._por_tree.set_public_url(c.public_url, allow_loopback_http=c.allow_loopback_peers)

    def close(self):
        with self._write_lock:
            if self._closed:
                return
            self._closed = True
            tree, self._por_tree = self._por_tree, None
            close_quietly(tree)

            with self._ro_pool_lock:
                pooled = list(self._ro_pool)
                self._ro_pool.clear()
            close_quietly(*pooled)

            if getattr(self, "_conn", None) is not None:
                if not self.read_only and not self.is_memory:
                    with contextlib.suppress(sqlite3.Error):
                        _exec_pragmas(self._conn, "PRAGMA wal_checkpoint(TRUNCATE)")
                close_quietly(self._conn)
                self._conn = None
            self._release_exclusive_lock_file()

    def run_hourly_maintenance(self):
        if self.read_only or self.is_memory:
            return
        with self._write_lock:
            if not self._closed and self._conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    _exec_pragmas(self._conn, "PRAGMA optimize", "PRAGMA wal_checkpoint(PASSIVE)")

    @contextlib.contextmanager
    def read_cursor(self):
        if self.is_memory or self.read_only:
            with self._write_lock:
                if self._closed or self._conn is None:
                    raise ValueError("Station database is closed")
                use_snap = not self.is_memory and not getattr(self._tx_local, "in_write_tx", False)
                with _yield_snapshot_cursor(self._conn, use_snap=use_snap) as cur:
                    yield cur
            return

        with self._ro_pool_lock:
            rconn = self._ro_pool.pop() if self._ro_pool else None
        if rconn is None:
            rconn = open_readonly_sqlite_conn(self.db_path, timeout=8.0)

        broken = [False]
        try:
            with _yield_snapshot_cursor(rconn, use_snap=True, end_err_flag=broken) as cur:
                yield cur
        except BaseException:
            broken[0] = True
            raise
        finally:
            if broken[0] or self._closed:
                close_quietly(rconn)
            else:
                with self._ro_pool_lock:
                    if len(self._ro_pool) < READONLY_POOL_MAX and not self._closed:
                        self._ro_pool.append(rconn)
                    else:
                        close_quietly(rconn)

    def fetch_rows_ro(self, sql, params=()):
        with self.read_cursor() as rcur:
            return [dict(r) for r in rcur.execute(sql, params).fetchall()]

    @staticmethod
    def _metric_or_sql_int_ro(cur, col, fallback_sql=""):
        row = cur.execute(f"SELECT {col} FROM station_metrics WHERE id = 1").fetchone()
        if row is not None:
            return max(0, int(row[0] or 0))
        return sql_int_ro(cur, fallback_sql) if fallback_sql else 0

    @classmethod
    def _por_seq_ro(cls, cur):
        return cls._metric_or_sql_int_ro(cur, "por_seq") or 1

    @contextlib.contextmanager
    def write_tx(self):
        if self.read_only:
            raise ValueError("Station database is open in read-only mode")
        if getattr(self._tx_local, "in_write_tx", False):
            raise RuntimeError("Nested StationDB.write_tx() calls are forbidden")
        with self._write_lock:
            if self._closed or self._conn is None:
                raise ValueError("Station database is closed")
            self._tx_local.in_write_tx = True
            _exec_sql(self._conn, "BEGIN IMMEDIATE")
            cur = self._conn.cursor()
            cur_closed, staged_seq = False, None
            try:
                yield cur
                if dirty_rows := cur.execute("SELECT address FROM por_dirty_addrs").fetchall():
                    dirty_addrs = [r[0] for r in dirty_rows if r[0]]
                    cur.execute("DELETE FROM por_dirty_addrs")
                    next_seq = self._por_seq_ro(cur) + 1
                    cur.execute("UPDATE station_metrics SET por_seq = ? WHERE id = 1", (next_seq,))
                    if self._por_tree is not None and dirty_addrs:
                        updates = {addr: self.pocket_balance_ro(cur, addr) for addr in dirty_addrs}
                        if (staged := self._por_tree.stage_updates(updates, next_seq=next_seq)) is not None:
                            staged_seq = int(staged["seq"])
                cur.close()
                cur_closed = True
                _exec_sql(self._conn, "COMMIT")
                if staged_seq is not None and self._por_tree is not None:
                    self._por_tree.commit_staged(staged_seq)
            except BaseException:
                if not cur_closed:
                    close_quietly(cur)
                    cur_closed = True
                with contextlib.suppress(sqlite3.Error):
                    _exec_sql(self._conn, "ROLLBACK")
                if self._por_tree is not None:
                    self._por_tree.abort_staged(staged_seq)
                raise
            finally:
                self._tx_local.in_write_tx = False
                if not cur_closed:
                    close_quietly(cur)

    # --- A. Lookups, O(1) Metrics & Pure 1-for-1 Vault Solvency ---
    get_pocket_ro = _pk_getter("pockets", "address")
    get_pending_withdrawal_ro = _pk_getter("pending_withdrawals", "withdrawal_id")
    get_l1_deposit_ro = _pk_getter("l1_deposits", "deposit_id", lower=False)
    get_vault_tx_ro = _pk_getter("vault_txs", "vtx_id")

    @staticmethod
    def get_transfer_ro(cur, tid, station_pubkey_hex=""):
        row = _row_by_pk_ro(cur, "transfers", "transfer_id", tid)
        return format_transfer_record(row, station_pubkey_hex=station_pubkey_hex) if row is not None else None

    @classmethod
    def get_vault_origin_status_ro(cls, cur, origin_id):
        if not (orig := str(origin_id or "").strip().lower()):
            return ""
        if (vtx := cls.get_vault_tx_ro(cur, orig)) is not None:
            return str(vtx["status"])
        pw = cls.get_pending_withdrawal_ro(cur, orig)
        return str(pw["status"]) if pw is not None else ""

    @classmethod
    def pocket_balance_ro(cls, cur, addr):
        row = cls.get_pocket_ro(cur, addr)
        return int(row["nah_balance"]) if row is not None else 0

    @staticmethod
    def collect_busy_vault_outpoints(cur):
        busy = set()
        for r in cur.execute(
            "SELECT vault_inputs_meta_json, vault_sat_inputs_meta_json "
            "FROM pending_withdrawals WHERE status IN ('PREPARED', 'BROADCASTING', 'COMPLETED')"
        ).fetchall():
            for col in r:
                for it in (json_loads_or(col, ()) or ()):
                    if op := _op_str(it):
                        busy.add(op)
        for (meta_j,) in cur.execute("SELECT parent_meta_json FROM vault_txs WHERE status = 'MEMPOOL'").fetchall():
            nah_metas, sat_metas = unpack_treasury_meta_json(meta_j)
            for it in (*nah_metas, *sat_metas):
                if op := _op_str(it):
                    busy.add(op)
        return busy

    @staticmethod
    def is_known_station_tx_ro(cur, tx_low):
        if not (clean_tx := clean_hex64(tx_low)):
            return False
        return _any_sql_hit(cur, (
            ("SELECT 1 FROM vault_txs WHERE txid = ? LIMIT 1", (clean_tx,)),
            ("SELECT 1 FROM pending_withdrawals WHERE txid = ? LIMIT 1", (clean_tx,)),
        ))

    def finalize_confirmed_withdrawal_db(self, cur, withdrawal_id, txid=""):
        wid = str(withdrawal_id or "").strip().lower()
        self.promote_origin_vault_coins_db(cur, wid, txid)
        cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
        cur.execute("UPDATE pending_withdrawals SET status = 'CONFIRMED_L1', raw_tx_hex = '' WHERE withdrawal_id = ?", (wid,))

    def finalize_vault_tx_status_db(self, cur, vtx_id, new_status, now_ts, *, txid="", promote_origin=False):
        vid = str(vtx_id or "").strip().lower()
        cur.execute(
            "UPDATE vault_txs SET status = ?, raw_tx_hex = '', updated_at = ? WHERE vtx_id = ? AND status = 'MEMPOOL'",
            (str(new_status).strip().upper(), int(now_ts), vid),
        )
        if cur.rowcount != 1:
            return False
        if promote_origin:
            self.promote_origin_vault_coins_db(cur, vid, txid)
        return True

    @staticmethod
    def get_announced_beacon_url_ro(cur):
        row = cur.execute("SELECT announced_beacon_url FROM station_metrics WHERE id = 1").fetchone()
        return str(row[0] or "").strip() if row is not None else ""

    @staticmethod
    def set_announced_beacon_url_db(cur, station_url):
        cur.execute("UPDATE station_metrics SET announced_beacon_url = ? WHERE id = 1", (str(station_url or "").strip(),))

    @staticmethod
    def _adjust_transfer_metrics_db(cur, count_d, vol_nah_d, fee_nah_d, fee_sats_d=0):
        cur.execute(
            "UPDATE station_metrics SET "
            "lifetime_transfers_count = MAX(0, lifetime_transfers_count + ?), "
            "lifetime_volume_nah = MAX(0, lifetime_volume_nah + ?), "
            "lifetime_earned_fee_nah = MAX(0, lifetime_earned_fee_nah + ?), "
            "lifetime_earned_fee_sats = MAX(0, lifetime_earned_fee_sats + ?) WHERE id = 1",
            (int(count_d), int(vol_nah_d), int(fee_nah_d), int(fee_sats_d)),
        )

    @staticmethod
    def _adjust_treasury_metrics_db(cur, swept_nah_d=0, swept_sats_d=0, miner_fees_sats_d=0):
        cur.execute(
            "UPDATE station_metrics SET "
            "total_cold_swept_nahs = MAX(0, total_cold_swept_nahs + ?), "
            "total_cold_swept_sats = MAX(0, total_cold_swept_sats + ?), "
            "lifetime_vault_miner_fees_sats = MAX(0, lifetime_vault_miner_fees_sats + ?) WHERE id = 1",
            (int(swept_nah_d), int(swept_sats_d), int(miner_fees_sats_d)),
        )

    @classmethod
    def adjust_vault_miner_fees_sats_db(cls, cur, delta_sats):
        cls._adjust_treasury_metrics_db(cur, 0, 0, int(delta_sats))

    @classmethod
    def nonzero_pockets_count(cls, cur):
        return cls._metric_or_sql_int_ro(cur, "nonzero_pockets_count", "SELECT COUNT(*) FROM pockets WHERE nah_balance > 0")

    @classmethod
    def has_prior_user_activity_ro(cls, cur):
        return (
            cls._metric_or_sql_int_ro(cur, "lifetime_transfers_count") > 0
            or _any_sql_hit(cur, ((f"SELECT 1 FROM {tbl} LIMIT 1", ()) for tbl in _ACTIVITY_TABLES))
        )

    @classmethod
    def total_pocket_liabilities(cls, cur):
        return cls._metric_or_sql_int_ro(
            cur, "total_pocket_nah_balance", "SELECT COALESCE(SUM(nah_balance), 0) FROM pockets WHERE nah_balance > 0"
        )

    @staticmethod
    def build_full_por_liability_map_ro(cur):
        return {
            str(addr): int(amt)
            for addr, amt in cur.execute("SELECT address, nah_balance FROM pockets WHERE nah_balance > 0").fetchall()
            if int(amt) > 0
        }

    def vault_backing_and_trusted_ro(self, cur):
        vault_n = sql_int_ro(cur, f"SELECT COALESCE(SUM(v.nah_amount), 0) FROM vault_utxos v WHERE {_BACKING_VAULT_V_SQL}")
        return vault_n, self.total_pocket_liabilities(cur)

    def assert_vault_por_solvent_ro(self, cur, err_msg="Station Vault does not have enough free nah right now"):
        eff_v, tot_l = self.vault_backing_and_trusted_ro(cur)
        if tot_l > eff_v:
            raise ValueError(err_msg)

    def _query_unlocked_coins_ro(self, cur, table, alias, now_ts, cond_sql, order_sql, *, busy=None):
        eff_busy = self.collect_busy_vault_outpoints(cur) if busy is None else busy
        rows = cur.execute(
            f"SELECT {alias}.* FROM {table} {alias} WHERE {alias}.locked_until <= ? AND {cond_sql} ORDER BY {order_sql}",
            (int(now_ts),),
        ).fetchall()
        return [dict(r) for r in rows if r["outpoint"] not in eff_busy]

    def query_unlocked_confirmed_sats_ro(self, cur, now_ts, *, order_sql="s.sats_value ASC", busy=None):
        return self._query_unlocked_coins_ro(cur, "sat_utxos", "s", now_ts, _CONFIRMED_SAT_S_SQL, order_sql, busy=busy)

    def query_unlocked_vault_nah_ro(self, cur, now_ts, *, confirmed_only=False, order_sql="v.nah_amount DESC", busy=None):
        cond_sql = CONFIRMED_VAULT_V_SQL if confirmed_only else EFFECTIVE_VAULT_V_SQL
        return self._query_unlocked_coins_ro(cur, "vault_utxos", "v", now_ts, cond_sql, order_sql, busy=busy)

    @staticmethod
    def upsert_vault_nah_utxo_db(
        cur, txid, vout, nah_amount, sats_value, mempool_depth=0, trusted_internal=1,
        confirmed_l1=0, origin_id="", now_ts=0, skip_if_spent=False, reset_lock=False,
    ):
        if (amt := int(nah_amount)) <= 0:
            return False
        depth_i = 0 if int(confirmed_l1) else max(0, int(mempool_depth))
        return _upsert_vault_coin_db(
            cur, "vault_utxos", txid, vout, sats_value, confirmed_l1, origin_id,
            now_ts, skip_if_spent, reset_lock, "Vault coin",
            nah_amount=amt, mempool_depth=depth_i, trusted_internal=trusted_internal,
        )

    @staticmethod
    def upsert_vault_sat_utxo_db(
        cur, txid, vout, sats_value, confirmed_l1=0, origin_id="", now_ts=0, skip_if_spent=False, reset_lock=False
    ):
        return _upsert_vault_coin_db(
            cur, "sat_utxos", txid, vout, sats_value, confirmed_l1, origin_id,
            now_ts, skip_if_spent, reset_lock, "Vault fee-coin",
        )

    @staticmethod
    def unlock_vault_outpoints_db(cur, vault_ops=(), sat_ops=()):
        for tbl, ops in (("vault_utxos", vault_ops), ("sat_utxos", sat_ops)):
            for raw_op in (ops or ()):
                if op_l := _op_str(raw_op):
                    cur.execute(f"UPDATE {tbl} SET locked_until = 0 WHERE outpoint = ?", (op_l,))

    @staticmethod
    def tombstone_outpoints_db(cur, now_ts, *, vault_ops=(), user_ops=()):
        ts, seen = int(now_ts), set()
        for ops, clear_vault in ((vault_ops, True), (user_ops, False)):
            for raw_op in (ops or ()):
                if not (op_l := _op_str(raw_op)):
                    continue
                if op_l not in seen:
                    seen.add(op_l)
                    cur.execute("INSERT OR IGNORE INTO spent_outpoints (outpoint, spent_at) VALUES (?, ?)", (op_l, ts))
                if clear_vault:
                    cur.execute("DELETE FROM vault_utxos WHERE outpoint = ?", (op_l,))
                    cur.execute("DELETE FROM sat_utxos WHERE outpoint = ?", (op_l,))

    def _upsert_recycled_outputs_db(
        self, cur, tx_low, nah_changes, sat_changes, *,
        mempool_depth=0, trusted_internal=1, confirmed_l1=0, origin_id="", now_ts=0,
    ):
        conf_i = 1 if int(confirmed_l1) else 0
        eff_depth, eff_orig, ts = (0 if conf_i else max(0, int(mempool_depth))), ("" if conf_i else str(origin_id or "")), int(now_ts)
        for chg in ([nah_changes] if isinstance(nah_changes, dict) else (nah_changes or ())):
            if isinstance(chg, dict) and int(chg.get("nah_amount", 0)) > 0:
                self.upsert_vault_nah_utxo_db(
                    cur, tx_low, chg["vout"], chg["nah_amount"], chg["sats_value"],
                    mempool_depth=eff_depth, trusted_internal=trusted_internal,
                    confirmed_l1=conf_i, origin_id=eff_orig, now_ts=ts, skip_if_spent=True,
                )
        for so in ([sat_changes] if isinstance(sat_changes, dict) else (sat_changes or ())):
            if isinstance(so, dict) and int(so.get("sats_value", 0)) >= INTERNAL_CARRIER_SATS:
                self.upsert_vault_sat_utxo_db(
                    cur, tx_low, so["vout"], so["sats_value"],
                    confirmed_l1=conf_i, origin_id=eff_orig, now_ts=ts, skip_if_spent=True,
                )

    def spend_and_recycle_vault_coins_db(
        self, cur, txid, now_ts, *, vault_ops=(), user_ops=(),
        nah_changes=(), sat_changes=None, next_depth=1,
        trusted_internal=0, confirmed_l1=0, origin_id="",
    ):
        ts = int(now_ts)
        self.tombstone_outpoints_db(cur, ts, vault_ops=vault_ops, user_ops=user_ops)
        self._upsert_recycled_outputs_db(
            cur, str(txid).strip().lower(), nah_changes, sat_changes,
            mempool_depth=max(1, int(next_depth)), trusted_internal=trusted_internal,
            confirmed_l1=confirmed_l1, origin_id=origin_id, now_ts=ts,
        )

    @staticmethod
    def purge_unconfirmed_origin_coins_db(cur, origin_id, txid=""):
        cond, params = _origin_match_clause(origin_id, txid)
        for tbl in ("vault_utxos", "sat_utxos"):
            cur.execute(f"DELETE FROM {tbl} WHERE confirmed_l1 = 0 AND {cond}", params)

    @staticmethod
    def promote_origin_vault_coins_db(cur, origin_id, txid=""):
        cond, params = _origin_match_clause(origin_id, txid)
        cur.execute(
            f"UPDATE vault_utxos SET confirmed_l1 = 1, mempool_depth = 0, trusted_internal = 1, origin_id = '' WHERE {cond}",
            params,
        )
        cur.execute(f"UPDATE sat_utxos SET confirmed_l1 = 1, origin_id = '' WHERE {cond}", params)

    @staticmethod
    def promote_withdrawal_completed_db(cur, withdrawal_id):
        cur.execute(
            "UPDATE pending_withdrawals SET status = 'COMPLETED' WHERE withdrawal_id = ? AND status = 'BROADCASTING'",
            (str(withdrawal_id),),
        )
        return cur.rowcount == 1

    def restore_unspent_vault_coins_db(self, cur, now_ts, *, nah_metas=(), sat_metas=(), user_ops=()):
        ts = int(now_ts)

        def _unspend(meta):
            tx_l, vo_i = str(meta["txid"]).lower(), int(meta["vout"])
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (str(meta.get("outpoint") or f"{tx_l}:{vo_i}").lower(),))
            return tx_l, vo_i, int(meta["sats_value"]), int(meta.get("confirmed_l1", 1)), str(meta.get("origin_id", ""))

        for vm in (nah_metas or ()):
            tx_l, vo_i, sats_v, conf_i, orig_s = _unspend(vm)
            self.upsert_vault_nah_utxo_db(
                cur, tx_l, vo_i, int(vm["nah_amount"]), sats_v,
                mempool_depth=int(vm.get("mempool_depth", 0)),
                trusted_internal=int(vm.get("trusted_internal", 1)),
                confirmed_l1=conf_i, origin_id=orig_s, now_ts=ts, reset_lock=True,
            )
        for sm in (sat_metas or ()):
            tx_l, vo_i, sats_v, conf_i, orig_s = _unspend(sm)
            self.upsert_vault_sat_utxo_db(cur, tx_l, vo_i, sats_v, confirmed_l1=conf_i, origin_id=orig_s, now_ts=ts, reset_lock=True)
        for uop in (user_ops or ()):
            cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ?", (str(uop).lower(),))

    @staticmethod
    def get_decayed_surge_bps(cur, now_ts):
        row = cur.execute("SELECT sponsored_surge_bps, sponsored_surge_updated_at FROM station_metrics WHERE id = 1").fetchone()
        return SURGE_BASE_BPS if row is None else decay_sponsored_surge_bps(row[0], row[1], now_ts)

    def ratchet_surge_bps_db(self, cur, now_ts):
        next_bps = ratchet_sponsored_surge_bps(self.get_decayed_surge_bps(cur, now_ts))
        cur.execute(
            "UPDATE station_metrics SET sponsored_surge_bps = ?, sponsored_surge_updated_at = ? WHERE id = 1",
            (next_bps, int(now_ts)),
        )
        return next_bps

    # --- B. User Coin Locks, Flat-Fee Pockets, Deposits, Withdrawals & Receipts ---
    @staticmethod
    def assert_external_inputs_not_station_owned(cur, inputs):
        for item in (inputs or ()):
            tx_low, vo_i = extract_utxo_txid_vout(item)
            if tx_low and vo_i >= 0 and _is_vault_coin_outpoint_ro(cur, f"{tx_low}:{vo_i}"):
                raise ValueError(f"Transaction input {tx_low}:{vo_i} belongs to the Station Vault")

    @staticmethod
    def assert_user_outpoint_available(cur, outpoint, now_ts, caller_addr=""):
        op, reason = _user_outpoint_conflict_ro(cur, outpoint, now_ts, caller_addr=caller_addr)
        if reason == "INVALID":
            raise ValueError("Invalid wallet coin reference (expected transaction_id:output_number)")
        if reason:
            raise ValueError(f"Wallet coin {op} is already in use or locked")

    @staticmethod
    def lock_user_outpoints_db(cur, user_addr, outpoints, locked_until, *, withdrawal_id="", verified_owner=0, now_ts=0):
        clean_u = normalize_p2tr_address(user_addr, "Wallet address")
        exp, ver_i = int(locked_until), (1 if int(verified_owner) else 0)
        wid_s, min_active_ts = str(withdrawal_id or ""), int(now_ts)
        for item in (outpoints or ()):
            tx_l, vo_i = extract_utxo_txid_vout(item)
            if not tx_l or vo_i < 0:
                continue
            op = f"{tx_l}:{vo_i}"
            if not ver_i:
                ex = _row_by_pk_ro(cur, "user_outpoint_locks", "outpoint", op)
                if ex is not None and int(ex["verified_owner"]) == 1 and int(ex["locked_until"]) > min_active_ts:
                    continue
            cur.execute(
                "INSERT OR REPLACE INTO user_outpoint_locks "
                "(outpoint, user_address, withdrawal_id, verified_owner, locked_until) "
                "VALUES (?, ?, ?, ?, ?)",
                (op, clean_u, wid_s, ver_i, exp),
            )

    @staticmethod
    def filter_available_user_utxos_ro(cur, utxo_list, now_ts, caller_addr=""):
        return [
            dict(u) for u in (utxo_list or ())
            if _user_outpoint_conflict_ro(cur, u.get("outpoint", ""), now_ts, caller_addr=caller_addr)[1] == ""
        ]

    def effective_new_pocket_floor_nah(self, cur, cfg=None):
        c = self._cfg(cfg)
        return compute_dynamic_pocket_floor_nah(
            self.nonzero_pockets_count(cur), c.max_active_pockets,
            base_floor_nah=c.min_pocket_balance_nah, max_pocket_nahs=c.max_pocket_nahs,
        )

    def pocket_total_held_nah(self, cur, addr, exclude_deposit_id=""):
        clean = normalize_p2tr_address(addr, "Wallet address")
        pend_dep = sql_int_ro(
            cur,
            "SELECT COALESCE(SUM(amount_nah), 0) FROM l1_deposits "
            "WHERE depositor_address = ? AND status = 'CONFIRMING_L1' AND deposit_id != ?",
            (clean, str(exclude_deposit_id or "")),
        )
        return self.pocket_balance_ro(cur, clean) + pend_dep

    def assert_recipient_pocket_can_receive_ro(self, cur, recip_addr, amount_nah, cfg=None):
        c = self._cfg(cfg)
        clean_r = normalize_p2tr_address(recip_addr, "Recipient address")
        amt = parse_strict_int(amount_nah, "Payment amount", 1, MAX_CIRCULATING_NAHS)
        r_cur = self.pocket_balance_ro(cur, clean_r)
        self.enforce_pocket_balance_rules(cur, clean_r, r_cur, r_cur + amt, c)
        if self.pocket_total_held_nah(cur, clean_r) + amt > int(c.max_pocket_nahs):
            raise ValueError(
                f"Recipient Pocket limit ({int(c.max_pocket_nahs):,} nah) reached — "
                f"ask them to withdraw to direct Bitcoin Cold Self-Custody ({c.cold_wallet_url})"
            )
        return clean_r

    @staticmethod
    def ensure_pocket(cur, addr, now_ts):
        clean = normalize_p2tr_address(addr, "Wallet address")
        cur.execute(
            "INSERT OR IGNORE INTO pockets (address, nah_balance, next_nonce, "
            "cooldown_until, withdraw_cooldown_until, updated_at) VALUES (?, 0, 1, 0, 0, ?)",
            (clean, int(now_ts)),
        )
        return clean

    def apply_pocket_cooldown_db(self, cur, addr, pause_until, now_ts, *, full_cooldown=False):
        ts, pause = int(now_ts), max(int(now_ts), int(pause_until))
        clean = self.ensure_pocket(cur, addr, ts)
        cd_sql, cd_arg = ("cooldown_until = MAX(cooldown_until, ?), ", (pause,)) if full_cooldown else ("", ())
        cur.execute(
            f"UPDATE pockets SET {cd_sql}withdraw_cooldown_until = MAX(withdraw_cooldown_until, ?), "
            f"updated_at = ? WHERE address = ?",
            (*cd_arg, pause, ts, clean),
        )

    @classmethod
    def assert_no_pocket_cooldown_ro(cls, cur, addr="", now_ts=0, *, check_withdraw_cooldown=False, p_row=None):
        if (row := cls.get_pocket_ro(cur, addr) if p_row is None else p_row) is None:
            return
        ts, cd_until = int(now_ts), int(row["cooldown_until"])
        if check_withdraw_cooldown:
            cd_until = max(cd_until, int(row["withdraw_cooldown_until"]))
        if cd_until > ts:
            raise ValueError(f"Pocket cooldown active ({cd_until - ts}s remaining) — please wait a moment and try again")

    def enforce_pocket_balance_rules(self, cur, addr, old_bal, new_bal, cfg=None, allow_over_cap=False, enforce_floor=True):
        c = self._cfg(cfg)
        normalize_p2tr_address(addr, "Wallet address")
        ob, nb = int(old_bal), int(new_bal)
        new_fl = self.effective_new_pocket_floor_nah(cur, c) if (enforce_floor and ob == 0 and nb > 0) else c.min_pocket_balance_nah
        return validate_pocket_balance_transition(
            ob, nb, c, new_pocket_floor_nah=new_fl, allow_over_cap=allow_over_cap, enforce_floor=enforce_floor
        )

    @classmethod
    def assert_pocket_ready_for_spend(
        cls, cur, addr, min_required_nah, now_ts, auth_nonce=None,
        check_withdraw_cooldown=False, check_inflight_withdrawal=True,
    ):
        clean, ts = normalize_p2tr_address(addr, "Wallet address"), int(now_ts)
        p_row = cls.get_pocket_ro(cur, clean)
        exp_nonce = int(p_row["next_nonce"]) if p_row is not None else 1
        if auth_nonce is not None and int(auth_nonce) != exp_nonce:
            raise ValueError(
                f"Another payment or withdrawal just updated your Pocket, so your wallet step number changed "
                f"(expected step #{exp_nonce}, got #{int(auth_nonce)}) — refresh your wallet and confirm again"
            )
        if p_row is None or int(p_row["nah_balance"]) < int(min_required_nah):
            raise ValueError("Not enough nah in your Pocket to cover this transfer")
        cls.assert_no_pocket_cooldown_ro(cur, now_ts=ts, check_withdraw_cooldown=check_withdraw_cooldown, p_row=p_row)
        if check_inflight_withdrawal and cur.execute(
            "SELECT 1 FROM pending_withdrawals WHERE user_address = ? AND status IN ('PREPARED', 'BROADCASTING') LIMIT 1",
            (clean,),
        ).fetchone():
            raise ValueError("A Bitcoin withdrawal is already in progress for this Pocket — finish or cancel it first")
        return dict(p_row)

    def credit_pocket_balance_db(self, cur, addr, add_nah, cfg, now_ts, enforce_floor=False, allow_over_cap=False):
        c, ts = self._cfg(cfg), int(now_ts)
        add_i = parse_strict_int(add_nah, "Pocket credit amount", 1, MAX_CIRCULATING_NAHS)
        clean = self.ensure_pocket(cur, addr, ts)
        cur_bal = self.pocket_balance_ro(cur, clean)
        new_bal = cur_bal + add_i
        self.enforce_pocket_balance_rules(cur, clean, cur_bal, new_bal, c, allow_over_cap=allow_over_cap, enforce_floor=enforce_floor)
        cur.execute("UPDATE pockets SET nah_balance = ?, updated_at = ? WHERE address = ?", (new_bal, ts, clean))
        return new_bal

    def debit_pocket_balance_db(self, cur, addr, debit_nah, cfg, now_ts, bump_nonce=False):
        c, ts = self._cfg(cfg), int(now_ts)
        clean = normalize_p2tr_address(addr, "Wallet address")
        deb_i = parse_strict_int(debit_nah, "Pocket debit amount", 1, MAX_CIRCULATING_NAHS)
        cur_bal = self.pocket_balance_ro(cur, clean)
        if cur_bal < deb_i:
            raise ValueError("Not enough nah in your Pocket to cover this transfer")
        new_bal = cur_bal - deb_i
        self.enforce_pocket_balance_rules(cur, clean, cur_bal, new_bal, c, allow_over_cap=True)
        cur.execute(
            "UPDATE pockets SET nah_balance = ?, next_nonce = next_nonce + ?, updated_at = ? "
            "WHERE address = ? AND nah_balance = ?",
            (new_bal, (1 if bump_nonce else 0), ts, clean, cur_bal),
        )
        if cur.rowcount != 1:
            raise ValueError("Another transfer updated your Pocket balance at the same time — refresh your wallet and try again")
        return new_bal

    @classmethod
    def read_pocket_sync_state(cls, cur, addr):
        p = cls.get_pocket_ro(cur, normalize_p2tr_address(addr, "Wallet address"))
        return {"pocket_nahs": 0, "next_auth_nonce": 1} if p is None else {
            "pocket_nahs": int(p["nah_balance"]), "next_auth_nonce": int(p["next_nonce"])
        }

    @classmethod
    def record_signed_transfer(
        cls, cur, transfer_id, sender, recipient, amount_nah, operator_fee_nah,
        rail, station_priv32, now_ts, station_fee_sats=0,
    ):
        raw_tid = str(transfer_id or "").strip()
        tid = parse_strict_hex(raw_tid, 16, "Transfer receipt ID").hex() if raw_tid else secrets.token_hex(16)
        if (ex := cls.get_transfer_ro(cur, tid)) is not None:
            return ex
        s_clean = normalize_p2tr_address(sender, "Sender address")
        r_clean = normalize_p2tr_address(recipient, "Recipient address")
        amt, op_f, st_sats = int(amount_nah), int(operator_fee_nah), max(0, int(station_fee_sats))
        rail_u, ts = str(rail).strip().upper(), int(now_ts)

        rec = sign_ephemeral_receipt(tid, s_clean, r_clean, amt, op_f, st_sats, rail_u, ts, station_priv32)
        cur.execute(
            "INSERT INTO transfers (transfer_id, sender, recipient, amount_nah, "
            "operator_fee_nah, station_fee_sats, rail, receipt_sig_hex, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (tid, s_clean, r_clean, amt, op_f, st_sats, rail_u, rec["receipt_sig_hex"], ts),
        )
        cls._adjust_transfer_metrics_db(cur, 1, amt, op_f, st_sats)
        return rec

    @staticmethod
    def _release_deposit_input_locks_db(cur, depositor_addr, raw_tx_hex, exclude_deposit_id=""):
        clean_dep = str(depositor_addr or "").strip().lower()
        if not (cand_ops := extract_raw_tx_input_ops(raw_tx_hex) if clean_dep else set()):
            return
        still_used = {
            op
            for (raw_h,) in cur.execute(
                "SELECT raw_tx_hex FROM l1_deposits WHERE depositor_address = ? "
                "AND status = 'CONFIRMING_L1' AND deposit_id != ? AND raw_tx_hex != ''",
                (clean_dep, str(exclude_deposit_id or "")),
            ).fetchall()
            for op in extract_raw_tx_input_ops(raw_h)
        }
        for op in (cand_ops - still_used):
            cur.execute(
                "DELETE FROM user_outpoint_locks WHERE outpoint = ? AND user_address = ? AND withdrawal_id = ''",
                (op, clean_dep),
            )

    def register_l1_deposit_db(
        self, cur, dep_id, dep_info, depositor_addr, raw_hex, cfg, now_ts,
        station_priv32=None, coin_unspent_on_l1=True, confirmed_active=False,
    ):
        c, ts = self._cfg(cfg), int(now_ts)
        clean_dep = normalize_p2tr_address(depositor_addr, "Depositor address")
        self.assert_external_inputs_not_station_owned(cur, dep_info["inputs"])

        dep_tx, dep_vo = str(dep_info["txid"]).lower(), int(dep_info["vout"])
        dep_op, amt, sats_v = f"{dep_tx}:{dep_vo}", int(dep_info["amount_nah"]), int(dep_info["sats_value"])
        if self.is_known_station_tx_ro(cur, dep_tx):
            raise ValueError("Deposit transaction belongs to an internal Station transaction")

        def _maybe_credit_and_dict(row):
            if row["status"] == "CONFIRMING_L1" and confirmed_active and station_priv32 is not None:
                self.credit_confirmed_l1_deposit_db(
                    cur, row, station_priv32, ts, cfg=c, coin_unspent_on_l1=coin_unspent_on_l1
                )
                row = self.get_l1_deposit_ro(cur, row["deposit_id"])
            return dict(row)

        ex = _row_by_pk_ro(cur, "l1_deposits", "outpoint", dep_op)
        if ex is not None and ex["status"] in ("CREDITED", "CONFIRMING_L1"):
            if ex["depositor_address"] != clean_dep or int(ex["amount_nah"]) != amt:
                raise ValueError("Deposit coin is already registered with different details")
            return _maybe_credit_and_dict(ex), True

        for in_tx, in_vo, _ in (dep_info.get("inputs") or ()):
            in_op = f"{str(in_tx).lower()}:{int(in_vo)}"
            lk = _row_by_pk_ro(cur, "user_outpoint_locks", "outpoint", in_op)
            if lk is not None and int(lk["locked_until"]) > ts and (
                (lk["user_address"] == clean_dep and str(row_get(lk, "withdrawal_id", "")) != "")
                or (lk["user_address"] != clean_dep and int(lk["verified_owner"]) == 1)
            ):
                raise ValueError(f"Deposit input coin {in_op} is already locked by an active withdrawal")

        eff_dep_id = ex["deposit_id"] if ex is not None else parse_strict_hex(dep_id, 16, "Deposit ID").hex()
        cur_bal = self.pocket_balance_ro(cur, clean_dep)
        self.enforce_pocket_balance_rules(cur, clean_dep, cur_bal, cur_bal + amt, c, allow_over_cap=False)
        if self.pocket_total_held_nah(cur, clean_dep, exclude_deposit_id=eff_dep_id) + amt > int(c.max_pocket_nahs):
            raise ValueError(
                f"Pocket balance plus pending deposits cannot exceed {int(c.max_pocket_nahs):,} nah — "
                f"use direct Bitcoin Cold Self-Custody ({c.cold_wallet_url}) for larger holdings"
            )

        owner_tx = dep_info.get("owner_input_txid") or dep_info["input0_txid"]
        owner_vo = dep_info["owner_input_vout"] if dep_info.get("owner_input_txid") else dep_info["input0_vout"]
        owner_op = f"{str(owner_tx).lower()}:{int(owner_vo)}"
        other_ins = [
            (in_tx, in_vo) for in_tx, in_vo, _ in (dep_info.get("inputs") or ())
            if f"{str(in_tx).lower()}:{int(in_vo)}" != owner_op
        ]
        if not confirmed_active:
            lock_exp = ts + DEPOSIT_LOCK_TTL_SECONDS
            self.lock_user_outpoints_db(cur, clean_dep, (owner_op,), lock_exp, verified_owner=1)
            self.lock_user_outpoints_db(cur, clean_dep, other_ins, lock_exp, verified_owner=0, now_ts=ts)
        else:
            cur.execute(
                "DELETE FROM user_outpoint_locks WHERE outpoint = ? AND verified_owner = 0 AND user_address != ?",
                (owner_op, clean_dep),
            )

        cur.execute(
            "INSERT INTO l1_deposits (deposit_id, outpoint, txid, vout, depositor_address, "
            "amount_nah, sats_value, raw_tx_hex, status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'CONFIRMING_L1', ?, ?) "
            "ON CONFLICT(outpoint) DO UPDATE SET depositor_address = excluded.depositor_address, "
            "amount_nah = excluded.amount_nah, sats_value = excluded.sats_value, "
            "raw_tx_hex = excluded.raw_tx_hex, status = 'CONFIRMING_L1', updated_at = excluded.updated_at "
            "WHERE l1_deposits.status = 'FAILED'",
            (eff_dep_id, dep_op, dep_tx, dep_vo, clean_dep, amt, sats_v, ("" if confirmed_active else str(raw_hex or "")), ts, ts),
        )
        return _maybe_credit_and_dict(self.get_l1_deposit_ro(cur, eff_dep_id)), False

    def credit_confirmed_l1_deposit_db(self, cur, dep_row, station_priv32, now_ts, cfg=None, coin_unspent_on_l1=True):
        dep_id = dep_row["deposit_id"]
        if (live := self.get_l1_deposit_ro(cur, dep_id)) is None:
            raise ValueError("Deposit record not found")
        if live["status"] == "CREDITED":
            return False
        if live["status"] != "CONFIRMING_L1":
            raise ValueError("Deposit is no longer eligible for crediting")

        c, ts = self._cfg(cfg), int(now_ts)
        dep_addr, prev_raw_hex = live["depositor_address"], live["raw_tx_hex"]
        amt, sats_v = int(live["amount_nah"]), int(live["sats_value"])

        if coin_unspent_on_l1:
            self.upsert_vault_nah_utxo_db(
                cur, live["txid"], int(live["vout"]), amt, sats_v, confirmed_l1=1, now_ts=ts, skip_if_spent=True
            )

        cur.execute(
            "UPDATE l1_deposits SET status = 'CREDITED', raw_tx_hex = '', updated_at = ? "
            "WHERE deposit_id = ? AND status = 'CONFIRMING_L1'",
            (ts, dep_id),
        )
        if cur.rowcount != 1:
            return False
        if prev_raw_hex:
            self._release_deposit_input_locks_db(cur, dep_addr, prev_raw_hex, exclude_deposit_id=dep_id)

        self.credit_pocket_balance_db(cur, dep_addr, amt, c, ts, enforce_floor=False, allow_over_cap=True)
        self.assert_vault_por_solvent_ro(cur)
        self.record_signed_transfer(cur, dep_id, dep_addr, dep_addr, amt, 0, "POCKET_DEPOSIT", station_priv32, ts)
        return True

    @classmethod
    def fail_l1_deposit_db(cls, cur, deposit_id, now_ts):
        prev = cls.get_l1_deposit_ro(cur, deposit_id)
        is_confirming = prev is not None and prev["status"] == "CONFIRMING_L1"
        cur.execute(
            "UPDATE l1_deposits SET status = 'FAILED', raw_tx_hex = '', updated_at = ? "
            "WHERE deposit_id = ? AND status = 'CONFIRMING_L1'",
            (int(now_ts), deposit_id),
        )
        if is_confirming and prev["raw_tx_hex"]:
            cls._release_deposit_input_locks_db(cur, prev["depositor_address"], prev["raw_tx_hex"], exclude_deposit_id=deposit_id)

    def abort_prepared_withdrawal_db(self, cur, pw_row):
        wid = pw_row["withdrawal_id"]
        self.unlock_vault_outpoints_db(
            cur, json_loads_or(pw_row["vault_inputs_meta_json"], ()), json_loads_or(pw_row["vault_sat_inputs_meta_json"], ())
        )
        cur.execute("DELETE FROM user_outpoint_locks WHERE withdrawal_id = ?", (wid,))
        cur.execute("DELETE FROM pending_withdrawals WHERE withdrawal_id = ? AND status = 'PREPARED'", (wid,))

    def sweep_expired_locks(self, cur, now_ts):
        ts = int(now_ts)
        exp_pause = ts + EXPIRED_PREP_COOLDOWN_SECONDS
        for pw in cur.execute(
            "SELECT withdrawal_id, user_address, vault_inputs_meta_json, vault_sat_inputs_meta_json "
            "FROM pending_withdrawals WHERE status = 'PREPARED' AND expires_at <= ?",
            (ts,),
        ).fetchall():
            self.apply_pocket_cooldown_db(cur, pw["user_address"], exp_pause, ts, full_cooldown=False)
            self.abort_prepared_withdrawal_db(cur, pw)

        for tbl in ("vault_utxos", "sat_utxos"):
            cur.execute(f"UPDATE {tbl} SET locked_until = 0 WHERE locked_until > 0 AND locked_until <= ?", (ts,))
        cur.execute(
            "DELETE FROM user_outpoint_locks WHERE locked_until <= ? "
            "AND NOT EXISTS (SELECT 1 FROM pending_withdrawals w "
            "WHERE w.withdrawal_id = user_outpoint_locks.withdrawal_id AND w.status = 'PREPARED')",
            (ts,),
        )

    def sweep_expired_locks_committed(self, now_ts):
        if getattr(self, "read_only", False):
            return
        ts = int(now_ts)
        with self.read_cursor() as rcur:
            has_expired = _any_sql_hit(rcur, (
                *((f"SELECT 1 FROM {t} WHERE locked_until > 0 AND locked_until <= ? LIMIT 1", (ts,)) for t in ("vault_utxos", "sat_utxos")),
                ("SELECT 1 FROM user_outpoint_locks WHERE locked_until <= ? LIMIT 1", (ts,)),
                ("SELECT 1 FROM pending_withdrawals WHERE status = 'PREPARED' AND expires_at <= ? LIMIT 1", (ts,)),
            ))
        if has_expired:
            with self.write_tx() as cur:
                self.sweep_expired_locks(cur, ts)

    def revert_evicted_withdrawal_db(
        self, cur, w_row, unspent_vault_meta, user_conflict, now_ts,
        unspent_vault_sat_meta=(), cfg=None, unspent_user_sat_ops=(),
    ):
        wid = w_row["withdrawal_id"]
        live = self.get_pending_withdrawal_ro(cur, wid)
        if live is None or live["status"] not in ("BROADCASTING", "COMPLETED"):
            return False

        c, ts, w_tx, u_addr = self._cfg(cfg), int(now_ts), str(live["txid"]).lower(), live["user_address"]
        cur.execute(
            "UPDATE pending_withdrawals SET status = 'EVICTED_REVERTED', raw_tx_hex = '' "
            "WHERE withdrawal_id = ? AND status IN ('BROADCASTING', 'COMPLETED')",
            (wid,),
        )
        if cur.rowcount != 1:
            return False

        self.purge_unconfirmed_origin_coins_db(cur, wid, w_tx)
        self.restore_unspent_vault_coins_db(
            cur, ts, nah_metas=unspent_vault_meta, sat_metas=unspent_vault_sat_meta, user_ops=unspent_user_sat_ops
        )
        if (tot_ref := int(live["amount_nah"]) + int(live["operator_fee_nah"])) > 0:
            self.credit_pocket_balance_db(cur, u_addr, tot_ref, c, ts, enforce_floor=False, allow_over_cap=True)
        if int(live["is_sponsored"]):
            self.adjust_vault_miner_fees_sats_db(cur, -(EXTERNAL_CARRIER_SATS + max(0, int(live["fee_sats"]))))

        if (tr := _row_by_pk_ro(cur, "transfers", "transfer_id", wid)) is not None:
            cur.execute("DELETE FROM transfers WHERE transfer_id = ?", (wid,))
            self._adjust_transfer_metrics_db(
                cur, -1, -int(tr["amount_nah"]), -int(tr["operator_fee_nah"]), -int(tr["station_fee_sats"])
            )
        if user_conflict:
            self.apply_pocket_cooldown_db(cur, u_addr, ts + EVICTION_PENALTY_SECONDS, ts, full_cooldown=True)
        return True

    def commit_vault_tx_db(self, cur, vtx_id, tx_kind, plan, meta_json, now_ts, announced_url=""):
        ts, kind, vid = int(now_ts), str(tx_kind).strip().upper(), str(vtx_id).strip().lower()
        tx_l = str(plan["txid"]).strip().lower()
        nah_outs = list(plan.get("split_packets") or ()) + [
            plan[k] for k in ("nah_change_output", "merged_nah_packet") if isinstance(plan.get(k), dict)
        ]
        sat_outs = (
            ([plan["sat_change_output"]] if isinstance(plan.get("sat_change_output"), dict) else [])
            + list(plan.get("sat_outputs") or ())
        )
        swept_nah = max(0, int(plan.get("swept_nah", 0)))
        swept_sats = max(0, int(plan.get("swept_sats", 0))) + max(0, int(plan.get("cold_nah_carrier_sats", 0)))
        fee_sats = max(0, int(plan.get("fee_sats", 0)))

        self.spend_and_recycle_vault_coins_db(
            cur, tx_l, ts, vault_ops=(plan.get("spent_outpoints") or ()),
            nah_changes=nah_outs, sat_changes=sat_outs,
            next_depth=1, trusted_internal=1, confirmed_l1=0, origin_id=vid,
        )
        cur.execute(
            "INSERT INTO vault_txs (vtx_id, tx_kind, txid, raw_tx_hex, parent_meta_json, "
            "swept_nah, swept_sats, fee_sats, status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'MEMPOOL', ?, ?)",
            (vid, kind, tx_l, str(plan.get("raw_hex", "")), str(meta_json or ""), swept_nah, swept_sats, fee_sats, ts, ts),
        )
        self._adjust_treasury_metrics_db(cur, swept_nah, swept_sats, fee_sats)
        if kind == "BEACON_ANNOUNCE" and str(announced_url or "").strip():
            self.set_announced_beacon_url_db(cur, announced_url)
        self.assert_vault_por_solvent_ro(
            cur, "Station Vault maintenance transaction would reduce Vault nah below 1-for-1 user Pocket balances"
        )

    def revert_vault_tx_db(self, cur, vtx_row, now_ts, unspent_ops_set=()):
        vid = vtx_row["vtx_id"]
        live = self.get_vault_tx_ro(cur, vid)
        if live is None or live["status"] != "MEMPOOL" or not self.finalize_vault_tx_status_db(cur, vid, "REVERTED", now_ts):
            return False

        ts = int(now_ts)
        self.purge_unconfirmed_origin_coins_db(cur, vid, str(live["txid"]).lower())
        self._adjust_treasury_metrics_db(cur, -int(live["swept_nah"]), -int(live["swept_sats"]), -int(live["fee_sats"]))
        if live["tx_kind"] == "BEACON_ANNOUNCE":
            self.set_announced_beacon_url_db(cur, "")

        if unspent_low := {_op_str(op) for op in (unspent_ops_set or ()) if _op_str(op)}:
            nah_cands, sat_cands = unpack_treasury_meta_json(live["parent_meta_json"])
            self.restore_unspent_vault_coins_db(
                cur, ts,
                nah_metas=[nm for nm in nah_cands if _op_str(nm) in unspent_low],
                sat_metas=[sm for sm in sat_cands if _op_str(sm) in unspent_low],
            )
        return True

    # --- C. MVCC Backing Tree Views, Peer Directory & 30-Day L1 Reconciliation ---
    def query_por_account_breakdown(self, cur, addr):
        p_nah = max(0, self.pocket_balance_ro(cur, normalize_p2tr_address(addr, "Wallet address")))
        return {"pocket_nahs": p_nah, "por_account_liability_nah": p_nah}

    def init_por_tree(self, blind_seed32, station_priv32, vault_address, vault_priv32=None):
        c = self._cfg()
        with self.read_cursor() as rcur:
            new_tree = IncrementalPorMerkleTree(
                blind_seed32, station_priv32, vault_address=vault_address,
                initial_map=self.build_full_por_liability_map_ro(rcur),
                initial_seq=self._por_seq_ro(rcur), vault_priv32=vault_priv32,
                public_url=c.public_url, allow_loopback_http=c.allow_loopback_peers,
            )
        with self._write_lock:
            old_tree, self._por_tree = self._por_tree, new_tree
        close_quietly(old_tree)

    def get_por_snapshot_for_cursor(
        self, rcur, blind_seed32, station_priv32, vault_address,
        expected_total_nah=None, now_ts=None, vault_priv32=None, *, address="",
    ):
        c, seq = self._cfg(), self._por_seq_ro(rcur)
        clean_a = normalize_p2tr_address(address, "Wallet address") if address else ""
        val_key = "liability_nah" if clean_a else "por_total_liabilities_nah"

        if (tree := self._por_tree) is not None:
            fetch = (lambda s: tree.extract_proof(clean_a, root_ts=now_ts, seq=s)) if clean_a else (lambda s: tree.get_root(root_ts=now_ts, seq=s))
            if (res := fetch(seq)) is not None and (expected_total_nah is None or int(res[val_key]) == int(expected_total_nah)):
                return res
            if expected_total_nah is not None and (hit_s := tree.find_matching_seq(expected_total_nah, address=clean_a)) is not None:
                if (hit_res := fetch(hit_s)) is not None:
                    return hit_res

        eph = IncrementalPorMerkleTree(
            blind_seed32, station_priv32, vault_address=vault_address,
            initial_map=self.build_full_por_liability_map_ro(rcur), root_ts=now_ts, initial_seq=seq,
            vault_priv32=vault_priv32, public_url=c.public_url, allow_loopback_http=c.allow_loopback_peers,
        )
        try:
            return eph.extract_proof(clean_a, root_ts=now_ts) if clean_a else eph.get_root(root_ts=now_ts)
        finally:
            eph.close()

    def prune_and_reconcile_l1(
        self, now_ts, confirmed_nah, confirmed_sats,
        spent_nah_ops=(), spent_sat_ops=(), revived_vault_ops=(),
        transfers_ring_limit=100_000, micro_tx_threshold_nah=10_000,
    ):
        ts = int(now_ts)
        with self.write_tx() as cur:
            self.sweep_expired_locks(cur, ts)
            live_busy = self.collect_busy_vault_outpoints(cur)
            for rop in (revived_vault_ops or ()):
                if (op_l := str(rop).lower()) not in live_busy:
                    cur.execute("DELETE FROM spent_outpoints WHERE outpoint = ? AND spent_at < ?", (op_l, ts))

            self.tombstone_outpoints_db(cur, ts, vault_ops=(*spent_nah_ops, *spent_sat_ops))
            for op_raw, tx_low, vo_i, n_amt, s_val in (confirmed_nah or ()):
                if str(op_raw).lower() not in live_busy:
                    self.upsert_vault_nah_utxo_db(cur, tx_low, vo_i, n_amt, s_val, confirmed_l1=1, now_ts=ts, skip_if_spent=True)
            for op_raw, tx_low, vo_i, s_val in (confirmed_sats or ()):
                if str(op_raw).lower() not in live_busy:
                    self.upsert_vault_sat_utxo_db(cur, tx_low, vo_i, s_val, confirmed_l1=1, now_ts=ts, skip_if_spent=True)

            cutoff_30d = ts - TERMINAL_RETENTION_SECONDS
            for prune_sql in (
                "DELETE FROM spent_outpoints WHERE spent_at < ?",
                "DELETE FROM l1_deposits WHERE status = 'FAILED' AND updated_at < ?",
                "DELETE FROM pending_withdrawals WHERE status IN ('CONFIRMED_L1', 'EVICTED_REVERTED', 'FAILED') AND created_at < ?",
                "DELETE FROM vault_txs WHERE status IN ('CONFIRMED_L1', 'REVERTED') AND updated_at < ?",
            ):
                cur.execute(prune_sql, (cutoff_30d,))
            cur.execute(
                "DELETE FROM peer_stations WHERE is_sticky = 0 AND last_seen_at < ? AND verified_at < ?",
                (cutoff_30d, cutoff_30d),
            )

            cur.execute(
                "DELETE FROM transfers WHERE amount_nah < ? AND station_fee_sats = 0 AND created_at < ?",
                (max(1, int(micro_tx_threshold_nah)), ts - MICRO_RECEIPT_RETENTION_SECONDS),
            )
            if (min_keep_seq := sql_int_ro(cur, "SELECT COALESCE(MAX(seq), 0) FROM transfers") - max(1_000, int(transfers_ring_limit))) > 0:
                cur.execute("DELETE FROM transfers WHERE seq <= ?", (min_keep_seq,))

            cur.execute(
                "DELETE FROM pockets WHERE nah_balance = 0 AND next_nonce <= 1 AND updated_at < ? "
                "AND cooldown_until <= ? AND withdraw_cooldown_until <= ? "
                "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.depositor_address = pockets.address AND d.status = 'CONFIRMING_L1') "
                "AND NOT EXISTS (SELECT 1 FROM pending_withdrawals w WHERE w.user_address = pockets.address AND w.status IN ('PREPARED', 'BROADCASTING', 'COMPLETED'))",
                (cutoff_30d, ts, ts),
            )

    @staticmethod
    def can_accept_peer_announce_ro(cur, ann, now_ts):
        ts, a_ts = int(now_ts), int(ann["timestamp"])
        for r in cur.execute(
            "SELECT last_announce_ts, fail_count FROM peer_stations "
            "WHERE station_url = ? OR vault_address = ? OR station_pubkey_hex = ?",
            (ann["station_url"], ann["vault_address"], ann["station_pubkey_hex"]),
        ).fetchall():
            last_ann = int(r["last_announce_ts"])
            if last_ann > 0 and (ts - last_ann) < PEER_MIN_REANNOUNCE_SECONDS and int(r["fail_count"]) == 0:
                raise ValueError("Peer Station announcement rate limit active — wait 60 seconds before re-announcing")
            if a_ts <= last_ann:
                raise ValueError("A newer announcement is already recorded for this peer Station")
        return True

    @staticmethod
    def upsert_verified_peer_db(
        cur, peer_record, confirmed_bond_nahs, por_solvent, latency_ms, now_ts,
        confirmed_bond_sats=0, is_signed_announce=False, cfg=None,
    ):
        c, ts = cfg_or_default(cfg), int(now_ts)
        url, st_pk, st_addr, v_addr = (
            peer_record["station_url"], peer_record["station_pubkey_hex"],
            peer_record["station_address"], peer_record["vault_address"],
        )
        ann_ts = int(peer_record.get("timestamp", ts)) if is_signed_announce else 0

        conflicts = cur.execute(
            "SELECT station_url, fail_count, last_announce_ts, verified_at, is_sticky "
            "FROM peer_stations WHERE (vault_address = ? OR station_pubkey_hex = ?) AND station_url != ?",
            (v_addr, st_pk, url),
        ).fetchall()
        inherited_sticky = 0
        if conflicts:
            if is_signed_announce:
                if ann_ts <= max(int(r["last_announce_ts"]) for r in conflicts):
                    raise ValueError("A newer announcement is already active for this Station Vault or signing key")
            else:
                stale_cut = ts - PEER_STALE_MAX_AGE_SECONDS
                if not all(int(r["fail_count"]) >= PEER_MAX_CONSEC_FAILS or int(r["verified_at"]) < stale_cut for r in conflicts):
                    return False
            inherited_sticky = max(int(r["is_sticky"]) for r in conflicts)
            for r in conflicts:
                cur.execute("DELETE FROM peer_stations WHERE station_url = ?", (r["station_url"],))

        ex = cur.execute("SELECT is_sticky, last_announce_ts FROM peer_stations WHERE station_url = ?", (url,)).fetchone()
        in_seeds = url in set(c.seed_peers or ())
        if ex is not None:
            sticky = 1 if (int(ex["is_sticky"]) or in_seeds or inherited_sticky) else 0
            eff_ann_ts = max(int(ex["last_announce_ts"]), ann_ts)
        else:
            sticky_cnt = sql_int_ro(cur, "SELECT COUNT(*) FROM peer_stations WHERE is_sticky = 1")
            sticky = 1 if (in_seeds or inherited_sticky or sticky_cnt < min(4, int(c.max_sticky_peers))) else 0
            eff_ann_ts = ann_ts

        cur.execute(
            "INSERT OR REPLACE INTO peer_stations (station_url, station_pubkey_hex, "
            "station_address, vault_address, send_fee_ppm, l1_exit_fee_sats, "
            "sponsored_nah_per_ksat, sponsored_max_feerate, free_unallocated_nahs, "
            "confirmed_bond_nahs, confirmed_bond_sats, por_solvent, latency_ms, "
            "is_sticky, fail_count, last_announce_ts, verified_at, last_seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
            (
                url, st_pk, st_addr, v_addr,
                int(peer_record["send_fee_ppm"]), int(peer_record["l1_exit_fee_sats"]),
                int(peer_record.get("sponsored_nah_per_ksat", 0)),
                round(float(peer_record.get("sponsored_max_feerate", DEFAULT_SPONSORED_MAX_FEERATE)), 3),
                int(peer_record["free_unallocated_nahs"]),
                int(confirmed_bond_nahs), int(confirmed_bond_sats),
                (1 if por_solvent else 0), round(float(latency_ms), 2),
                sticky, eff_ann_ts, ts, ts,
            ),
        )
        if (cnt := sql_int_ro(cur, "SELECT COUNT(*) FROM peer_stations")) > int(c.max_tracked_peers):
            cur.execute(
                "DELETE FROM peer_stations WHERE station_url IN ("
                "SELECT station_url FROM peer_stations WHERE is_sticky = 0 "
                "ORDER BY fail_count DESC, por_solvent ASC, verified_at ASC, latency_ms DESC, send_fee_ppm DESC LIMIT ?)",
                (cnt - int(c.max_tracked_peers),),
            )
        return True

    @staticmethod
    def query_peers_page_ro(
        cur, cfg, now_ts, self_candidate=None, limit=DEFAULT_PEERS_PAGE_LIMIT,
        offset=0, required_amount_nah=0, require_sponsored=False,
    ):
        rows = cur.execute(f"SELECT * FROM peer_stations WHERE {_VERIFIED_PEER_SQL}", _peer_filter_params(cfg, now_ts)).fetchall()
        return rank_and_paginate_peer_candidates(
            rows, cfg, self_candidate=self_candidate, limit=limit, offset=offset,
            required_amount_nah=required_amount_nah, now_ts=now_ts, require_sponsored=require_sponsored,
        )

    @staticmethod
    def record_peer_probe_failure_db(cur, peer_url, now_ts, mark_insolvent=False, confirmed_bond_nahs=None, confirmed_bond_sats=None):
        url, ts = str(peer_url or "").strip(), int(now_ts)
        sets, params = ["fail_count = fail_count + 1", "last_seen_at = ?"], [ts]
        if mark_insolvent:
            sets.append("por_solvent = 0")
        if confirmed_bond_nahs is not None:
            sets.append("confirmed_bond_nahs = ?")
            params.append(max(0, int(confirmed_bond_nahs)))
        if confirmed_bond_sats is not None:
            sets.append("confirmed_bond_sats = ?")
            params.append(max(0, int(confirmed_bond_sats)))
        params.append(url)
        cur.execute(f"UPDATE peer_stations SET {', '.join(sets)} WHERE station_url = ?", tuple(params))
        cur.execute(
            "DELETE FROM peer_stations WHERE station_url = ? AND is_sticky = 0 AND fail_count >= ?",
            (url, PEER_MAX_CONSEC_FAILS * 2),
        )

    @staticmethod
    def count_verified_peers_ro(cur, cfg, now_ts):
        return sql_int_ro(cur, f"SELECT COUNT(*) FROM peer_stations WHERE {_VERIFIED_PEER_SQL}", _peer_filter_params(cfg, now_ts))

    @staticmethod
    def list_seed_and_sticky_peer_urls_ro(cur, cfg=None):
        c = cfg_or_default(cfg)
        out = append_unique_urls([], c.seed_peers, exclude_url=c.public_url)
        sticky_rows = cur.execute(
            "SELECT station_url FROM peer_stations WHERE is_sticky = 1 AND fail_count < ? ORDER BY verified_at DESC LIMIT 16",
            (PEER_MAX_CONSEC_FAILS,),
        ).fetchall()
        return append_unique_urls(out, (u for (u,) in sticky_rows), exclude_url=c.public_url)

    # --- D. Vault Health, Bond Hints & Unified Harvest Dashboard Queries ---
    def usable_vault_sats(self, cur, now_ts):
        return sum(int(s["sats_value"]) for s in self.query_unlocked_confirmed_sats_ro(cur, now_ts))

    @staticmethod
    def count_confirmed_sat_utxos_ro(cur):
        return sql_int_ro(cur, f"SELECT COUNT(*) FROM sat_utxos s WHERE {_CONFIRMED_SAT_S_SQL}")

    @staticmethod
    def trusted_mempool_vault_sats_ro(cur):
        return sql_int_ro(
            cur,
            f"SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s "
            f"WHERE s.confirmed_l1 = 0 AND {_TRUSTED_MEMPOOL_SAT_SQL} AND {NOT_CONFIRMING_S_DEPOSIT_SQL}",
        )

    @staticmethod
    def confirmed_accreted_carrier_sats_ro(cur):
        return sql_int_ro(
            cur,
            f"SELECT COALESCE(SUM(CASE WHEN v.sats_value > ? THEN (v.sats_value - ?) ELSE 0 END), 0) "
            f"FROM vault_utxos v WHERE {CONFIRMED_VAULT_V_SQL}",
            (INTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS),
        )

    @staticmethod
    def vault_bond_sats_ro(cur, include_trusted_mempool=False):
        v_where = _BACKING_VAULT_V_SQL if include_trusted_mempool else CONFIRMED_VAULT_V_SQL
        s_where = _EFFECTIVE_SAT_S_SQL if include_trusted_mempool else _CONFIRMED_SAT_S_SQL
        return (
            sql_int_ro(cur, f"SELECT COALESCE(SUM(v.sats_value), 0) FROM vault_utxos v WHERE {v_where}")
            + sql_int_ro(cur, f"SELECT COALESCE(SUM(s.sats_value), 0) FROM sat_utxos s WHERE {s_where}")
        )

    @staticmethod
    def query_bond_utxo_hints(cur, limit=MAX_BOND_UTXO_HINTS):
        cap = max(1, min(MAX_BOND_UTXO_HINTS, int(limit)))
        v_ops = [
            r[0] for r in cur.execute(
                f"SELECT outpoint FROM vault_utxos v WHERE {_BACKING_VAULT_V_SQL} "
                f"ORDER BY v.confirmed_l1 DESC, v.nah_amount DESC, v.sats_value DESC LIMIT ?",
                (cap,),
            ).fetchall()
        ]
        s_ops = [
            r[0] for r in cur.execute(
                f"SELECT outpoint FROM sat_utxos s WHERE {_EFFECTIVE_SAT_S_SQL} "
                f"ORDER BY s.confirmed_l1 DESC, s.sats_value DESC LIMIT ?",
                (cap,),
            ).fetchall()
        ]
        half = (cap + 1) // 2
        return append_unique_urls(v_ops[:half], (*s_ops, *v_ops[half:]), max_total=cap)

    def query_confirmed_sweepable_utxos(self, cur, now_ts):
        ts, busy = int(now_ts), self.collect_busy_vault_outpoints(cur)
        return (
            self.query_unlocked_vault_nah_ro(cur, ts, confirmed_only=True, busy=busy),
            self.query_unlocked_confirmed_sats_ro(cur, ts, order_sql="s.sats_value DESC", busy=busy),
            self.total_pocket_liabilities(cur),
        )

    def query_health_status_ro(self, cur, cfg, now_ts):
        c, ts = self._cfg(cfg), int(now_ts)
        ev, tl = self.vault_backing_and_trusted_ro(cur)
        if ev < tl:
            st_code, st_note = evaluate_vault_reserve_status(ev, tl, 0, 0, c)
        else:
            st_code, st_note = evaluate_vault_reserve_status(
                ev, tl, self.usable_vault_sats(cur, ts), self.trusted_mempool_vault_sats_ro(cur), c,
                had_activity_fn=lambda: self.has_prior_user_activity_ro(cur),
            )
        return ev, tl, st_code, st_note

    def query_dashboard_stats(self, cur, now_ts, cfg=None, vault_address=""):
        c, ts = self._cfg(cfg), int(now_ts)
        eff_v, tot_l = self.vault_backing_and_trusted_ro(cur)
        u_sats, mem_sats = self.usable_vault_sats(cur, ts), self.trusted_mempool_vault_sats_ro(cur)
        acc_sats = self.confirmed_accreted_carrier_sats_ro(cur)
        b_sats = self.vault_bond_sats_ro(cur, include_trusted_mempool=False)

        conf_v_cnt = sql_int_ro(cur, f"SELECT COUNT(*) FROM vault_utxos v WHERE {CONFIRMED_VAULT_V_SQL}")
        s_cnt = self.count_confirmed_sat_utxos_ro(cur)

        m_row = cur.execute("SELECT * FROM station_metrics WHERE id = 1").fetchone()
        had_activity = True if eff_v > 0 else self.has_prior_user_activity_ro(cur)
        st_code, st_note = evaluate_vault_reserve_status(
            eff_v, tot_l, u_sats, mem_sats, c, had_activity_fn=lambda: had_activity
        )

        cutoff_30d = ts - TERMINAL_RETENTION_SECONDS
        tr_30d = cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(amount_nah), 0), "
            "COALESCE(SUM(operator_fee_nah), 0), COALESCE(SUM(station_fee_sats), 0) "
            "FROM transfers WHERE created_at >= ?",
            (cutoff_30d,),
        ).fetchone()
        vtx_miner_30d = sql_int_ro(
            cur, "SELECT COALESCE(SUM(fee_sats), 0) FROM vault_txs WHERE status != 'REVERTED' AND created_at >= ?",
            (cutoff_30d,),
        )
        spons_row = cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(fee_sats), 0) FROM pending_withdrawals "
            "WHERE is_sponsored = 1 AND status IN ('BROADCASTING', 'COMPLETED', 'CONFIRMED_L1') AND created_at >= ?",
            (cutoff_30d,),
        ).fetchone()

        out = {
            "vault_nahs": int(eff_v),
            "pocket_liabilities_nahs": int(tot_l),
            "free_unallocated_nahs": max(0, int(eff_v) - int(tot_l)),
            "usable_sats": int(u_sats),
            "trusted_mempool_sats": int(mem_sats),
            "accreted_carrier_sats": int(acc_sats),
            "confirmed_bond_sats": int(b_sats),
            "confirmed_vault_packets": int(conf_v_cnt),
            "confirmed_sat_utxos": int(s_cnt),
            "active_pockets": self.nonzero_pockets_count(cur),
            "effective_new_pocket_floor_nah": self.effective_new_pocket_floor_nah(cur, c),
            "verified_peer_stations": self.count_verified_peers_ro(cur, c, ts),
            "transfers_30d_count": int(tr_30d[0]),
            "volume_30d_nah": int(tr_30d[1]),
            "earned_operator_fees_30d_nah": int(tr_30d[2]),
            "earned_ceremony_sats_30d": int(tr_30d[3]),
            "vault_miner_fees_30d_sats": int(vtx_miner_30d) + int(spons_row[0]) * EXTERNAL_CARRIER_SATS + int(spons_row[1]),
            **{k: (int(m_row[k]) if m_row else 0) for k in _LIFETIME_METRIC_KEYS},
            "announced_beacon_url": str(m_row["announced_beacon_url"] or "") if m_row else "",
            "sponsored_surge_bps": self.get_decayed_surge_bps(cur, ts),
            "status": str(st_code),
            "status_note": str(st_note),
            "initial_funding_needed": bool(not had_activity and eff_v == 0 and u_sats == 0 and mem_sats == 0),
            "bond_utxo_hints": self.query_bond_utxo_hints(cur),
        }
        if vault_address:
            out["vault_address"] = str(vault_address)
        return out
