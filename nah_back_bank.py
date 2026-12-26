#!/usr/bin/env python3
"""nah_back_bank.py (v8.0 — Pocket Rules, QR URIs, MVCC Sparse Merkle-Sum PoR Tree & L1 Tx Planners)

LLM Architectural Contract:
- DAG Layer: 2 (imports only Python stdlib + nah_back_keys).
- Enforced Invariants:
  1. Pure-function Pocket transitions: non-negative integer balances, dynamic anti-exhaustion floors & <= 2-nah full-sweep dust absorption.
  2. 256-bit 512-snapshot MVCC Sparse Merkle-Sum tree: root sum equals sum of non-zero Pocket liabilities, dual-signed by Station and Vault keys.
  3. Single-floor Vault BTC protection: all Vault maintenance, sponsored exits & Cold sweeps preserve >= 50,000 plain sats (VAULT_EMERGENCY_SATS).
  4. Strict L1 Runestone nah conservation: every withdrawal, split, consolidation & sweep verifies input-to-output nah conservation before signing.
"""

import collections
import contextlib
import math
import threading
import urllib.parse

from nah_back_keys import (
    CARRIER_PEEL_LOW_RESERVE_SATS, CARRIER_PEEL_STEADY_SATS,
    DEFAULT_COLD_ADDRESS, DEFAULT_MAX_ACTIVE_POCKETS, DEFAULT_MAX_POCKET_NAHS,
    DEFAULT_MIN_NAH_SWEEP_GAS_SATS, DEFAULT_MIN_POCKET_BALANCE_NAH,
    DEFAULT_MIN_TRANSFER_NAH, DEFAULT_TARGET_SAT_UTXOS, EXTERNAL_CARRIER_SATS,
    INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS, MAX_CONSOLIDATE_INPUTS,
    MAX_L1_EXIT_FEE_SATS, MAX_SAFE_FEE_SATS, MAX_SATS_SUPPLY,
    MAX_SEND_FEE_PPM, MAX_SPLIT_PACKETS, MAX_TREASURY_SWEEP_INPUTS,
    MAX_USER_SAT_INPUTS_PER_WITHDRAW, MAX_VAULT_INPUTS_PER_WITHDRAW,
    MAX_WITHDRAW_CHANGE_PACKETS, MIN_RELAY_FEERATE_SAT_VB,
    MIN_VAULT_FEE_SATS, MIN_WITHDRAW_FEE_SATS, POR_LEAF_BLIND_TAG,
    POR_LEAF_HASH_TAG, POR_NODE_HASH_TAG, POR_PROOF_MAX_AGE_SEC,
    POR_ROOT_MAX_CACHE_AGE_SEC, SURGE_BASE_BPS, SURGE_DECAY_HALF_LIFE_SEC,
    SURGE_MAX_BPS, SURGE_RATCHET_STEP_BPS, USER_FEE_JITTER_RATIO,
    VAULT_EMERGENCY_SATS, append_nah_output, build_nah_runestone_spk,
    cfg_or_default, clamp_feerate, coerce_bytes32, compact_json,
    compute_keypath_sighashes, compute_por_empty_root_hash,
    compute_por_root_digest, compute_sponsored_fee_nah, decode_p2tr_address,
    hmac_sha256, json_loads_or, normalize_optional_station_url,
    normalize_p2tr_address, outpoint_dict, p2tr_spk, parse_hex_str,
    parse_strict_hex, parse_strict_int, require_json_dict, row_get,
    sanitize_log_str, schnorr_sign, schnorr_verify, serialize_tx,
    serialize_unsigned_keypath_tx, sign_vault_bind_proof, tagged_hash,
    unix_ts, validate_ceremony_fee_sats, validate_distinct_user_p2tr,
    verify_nah_conservation_gate, verify_por_root_envelope,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)

MVCC_MAX_SNAPSHOTS = 512
P2TR_INPUT_EST_VBYTES, P2TR_OUTPUT_EST_VBYTES = 58, 43
RUNESTONE_EST_VBYTES, TX_OVERHEAD_EST_VBYTES = 46, 11

_ALLOWED_URI_KEYS = frozenset(("amount", "station", "rail", "memo"))


# === 1. POCKET BOUNDS, VAULT RESERVE FLOORS, SURGE PRICING & QR PAYMENT URIS ===
def resolve_carrier_peel_threshold_sats(
    usable_sats=None, sat_utxo_count=None, target_sat_utxos=DEFAULT_TARGET_SAT_UTXOS
):
    if (usable_sats is not None and int(usable_sats) < VAULT_EMERGENCY_SATS) or (
        sat_utxo_count is not None and int(sat_utxo_count) < max(1, int(target_sat_utxos))
    ):
        return CARRIER_PEEL_LOW_RESERVE_SATS
    return CARRIER_PEEL_STEADY_SATS


def compute_required_vault_sat_change(picked_sats, usable_sats):
    if (pk_s := max(0, int(picked_sats))) <= 0:
        return 0
    need_here = max(0, VAULT_EMERGENCY_SATS - max(0, max(0, int(usable_sats)) - pk_s))
    return max(INTERNAL_CARRIER_SATS, need_here) if need_here > 0 else 0


def check_vault_sat_spend_floors(net_drain, usable_sats, *, picked_sats=0):
    drain, u_tot, pk_s = max(0, int(net_drain)), max(0, int(usable_sats)), max(0, int(picked_sats))
    req_chg = compute_required_vault_sat_change(pk_s, u_tot)
    ok = (u_tot - drain) >= VAULT_EMERGENCY_SATS and (pk_s == 0 or pk_s >= (drain + req_chg))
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
            raise ValueError(
                "This Station has reached its maximum number of active Pockets — use direct Bitcoin self-custody instead"
            )
        if nb < (req_fl := max(min_fl, int(new_pocket_floor_nah))):
            raise ValueError(f"Amount ({nb:,} nah) is below the {req_fl:,} nah minimum to open a new Pocket")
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


def compute_pocket_spendable_bounds(pocket_row_or_bal, cfg=None):
    c = cfg_or_default(cfg)
    cur_ppm = int(c.send_fee_ppm)
    min_fl, min_tr, max_pay = int(c.min_pocket_balance_nah), int(c.min_transfer_nah), int(c.max_payment_nahs)
    p_bal = max(
        0,
        int(pocket_row_or_bal) if isinstance(pocket_row_or_bal, int) else int(row_get(pocket_row_or_bal, "nah_balance", 0)),
    )
    max_send = part_max = fs_send = fs_fee = 0
    if p_bal >= min_tr:
        if p_bal > min_fl:
            part_max = max_send_for_budget(p_bal - min_fl, cur_ppm, min_tr, max_pay)
        if (best := max_send_for_budget(p_bal, cur_ppm, min_tr, max_pay)) > 0:
            base_f = compute_operator_fee_nah(best, cur_ppm)
            if 0 <= (rem := p_bal - (best + base_f)) <= 2:
                fs_send, fs_fee = best, base_f + rem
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
            f"use direct Bitcoin self-custody ({cold_wallet_url}) for larger transfers"
        )


def decode_nah_payment_uri(raw_uri, forbidden_addrs=(), allow_loopback_http=False, local_station_url=""):
    s = str(raw_uri or "").strip()
    if len(s) > 1_024 or not s.lower().startswith("nah:"):
        raise ValueError("Payment QR code must start with nah: followed by a bc1p Bitcoin address")
    addr_part, _, qs = s[4:].lstrip("/").partition("?")
    clean_r = validate_distinct_user_p2tr(urllib.parse.unquote(addr_part), forbidden_addrs, field_name="Recipient address")

    pairs = urllib.parse.parse_qsl(qs, keep_blank_values=False, encoding="utf-8", errors="strict") if qs else []
    if len(pairs) > 8:
        raise ValueError("Payment QR link has too many options")
    q = {}
    for k, v in pairs:
        kl, vs = k.strip().lower(), v.strip()
        if not kl or (not vs and kl != "memo"):
            raise ValueError("Payment QR link has an empty option")
        if kl not in _ALLOWED_URI_KEYS:
            raise ValueError(f"Unsupported payment QR option '{sanitize_log_str(kl, 16)}'")
        if kl in q:
            raise ValueError(f"Duplicate payment QR option '{sanitize_log_str(kl, 16)}'")
        q[kl] = vs

    amt = parse_strict_int(q["amount"], "QR amount", 1, MAX_CIRCULATING_NAHS) if "amount" in q else 0
    st_u = normalize_optional_station_url(q.get("station", ""), allow_loopback_http=allow_loopback_http)
    loc_u = normalize_optional_station_url(local_station_url, allow_loopback_http=allow_loopback_http)
    return {
        "recipient_address": clean_r,
        "amount_nah": amt,
        "station_url": st_u,
        "preferred_rail": sanitize_log_str(q.get("rail", ""), 32).upper(),
        "memo": sanitize_log_str(q.get("memo", ""), 80),
        "is_local_station": bool(not st_u or (loc_u and st_u == loc_u)),
    }


# === 2. SPARSE MERKLE-SUM PRIMITIVES & INCREMENTAL MVCC 1-FOR-1 BACKING TREE ===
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
    xor_v = new_leaf.sample_key_int ^ node.sample_key_int
    if xor_v == 0 and node.is_leaf:
        return new_leaf, 0
    if xor_v != 0 and (diff_d := 256 - xor_v.bit_length()) < node.depth:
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
        self.public_url = normalize_optional_station_url(public_url, self.allow_loopback_http)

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
            norm_u = normalize_optional_station_url(public_url, self.allow_loopback_http)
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
                raise ValueError("Station reserve proof tree is closed")
            return None
        return self._snapshots[self._head_seq] if seq is None else self._snapshots.get(int(seq))

    def _sign_snapshot_meta(self, snap, root_ts=None):
        eff_ts = unix_ts(root_ts)
        if (
            snap.cached_meta is not None
            and snap.cached_ts > 0
            and 0 <= (eff_ts - snap.cached_ts) <= POR_ROOT_MAX_CACHE_AGE_SEC
        ):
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
            self._staged[seq] = _PorSnapshot(seq, root_node, leaf_cnt)
            return seq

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
            self._staged.clear() if seq is None else self._staged.pop(int(seq), None)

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


def verify_por_merkle_sum_proof(
    proof, address, station_pubkey, vault_address="",
    expected_liability_nah=None, require_vault_bind=False,
    public_url="", allow_loopback_http=False, now_ts=None,
    max_proof_age_sec=POR_PROOF_MAX_AGE_SEC,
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


# === 3. VAULT META HELPERS, PACKET SELECTOR & POCKET WITHDRAWAL BUILDERS ===
def iter_dict_items(val):
    return [val] if isinstance(val, dict) else [it for it in (val or ()) if isinstance(it, dict)]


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
    return iter_dict_items(pm.get("nah_inputs")), iter_dict_items(pm.get("sats"))


def format_reserve_deficit_note(deficit_nah):
    return (
        f"URGENT: Send at least {max(1, int(deficit_nah)):,} nah to your Hot Vault address immediately "
        f"to restore 1-for-1 customer Pocket backing."
    )


def evaluate_vault_reserve_status(eff_v, tot_l, u_sats, mem_sats, cfg=None, had_activity=True):
    eff_v_i, tot_l_i = int(eff_v), int(tot_l)
    if eff_v_i < tot_l_i:
        return ("RESERVE_DEFICIT", format_reserve_deficit_note(tot_l_i - eff_v_i))

    c = cfg_or_default(cfg)
    u_i, m_i, low_sats = int(u_sats), int(mem_sats), int(c.low_usable_sats_alert)
    had_act = bool(had_activity)

    if (u_i + m_i) < low_sats:
        if eff_v_i == 0 and u_i == 0 and m_i == 0 and not had_act:
            return (
                "LOW_FEE_SATS",
                f"Initial Vault funding needed — send at least {low_sats:,} plain Bitcoin sats (in one transaction) plus working nah to your Hot Vault address to start accepting payments.",
            )
        mem_lbl = f" (+ {m_i:,} confirming)" if m_i > 0 else ""
        return (
            "LOW_FEE_SATS",
            f"Bitcoin fee reserve ({u_i:,} sats{mem_lbl}) is below {low_sats:,} sats — send plain Bitcoin sats to your Hot Vault address.",
        )

    free_n, low_nah = eff_v_i - tot_l_i, int(c.low_free_nahs_alert)
    if low_nah > 0 and free_n < low_nah:
        if eff_v_i == 0 and not had_act:
            return (
                "LOW_FREE_NAH",
                f"Bitcoin fee reserve is ready ({u_i + m_i:,} sats) — send at least {low_nah:,} working nah to your Hot Vault address to finish Day-1 setup.",
            )
        return ("LOW_FREE_NAH", f"Available operator Vault nah ({free_n:,} nah) is below your {low_nah:,} nah warning level.")

    if u_i < low_sats:
        return (
            "WARMING_UP",
            f"Vault coin split confirming on Bitcoin ({u_i:,} confirmed + {m_i:,} confirming sats) — full fee reserve activates after 3 confirmations (no deposit needed).",
        )
    return ("HEALTHY", "Station is healthy and ready for payments.")


def _coin_sats(c):
    return int(c["sats_value"])


def _coin_nah(c):
    return int(c["nah_amount"])


def sum_coin_sats(coins):
    return sum(int(c["sats_value"]) for c in coins)


def _sum_nah(coins):
    return sum(int(c["nah_amount"]) for c in coins)


def _vault_rate_and_spk(feerate_sat_vb, min_relay_feerate, vault_priv32):
    return clamp_feerate(feerate_sat_vb, min_relay_feerate), p2tr_spk(xonly_pubkey_from_priv(vault_priv32))


def _p2tr_input_yield_floor(rate):
    return int(math.ceil(P2TR_INPUT_EST_VBYTES * rate)) + 1


def _viable_fee_sats(s_list, rate):
    min_sats = _p2tr_input_yield_floor(rate)
    return [s for s in s_list if _coin_sats(s) >= min_sats]


def _max_nah_sweep_slots(s_pool):
    return MAX_TREASURY_SWEEP_INPUTS - (1 if s_pool else 0)


def _sweep_fee_buf(n_ins, n_outs, rate):
    vb = 68 + int(n_ins) * P2TR_INPUT_EST_VBYTES + int(n_outs) * P2TR_OUTPUT_EST_VBYTES
    return max(2_500, int(math.ceil(vb * rate)) + INTERNAL_CARRIER_SATS)


def parse_vault_coin_triple(raw_txid, raw_vout, raw_sats, label):
    return (
        parse_hex_str(raw_txid, 32, f"{label} transaction ID"),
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
        raise ValueError("Station funds are busy right now — try again in a few seconds")

    if singles := [r for r in pool if _coin_nah(r) >= req]:
        singles.sort(key=lambda r: (-int(r["confirmed_l1"]), _coin_nah(r), -_coin_sats(r)))
        return [singles[0]]

    pool.sort(key=lambda r: (int(r["confirmed_l1"]), _coin_nah(r), _coin_sats(r)), reverse=True)
    picked, acc = _accumulate_coins(pool, cap, _coin_nah, target=req)
    if acc < req:
        if not raise_on_shortfall:
            return []
        raise ValueError(
            "Station funds are busy or splitting into smaller coins — try a smaller amount or wait a few minutes"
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
    v_in_nah, v_in_sats = _sum_nah(v_list), sum_coin_sats(v_list)
    rem = v_in_nah - int(target_nah)
    max_pkts = min(MAX_WITHDRAW_CHANGE_PACKETS, max(1, len(v_list)), max(1, v_in_sats // INTERNAL_CARRIER_SATS))
    chg_amts = [] if rem <= 0 else ([rem // 2, rem - (rem // 2)] if (max_pkts >= 2 and rem >= 200_000) else [rem])
    return v_in_nah, v_in_sats, chg_amts, len(chg_amts) * INTERNAL_CARRIER_SATS


def require_vault_nah_change_packets(v_list, target_nah):
    v_in_nah, v_in_sats, chg_amts, v_nah_carriers = _plan_vault_nah_change_packets(v_list, target_nah)
    if v_in_nah < int(target_nah):
        raise ValueError("Selected Station Vault coins do not cover withdrawal amount")
    if v_in_sats < v_nah_carriers:
        raise ValueError("Vault coin carries less than the 330-sat Bitcoin dust minimum")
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
    min_peel_sats=INTERNAL_CARRIER_SATS, edicts=None, v_chg_outs=(),
    reserve_err="Vault BTC reserve shortfall", fee_err="Vault BTC fee shortfall",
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
    if rem_chg >= peel_fl:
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
    return outputs, vb_no, eff_fee, None


def _plan_runestone_vault_outputs_v2(
    inputs, chg_amts, vault_spk, avail_sats, rate, total_in_nah, *,
    lead_out=None, min_fee_sats=MIN_VAULT_FEE_SATS, min_vault_sat_change=0,
    min_peel_sats=INTERNAL_CARRIER_SATS,
    reserve_err="Vault BTC reserve shortfall", fee_err="Vault BTC fee shortfall",
):
    base_outs, edicts = [(0, b"")], []
    if lead_out is not None:
        append_nah_output(base_outs, edicts, lead_out[0], lead_out[1], lead_out[2])
    v_chg_outs = _append_vault_nah_change_outputs(base_outs, edicts, chg_amts, vault_spk)
    outputs, vsize, eff_fee, v_sat_out = _plan_two_pass_vault_sat_change_v2(
        inputs, base_outs, vault_spk, avail_sats, rate,
        min_fee_sats=min_fee_sats, min_vault_sat_change=min_vault_sat_change,
        min_peel_sats=min_peel_sats, edicts=edicts, v_chg_outs=v_chg_outs,
        reserve_err=reserve_err, fee_err=fee_err,
    )
    verify_nah_conservation_gate(outputs, total_in_nah, internal_spk=vault_spk)
    return outputs, vsize, eff_fee, v_chg_outs, v_sat_out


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
    u_rem_sats = sum_coin_sats(verified_u_sats) - EXTERNAL_CARRIER_SATS - st_fee - fee_i
    if u_rem_sats < 0:
        raise ValueError("Selected Bitcoin fee coins do not have enough sats to cover the withdrawal and network fee")

    inputs, _, _ = pack_ceremony_inputs(v_list, vault_spk, verified_u_sats, user_spk)
    outputs, edicts = [(0, b"")], []
    append_nah_output(outputs, edicts, EXTERNAL_CARRIER_SATS, recip_spk, amt)
    v_chg_outs = _append_vault_nah_change_outputs(outputs, edicts, chg_amts, vault_spk)

    v_recycle_sats = (v_in_sats - v_nah_carriers) + st_fee
    user_paid_fee = fee_i + (0 if u_rem_sats >= EXTERNAL_CARRIER_SATS else u_rem_sats)
    v_sat_out = None

    if v_recycle_sats >= (peel_min if v_chg_outs else INTERNAL_CARRIER_SATS):
        v_sat_out = sat_out_meta(len(outputs), v_recycle_sats)
        outputs.append((v_recycle_sats, vault_spk))
    elif v_chg_outs and v_recycle_sats > 0:
        _accrete_first_nah_carrier(outputs, v_chg_outs, v_recycle_sats, vault_spk)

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
        "vsize": vsize, "user_paid_fee_sats": user_paid_fee,
        "station_fee_sats": st_fee, "sighashes_vault": sh_all[:v_cnt], "sighashes_user": sh_all[v_cnt:],
        "vault_nah_change_outputs": v_chg_outs, "vault_sat_recycle_output": v_sat_out,
    }


def verify_and_assemble_signed_withdrawal(w_snap, body, vault_priv32, vault_pubkey32):
    require_json_dict(body, "Withdrawal confirmation")
    raw_inputs = json_loads_or(w_snap["inputs_json"], None)
    raw_outputs = json_loads_or(w_snap["outputs_json"], None)
    sh_vault = json_loads_or(w_snap["sighashes_vault_json"], None)
    sh_user = json_loads_or(w_snap["sighashes_user_json"], None)
    raw_user_sigs = body.get("user_sat_sigs_hex")

    if (
        not isinstance(raw_inputs, list)
        or not isinstance(raw_outputs, list)
        or not isinstance(sh_vault, list)
        or not isinstance(sh_user, list)
        or not sh_vault
    ):
        raise ValueError("Prepared withdrawal details are incomplete — prepare a fresh withdrawal")
    if not isinstance(raw_user_sigs, list) or len(raw_user_sigs) != len(sh_user) or not sh_user:
        raise ValueError(f"Expected {len(sh_user)} Bitcoin fee-coin signature(s)")
    v_cnt = len(sh_vault)
    if (v_cnt + len(sh_user)) != len(raw_inputs):
        raise ValueError("Prepared withdrawal input count does not match required signatures")

    try:
        ins = [
            (parse_hex_str(t, 32, "Input txid"), int(v), int(val), bytes.fromhex(str(spk_h)), int(sq))
            for t, v, val, spk_h, sq in raw_inputs
        ]
        outs = [(int(val), bytes.fromhex(str(spk_h))) for val, spk_h in raw_outputs]
    except (TypeError, ValueError) as exc:
        raise ValueError("Prepared withdrawal transaction inputs or outputs are invalid") from exc

    if sum(val for _, _, val, _, _ in ins) < sum(val for val, _ in outs):
        raise ValueError("Prepared withdrawal outputs exceed input BTC total")

    vault_spk = p2tr_spk(vault_pubkey32)
    if any(spk != vault_spk for _, _, _, spk, _ in ins[:v_cnt]):
        raise ValueError("Prepared withdrawal Vault input address mismatch")

    computed_sh = compute_keypath_sighashes(2, ins, outs)
    if [sh.hex() for sh in computed_sh[:v_cnt]] != [str(h).strip().lower() for h in sh_vault] or [
        sh.hex() for sh in computed_sh[v_cnt:]
    ] != [str(h).strip().lower() for h in sh_user]:
        raise ValueError("Prepared withdrawal signature check failed — prepare a fresh withdrawal")

    v_metas = iter_dict_items(json_loads_or(row_get(w_snap, "vault_inputs_meta_json", ""), ()))
    chg_nah = sum(
        int(c.get("nah_amount", 0))
        for c in iter_dict_items(json_loads_or(row_get(w_snap, "vault_nah_changes_json", ""), ()))
    )
    amt_nah = int(row_get(w_snap, "amount_nah", 0) or 0)
    if v_metas:
        if len(v_metas) != v_cnt:
            raise ValueError("Prepared withdrawal Vault coin count mismatch")
        exp_in_nah = _sum_nah(v_metas)
        if amt_nah > 0 and exp_in_nah != (amt_nah + chg_nah):
            raise ValueError("Prepared withdrawal nah outputs do not match Vault inputs")
    else:
        exp_in_nah = amt_nah + chg_nah
    verify_nah_conservation_gate(outs, exp_in_nah, internal_spk=vault_spk)

    u_wits = []
    for idx, sig_h in enumerate(raw_user_sigs):
        sig64 = parse_strict_hex(sig_h, 64, "Bitcoin fee-coin signature")
        u_spk = ins[v_cnt + idx][3]
        if len(u_spk) != 34 or u_spk[:2] != b"\x51\x20" or u_spk == vault_spk:
            raise ValueError("Invalid Bitcoin fee-coin address")
        if not schnorr_verify(computed_sh[v_cnt + idx], u_spk[2:], sig64):
            raise ValueError("Bitcoin fee-coin signature is invalid")
        u_wits.append([sig64])

    v_wits = [[schnorr_sign(sh32, vault_priv32)] for sh32 in computed_sh[:v_cnt]]
    txid, raw_hex = serialize_tx(2, ins, outs, v_wits + u_wits, 0)
    if txid != str(w_snap["txid"]).strip().lower():
        raise ValueError("Signed withdrawal transaction ID does not match prepared withdrawal")
    return txid, raw_hex


def estimate_l1_ceremony_fee_quote(
    feerate_sat_vb, vault_input_count=1, user_input_count=1,
    min_relay_feerate=MIN_RELAY_FEERATE_SAT_VB, extra_output=False,
):
    v_ins, u_ins = max(1, int(vault_input_count)), max(1, int(user_input_count))
    rate = clamp_feerate(feerate_sat_vb, min_relay_feerate, default=1.5)
    n_outs = (2 + int(bool(extra_output))) + (2 if v_ins >= 2 else 1)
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
        half_rate, vault_input_count=max(1, len(v_list)),
        user_input_count=u_ins, min_relay_feerate=relay_fl, extra_output=peels,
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
    avail_for_fee_and_chg = (v_in_sats - v_nah_carriers) + sum_coin_sats(sat_pick) - EXTERNAL_CARRIER_SATS
    outputs, vsize, eff_fee, v_chg_outs, v_sat_out = _plan_runestone_vault_outputs_v2(
        inputs, chg_amts, vault_spk, avail_for_fee_and_chg, rate, v_in_nah,
        lead_out=(EXTERNAL_CARRIER_SATS, recip_spk, amt),
        min_fee_sats=MIN_WITHDRAW_FEE_SATS, min_vault_sat_change=min_vault_sat_change,
        reserve_err="Not enough spare Bitcoin fee sats above the Station's protected fee reserve",
        fee_err="Not enough spare Bitcoin fee sats to cover the Bitcoin network fee",
    )
    return {
        "inputs": inputs, "outputs": outputs, "vsize": int(vsize), "effective_fee_sats": int(eff_fee),
        "spent_nah_outpoints": spent_nah_ops, "spent_sat_outpoints": spent_sat_ops,
        "vault_nah_change_outputs": v_chg_outs, "vault_sat_change_output": v_sat_out,
    }


def price_sponsored_vault_exit(
    free_sats, v_list, vault_pubkey32, amt, half_rate, cfg, *,
    surge_bps=SURGE_BASE_BPS, trusted_mempool_sats=0,
    recipient_pubkey32=None, strict_errors=False,
):
    c = cfg_or_default(cfg)
    relay_fl = clamp_feerate(c.min_relay_feerate)
    rate = clamp_feerate(half_rate, relay_fl, default=1.5)
    reserve_sats = sum_coin_sats(free_sats) + max(0, int(trusted_mempool_sats))
    fee_1 = int(estimate_l1_ceremony_fee_quote(
        rate, vault_input_count=max(1, len(v_list or ())),
        user_input_count=1, min_relay_feerate=relay_fl, extra_output=True,
    )["recommended_fee_sats"])

    sat_pick, exact_est = [], None
    if (
        int(c.sponsored_nah_per_ksat) > 0
        and float(half_rate) <= float(c.sponsored_max_feerate)
        and v_list and free_sats and int(amt or 0) > 0
    ):
        vault_spk = p2tr_spk(vault_pubkey32)
        recip_spk = vault_spk if recipient_pubkey32 is None else p2tr_spk(recipient_pubkey32)
        min_coin_sats = max(INTERNAL_CARRIER_SATS, _p2tr_input_yield_floor(rate))
        viable = [dict(s) for s in free_sats if _coin_sats(s) >= min_coin_sats]

        def _try_plan(cand_list):
            picked_s = sum_coin_sats(cand_list)
            ok_pre, min_chg = check_vault_sat_spend_floors(
                EXTERNAL_CARRIER_SATS + MIN_WITHDRAW_FEE_SATS, reserve_sats, picked_sats=picked_s
            )
            if not ok_pre:
                return None
            with contextlib.suppress(ValueError):
                plan = _plan_sponsored_withdraw_unsigned(
                    v_list, cand_list, recip_spk, vault_spk, amt, rate,
                    min_vault_sat_change=min_chg, min_relay_feerate=relay_fl,
                )
                eff_fee = int(plan["effective_fee_sats"])
                if check_vault_sat_spend_floors(
                    EXTERNAL_CARRIER_SATS + eff_fee, reserve_sats, picked_sats=picked_s
                )[0]:
                    return {
                        "recommended_fee_sats": eff_fee,
                        "min_vault_sat_change": min_chg,
                        "plan": plan,
                    }
            return None

        for single in sorted(viable, key=_coin_sats):
            if (est := _try_plan([single])) is not None:
                sat_pick, exact_est = [single], est
                break
        if exact_est is None:
            cand = []
            for coin in sorted(viable, key=_coin_sats, reverse=True):
                cand.append(coin)
                if (est := _try_plan(cand)) is not None:
                    sat_pick, exact_est = list(cand), est
                    break
                if len(cand) >= MAX_USER_SAT_INPUTS_PER_WITHDRAW:
                    break

    if strict_errors and exact_est is None:
        raise ValueError(
            "Station's zero-BTC fee budget is temporarily low — attach a Bitcoin fee coin or try again shortly"
        )

    rec_fee = int(exact_est["recommended_fee_sats"]) if exact_est is not None else fee_1
    net_drain = EXTERNAL_CARRIER_SATS + max(MIN_WITHDRAW_FEE_SATS, rec_fee)
    sats_cov = net_drain + max(0, int(c.l1_exit_fee_sats))
    base_k = max(0, int(c.sponsored_nah_per_ksat)) if exact_est is not None else 0
    eff_ksat, fee_nah = compute_sponsored_fee_nah(sats_cov, base_k, surge_bps=surge_bps)
    spons_q = {
        "available": bool(exact_est is not None and fee_nah > 0),
        "sponsored_fee_nah": fee_nah,
        "sponsored_sats_total": sats_cov,
        "net_vault_sat_drain": net_drain,
        "effective_nah_per_ksat": eff_ksat,
        "required_vault_sat_change": (int(exact_est["min_vault_sat_change"]) if exact_est is not None else 0),
    }
    if strict_errors and not spons_q["available"]:
        raise ValueError(
            "Zero-BTC withdrawals are temporarily paused while the Station replenishes its Bitcoin fee reserve — "
            "attach a Bitcoin fee coin instead"
        )
    return sat_pick, exact_est, rec_fee, spons_q


def build_sponsored_withdraw_tx(unsigned_plan, vault_priv32, expected_recipient_pk32=None):
    if not isinstance(unsigned_plan, dict) or not unsigned_plan.get("inputs") or len(unsigned_plan.get("outputs") or ()) < 2:
        raise ValueError("Invalid unsigned sponsored withdrawal plan")
    vault_spk = p2tr_spk(xonly_pubkey_from_priv(vault_priv32))
    if any(inp[3] != vault_spk for inp in unsigned_plan["inputs"]):
        raise ValueError("Sponsored withdrawal input address mismatch")
    if expected_recipient_pk32 is not None and unsigned_plan["outputs"][1][1] != p2tr_spk(expected_recipient_pk32):
        raise ValueError("Sponsored withdrawal recipient address mismatch")
    plan = dict(unsigned_plan)
    txid, raw_hex = sign_vault_keypath_tx(plan.pop("inputs"), plan.pop("outputs"), vault_priv32)
    return {"txid": txid, "raw_hex": raw_hex, **plan}


# === 4. SELF-FUNDING SPLITS, FANOUTS, CONSOLIDATIONS & COLD SWEEPS ===
def compute_cold_sweep_surplus(
    total_vault_nah, total_liabilities_nah, total_sat_utxos_sats,
    vault_keep_nahs, cold_sweep_min_nahs, cold_sweep_min_sats,
    min_nah_sweep_gas_sats=DEFAULT_MIN_NAH_SWEEP_GAS_SATS,
    excess_carrier_sats=0, cold_keep_sats=VAULT_EMERGENCY_SATS,
):
    req_nah = max(0, int(total_liabilities_nah)) + max(0, int(vault_keep_nahs))
    surplus_nah = max(0, max(0, int(total_vault_nah)) - req_nah)

    keep_sats = max(VAULT_EMERGENCY_SATS, int(cold_keep_sats))
    tot_liquid_sats = max(0, int(total_sat_utxos_sats)) + max(0, int(excess_carrier_sats))
    surplus_sats = max(0, tot_liquid_sats - keep_sats)

    min_nah_cost = EXTERNAL_CARRIER_SATS + MIN_VAULT_FEE_SATS
    has_gas = tot_liquid_sats >= max(VAULT_EMERGENCY_SATS + min_nah_cost, int(min_nah_sweep_gas_sats))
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
    return v_pool, s_pool, _sum_nah(v_pool), sum_coin_sats(s_pool)


def _try_build_vault_nah_reshape_tx(
    input_coins, pkt_amts, vault_spk, vault_priv32, rate, *,
    min_vault_sat_change=0, min_peel_sats=INTERNAL_CARRIER_SATS, single_packet_key="",
):
    tot_nah, tot_in_sats = sum(int(a) for a in pkt_amts), sum_coin_sats(input_coins)
    carriers_needed = len(pkt_amts) * INTERNAL_CARRIER_SATS
    if tot_in_sats <= carriers_needed:
        return None
    ins, spent_ops = pack_keypath_coin_inputs(input_coins, vault_spk)
    try:
        outs, _, fee, pkts, sat_chg = _plan_runestone_vault_outputs_v2(
            ins, pkt_amts, vault_spk, tot_in_sats - carriers_needed, rate, tot_nah,
            min_vault_sat_change=min_vault_sat_change, min_peel_sats=min_peel_sats,
        )
    except ValueError:
        return None
    pkt_kw = {single_packet_key: pkts[0]} if single_packet_key else {"split_packets": pkts}
    return _sign_and_pack_vault_v2_plan(ins, outs, spent_ops, fee, vault_priv32, sat_change_output=sat_chg, **pkt_kw)


def _plan_nah_reshape_with_sat_fallback(
    nah_coins, pkt_amts_fn, s_list, usable_tot, rate, vault_spk, vault_priv32, *,
    self_min_peel_sats=INTERNAL_CARRIER_SATS, single_packet_key="",
):
    coins = tuple(nah_coins)
    self_plan = _try_build_vault_nah_reshape_tx(
        coins, pkt_amts_fn(coins), vault_spk, vault_priv32, rate,
        min_peel_sats=self_min_peel_sats, single_packet_key=single_packet_key,
    )
    if self_plan is not None:
        return self_plan, pack_treasury_meta_json(coins)

    fb_coins = coins[: MAX_CONSOLIDATE_INPUTS - 1]
    if single_packet_key and len(fb_coins) < 2:
        return None, ""
    fb_amts = pkt_amts_fn(fb_coins)
    for sat_c in sorted(_viable_fee_sats(s_list, rate), key=_coin_sats):
        min_chg = compute_required_vault_sat_change(_coin_sats(sat_c), usable_tot)
        plan = _try_build_vault_nah_reshape_tx(
            (*fb_coins, sat_c), fb_amts, vault_spk, vault_priv32, rate,
            min_vault_sat_change=min_chg, single_packet_key=single_packet_key,
        )
        if plan is not None:
            return plan, pack_treasury_meta_json(fb_coins, (sat_c,))
    return None, ""


def _try_build_vault_sat_reshape_tx(sat_inputs, n_ways, min_dist_sats, usable_tot, rate, vault_spk, vault_priv32):
    ins, spent_ops = pack_keypath_coin_inputs(sat_inputs, vault_spk)
    _, fee = _estimate_v2_keypath_vsize_and_fee(ins, [(INTERNAL_CARRIER_SATS, vault_spk)] * int(n_ways), rate)
    if (dist_sats := sum_coin_sats(sat_inputs) - fee) < int(min_dist_sats):
        return None, ""
    if not check_vault_sat_spend_floors(fee, usable_tot)[0]:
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
    picked_v_nah, picked_s_sats = _sum_nah(nah_picks), sum_coin_sats(sat_picks)
    picked_tot_sats = sum_coin_sats(nah_picks) + picked_s_sats
    unpicked_s_sats = int(tot_s_sats) - picked_s_sats
    chg_nah = picked_v_nah - int(swept_nah)
    v_nah_carrier = INTERNAL_CARRIER_SATS if chg_nah > 0 else 0
    inputs, spent_ops = pack_keypath_coin_inputs((*nah_picks, *sat_picks), vault_spk)

    for inc_cs, inc_vs, eff_min_v_keep in layouts_fn(unpicked_s_sats):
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


def _plan_vault_split(v_list, s_list, usable_tot, cfg, rate, vault_spk, vault_priv32):
    lump, n_ways = _pick_split_lump_and_ways(
        v_list, cfg.target_vault_packets, _coin_nah,
        cfg.effective_min_lump_split_nahs(), max(100_000, int(cfg.min_l1_withdraw_nah)),
    )
    if lump is None:
        return None, ""
    return _plan_nah_reshape_with_sat_fallback(
        (lump,), lambda cs: split_even_with_lead_remainder(_coin_nah(cs[0]), n_ways),
        s_list, usable_tot, rate, vault_spk, vault_priv32,
        self_min_peel_sats=CARRIER_PEEL_STEADY_SATS,
    )


def _plan_sat_fanout(s_list, usable_tot, cfg, rate, vault_spk, vault_priv32):
    min_each = max(2_500, VAULT_EMERGENCY_SATS // max(1, int(cfg.target_sat_utxos)))
    big_s, n_ways = _pick_split_lump_and_ways(s_list, cfg.target_sat_utxos, _coin_sats, min_each * 2, min_each)
    if big_s is None:
        return None, ""
    return _try_build_vault_sat_reshape_tx(
        (big_s,), n_ways, n_ways * min_each, usable_tot, rate, vault_spk, vault_priv32
    )


def _plan_consolidation(v_list, s_list, usable_tot, cfg, rate, vault_spk, vault_priv32):
    target_pkts, target_sats = max(1, int(cfg.target_vault_packets)), max(1, int(cfg.target_sat_utxos))
    if len(v_list) > max(target_pkts + 1, 3):
        merge_cnt = min(MAX_CONSOLIDATE_INPUTS, len(v_list) - target_pkts + 1)
        picks = sorted(v_list, key=lambda v: (_coin_nah(v), -_coin_sats(v)))[:merge_cnt]
        plan, meta_j = _plan_nah_reshape_with_sat_fallback(
            picks, lambda cs: (_sum_nah(cs),),
            s_list, usable_tot, rate, vault_spk, vault_priv32,
            single_packet_key="merged_nah_packet",
        )
        if plan is not None:
            return plan, meta_j

    viable_s = _viable_fee_sats(s_list, rate)
    if len(viable_s) > max(target_sats + 2, 4):
        merge_s_cnt = min(MAX_CONSOLIDATE_INPUTS, len(viable_s) - target_sats + 1)
        s_picks = sorted(viable_s, key=_coin_sats)[:merge_s_cnt]
        return _try_build_vault_sat_reshape_tx(
            s_picks, 1, max(INTERNAL_CARRIER_SATS, (sum_coin_sats(s_picks) + 1) // 2),
            usable_tot, rate, vault_spk, vault_priv32,
        )
    return None, ""


def _plan_cold_sweep(
    v_pool, s_pool, tot_v_nah, tot_s_sats, tot_liab, cfg,
    rate, vault_spk, vault_priv32, cold_pubkey32,
):
    cold_keep_sats = max(VAULT_EMERGENCY_SATS, int(cfg.vault_keep_sats))
    target_pkts = max(1, int(cfg.target_vault_packets))
    max_carrier_pulls = min(MAX_TREASURY_SWEEP_INPUTS, max(1, len(v_pool) - target_pkts + 1))
    rich_carriers = sorted(
        [v for v in v_pool if _coin_sats(v) > INTERNAL_CARRIER_SATS],
        key=lambda v: _coin_sats(v) - INTERNAL_CARRIER_SATS,
        reverse=True,
    )
    surplus = compute_cold_sweep_surplus(
        tot_v_nah, tot_liab, tot_s_sats,
        int(cfg.vault_keep_nahs), cfg.cold_sweep_min_nahs, cfg.cold_sweep_min_sats,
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
    picked_carrier_excess = max(0, sum_coin_sats(nah_picks) - init_carrier)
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

    def _cold_layouts(unpicked_s_sats):
        for inc_cs in ((True, False) if want_sats > 0 else (False,)):
            eff_keep = max(0, (cold_keep_sats if inc_cs else VAULT_EMERGENCY_SATS) - unpicked_s_sats)
            for inc_vs in (True, False):
                yield inc_cs, inc_vs, eff_keep

    return _resolve_picked_sweep_tx(
        nah_picks, sat_picks, swept_nah, tot_s_sats,
        p2tr_spk(cold_pubkey32), vault_spk, vault_priv32, rate,
        cap_cs_sats=want_sats,
        min_cs_sats=max(EXTERNAL_CARRIER_SATS, int(cfg.cold_sweep_min_sats)),
        accrete_leftover_to_cold=False, layouts_fn=_cold_layouts,
    )


def plan_next_treasury_upkeep(conf_vault, conf_sats, tot_liab, econ_rate, cfg, vault_priv32):
    v_pool, s_pool, tot_v_nah, tot_s_sats = _unpack_sweep_pools(conf_vault, conf_sats)
    if not v_pool and not s_pool:
        return "", None, ""

    c, raw_rate = cfg_or_default(cfg), float(econ_rate)
    rate, vault_spk = _vault_rate_and_spk(raw_rate, c.min_relay_feerate, vault_priv32)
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
            v_pool, s_pool, tot_s_sats, c, rate, vault_spk, vault_priv32
        )),
        ("SAT_FANOUT", within_split_cap(s_pool), lambda: _plan_sat_fanout(
            s_pool, tot_s_sats, c, rate, vault_spk, vault_priv32
        )),
        ("CONSOLIDATE", raw_rate <= auto_cap, lambda: _plan_consolidation(
            v_pool, s_pool, tot_s_sats, c, rate, vault_spk, vault_priv32
        )),
        ("COLD_SWEEP", cold_pk32 is not None, lambda: _plan_cold_sweep(
            v_pool, s_pool, tot_v_nah, tot_s_sats, tot_liab, c,
            rate, vault_spk, vault_priv32, cold_pk32,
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

    def _evac_layouts(unpicked_s_sats):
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
