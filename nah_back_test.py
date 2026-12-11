#!/usr/bin/env python3
"""
nah_back_test.py (v8.0 — Concise End-to-End Verification Suite for Files 1..17)
Fast, zero-dependency stdlib test suite verifying all 17 nah Micro-Bank Station
v8.0 modules: Schnorr & 2-of-2 MuSig2, 83-byte-standard ord Runestones, sub-sat
quotes, debit grandfathering, carrier-accreting satoshi harvest, Vault-bound
MVCC Sparse Merkle-Sum 1-for-1 proofs, multi-hop mempool bonds, non-collapsing
and carrier-gas Cold sweeps, Day-1 hot-wallet bootstrap funding, recoverable
pruned-node deposit & withdrawal safety, 2-of-2 accounts, squatter-proof RBF
deposit refunds, lock-receipt & downstream-lock symmetry, 0-wait v3 breach
recovery, live two-Station connector settlement, zero-spam directory beacons,
NAHBKP80 backups, and zero-admin HTTP/1.1 serving.
Run: python3 nah_back_test.py
"""

import hashlib
import io
import json
import os
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest import mock

from nah_back_keys import (
    BRIDGE_MIN_CLTV_GAP, BRIDGE_OUTBOUND_HTLC_CLTV_DELTA, CSV_EXIT_BLOCKS,
    DEFAULT_EXPLORER_API, INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS,
    MAX_OP_RETURN_RELAY_BYTES, MAX_SPLIT_PACKETS, P2A_ANCHOR_SATS,
    PROTOCOL_TAG_V, SEALED_BACKUP_MAGIC, SQLITE_SCHEMA_VERSION,
    STATION_VERSION, TRUC_TX_VERSION, allocate_runestone_nah_outputs,
    build_delayed_taproot, build_nah_runestone_spk,
    compute_taproot_keypath_sighash, derive_master_subkeys,
    derive_station_rev_pair, derive_taproot_breach_privkey,
    encode_bech32m_p2tr, export_station_revocation_history, musig2_key_agg,
    musig2_nonce_agg, musig2_nonce_gen, musig2_partial_sig_agg,
    musig2_partial_sign, musig2_partial_verify, parse_raw_segwit_tx,
    recover_shachain_revocation_secret, schnorr_sign, schnorr_verify,
    serialize_tx, sha256, verify_funding_runestone_safe,
    verify_nah_conservation_gate, xonly_pubkey_from_priv,
)
from nah_back_rules import (
    compute_operator_fee_nah, compute_pocket_grandfather_after_debit,
    compute_sponsored_exit_quote, compute_station_auth_digest,
    decode_nah_payment_uri, encode_nah_payment_uri,
    is_pocket_htlc_refund_ready, sign_bridge_quote, sign_htlc_invoice,
    sign_peer_announcement, sign_vault_bind_proof,
    unpulled_route_hold_remaining_sec, validate_peer_info_payload,
    verify_payment_receipt,
)
from nah_back_signing import (
    build_cooperative_close_tx, estimate_l1_ceremony_fee_quote,
    extract_recycled_outputs_from_raw_tx, plan_htlc_collapse_transition,
    plan_optimal_1p1c_child, preview_commitment_sighashes,
)
from nah_back_vault import (
    IncrementalPorMerkleTree, select_cold_sweep_plan,
    select_vault_split_plan, verify_por_merkle_sum_proof,
)
from nah_back_recovery import inspect_unknown_vault_spend_tx
from nah_back_storage import StationDB
from nah_back_sync import _LocalNahSqliteReader
from nah_back_network import BitcoinNahNode
from nah_back_guard import StationSafetyGuard
from nah_back_worker import PRUNED_SPENT_FINALITY_SEC, StationWorker
from nah_back_bank import StationBank
from nah_back_setup import (
    API_PREFIX, StationConfig, collect_station_status,
    export_sealed_station_backup, import_unsealed_station_backup,
    setup_station_data, verify_account_por_cli,
)
from nah_back_station import BoundedStationHTTPServer

_ALL_17_FILES = (
    "nah_back_keys.py", "nah_back_rules.py", "nah_back_signing.py",
    "nah_back_vault.py", "nah_back_pockets.py", "nah_back_recovery.py",
    "nah_back_storage.py", "nah_back_sync.py", "nah_back_network.py",
    "nah_back_accounts.py", "nah_back_peers.py", "nah_back_guard.py",
    "nah_back_worker.py", "nah_back_bank.py", "nah_back_setup.py",
    "nah_back_station.py", "nah_back_test.py",
)


# === IN-MEMORY BITCOIN TIMECHAIN + NAH MOCK SIMULATOR ===
def _det_priv(label):
    return hashlib.sha256(f"nah-test-key-v80|{label}".encode("ascii")).digest()


def _det_addr(label):
    priv = _det_priv(label)
    pk = xonly_pubkey_from_priv(priv)
    return priv, pk, encode_bech32m_p2tr(pk)


def _sign_auth(station_pk32, signer_priv32, msg_fn, ts=None):
    cur_ts = int(time.time()) if ts is None else int(ts)
    digest = compute_station_auth_digest(station_pk32, msg_fn(cur_ts))
    return cur_ts, schnorr_sign(digest, signer_priv32).hex()


class _MockChain:
    """Compact deterministic Bitcoin timechain + nah state & mempool simulator."""

    def __init__(self, tip=960_000):
        self.tip = int(tip)
        self.fast_rate, self.half_rate, self.min_rate = 2.0, 1.5, 1.0
        self.utxos = {}
        self.spends = {}
        self.tx_hex = {}
        self.funded_by = {}
        self.peer_infos = {}
        self.peer_bonds = {}
        self.beacons = []
        self.broadcast_calls = 0
        self.beacon_fetch_calls = 0

    def add_coin(self, txid, vout, addr, sats, nah=0, confirmed=True, funded_by=""):
        tx_l = txid.lower()
        op = f"{tx_l}:{int(vout)}"
        bh = (self.tip - 6) if confirmed else 0
        self.utxos[op] = {"addr": addr.lower(), "sats": int(sats), "nah": int(nah), "bh": bh}
        self.spends.pop(op, None)
        if funded_by:
            self.funded_by[tx_l] = funded_by.lower()
        return op

    def confirm_mempool(self, blocks=3):
        self.tip += int(blocks)
        conf_bh = self.tip - int(blocks) + 1
        for op, sp in list(self.spends.items()):
            if sp[1] == 0:
                self.spends[op] = (sp[0], conf_bh)
        for u in self.utxos.values():
            if u["bh"] == 0:
                u["bh"] = conf_bh

    def tx_confirmations(self, tx_low):
        bhs = [u["bh"] for op, u in self.utxos.items() if op.startswith(f"{tx_low}:") and u["bh"] > 0]
        return max(0, self.tip - min(bhs) + 1) if bhs else 0

    def broadcast_tx(self, raw_hex):
        self.broadcast_calls += 1
        ptx = parse_raw_segwit_tx(raw_hex, consensus_permissive=True)
        txid = ptx["txid"]
        rbf_signaled = any(int(seq) < 0xFFFFFFFE for _, _, seq in ptx["inputs"])
        in_nah = 0
        for in_tx, in_vo, _ in ptx["inputs"]:
            iop = f"{in_tx}:{int(in_vo)}"
            sp = self.spends.get(iop)
            if sp is not None and sp[0] != txid and (sp[1] > 0 or not rbf_signaled):
                return ("REJECTED", "bad-txns-inputs-missingorspent")
            if iop in self.utxos:
                in_nah += int(self.utxos[iop]["nah"])

        for in_tx, in_vo, _ in ptx["inputs"]:
            self.spends[f"{in_tx}:{int(in_vo)}"] = (txid, 0)

        self.tx_hex[txid] = raw_hex
        alloc = allocate_runestone_nah_outputs(ptx["outputs"], input_nah=in_nah)["alloc"]
        for vo, (sats_v, spk_b) in enumerate(ptx["outputs"]):
            addr = encode_bech32m_p2tr(spk_b[2:]) if (len(spk_b) == 34 and spk_b[:2] == b"\x51\x20") else ""
            self.utxos[f"{txid}:{vo}"] = {
                "addr": addr, "sats": int(sats_v), "nah": int(alloc.get(vo, 0)), "bh": 0,
            }
        return ("ACCEPTED", txid)

    def broadcast_pkg(self, parent_hex, child_hex):
        st1, m1 = self.broadcast_tx(parent_hex)
        return (st1, m1) if st1 == "REJECTED" else self.broadcast_tx(child_hex)

    def outspend(self, tx_low, vo_i):
        op = f"{tx_low}:{int(vo_i)}"
        if op in self.spends:
            sp_tx, bh = self.spends[op]
            return ("SPENT_CONFIRMED", sp_tx, bh) if bh > 0 else ("SPENT_MEMPOOL", sp_tx, 0)
        if op in self.utxos or tx_low in self.tx_hex:
            return ("UNSPENT", "", 0)
        return ("TX_MISSING", "", 0)

    def inspect_utxo(self, addr, tx_low, vo_i, allow_cands=()):
        op = f"{tx_low}:{int(vo_i)}"
        u = self.utxos.get(op)
        sp = self.spends.get(op)
        if (
            u is None
            or (sp is not None and (sp[1] > 0 or sp[0] not in allow_cands))
            or u["addr"] != addr.lower()
            or u["bh"] == 0
        ):
            raise ValueError(f"Coin {op} unavailable")
        return u["sats"], u["nah"]

    def verify_expected(self, tx_low, vo_i, addr, exp_sats, exp_nah):
        op = f"{tx_low}:{int(vo_i)}"
        u = self.utxos.get(op)
        if u is None:
            return ("CONFIRMING_L1", "missing")
        if u["addr"] != addr.lower() or u["sats"] != int(exp_sats):
            return ("INVALID_FUNDING", "mismatch")
        if u["bh"] == 0 or (self.tip - u["bh"] + 1) < 3:
            return ("CONFIRMING_L1", "confirming")
        return ("ACTIVE", "ok") if u["nah"] == int(exp_nah) else ("INVALID_FUNDING", "nah mismatch")

    def fetch_vault(self, vault_addr, known_sats, need_scan):
        _ = (known_sats, need_scan)
        v_low = vault_addr.lower()
        c_nah, c_sats = [], []
        for op, u in self.utxos.items():
            if op in self.spends or u["addr"] != v_low or u["bh"] == 0 or (self.tip - u["bh"] + 1) < 3:
                continue
            tl, vi = op.split(":")
            if u["nah"] > 0:
                c_nah.append((op, tl, int(vi), u["nah"], u["sats"]))
            elif u["sats"] >= INTERNAL_CARRIER_SATS:
                c_sats.append((op, tl, int(vi), u["sats"]))
        return c_nah, c_sats

    def fetch_user_utxos(self, user_addr, hints):
        _ = hints
        u_low = user_addr.lower()
        n_list, s_list = [], []
        for op, u in self.utxos.items():
            if op in self.spends or u["addr"] != u_low or u["bh"] == 0 or (self.tip - u["bh"] + 1) < 3:
                continue
            tl, vi = op.split(":")
            item = {
                "outpoint": op, "txid": tl, "vout": int(vi),
                "sats_value": u["sats"], "nah_amount": u["nah"],
                "confirmations": self.tip - u["bh"] + 1,
            }
            (n_list if u["nah"] > 0 else s_list).append(item)
        return {"synced_tip_height": self.tip, "nah_utxos": n_list, "sat_utxos": s_list}

    def fetch_beacons(self):
        self.beacon_fetch_calls += 1
        return list(self.beacons)

    def make_node(self, cfg):
        return BitcoinNahNode(
            cfg,
            tip_heights_fn=lambda: (self.tip, self.tip),
            feerates_fn=lambda: (self.fast_rate, self.half_rate, self.min_rate),
            outspend_fn=self.outspend,
            fetch_tx_hex_fn=lambda tx: self.tx_hex.get(tx, ""),
            tx_confirmations_fn=self.tx_confirmations,
            is_tx_funded_by_fn=lambda tx, addr: self.funded_by.get(tx) == addr,
            broadcast_fn=self.broadcast_tx,
            broadcast_package_fn=self.broadcast_pkg,
            inspect_utxo_fn=self.inspect_utxo,
            verify_funding_fn=self.verify_expected,
            verify_l1_deposit_fn=self.verify_expected,
            fetch_vault_fn=self.fetch_vault,
            fetch_user_utxos_fn=self.fetch_user_utxos,
            verify_peer_bond_fn=lambda va, h: self.peer_bonds.get(va, (0, 0)),
            probe_peer_info_fn=lambda u: (self.peer_infos[u], 10.0),
            fetch_beacons_fn=self.fetch_beacons,
        )


def _build_station_stack(db_path=":memory:", chain=None, master_label="station-master", **cfg_overrides):
    _, _, cold_addr = _det_addr(f"{master_label}-cold")
    cfg = StationConfig(
        load_env_file=False, use_os_env=False, db_path=db_path,
        cold_address=cfg_overrides.pop("cold_address", cold_addr),
        **cfg_overrides,
    )
    ch_chain = chain if chain is not None else _MockChain()
    ch_priv, v_priv, rev_seed = derive_master_subkeys(_det_priv(master_label))
    db = StationDB(cfg.db_path, cfg=cfg)
    node = ch_chain.make_node(cfg)
    bank = StationBank(cfg, db, node, ch_priv, v_priv, rev_seed)
    guard = StationSafetyGuard(bank)
    bank.safety_guard = guard
    worker = StationWorker(bank, safety_guard=guard)
    bank.worker = worker
    return cfg, ch_chain, bank, guard, worker


# === CONCISE 6-STAGE v8.0 VERIFICATION SUITE ===
class NahStationV80Tests(unittest.TestCase):

    def test_stage1_source_gate_schnorr_musig2_83b_runestones_and_subsat(self):
        self.assertEqual(
            (STATION_VERSION, PROTOCOL_TAG_V, SQLITE_SCHEMA_VERSION, SEALED_BACKUP_MAGIC),
            ("8.0", "v80", 800, b"NAHBKP80"),
        )
        banned_term = "".join(chr(c) for c in (99, 114, 121, 112, 116, 111))
        base_dir = os.path.dirname(os.path.abspath(__file__))
        for fname in _ALL_17_FILES:
            fpath = os.path.join(base_dir, fname)
            self.assertTrue(os.path.exists(fpath), f"Missing {fname}")
            with open(fpath, "r", encoding="utf-8") as src_f:
                self.assertNotIn(banned_term, src_f.read().lower(), f"Banned term found in {fname}")

        a_priv, a_pk, a_addr = _det_addr("alice")
        b_priv, b_pk, _ = _det_addr("bob")
        msg = sha256(b"stage1-v80")
        self.assertTrue(schnorr_verify(msg, a_pk, schnorr_sign(msg, a_priv)))

        k1a, k2a, pna = musig2_nonce_gen(a_priv, msg, b_pk)
        k1b, k2b, pnb = musig2_nonce_gen(b_priv, msg, a_pk)
        agg_n = musig2_nonce_agg(pna, pnb)
        q_x, _, sa = musig2_partial_sign(msg, a_priv, k1a, k2a, agg_n, a_pk, b_pk)
        _, _, sb = musig2_partial_sign(msg, b_priv, k1b, k2b, agg_n, b_pk, a_pk)
        self.assertTrue(musig2_partial_verify(sa, pna, a_pk, b_pk, agg_n, msg))
        self.assertTrue(schnorr_verify(msg, q_x, musig2_partial_sig_agg(sa, sb, agg_n, q_x, msg)))

        seed = _det_priv("rev-seed")
        sec5, pub5 = derive_station_rev_pair(seed, "ab" * 16, 5)
        self.assertEqual(recover_shachain_revocation_secret(export_station_revocation_history(seed, "ab" * 16, 11), 5), sec5)
        spk, _, _, mr = build_delayed_taproot(a_pk, b_pk, pub5, CSV_EXIT_BLOCKS)
        self.assertEqual(b"\x51\x20" + xonly_pubkey_from_priv(derive_taproot_breach_privkey(b_priv, sec5, mr)), spk)

        v_spk, b_spk = b"\x51\x20" + a_pk, b"\x51\x20" + b_pk
        max_slice = MAX_CIRCULATING_NAHS // MAX_SPLIT_PACKETS
        rs_7 = build_nah_runestone_spk([(max_slice, i + 1) for i in range(MAX_SPLIT_PACKETS)], MAX_SPLIT_PACKETS + 1)
        self.assertLessEqual(len(rs_7), MAX_OP_RETURN_RELAY_BYTES)
        with self.assertRaises(ValueError):
            build_nah_runestone_spk([(max_slice, i + 1) for i in range(9)], 10)

        self.assertTrue(verify_nah_conservation_gate(
            [(0, build_nah_runestone_spk([(700, 1), (300, 2)], 3)), (330, v_spk), (546, b_spk)], 1_000, internal_spk=v_spk
        ))
        self.assertEqual(allocate_runestone_nah_outputs([(0, b"\x6a\x5d\x02\x16\x02"), (546, v_spk), (546, b_spk)], input_nah=1_000)["alloc"], {2: 1_000})
        ovf_spk = b"\x6a\x5d\x18\x02\x03\x08" + (b"\x80" * 9) + b"\x02\x0a" + (b"\x80" * 9) + b"\x02"
        self.assertEqual(allocate_runestone_nah_outputs([(0, ovf_spk), (546, v_spk)], input_nah=1_000)["status"], "CENOTAPH")

        rs_drain = b"\x6a\x5d\x09\x16\x02\x00\xa7\xe5\x39\x76\x00\x01"
        self.assertTrue(verify_funding_runestone_safe([(0, rs_drain), (546, v_spk), (546, b_spk)], 1, 1_000))
        with self.assertRaises(ValueError):
            verify_funding_runestone_safe([(0, rs_drain), (546, v_spk), (546, b_spk)], 2, 1_000)

        _, spoof_hex = serialize_tx(
            2, [("11" * 32, 0, 1_000, v_spk, 0xFFFFFFFD), ("22" * 32, 0, 1_000, b_spk, 0xFFFFFFFD)],
            [(0, build_nah_runestone_spk([(1_000, 2), (1_000, 1)], 3)), (546, v_spk), (546, b_spk)],
            [[b"\x00" * 64], [b"\x00" * 64]], 0,
        )
        self.assertEqual(extract_recycled_outputs_from_raw_tx(spoof_hex, v_spk, 1_000, exact_input_nah=False), (None, None))

        _, dup_hex = serialize_tx(2, [("11" * 32, 0, 1_000, v_spk, 0xFFFFFFFD)] * 2, [(1_500, v_spk)], [[b"\x00" * 64]] * 2, 0)
        with self.assertRaises(ValueError):
            parse_raw_segwit_tx(dup_hex)

        self.assertEqual(
            compute_pocket_grandfather_after_debit(500_000, 1, 330, 100_000, 100_000, 100, 330),
            (100, 330, 500_000),
        )
        q_peel = estimate_l1_ceremony_fee_quote("POCKET_WITHDRAW", 0.2, min_relay_feerate=0.1, peel_sat_output=True)
        q_accr = estimate_l1_ceremony_fee_quote("POCKET_WITHDRAW", 0.2, min_relay_feerate=0.1, peel_sat_output=False)
        q_spon = estimate_l1_ceremony_fee_quote("SPONSORED_WITHDRAW", 0.2, min_relay_feerate=0.1)
        self.assertEqual((q_peel["estimated_vsize"] - q_accr["estimated_vsize"], q_spon["estimated_vsize"] - q_accr["estimated_vsize"]), (43, 43))
        self.assertEqual(compute_sponsored_exit_quote(10, 330, 5_000, 80_000, 50_000)["net_vault_sat_drain"], 576)
        self.assertIsNone(plan_optimal_1p1c_child(
            {"txid": "22" * 32, "vsize": 190, "p2a_vout": 2, "p2a_sats": P2A_ANCHOR_SATS},
            a_priv, 2.0, max_bid_sats=500, min_fee_sats=5_000, prev_child_fee_sats=0,
            active_sat_ops=(), free_sat_utxos=[{"txid": "33" * 32, "vout": 0, "sats_value": 50_000}], is_rbf=False,
        )[0])

        ph = sha256(b"inv-pre").hex()
        exp = int(time.time()) + 600
        uri = encode_nah_payment_uri(a_addr, amount_nah=250_000, payment_hash_hex=ph, invoice_expiry=exp, invoice_sig_hex=sign_htlc_invoice("", 250_000, ph, exp, a_priv))
        self.assertEqual(decode_nah_payment_uri(uri)["amount_nah"], 250_000)

    def test_stage2_por_mvcc_4hop_bond_noncollapsing_sweeps_and_failover(self):
        st_priv, st_pk, _ = _det_addr("st-ch")
        v_priv, v_pk, v_addr = _det_addr("st-vault")
        _, a_pk, a_addr = _det_addr("alice")
        _, b_pk, b_addr = _det_addr("bob")
        _, _, c_addr = _det_addr("carol")

        tree = IncrementalPorMerkleTree(
            _det_priv("seed"), st_priv, vault_address=v_addr, initial_map={a_addr: 400_000},
            vault_priv32=v_priv, public_url="https://st.example.com",
        )
        try:
            pr_single = tree.extract_proof(a_addr)
            forged_1leaf = {**pr_single, "steps": [{"depth": 0, "sibling_hash_hex": "11" * 32, "sibling_sum_nah": 1}]}
            self.assertFalse(verify_por_merkle_sum_proof(forged_1leaf, a_addr, st_pk, v_addr))

            staged = tree.stage_updates({a_addr: 999_999, b_addr: 100_000}, next_seq=2)
            tree.abort_staged(staged["seq"])
            self.assertEqual(tree.total_liabilities(), 400_000)
            tree.commit_staged(tree.stage_updates({b_addr: 600_000}, next_seq=2)["seq"])
            pr_a, pr_c = tree.extract_proof(a_addr), tree.extract_proof(c_addr)
            self.assertTrue(verify_por_merkle_sum_proof(pr_a, a_addr, st_pk, v_addr, expected_liability_nah=400_000, require_vault_bind=True, public_url="https://st.example.com"))
            self.assertTrue(verify_por_merkle_sum_proof(pr_c, c_addr, st_pk, v_addr, expected_liability_nah=0, require_vault_bind=True, public_url="https://st.example.com"))
            self.assertFalse(verify_por_merkle_sum_proof(pr_a, a_addr, st_pk, v_addr, expected_liability_nah=400_000, require_vault_bind=True, public_url="https://spoofed.example.com"))
        finally:
            tree.close()

        v_spk, a_spk, b_spk = b"\x51\x20" + v_pk, b"\x51\x20" + a_pk, b"\x51\x20" + b_pk
        tx0 = "a0" * 32
        tx1, tx1_hex = serialize_tx(2, [(tx0, 0, 60_000, v_spk, 0xFFFFFFFD)], [(0, build_nah_runestone_spk([(10_000_000, 1), (40_000_000, 2)], 3)), (546, a_spk), (59_000, v_spk)], [[b"\x00" * 64]], 0)
        tx2, tx2_hex = serialize_tx(2, [(tx1, 2, 59_000, v_spk, 0xFFFFFFFD)], [(0, build_nah_runestone_spk([(10_000_000, 1), (30_000_000, 2)], 3)), (546, a_spk), (58_000, v_spk)], [[b"\x00" * 64]], 0)
        cfg_def = StationConfig(load_env_file=False, use_os_env=False, public_url="https://st.example.com")
        self.assertEqual((cfg_def.node_api, cfg_def.trust_local_proxy), (DEFAULT_EXPLORER_API, True))

        bond_node = BitcoinNahNode(cfg_def, tip_heights_fn=lambda: (960_000, 960_000), fetch_tx_hex_fn=lambda t: {tx1: tx1_hex, tx2: tx2_hex}.get(t, ""))
        try:
            det_map = {
                f"{tx0}:0": {"exists": True, "spent": True, "sats_value": 60_000, "spk": v_spk, "block_height": 959_990, "raw_hex": ""},
                f"{tx1}:2": {"exists": True, "spent": True, "sats_value": 59_000, "spk": v_spk, "block_height": 0, "raw_hex": tx1_hex},
            }
            with mock.patch.object(bond_node, "_fetch_indexer_address_utxos", return_value=(960_000, {}, True)), \
                 mock.patch.object(bond_node, "_list_address_btc_utxos", return_value=([{"txid": tx2, "vout": 2, "sats_value": 58_000, "block_height": 0}], True)), \
                 mock.patch.object(bond_node, "_get_tx_output_detail", side_effect=lambda t, v, **kw: det_map[f"{t}:{v}"]), \
                 mock.patch.object(bond_node, "_query_indexer_quorum_tx_nah", side_effect=lambda t, v, **kw: (50_000_000, 960_000) if (t == tx0 and v == 0) else (0, 960_000)):
                self.assertEqual(bond_node.verify_peer_vault_bond(v_addr), (30_000_000, 60_000))
        finally:
            bond_node.close()

        cfg_sp = StationConfig(load_env_file=False, use_os_env=False, target_vault_packets=8, vault_keep_sats=50_000)
        lump_max = [{"outpoint": f"{1:064x}:0", "txid": f"{1:064x}", "vout": 0, "nah_amount": MAX_CIRCULATING_NAHS, "sats_value": 5_000, "confirmed_l1": 1}]
        keep_sat = [{"outpoint": f"{99:064x}:0", "txid": f"{99:064x}", "vout": 0, "sats_value": 50_000, "confirmed_l1": 1}]
        sp_plan, _ = select_vault_split_plan(lump_max, keep_sat, cfg_sp, 1.0, v_priv)
        self.assertEqual(len(sp_plan["split_packets"]), MAX_SPLIT_PACKETS)
        self.assertLessEqual(len(parse_raw_segwit_tx(sp_plan["raw_hex"])["outputs"][0][1]), MAX_OP_RETURN_RELAY_BYTES)

        cfg_sw = StationConfig(load_env_file=False, use_os_env=False, target_vault_packets=6, vault_keep_nahs=10_000_000_000, vault_keep_sats=50_000, cold_sweep_min_sats=25_000)
        six_pkts = [{"outpoint": f"{i:064x}:0", "txid": f"{i:064x}", "vout": 0, "nah_amount": 10_000_000, "sats_value": (35_330 if i == 1 else 5_330), "confirmed_l1": 1} for i in range(1, 7)]
        sw_plan, sw_meta = select_cold_sweep_plan(six_pkts, keep_sat, 0, 0, cfg_sw, 1.0, v_priv, a_pk)
        self.assertEqual((len(json.loads(sw_meta)["nah_inputs"]), sw_plan["nah_change_output"]["nah_amount"]), (1, 10_000_000))
        self.assertGreater(sw_plan["swept_sats"], 34_000)

        cfg_nah_sw = StationConfig(load_env_file=False, use_os_env=False, vault_keep_nahs=10_000_000_000, vault_keep_sats=100_000, cold_sweep_min_nahs=1_000_000_000)
        carrier_gas_pkts = [
            {"outpoint": f"{1:064x}:0", "txid": f"{1:064x}", "vout": 0, "nah_amount": 15_000_000_000, "sats_value": 330, "confirmed_l1": 1},
            {"outpoint": f"{2:064x}:0", "txid": f"{2:064x}", "vout": 0, "nah_amount": 5_000_000_000, "sats_value": 15_330, "confirmed_l1": 1},
        ]
        nah_sw_plan, _ = select_cold_sweep_plan(carrier_gas_pkts, keep_sat, 0, 0, cfg_nah_sw, 1.0, v_priv, a_pk)
        self.assertEqual(nah_sw_plan["swept_nah"], 10_000_000_000)

        _, dual_hex = serialize_tx(
            2, [("21" * 32, 0, 330, v_spk, 0xFFFFFFFD), ("22" * 32, 0, 10_000, a_spk, 0xFFFFFFFD)],
            [(0, build_nah_runestone_spk([(22_000_000, 1), (3_000_000, 2), (5_000_000, 3)], 4)), (5_000, b_spk), (546, a_spk), (660, v_spk)],
            [[b"\x00" * 64], [b"\x00" * 64]], 0,
        )
        sp_info = inspect_unknown_vault_spend_tx(
            dual_hex, 20_000_000, 330, v_pk, all_inputs_vault=False,
            external_input_nah=10_000_000, all_inputs_nah_known=True,
        )
        self.assertEqual(sp_info["vault_nah_outputs"], [{"vout": 3, "nah_amount": 5_000_000, "sats_value": 660}])
        self.assertEqual([e["address"] for e in sp_info["external_nah_payouts"]], [b_addr])

        bcast_txid, bcast_hex = serialize_tx(2, [("31" * 32, 0, 1_000, v_spk, 0xFFFFFFFD)], [(800, v_spk)], [[b"\x00" * 64]], 0)
        fo_node = BitcoinNahNode(StationConfig(load_env_file=False, use_os_env=False, explorer_api="https://primary.example.com", fallback_mempool_api="https://fallback.example.com"))
        try:
            class _OkResp:
                def __enter__(self_inner):
                    return io.BytesIO(bcast_txid.encode("ascii"))
                def __exit__(self_inner, *exc):
                    return False

            def _fake_open(req, **kw):
                if "primary.example.com" in req.full_url:
                    raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(b"gateway hiccup"))
                return _OkResp()

            with mock.patch("nah_back_sync._open_url_no_redirect", side_effect=_fake_open):
                self.assertEqual(fo_node.broadcast_tx_hex(bcast_hex), ("ACCEPTED", bcast_txid))
        finally:
            fo_node.close()

        with tempfile.TemporaryDirectory() as td:
            nah_db = os.path.join(td, "nah_core.sqlite")
            conn = sqlite3.connect(nah_db)
            conn.executescript(
                "CREATE TABLE sync_state (synced_block INTEGER); INSERT INTO sync_state VALUES (960000);"
                "CREATE TABLE nah_utxos (txid TEXT, vout INTEGER, address TEXT, nah_amount INTEGER, sats INTEGER, block_height INTEGER, spent INTEGER);"
            )
            tx_loc = "12" * 32
            conn.execute("INSERT INTO nah_utxos VALUES (?, 0, ?, 2500000, 546, 959990, 0)", (tx_loc, a_addr))
            conn.commit()
            conn.close()
            cfg_loc = StationConfig(load_env_file=False, use_os_env=False, nah_core_db=nah_db, btc_rpc_url="http://127.0.0.1:8332", explorer_api="none")
            self.assertEqual((cfg_loc.explorer_api, cfg_loc.mempool_api, cfg_loc.fallback_mempool_api), ("", "", ""))
            rdr = _LocalNahSqliteReader(nah_db)
            try:
                self.assertEqual(rdr.query_tx_vout_nah(tx_loc, 0), ("OK", 2_500_000, 960_000))
            finally:
                rdr.close()

    def test_stage3_day1_hot_funding_late_inflows_accretion_and_withdrawals(self):
        cfg, chain, bank, _, worker = _build_station_stack(
            sponsored_nah_per_ksat=5_000, public_url="https://station-a.example.com"
        )
        try:
            a_priv, a_pk, a_addr = _det_addr("alice")
            _, _, b_addr = _det_addr("bob")
            a_spk, v_spk = b"\x51\x20" + a_pk, b"\x51\x20" + bank.vault_pubkey32

            chain.add_coin("aa" * 32, 0, bank.vault_address, 1_000, nah=60_000_000, confirmed=True)
            chain.add_coin("bb" * 32, 0, bank.vault_address, 120_000, nah=0, confirmed=True)
            worker.sync_vault_and_prune(force=True)
            chain.add_coin("ab" * 32, 0, bank.vault_address, 600, nah=70_000_000, confirmed=True)
            worker.sync_vault_and_prune(force=True)
            self.assertGreater(bank.get_info()["por_lease_headroom"]["max_single_grant_nahs"], 50_000_000)
            self.assertTrue(bank.get_quote({"rail": "DUAL_OPEN", "station_inbound_nah": 20_000_000})["sender_ready"])

            with bank.db.write_tx() as cur:
                bank.db.credit_pocket_balance_db(cur, b_addr, 200_000, cfg, int(time.time()))

            # Offline deposit arrives at 3+ confs, rolls over, gets pruned, AND recovers over a prior FAILED row
            p_txid, p_hex = serialize_tx(2, [("11" * 32, 0, 50_000, a_spk, 0xFFFFFFFD)], [(50_000, a_spk)], [[b"\x00" * 64]], 0)
            chain.tx_hex[p_txid] = p_hex
            d_ins = [(p_txid, 0, 50_000, a_spk, 0xFFFFFFFD)]
            d_outs = [(0, build_nah_runestone_spk([(5_000_000, 1)], 3)), (546, v_spk), (48_500, a_spk)]
            d_sig = schnorr_sign(compute_taproot_keypath_sighash(2, d_ins, d_outs, 0, 0), a_priv)
            d_txid, d_hex = serialize_tx(2, d_ins, d_outs, [[d_sig]], 0)
            chain.tx_hex[d_txid] = d_hex
            chain.add_coin(d_txid, 1, bank.vault_address, 546, nah=5_000_000, confirmed=True)
            worker.sync_vault_and_prune(force=True)

            with bank.db.read_cursor() as rcur:
                self.assertEqual(bank.db.unclaimed_inflow_hold_nah(rcur, int(time.time())), 5_000_000)

            chain.spends[f"{d_txid}:1"] = ("ee" * 32, chain.tip)
            chain.add_coin("ee" * 32, 0, bank.vault_address, 546, nah=80_000_000, confirmed=True, funded_by=bank.cold_address)
            worker.sync_vault_and_prune(force=True)
            chain.spends.pop(f"{d_txid}:1", None)
            chain.utxos.pop(f"{d_txid}:1", None)
            chain.tx_hex.pop(d_txid, None)

            dep_id_pre = sha256(f"l1_dep|{d_txid}:1".encode("ascii")).hex()[:32]
            with bank.db.write_tx() as cur:
                cur.execute(
                    "INSERT INTO l1_deposits (deposit_id, outpoint, txid, vout, depositor_address, "
                    "amount_nah, sats_value, raw_tx_hex, status, created_at, updated_at) "
                    "VALUES (?, ?, ?, 1, ?, 999, 546, '', 'FAILED', 1, 1)",
                    (dep_id_pre, f"{d_txid}:1", d_txid, a_addr),
                )

            prev_bcasts = chain.broadcast_calls
            ts, sig = _sign_auth(bank.channel_pubkey32, a_priv, lambda t: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{a_addr}|{d_txid}:1|5000000|{t}")
            dep = bank.register_pocket_deposit({"depositor_address": a_addr, "deposit_vout": 1, "amount_nah": 5_000_000, "raw_deposit_tx_hex": d_hex, "timestamp": ts, "auth_sig_hex": sig})
            self.assertEqual((dep["status"], dep["pocket_nahs"], chain.broadcast_calls), ("CREDITED", 5_000_000, prev_bcasts))

            q_gap = bank.get_quote({"rail": "POCKET_PAY", "sender_address": a_addr, "recipient_address": b_addr, "amount_nah": 4_950_000})
            self.assertFalse(q_gap["sender_ready"])
            self.assertIn("sweep all", q_gap["ready_note"])

            fee = compute_operator_fee_nah(1_000_000, cfg.send_fee_ppm)
            ts, sig = _sign_auth(bank.channel_pubkey32, a_priv, lambda t: f"nah_pocket_pay_{PROTOCOL_TAG_V}|{a_addr}|{b_addr}|1000000|{fee}|1|{t}")
            pay = bank.execute_pocket_pay({"sender_address": a_addr, "recipient_address": b_addr, "amount_nah": 1_000_000, "operator_fee_nah": fee, "auth_nonce": 1, "timestamp": ts, "auth_sig_hex": sig})
            self.assertTrue(verify_payment_receipt(pay, bank.channel_pubkey32))

            u_sat_op = chain.add_coin("dd" * 32, 0, a_addr, 15_000, nah=0, confirmed=True)
            ts, sig = _sign_auth(bank.channel_pubkey32, a_priv, lambda t: f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{a_addr}|{u_sat_op}|1000000|600|{t}")
            prep_w = bank.prepare_pocket_withdraw({"user_address": a_addr, "user_sat_utxos": [u_sat_op], "amount_nah": 1_000_000, "fee_sats": 600, "timestamp": ts, "auth_sig_hex": sig})
            u_sigs = [schnorr_sign(bytes.fromhex(h), a_priv).hex() for h in prep_w["user_sat_sighashes_hex"]]
            ts, sig = _sign_auth(bank.channel_pubkey32, a_priv, lambda t: f"nah_withdraw_final_{PROTOCOL_TAG_V}|{a_addr}|{prep_w['withdrawal_id']}|2|{t}")
            fin_w = bank.finalize_pocket_withdraw({"withdrawal_id": prep_w["withdrawal_id"], "user_sat_sigs_hex": u_sigs, "auth_nonce": 2, "timestamp": ts, "auth_sig_hex": sig})
            self.assertEqual(fin_w["status"], "BROADCASTED")
            with bank.db.read_cursor() as rcur:
                chg_sats = rcur.execute("SELECT sats_value FROM vault_utxos WHERE txid = ?", (fin_w["txid"],)).fetchone()[0]
                peel_cnt = rcur.execute("SELECT COUNT(*) FROM sat_utxos WHERE txid = ?", (fin_w["txid"],)).fetchone()[0]
            self.assertEqual((chg_sats, peel_cnt), (1_330, 0))

            q_sp = bank.get_quote({"rail": "SPONSORED_WITHDRAW", "sender_address": a_addr, "amount_nah": 1_000_000})
            self.assertTrue(q_sp["sender_ready"])
            max_f = q_sp["operator_fee_nah"]
            ts, sig = _sign_auth(bank.channel_pubkey32, a_priv, lambda t: f"nah_sponsored_withdraw_{PROTOCOL_TAG_V}|{a_addr}|1000000|{max_f}|3|{t}")
            sp_w = bank.execute_sponsored_withdraw({"user_address": a_addr, "amount_nah": 1_000_000, "max_fee_nah": max_f, "auth_nonce": 3, "timestamp": ts, "auth_sig_hex": sig})
            self.assertEqual((sp_w["status"], sp_w["operator_fee_nah"]), ("BROADCASTED", max_f))
            self.assertTrue(any(p.get("is_self") for p in bank.get_peers()["peers"]))

            expected_pocket = sp_w["pocket_nahs"]
            sp_wid = sp_w["withdrawal_id"]
            bank.node.is_pruned_rpc_only = True
            chain.utxos.clear()
            chain.spends.clear()
            chain.tx_hex.clear()
            with bank.db.write_tx() as cur:
                cur.execute("UPDATE pending_withdrawals SET created_at = ? WHERE withdrawal_id = ?", (int(time.time()) - PRUNED_SPENT_FINALITY_SEC - 5, sp_wid))
            with mock.patch.object(bank.node, "broadcast_tx_hex", return_value=("REJECTED", "bad-txns-inputs-missingorspent")):
                worker.heal_inflight_and_confirmations()
            with bank.db.read_cursor() as rcur:
                w_st = rcur.execute("SELECT status FROM pending_withdrawals WHERE withdrawal_id = ?", (sp_wid,)).fetchone()[0]
                a_bal = rcur.execute("SELECT nah_balance FROM pockets WHERE address = ?", (a_addr,)).fetchone()[0]
            self.assertEqual((w_st, int(a_bal)), ("CONFIRMED_L1", expected_pocket))
        finally:
            bank.close()

    def test_stage4_2of2_accounts_lock_ack_symmetry_early_close_and_breach(self):
        cfg, chain, bank, guard, worker = _build_station_stack()
        try:
            b_priv, b_pk, b_addr = _det_addr("bob")
            _, _, a_addr = _det_addr("alice")

            chain.add_coin("aa" * 32, 0, bank.vault_address, 1_000, nah=300_000_000, confirmed=True, funded_by=bank.cold_address)
            chain.add_coin("bb" * 32, 0, bank.vault_address, 120_000, nah=0, confirmed=True)
            b_op = chain.add_coin("cc" * 32, 0, b_addr, 25_000, nah=10_000_000, confirmed=True)
            worker.sync_vault_and_prune(force=True)

            rev_sec0 = _det_priv("bob-rev-0")
            rev_pub0 = xonly_pubkey_from_priv(rev_sec0)
            k1u0, k2u0, pnu0 = musig2_nonce_gen(b_priv)
            k1s0, k2s0, pns0 = musig2_nonce_gen(b_priv)
            st_fee = cfg.dual_open_fee_sats
            ts, sig = _sign_auth(
                bank.channel_pubkey32, b_priv,
                lambda t: f"nah_dual_open_{PROTOCOL_TAG_V}|{b_addr}|{b_op}|10000000|20000000|5000|1000|{st_fee}|{rev_pub0.hex()}|{pnu0.hex()}|{pns0.hex()}|{t}",
            )
            prep = bank.prepare_inbound_channel_open({
                "user_address": b_addr, "user_inputs": [b_op], "user_nah": 10_000_000,
                "station_inbound_nah": 20_000_000, "channel_sats": 5_000, "fee_sats": 1_000,
                "station_fee_sats": st_fee, "user_revocation_pubkey_0": rev_pub0.hex(),
                "user_pubnonce_tx_user_hex": pnu0.hex(), "user_pubnonce_tx_station_hex": pns0.hex(),
                "timestamp": ts, "auth_sig_hex": sig,
            })
            cid = prep["channel_id"]
            sh_u0, agg_u0 = bytes.fromhex(prep["tx_user"]["sighash_hex"]), bytes.fromhex(prep["tx_user"]["aggnonce66_hex"])
            s_st_u0 = int.from_bytes(bytes.fromhex(prep["tx_user"]["station_partial_sig_hex"]), "big")
            sh_s0, agg_s0 = bytes.fromhex(prep["tx_station"]["sighash_hex"]), bytes.fromhex(prep["tx_station"]["aggnonce66_hex"])

            agg_pk, _, s_bu0 = musig2_partial_sign(sh_u0, b_priv, k1u0, k2u0, agg_u0, b_pk, bank.channel_pubkey32)
            _, _, s_bs0 = musig2_partial_sign(sh_s0, b_priv, k1s0, k2s0, agg_s0, b_pk, bank.channel_pubkey32)
            comb_u0 = musig2_partial_sig_agg(s_bu0, s_st_u0, agg_u0, agg_pk, sh_u0)
            ptx_u0 = parse_raw_segwit_tx(prep["tx_user"]["unsigned_hex"], consensus_permissive=True)
            _, stale_tx_u0_hex = serialize_tx(ptx_u0["version"], ptx_u0["inputs"], ptx_u0["outputs"], [[comb_u0]], 0)

            f_sigs = [schnorr_sign(bytes.fromhex(h), b_priv).hex() for h in prep["user_funding_sighashes_hex"]]
            self.assertEqual(bank.confirm_channel_open({
                "channel_id": cid, "combined_sig_tx_user_hex": comb_u0.hex(),
                "user_partial_sig_tx_station_hex": s_bs0.to_bytes(32, "big").hex(),
                "user_funding_sigs_hex": f_sigs,
            })["status"], "CONFIRMING_L1")
            chain.confirm_mempool(3)
            worker.heal_inflight_and_confirmations()

            rev_pub1 = xonly_pubkey_from_priv(_det_priv("bob-rev-1"))
            op_f = compute_operator_fee_nah(2_000_000, cfg.send_fee_ppm)
            new_u1, new_st1 = 10_000_000 - (2_000_000 + op_f), 20_000_000 + (2_000_000 + op_f)
            with bank.db.read_cursor() as rcur:
                ch_row = dict(rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone())
            self.assertEqual(ch_row["status"], "ACTIVE")
            sh_u1, sh_s1 = preview_commitment_sighashes(ch_row, bank.channel_pubkey32, bank.vault_pubkey32, bank.rev_seed32, rev_pub1, new_u1, new_st1)
            k1u1, k2u1, pnu1 = musig2_nonce_gen(b_priv)
            k1s1, k2s1, pns1 = musig2_nonce_gen(b_priv)
            ts, sig = _sign_auth(
                bank.channel_pubkey32, b_priv,
                lambda t: f"nah_session_{PROTOCOL_TAG_V}|STATE_STEP|{cid}|1|{sh_u1.hex()}|{sh_s1.hex()}|{pnu1.hex()}|{pns1.hex()}|{t}",
            )
            sess = bank.request_channel_session({
                "purpose": "STATE_STEP", "channel_id": cid, "next_state_num": 1,
                "sighash_tx_user_hex": sh_u1.hex(), "sighash_tx_station_hex": sh_s1.hex(),
                "user_pubnonce_tx_user_hex": pnu1.hex(), "user_pubnonce_tx_station_hex": pns1.hex(),
                "timestamp": ts, "auth_sig_hex": sig,
            })
            _, _, s_bu1 = musig2_partial_sign(sh_u1, b_priv, k1u1, k2u1, bytes.fromhex(sess["tx_user"]["aggnonce66_hex"]), b_pk, bank.channel_pubkey32)
            _, _, s_bs1 = musig2_partial_sign(sh_s1, b_priv, k1s1, k2s1, bytes.fromhex(sess["tx_station"]["aggnonce66_hex"]), b_pk, bank.channel_pubkey32)
            ts, sig = _sign_auth(bank.channel_pubkey32, b_priv, lambda t: f"nah_channel_pay_{PROTOCOL_TAG_V}|{cid}|1|{a_addr}|2000000|{t}")
            self.assertEqual(bank.execute_channel_to_pocket({
                "session_id": sess["session_id"], "channel_id": cid, "recipient_address": a_addr,
                "amount_nah": 2_000_000, "prev_user_revocation_secret_hex": rev_sec0.hex(),
                "next_user_revocation_pubkey_hex": rev_pub1.hex(),
                "user_partial_sig_tx_user_hex": s_bu1.to_bytes(32, "big").hex(),
                "user_partial_sig_tx_station_hex": s_bs1.to_bytes(32, "big").hex(),
                "timestamp": ts, "auth_sig_hex": sig,
            })["state_num"], 1)

            # HTLC gates: un-acked vs acked release + DOWNSTREAM_LOCKED (recipient_channel_id != '') refund block
            pre_b = _det_priv("htlc-gate-pre")
            ph_g = sha256(pre_b).hex()
            now_g = int(time.time())
            ch_u2s = {"htlc_direction": "USER_TO_STATION", "htlc_amount_nah": 100_000, "htlc_hash_hex": ph_g, "htlc_cltv_expiry": chain.tip + 1_440, "user_nah": 5_000_000, "station_nah": 5_000_000}
            rt_u2s = {"source_type": "CHANNEL", "route_status": "UPSTREAM_LOCKED", "preimage_hex": "", "recipient_channel_id": "dd" * 16, "downstream_cltv": chain.tip + 720, "upstream_cltv": chain.tip + 1_440, "lock_ack_issued": 1, "dest_station_url": "", "lock_ack_json": "{}", "created_at": now_g - 500, "bridge_fee_nah": 0}
            with self.assertRaises(ValueError):
                plan_htlc_collapse_transition(ch_u2s, rt_u2s, "CANCEL_UNROUTED", None, chain.tip, now_ts=now_g)
            rt_pulled = {**rt_u2s, "route_status": "DOWNSTREAM_LOCKED", "lock_ack_issued": 0, "lock_ack_json": ""}
            with self.assertRaisesRegex(ValueError, "committed to the recipient"):
                plan_htlc_collapse_transition(ch_u2s, rt_pulled, "TIMEOUT", None, chain.tip + 5_000, now_ts=now_g)
            self.assertFalse(is_pocket_htlc_refund_ready({**rt_pulled, "source_type": "POCKET"}, chain.tip + 5_000, now_g))

            ch_s2u = {**ch_u2s, "htlc_direction": "STATION_TO_USER"}
            self.assertEqual(plan_htlc_collapse_transition(ch_s2u, rt_pulled, "TIMEOUT", None, chain.tip, now_ts=now_g), (5_000_000, 5_100_000, ""))
            with self.assertRaisesRegex(ValueError, "active lock receipt"):
                plan_htlc_collapse_transition(ch_s2u, {**rt_pulled, "lock_ack_issued": 1}, "TIMEOUT", None, chain.tip, now_ts=now_g)

            chain.broadcast_tx(stale_tx_u0_hex)
            emitted = guard.run_safety_guard_pass()
            self.assertEqual(len(emitted), 1)
            self.assertEqual(parse_raw_segwit_tx(chain.tx_hex[emitted[0]])["version"], TRUC_TX_VERSION)
            chain.confirm_mempool(3)
            guard.run_safety_guard_pass()
            with bank.db.read_cursor() as rcur:
                self.assertEqual(rcur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid,)).fetchone()[0], "BREACH_CONFIRMED")

            # Early-closed DUAL_OPEN before 3rd confirmation still finalizes 330-sat open fee harvest
            b_op2 = chain.add_coin("cd" * 32, 0, b_addr, 25_000, nah=0, confirmed=True)
            k1u2, k2u2, pnu2 = musig2_nonce_gen(b_priv)
            k1s2, k2s2, pns2 = musig2_nonce_gen(b_priv)
            ts2, sig2 = _sign_auth(
                bank.channel_pubkey32, b_priv,
                lambda t: f"nah_dual_open_{PROTOCOL_TAG_V}|{b_addr}|{b_op2}|0|10000000|5000|1000|{st_fee}|{rev_pub0.hex()}|{pnu2.hex()}|{pns2.hex()}|{t}",
            )
            prep2 = bank.prepare_inbound_channel_open({
                "user_address": b_addr, "user_inputs": [b_op2], "user_nah": 0,
                "station_inbound_nah": 10_000_000, "channel_sats": 5_000, "fee_sats": 1_000,
                "station_fee_sats": st_fee, "user_revocation_pubkey_0": rev_pub0.hex(),
                "user_pubnonce_tx_user_hex": pnu2.hex(), "user_pubnonce_tx_station_hex": pns2.hex(),
                "timestamp": ts2, "auth_sig_hex": sig2,
            })
            cid2 = prep2["channel_id"]
            sh_u2, agg_u2 = bytes.fromhex(prep2["tx_user"]["sighash_hex"]), bytes.fromhex(prep2["tx_user"]["aggnonce66_hex"])
            s_st_u2 = int.from_bytes(bytes.fromhex(prep2["tx_user"]["station_partial_sig_hex"]), "big")
            sh_s2, agg_s2 = bytes.fromhex(prep2["tx_station"]["sighash_hex"]), bytes.fromhex(prep2["tx_station"]["aggnonce66_hex"])
            _, _, s_bu2 = musig2_partial_sign(sh_u2, b_priv, k1u2, k2u2, agg_u2, b_pk, bank.channel_pubkey32)
            _, _, s_bs2 = musig2_partial_sign(sh_s2, b_priv, k1s2, k2s2, agg_s2, b_pk, bank.channel_pubkey32)
            comb_u2 = musig2_partial_sig_agg(s_bu2, s_st_u2, agg_u2, agg_pk, sh_u2)
            ptx_u2 = parse_raw_segwit_tx(prep2["tx_user"]["unsigned_hex"], consensus_permissive=True)
            _, early_tx_u2_hex = serialize_tx(ptx_u2["version"], ptx_u2["inputs"], ptx_u2["outputs"], [[comb_u2]], 0)
            f_sigs2 = [schnorr_sign(bytes.fromhex(h), b_priv).hex() for h in prep2["user_funding_sighashes_hex"]]
            bank.confirm_channel_open({
                "channel_id": cid2, "combined_sig_tx_user_hex": comb_u2.hex(),
                "user_partial_sig_tx_station_hex": s_bs2.to_bytes(32, "big").hex(),
                "user_funding_sigs_hex": f_sigs2,
            })
            chain.broadcast_tx(early_tx_u2_hex)
            guard.run_safety_guard_pass()
            chain.confirm_mempool(3)
            guard.run_safety_guard_pass()
            with bank.db.read_cursor() as rcur:
                ch2_st, ch2_draft = rcur.execute("SELECT status, open_draft_json FROM channels WHERE channel_id = ?", (cid2,)).fetchone()
                tr2_fee = rcur.execute("SELECT station_fee_sats FROM transfers WHERE transfer_id = ? AND rail = 'DUAL_OPEN'", (cid2,)).fetchone()[0]
            self.assertEqual((ch2_st, ch2_draft, int(tr2_fee)), ("FORCE_CLOSED", "", st_fee))

            # Squatter PRESIGNED row ignored & purged + +150-sat RBF fee-bump on unactivated deposit refund
            r_tx = "de" * 32
            chain.add_coin(r_tx, 0, prep["funding_address"], 5_000, nah=1_000_000, confirmed=True)
            m_priv, _, m_addr = _det_addr("mallory")
            m_rev0 = xonly_pubkey_from_priv(_det_priv("m-rev0"))
            _, _, m_pnu = musig2_nonce_gen(m_priv)
            _, _, m_pns = musig2_nonce_gen(m_priv)
            ts_m, sig_m = _sign_auth(
                bank.channel_pubkey32, m_priv,
                lambda t: f"nah_presign_open_{PROTOCOL_TAG_V}|{m_addr}|{r_tx}:0|5000|1000000|{m_rev0.hex()}|{m_pnu.hex()}|{m_pns.hex()}|{t}",
            )
            bank.presign_channel_open({
                "user_address": m_addr, "funding_txid": r_tx, "funding_vout": 0,
                "funding_sats": 5_000, "total_nah": 1_000_000,
                "user_revocation_pubkey_0": m_rev0.hex(),
                "user_pubnonce_tx_user_hex": m_pnu.hex(),
                "user_pubnonce_tx_station_hex": m_pns.hex(),
                "timestamp": ts_m, "auth_sig_hex": sig_m,
            })

            ref_txids = []
            for r_fee in (300, 450):
                r_plan = build_cooperative_close_tx(
                    r_tx, 0, 5_000, b_pk, bank.channel_pubkey32, bank.vault_pubkey32,
                    1_000_000, 0, r_fee, allow_mismatched_refund=True,
                )
                k1r, k2r, pnr = musig2_nonce_gen(b_priv)
                ts_rs, sig_rs = _sign_auth(
                    bank.channel_pubkey32, b_priv,
                    lambda t, sh=r_plan["sighash32"].hex(), pn=pnr.hex(): f"nah_session_{PROTOCOL_TAG_V}|REFUND|{r_tx}:0|{sh}|{pn}|{t}",
                )
                r_sess = bank.request_channel_session({
                    "purpose": "REFUND", "user_address": b_addr, "target_id": f"{r_tx}:0",
                    "target_sighash_hex": r_plan["sighash32"].hex(), "user_pubnonce66_hex": pnr.hex(),
                    "timestamp": ts_rs, "auth_sig_hex": sig_rs,
                })
                _, _, s_br = musig2_partial_sign(
                    r_plan["sighash32"], b_priv, k1r, k2r,
                    bytes.fromhex(r_sess["aggnonce66_hex"]), b_pk, bank.channel_pubkey32,
                )
                ts_rf, sig_rf = _sign_auth(
                    bank.channel_pubkey32, b_priv,
                    lambda t, f=r_fee: f"nah_refund_{PROTOCOL_TAG_V}|{r_tx}:0|{f}|{t}",
                )
                ref_res = bank.refund_unactivated_deposit({
                    "session_id": r_sess["session_id"], "user_address": b_addr,
                    "funding_txid": r_tx, "funding_vout": 0, "fee_sats": r_fee,
                    "user_partial_sig_hex": s_br.to_bytes(32, "big").hex(),
                    "timestamp": ts_rf, "auth_sig_hex": sig_rf,
                })
                ref_txids.append(ref_res["txid"])
                if r_fee == 300:
                    self.assertGreaterEqual(
                        bank.get_quote({"rail": "REFUND", "funding_outpoint": f"{r_tx}:0"})["recommended_fee_sats"],
                        450,
                    )
            self.assertNotEqual(ref_txids[0], ref_txids[1])
        finally:
            bank.close()

    def test_stage5_zero_spam_beacon_two_station_connector_and_nahbkp80(self):
        with tempfile.TemporaryDirectory() as td:
            db_p = os.path.join(td, "st_a.sqlite")
            key_p = os.path.join(td, "st_a.key")
            bkp_p = os.path.join(td, "st_a.nahbkp")
            with open(key_p, "wb") as kf:
                kf.write(_det_priv("station-a-master").hex().encode("ascii") + b"\n")
            os.chmod(key_p, 0o600)

            cfg_a, chain, bank_a, _, worker_a = _build_station_stack(
                db_path=db_p, key_path=key_p, master_label="station-a-master",
                public_url="https://station-a.example.com",
                auto_announce_beacon=True, target_vault_packets=1, target_sat_utxos=1,
            )
            _, _, bank_b, _, worker_b = _build_station_stack(
                db_path=":memory:", chain=chain, master_label="station-b-master",
                public_url="https://station-b.example.com",
            )
            try:
                bank_a.set_startup_vault_synced(True)
                bank_b.set_startup_vault_synced(True)
                chain.add_coin("aa" * 32, 0, bank_a.vault_address, 330, nah=300_000_000, confirmed=True, funded_by=bank_a.cold_address)
                chain.add_coin("bb" * 32, 0, bank_a.vault_address, 50_000, nah=0, confirmed=True)
                chain.add_coin("ab" * 32, 0, bank_b.vault_address, 1_000, nah=200_000_000, confirmed=True, funded_by=bank_b.cold_address)
                chain.add_coin("ac" * 32, 0, bank_b.vault_address, 80_000, nah=0, confirmed=True)
                worker_a.sync_vault_and_prune(force=True)
                worker_b.sync_vault_and_prune(force=True)

                with bank_a.db.read_cursor() as rcur:
                    cv, cs, tl, ph = bank_a.db.query_confirmed_sweepable_utxos(rcur, int(time.time()))
                    bond_s = bank_a.db.confirmed_vault_bond_sats(rcur)
                _, cold_a_pk, _ = _det_addr("station-a-master-cold")
                self.assertIsNone(select_cold_sweep_plan(cv, cs, tl, ph, cfg_a, 1.5, bank_a.vault_priv32, cold_a_pk, total_vault_bond_sats=bond_s)[0])
                self.assertIsNone(worker_a.run_treasury_upkeep_pass())
                self.assertEqual(chain.beacon_fetch_calls, 0)

                chain.add_coin("bc" * 32, 0, bank_a.vault_address, 30_000, nah=0, confirmed=True)
                worker_a.sync_vault_and_prune(force=True)
                self.assertEqual(worker_a.run_treasury_upkeep_pass(), "BEACON_ANNOUNCE")
                self.assertEqual(chain.beacon_fetch_calls, 1)
                chain.confirm_mempool(3)
                worker_a.heal_inflight_and_confirmations()
                worker_a.run_treasury_upkeep_pass()
                self.assertEqual(chain.beacon_fetch_calls, 1)

                c_priv, c_pk, c_addr = _det_addr("carol-connector")
                carol_f_addr = encode_bech32m_p2tr(musig2_key_agg(c_pk, bank_a.channel_pubkey32)[0])
                a_priv, _, a_addr = _det_addr("alice")
                d_priv, _, d_addr = _det_addr("dave")
                now_ts = int(time.time())
                carol_cid = "cc" * 16
                chain.add_coin("99" * 32, 0, carol_f_addr, 5_000, nah=20_000_000, confirmed=True)
                with bank_a.db.write_tx() as cur:
                    bank_a.db.credit_pocket_balance_db(cur, a_addr, 10_000_000, cfg_a, now_ts)
                    cur.execute(
                        "INSERT INTO channels (channel_id, user_address, user_pubkey, funding_address, "
                        "funding_txid, funding_vout, funding_sats, total_nah, inbound_grant_nah, "
                        "state_num, user_nah, station_nah, current_user_rev_pub, latest_user_tx_hex, "
                        "latest_station_tx_hex, status, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, 0, 5000, 20000000, 20000000, 0, 0, 20000000, ?, '02', '02', 'ACTIVE', ?, ?)",
                        (carol_cid, c_addr, c_pk.hex(), carol_f_addr, "99" * 32, c_pk.hex(), now_ts, now_ts),
                    )
                with bank_b.db.write_tx() as cur:
                    bank_b.db.credit_pocket_balance_db(cur, c_addr, 15_000_000, bank_b.cfg, now_ts)

                b_info = bank_b.get_info()
                sybil_sig = sign_vault_bind_proof(
                    "https://sybil.example.com", bank_b.channel_pubkey32, bank_b.vault_priv32,
                    b_info["por_root_hex"], b_info["por_root_ts"],
                )
                chain.peer_infos["https://station-b.example.com"] = b_info
                chain.peer_infos["https://spoof.example.com"] = {**b_info, "public_url": "https://spoof.example.com"}
                chain.peer_infos["https://sybil.example.com"] = {
                    **b_info, "public_url": "https://sybil.example.com", "vault_bind_sig_hex": sybil_sig,
                    "por_root": {**b_info["por_root"], "vault_bind_sig_hex": sybil_sig},
                }
                chain.peer_bonds[bank_b.vault_address] = (200_000_000, 81_000)

                with self.assertRaisesRegex(ValueError, "has not finished starting up yet"):
                    validate_peer_info_payload({**b_info, "startup_vault_synced": False}, 200_000_000, 81_000)

                ann_b = sign_peer_announcement(
                    "https://station-b.example.com", bank_b.channel_priv32, bank_b.vault_priv32,
                    bank_b.cfg.send_fee_ppm, bank_b.cfg.l1_exit_fee_sats,
                    b_info["free_unallocated_nahs"], usable_sats=b_info["usable_sats"],
                )
                self.assertTrue(bank_a.receive_peer_announcement(ann_b)["accepted"])
                self.assertFalse(worker_a._probe_and_store_peer("https://spoof.example.com", int(time.time())))
                self.assertFalse(worker_a._probe_and_store_peer("https://sybil.example.com", int(time.time())))

                chain.peer_infos["https://station-b.example.com"] = {**b_info, "proof_of_reserves_solvent": False}
                self.assertFalse(worker_a._probe_and_store_peer("https://station-b.example.com", int(time.time())))
                self.assertFalse(any(p["station_url"] == "https://station-b.example.com" for p in bank_a.get_peers()["peers"]))
                chain.peer_infos["https://station-b.example.com"] = b_info
                self.assertTrue(worker_a._probe_and_store_peer("https://station-b.example.com", int(time.time())))

                # Two-Station connector payment (Alice@A -> Carol -> Dave@B)
                bank_a.register_bridge_quote(sign_bridge_quote(c_priv, "https://station-a.example.com", "https://station-b.example.com", 100, 100_000, 10_000_000))
                pre = _det_priv("x-station-pre")
                ph_hex = sha256(pre).hex()
                inv_exp = now_ts + 900
                inv_sig = sign_htlc_invoice("", 1_000_000, ph_hex, inv_exp, d_priv, station_url="https://station-b.example.com")
                up_cltv = chain.tip + BRIDGE_OUTBOUND_HTLC_CLTV_DELTA
                lk_fee = compute_operator_fee_nah(1_000_000, cfg_a.send_fee_ppm) + compute_operator_fee_nah(1_000_000, 100)
                ts, sig = _sign_auth(
                    bank_a.channel_pubkey32, a_priv,
                    lambda t: f"nah_pocket_htlc_{PROTOCOL_TAG_V}|{a_addr}|https://station-b.example.com|{d_addr}|1000000|{lk_fee}|{ph_hex}|{up_cltv}|1|{t}",
                )
                lk_a = bank_a.lock_pocket_htlc({
                    "sender_address": a_addr, "recipient_address": d_addr,
                    "dest_station_url": "https://station-b.example.com",
                    "bridge_channel_id": carol_cid, "amount_nah": 1_000_000,
                    "operator_fee_nah": lk_fee, "payment_hash_hex": ph_hex,
                    "cltv_expiry": up_cltv, "invoice_expiry": inv_exp,
                    "invoice_sig_hex": inv_sig, "auth_nonce": 1,
                    "timestamp": ts, "auth_sig_hex": sig,
                })
                self.assertEqual(lk_a["bridge_channel_id"], carol_cid)

                dest_cltv = chain.tip + 720
                b_fee = compute_operator_fee_nah(1_000_000, bank_b.cfg.send_fee_ppm)
                ts_b, sig_b = _sign_auth(
                    bank_b.channel_pubkey32, c_priv,
                    lambda t: f"nah_pocket_htlc_{PROTOCOL_TAG_V}|{c_addr}|{d_addr}|1000000|{b_fee}|{ph_hex}|{dest_cltv}|1|{t}",
                )
                dest_ack = bank_b.lock_pocket_htlc({
                    "sender_address": c_addr, "recipient_address": d_addr,
                    "amount_nah": 1_000_000, "operator_fee_nah": b_fee,
                    "payment_hash_hex": ph_hex, "cltv_expiry": dest_cltv,
                    "invoice_expiry": inv_exp, "invoice_sig_hex": inv_sig,
                    "auth_nonce": 1, "timestamp": ts_b, "auth_sig_hex": sig_b,
                })["lock_ack"]

                tight_down = dest_cltv + BRIDGE_MIN_CLTV_GAP
                chain.peer_infos["https://station-b.example.com"] = bank_b.get_info()
                ts_acc, sig_acc = _sign_auth(
                    bank_a.channel_pubkey32, c_priv,
                    lambda t: f"nah_bridge_accept_{PROTOCOL_TAG_V}|{c_addr}|{ph_hex}|{dest_ack['lock_ack_sig_hex']}|{tight_down}|{t}",
                )
                self.assertTrue(bank_a.accept_bridge_htlc({
                    "payment_hash_hex": ph_hex, "lock_ack": dest_ack,
                    "downstream_cltv": tight_down, "timestamp": ts_acc, "auth_sig_hex": sig_acc,
                })["lock_ack_issued"])

                _, _, pnu_c = musig2_nonce_gen(c_priv)
                _, _, pns_c = musig2_nonce_gen(c_priv)
                ts_cs, sig_cs = _sign_auth(
                    bank_a.channel_pubkey32, c_priv,
                    lambda t: f"nah_session_{PROTOCOL_TAG_V}|STATE_STEP|{carol_cid}|1|{'11' * 32}|{'22' * 32}|{pnu_c.hex()}|{pns_c.hex()}|{t}",
                )
                sess_c = bank_a.request_channel_session({
                    "purpose": "STATE_STEP", "channel_id": carol_cid, "next_state_num": 1,
                    "sighash_tx_user_hex": "11" * 32, "sighash_tx_station_hex": "22" * 32,
                    "user_pubnonce_tx_user_hex": pnu_c.hex(), "user_pubnonce_tx_station_hex": pns_c.hex(),
                    "timestamp": ts_cs, "auth_sig_hex": sig_cs,
                })
                bad_pull = tight_down + 50
                ts_cp, sig_cp = _sign_auth(
                    bank_a.channel_pubkey32, c_priv,
                    lambda t: f"nah_htlc_pull_{PROTOCOL_TAG_V}|{carol_cid}|1|{ph_hex}|{bad_pull}|{t}",
                )
                with self.assertRaisesRegex(ValueError, "cannot exceed block"):
                    bank_a.channel_add_htlc({
                        "session_id": sess_c["session_id"], "channel_id": carol_cid,
                        "direction": "STATION_TO_USER", "payment_hash_hex": ph_hex,
                        "cltv_expiry": bad_pull,
                        "prev_user_revocation_secret_hex": c_priv.hex(),
                        "next_user_revocation_pubkey_hex": c_pk.hex(),
                        "user_partial_sig_tx_user_hex": "01" * 32,
                        "user_partial_sig_tx_station_hex": "02" * 32,
                        "timestamp": ts_cp, "auth_sig_hex": sig_cp,
                    })

                with bank_a.db.read_cursor() as rcur:
                    rt = dict(rcur.execute("SELECT * FROM htlc_routes WHERE payment_hash_hex = ?", (ph_hex,)).fetchone())
                self.assertGreater(unpulled_route_hold_remaining_sec(rt, chain.tip, now_ts + 300), 3_600)

                ts_d, sig_d = _sign_auth(
                    bank_b.channel_pubkey32, d_priv,
                    lambda t: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{d_addr}|{ph_hex}|{pre.hex()}|{t}",
                )
                self.assertEqual(bank_b.claim_pocket_htlc({
                    "payment_hash_hex": ph_hex, "preimage_hex": pre.hex(),
                    "timestamp": ts_d, "auth_sig_hex": sig_d,
                })["pocket_nahs"], 1_000_000)

                paid_uri = encode_nah_payment_uri(
                    d_addr, amount_nah=1_000_000, station_url="https://station-b.example.com",
                    payment_hash_hex=ph_hex, invoice_expiry=inv_exp, invoice_sig_hex=inv_sig,
                )
                q_paid = bank_b.get_quote({"uri": paid_uri, "sender_address": c_addr})
                self.assertTrue(q_paid["payment_hash_used"] and not q_paid["sender_ready"])

                exp_uri = encode_nah_payment_uri(
                    d_addr, amount_nah=1_000_000, station_url="https://station-b.example.com",
                    payment_hash_hex=sha256(b"expired-qr").hex(), invoice_expiry=now_ts - 10, invoice_sig_hex=inv_sig,
                )
                q_exp = bank_b.get_quote({"uri": exp_uri, "sender_address": c_addr})
                self.assertTrue(not q_exp["sender_ready"] and not q_exp["invoice_verified"])
                self.assertIn("expired", q_exp["ready_note"])

                pre2 = _det_priv("local-exp-pre")
                ph2_hex = sha256(pre2).hex()
                cltv2 = chain.tip + 600
                fee2 = compute_operator_fee_nah(200_000, cfg_a.send_fee_ppm)
                inv_sig2 = sign_htlc_invoice("", 200_000, ph2_hex, inv_exp, d_priv)
                ts2, sig2 = _sign_auth(
                    bank_a.channel_pubkey32, a_priv,
                    lambda t: f"nah_pocket_htlc_{PROTOCOL_TAG_V}|{a_addr}|{d_addr}|200000|{fee2}|{ph2_hex}|{cltv2}|2|{t}",
                )
                bank_a.lock_pocket_htlc({
                    "sender_address": a_addr, "recipient_address": d_addr, "amount_nah": 200_000,
                    "operator_fee_nah": fee2, "payment_hash_hex": ph2_hex, "cltv_expiry": cltv2,
                    "invoice_expiry": inv_exp, "invoice_sig_hex": inv_sig2, "auth_nonce": 2,
                    "timestamp": ts2, "auth_sig_hex": sig2,
                })
                saved_tip = chain.tip
                try:
                    chain.tip = cltv2 + 1
                    ts_c, sig_c = _sign_auth(
                        bank_a.channel_pubkey32, d_priv,
                        lambda t: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{d_addr}|{ph2_hex}|{pre2.hex()}|{t}",
                    )
                    with self.assertRaises(ValueError):
                        bank_a.claim_pocket_htlc({
                            "payment_hash_hex": ph2_hex, "preimage_hex": pre2.hex(),
                            "timestamp": ts_c, "auth_sig_hex": sig_c,
                        })
                finally:
                    chain.tip = saved_tip

                pw = "correct-horse-battery-staple"
                bkp_meta = export_sealed_station_backup(key_p, db_p, bkp_p, pw)
                self.assertGreater(bkp_meta["sealed_bytes"], 100)

                with bank_a.db.write_tx() as cur:
                    bank_a.db.freeze_channel_stale_backup_db(cur, carol_cid, int(time.time()), cfg=cfg_a)
                ts_cc, sig_cc = _sign_auth(
                    bank_a.channel_pubkey32, c_priv,
                    lambda t: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{c_addr}|{ph_hex}|{pre.hex()}|{t}",
                )
                self.assertEqual(bank_a.claim_pocket_htlc({
                    "payment_hash_hex": ph_hex, "preimage_hex": pre.hex(),
                    "timestamp": ts_cc, "auth_sig_hex": sig_cc,
                })["pocket_nahs"], 1_000_100)
            finally:
                bank_b.close()
                bank_a.close()

            rest_key, rest_db = os.path.join(td, "rest.key"), os.path.join(td, "rest.sqlite")
            rest = import_unsealed_station_backup(bkp_p, rest_key, rest_db, pw)
            self.assertEqual((rest["nonce_jump"], rest["frozen_channels"]), (1_024, 1))
            db_r1 = StationDB(rest_db)
            self.assertTrue(db_r1.boot_snapshot_detected and db_r1.needs_startup_reconcile)
            db_r1.close()
            db_r2 = StationDB(rest_db)
            try:
                self.assertTrue(db_r2.boot_snapshot_detected and db_r2.needs_startup_reconcile)
                with db_r2.read_cursor() as rcur:
                    rt_rest = rcur.execute(
                        "SELECT recipient_channel_id, route_status FROM htlc_routes WHERE payment_hash_hex = ?",
                        (ph_hex,),
                    ).fetchone()
                self.assertEqual((rt_rest[0], rt_rest[1]), ("", "DOWNSTREAM_LOCKED"))
            finally:
                db_r2.close()

    def test_stage6_zero_admin_http11_server_status_and_verify_backing(self):
        with tempfile.TemporaryDirectory() as td:
            env_p = os.path.join(td, "airgap.env")
            setup_res = setup_station_data({"env_path": env_p, "explorer_api": "none"})
            self.assertEqual((setup_res["explorer_api"], setup_res["local_node_configured"]), ("", False))

            db_p, key_p = os.path.join(td, "http.sqlite"), os.path.join(td, "http.key")
            with open(key_p, "wb") as kf:
                kf.write(_det_priv("station-master").hex().encode("ascii") + b"\n")
            os.chmod(key_p, 0o600)

            cfg, chain, bank, _, worker = _build_station_stack(
                db_path=db_p, key_path=key_p, allow_loopback_peers=True
            )
            httpd = None
            try:
                bank.set_startup_vault_synced(True)
                _, _, a_addr = _det_addr("alice")
                chain.add_coin("aa" * 32, 0, bank.vault_address, 1_000, nah=50_000_000, confirmed=True, funded_by=bank.cold_address)
                chain.add_coin("bb" * 32, 0, bank.vault_address, 80_000, nah=0, confirmed=True)
                chain.peer_bonds[bank.vault_address] = (50_000_000, 81_000)
                worker.sync_vault_and_prune(force=True)
                with bank.db.write_tx() as cur:
                    bank.db.credit_pocket_balance_db(cur, a_addr, 2_000_000, cfg, int(time.time()))

                httpd = BoundedStationHTTPServer(bank, host="127.0.0.1", port=0, max_workers=4)
                port = httpd.server_address[1]
                t_srv = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
                t_srv.start()

                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                    s.sendall(f"HEAD /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"))
                    head_resp = b"".join(iter(lambda: s.recv(4096), b""))
                    self.assertIn(b"200 OK", head_resp)
                    self.assertIn(b"Access-Control-Max-Age: 86400", head_resp)
                    self.assertTrue(head_resp.endswith(b"\r\n\r\n"))

                body_b = b'{"rail":"POCKET_PAY","amount_nah":100000}'
                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                    s.sendall((
                        f"POST {API_PREFIX}/quote HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Content-Type: application/json\r\nContent-Length: {len(body_b)}\r\n"
                        "Expect: 100-continue\r\nConnection: close\r\n\r\n"
                    ).encode("ascii"))
                    self.assertIn(b"100 Continue", s.recv(64))
                    s.sendall(body_b)
                    rest_resp = b"".join(iter(lambda: s.recv(4096), b""))
                    self.assertIn(b"200 OK", rest_resp)
                    self.assertIn(b'"rail":"POCKET_PAY"', rest_resp)

                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                    s.sendall((
                        f"POST {API_PREFIX}/admin/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        "Content-Type: application/json\r\nContent-Length: 2\r\n"
                        "Connection: close\r\n\r\n{}"
                    ).encode("ascii"))
                    self.assertIn(b"404", b"".join(iter(lambda: s.recv(4096), b"")))

                info_res = bank.get_info()
                st_res = collect_station_status(cfg, probe_network=True, node=bank.node)
                self.assertTrue(st_res["ok"] and st_res["server_running"] and st_res["proof_of_reserves_solvent"])
                self.assertEqual((info_res["accreted_carrier_sats"], st_res["accreted_carrier_sats"]), (670, 670))

                audit_loc = verify_account_por_cli(cfg, a_addr, verify_onchain=True, node=bank.node)
                audit_http = verify_account_por_cli(
                    cfg, a_addr, station_url=f"http://127.0.0.1:{port}", verify_onchain=True, node=bank.node
                )
                self.assertTrue(audit_loc["verified"] and audit_http["verified"])
                self.assertEqual(audit_http["account_liability_nah"], 2_000_000)

                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as ka_sock:
                    ka_sock.sendall(f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii"))
                    self.assertIn(b"200 OK", ka_sock.recv(4096))
                    t0 = time.monotonic()
                    httpd.shutdown()
                    httpd.server_close()
                    httpd = None
                    t_srv.join(timeout=2.0)
                    self.assertLess(time.monotonic() - t0, 2.5)
            finally:
                if httpd is not None:
                    httpd.shutdown()
                    httpd.server_close()
                bank.close()


if __name__ == "__main__":
    print(f"Running nah Micro-Bank Station v{STATION_VERSION} concise 17-file verification suite...")
    unittest.main(verbosity=2)
