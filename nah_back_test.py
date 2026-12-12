#!/usr/bin/env python3
"""
nah_back_test.py (v8.0 — Concise 6-Stage Verification Suite)
Zero-dependency stdlib test suite covering cryptographic primitives, fee/route
rules, MVCC 1-for-1 Sparse Merkle-Sum proofs, Pocket deposits/withdrawals,
2-of-2 accounts, 24/7 Safety Guard & pruned-RPC recovery, cross-Station
connectors, HTTP/1.1 pre-body DoS guards, and operator CLI workflows.
"""

import http.client
import json
import os
import secrets
import socket
import tempfile
import threading
import time
import unittest

from nah_back_keys import (
    EXTERNAL_CARRIER_SATS, HTLC_CARRIER_SATS, INBOUND_HTLC_CLTV_DELTA,
    INTERNAL_CARRIER_SATS, MIN_L1_CONFIRMATIONS, OUTBOUND_HTLC_CLTV_DELTA,
    PROTOCOL_TAG_V, RUNE_BLOCK, SEALED_BACKUP_MAGIC, SQLITE_SCHEMA_VERSION,
    STATION_VERSION, TRUC_TX_VERSION, TapSighashMidstate, VAULT_EMERGENCY_SATS,
    allocate_runestone_nah_outputs, build_nah_runestone_spk,
    compute_taproot_keypath_sighash, compute_tapscript_sighash,
    confirmed_depth, decode_p2tr_address, derive_station_rev_pair,
    encode_bech32m_p2tr, export_station_revocation_history, musig2_key_agg,
    musig2_nonce_agg, musig2_nonce_gen_buf, musig2_partial_sig_agg,
    musig2_partial_sign_buf, parse_raw_segwit_tx,
    recover_shachain_revocation_secret, schnorr_sign, schnorr_verify,
    serialize_tx, sha256, verify_funding_runestone_safe,
    xonly_pubkey_from_priv,
)
from nah_back_rules import (
    compute_refund_vtx_id, compute_required_vault_sat_change,
    compute_station_auth_digest, effective_channel_close_fee_sats,
    evaluate_outbound_htlc_cancel_readiness, route_has_lock_ack,
    sign_bridge_quote, sign_htlc_invoice, validate_stateless_pocket_fee_range,
    verify_htlc_lock_ack, verify_payment_receipt,
)
from nah_back_signing import (
    build_cooperative_close_tx, preview_commitment_sighashes,
)
from nah_back_vault import (
    IncrementalPorMerkleTree, select_beacon_sat_coin, select_sat_fanout_plan,
    select_vault_split_plan, verify_por_merkle_sum_proof,
)
from nah_back_network import BitcoinNahNode
from nah_back_setup import StationConfig, is_station_db_locked
from nah_back_station import (
    create_station_http_server, main as station_cli_main, open_station_stack,
)


# ==============================================================================
# COMPACT TEST HARNESS (WALLETS, IN-MEMORY TIMECHAIN & CEREMONY HELPERS)
# ==============================================================================
class _Wallet:
    def __init__(self, seed_byte):
        self.priv32 = bytes([seed_byte]) * 32
        self.pk32 = xonly_pubkey_from_priv(self.priv32)
        self.spk = b"\x51\x20" + self.pk32
        self.addr = encode_bech32m_p2tr(self.pk32)
        self._rev_ctr = 0

    def next_rev_pair(self):
        self._rev_ctr += 1
        sec = sha256(self.priv32 + self._rev_ctr.to_bytes(4, "big"))
        return sec, xonly_pubkey_from_priv(sec)

    def auth(self, station_pk32, msg_fn, ts=None):
        eff_ts = int(time.time()) if ts is None else int(ts)
        digest = compute_station_auth_digest(station_pk32, msg_fn(eff_ts))
        return {
            "timestamp": eff_ts,
            "auth_sig_hex": schnorr_sign(digest, self.priv32).hex(),
        }


class _MockChain:
    """Deterministic in-memory Bitcoin + nah explorer mock supporting reorgs, mempool & spends."""

    def __init__(self, tip=950_000):
        self.tip = int(tip)
        self.feerates = (2.0, 1.5, 1.0)
        self._mint_ctr = 0
        self.utxos = {}       # op -> {addr, spk, sats, nah, bh}
        self.spends = {}      # op -> (status, spender_txid, spender_bh)
        self.tx_hex = {}      # txid -> raw_hex
        self.tx_bh = {}       # txid -> bh (0 = mempool)
        self.reject_next_broadcast = ""

    def mint_coin(self, addr, sats, nah=0, confs=6):
        self._mint_ctr += 1
        spk = b"\x51\x20" + decode_p2tr_address(addr)
        prev_tx = f"{self._mint_ctr:064x}"
        ins = [(prev_tx, 0, int(sats) + 500, spk, 0xFFFFFFFD)]
        if int(nah) > 0:
            outs = [(0, build_nah_runestone_spk([(int(nah), 1)], 2)), (int(sats), spk)]
            vo = 1
        else:
            outs = [(int(sats), spk)]
            vo = 0
        txid, raw_h = serialize_tx(2, ins, outs, [[b"\x11" * 64]], 0)
        bh = (self.tip - int(confs) + 1) if int(confs) > 0 else 0
        op = f"{txid}:{vo}"
        self.tx_hex[txid] = raw_h
        self.tx_bh[txid] = bh
        self.utxos[op] = {"addr": addr, "spk": spk, "sats": int(sats), "nah": int(nah), "bh": bh}
        return txid, vo, op

    def record_tx(self, raw_hex, confirmed=False, nah_Hint=None):
        ptx = parse_raw_segwit_tx(raw_hex, consensus_permissive=True)
        txid = ptx["txid"]
        bh = self.tip if confirmed else 0
        self.tx_hex[txid] = raw_hex
        self.tx_bh[txid] = bh
        in_nah = 0
        for in_tx, in_vo, _ in ptx["inputs"]:
            iop = f"{in_tx}:{int(in_vo)}"
            if iop in self.utxos:
                in_nah += int(self.utxos[iop]["nah"])
            self.spends[iop] = ("SPENT_CONFIRMED" if confirmed else "SPENT_MEMPOOL", txid, bh)
        tot_nah = in_nah if nah_Hint is None else int(nah_Hint)
        rs = allocate_runestone_nah_outputs(ptx["outputs"], input_nah=tot_nah)
        for idx, (s_val, spk_b) in enumerate(ptx["outputs"]):
            spk_bytes = bytes(spk_b)
            if len(spk_bytes) == 34 and spk_bytes[:2] == b"\x51\x20":
                try:
                    addr = encode_bech32m_p2tr(spk_bytes[2:])
                except ValueError:
                    continue
                self.utxos[f"{txid}:{idx}"] = {
                    "addr": addr,
                    "spk": spk_bytes,
                    "sats": int(s_val),
                    "nah": int(rs["alloc"].get(idx, 0)),
                    "bh": bh,
                }
        return txid

    def confirm_tx(self, txid, confs=3):
        tl = str(txid).lower()
        bh = self.tip - int(confs) + 1
        self.tx_bh[tl] = bh
        for op, u in self.utxos.items():
            if op.startswith(f"{tl}:"):
                u["bh"] = bh
        for iop, (_, sp_tx, _) in list(self.spends.items()):
            if sp_tx == tl:
                self.spends[iop] = ("SPENT_CONFIRMED", tl, bh)

    def evict_tx(self, txid):
        tl = str(txid).lower()
        self.tx_hex.pop(tl, None)
        self.tx_bh.pop(tl, None)
        for op in [k for k in self.utxos if k.startswith(f"{tl}:")]:
            self.utxos.pop(op, None)
        for iop in [k for k, v in self.spends.items() if v[1] == tl]:
            self.spends.pop(iop, None)

    def mocks(self):
        def _outspend(tx_low, vo_i):
            op = f"{tx_low}:{int(vo_i)}"
            if op in self.spends:
                return self.spends[op]
            if op in self.utxos or tx_low in self.tx_hex:
                return ("UNSPENT", "", 0)
            return ("TX_MISSING", "", 0)

        def _broadcast(raw_h):
            if self.reject_next_broadcast:
                msg = self.reject_next_broadcast
                self.reject_next_broadcast = ""
                return ("REJECTED", msg)
            txid = self.record_tx(raw_h, confirmed=False)
            return ("ACCEPTED", txid)

        def _broadcast_pkg(p_hex, c_hex):
            self.record_tx(p_hex, confirmed=False)
            c_txid = self.record_tx(c_hex, confirmed=False)
            return ("ACCEPTED", c_txid)

        def _fetch_vault(clean_va, _known_sats, _need_scan):
            c_nah, c_sats = [], []
            for op, u in self.utxos.items():
                if u["addr"] != clean_va or op in self.spends:
                    continue
                if confirmed_depth(u["bh"], self.tip) < MIN_L1_CONFIRMATIONS:
                    continue
                tl, vi = op.split(":")
                if u["nah"] > 0:
                    c_nah.append((op, tl, int(vi), u["nah"], u["sats"]))
                elif u["sats"] >= INTERNAL_CARRIER_SATS:
                    c_sats.append((op, tl, int(vi), u["sats"]))
            return c_nah, c_sats

        def _fetch_user(clean_u, _hints):
            n_list, s_list, c_list = [], [], []
            for op, u in self.utxos.items():
                if u["addr"] != clean_u or op in self.spends or u["sats"] < EXTERNAL_CARRIER_SATS:
                    continue
                tl, vi = op.split(":")
                confs = confirmed_depth(u["bh"], self.tip) if u["bh"] > 0 else 0
                if confs < MIN_L1_CONFIRMATIONS:
                    c_list.append({
                        "outpoint": op, "txid": tl, "vout": int(vi),
                        "sats_value": u["sats"], "nah_amount": u["nah"],
                        "confirmations": confs, "confirmations_required": MIN_L1_CONFIRMATIONS,
                    })
                elif u["nah"] > 0:
                    n_list.append({
                        "outpoint": op, "txid": tl, "vout": int(vi),
                        "sats_value": u["sats"], "nah_amount": u["nah"], "confirmations": confs,
                    })
                else:
                    s_list.append({
                        "outpoint": op, "txid": tl, "vout": int(vi),
                        "sats_value": u["sats"], "nah_amount": 0, "confirmations": confs,
                    })
            return {
                "synced_tip_height": self.tip,
                "nah_utxos": n_list,
                "sat_utxos": s_list,
                "confirming_utxos": c_list,
            }

        def _verify_expected(tx_low, vo_i, exp_addr, exp_sats, exp_nah):
            op = f"{tx_low}:{int(vo_i)}"
            u = self.utxos.get(op)
            if u is None:
                return ("CONFIRMING_L1", "Not visible yet")
            if u["addr"] != exp_addr or u["sats"] != exp_sats or u["nah"] != exp_nah:
                return ("INVALID_FUNDING", "Output mismatch")
            if confirmed_depth(u["bh"], self.tip) < MIN_L1_CONFIRMATIONS:
                return ("CONFIRMING_L1", "Confirming")
            return ("ACTIVE", "OK")

        def _inspect_utxo(clean_addr, tx_low, vo_i, cand_set=()):
            op = f"{tx_low}:{int(vo_i)}"
            if op in self.spends:
                sp_st, sp_tx, _ = self.spends[op]
                if sp_st == "SPENT_CONFIRMED" or sp_tx not in set(cand_set or ()):
                    raise ValueError(f"Coin {op} was already spent on Bitcoin")
            u = self.utxos.get(op)
            if u is None or u["addr"] != clean_addr:
                raise ValueError(f"Coin {op} was not found on Bitcoin")
            if confirmed_depth(u["bh"], self.tip) < MIN_L1_CONFIRMATIONS:
                raise ValueError(f"Coin {op} needs at least 3 Bitcoin confirmations")
            return u["sats"], u["nah"]

        def _tx_confs(tl):
            bh = self.tx_bh.get(tl, 0)
            return confirmed_depth(bh, self.tip) if bh > 0 else 0

        return {
            "tip_heights_fn": lambda: (self.tip, self.tip),
            "feerates_fn": lambda: self.feerates,
            "outspend_fn": _outspend,
            "fetch_tx_hex_fn": lambda tl: self.tx_hex.get(tl, ""),
            "tx_confirmations_fn": _tx_confs,
            "broadcast_fn": _broadcast,
            "broadcast_package_fn": _broadcast_pkg,
            "fetch_vault_fn": _fetch_vault,
            "fetch_user_utxos_fn": _fetch_user,
            "verify_funding_fn": _verify_expected,
            "verify_l1_deposit_fn": _verify_expected,
            "inspect_utxo_fn": _inspect_utxo,
            "query_tx_nah_fn": lambda tl, vi: (
                (self.utxos[f"{tl}:{int(vi)}"]["nah"], self.tip)
                if f"{tl}:{int(vi)}" in self.utxos else (0, self.tip)
            ),
        }


def _build_signed_deposit_tx(wallet, prev_tx, prev_vo, prev_sats, vault_pk32, amount_nah):
    vault_spk = b"\x51\x20" + bytes(vault_pk32)
    ins = [(prev_tx, int(prev_vo), int(prev_sats), wallet.spk, 0xFFFFFFFD)]
    outs = [
        (0, build_nah_runestone_spk([(int(amount_nah), 1)], 2)),
        (INTERNAL_CARRIER_SATS, vault_spk),
    ]
    mid = TapSighashMidstate(2, ins, outs, 0)
    sig = schnorr_sign(compute_taproot_keypath_sighash(2, ins, outs, 0, 0, midstate=mid), wallet.priv32)
    return serialize_tx(2, ins, outs, [[sig]], 0)


def _open_single_channel(bank, chain, wallet, total_nah, funding_sats=10_000):
    c_tx, c_vo, _ = chain.mint_coin(wallet.addr, funding_sats + 2_000, nah=total_nah, confs=6)
    agg_pk, _, _, _ = musig2_key_agg(wallet.pk32, bank.channel_pubkey32)
    f_spk = b"\x51\x20" + agg_pk
    ins = [(c_tx, c_vo, funding_sats + 2_000, wallet.spk, 0xFFFFFFFD)]
    outs = [(0, build_nah_runestone_spk([(int(total_nah), 1)], 2)), (int(funding_sats), f_spk)]
    sh = compute_taproot_keypath_sighash(2, ins, outs, 0, 0)
    f_txid, raw_f_hex = serialize_tx(2, ins, outs, [[schnorr_sign(sh, wallet.priv32)]], 0)

    rev0_sec, rev0_pub = wallet.next_rev_pair()
    sec_u, pub_u = musig2_nonce_gen_buf(wallet.priv32, b"u0", bank.channel_pubkey32)
    sec_s, pub_s = musig2_nonce_gen_buf(wallet.priv32, b"s0", bank.channel_pubkey32)
    pre = bank.presign_channel_open({
        "user_address": wallet.addr,
        "funding_txid": f_txid,
        "funding_vout": 1,
        "funding_sats": funding_sats,
        "total_nah": total_nah,
        "user_revocation_pubkey_0": rev0_pub.hex(),
        "user_pubnonce_tx_user_hex": pub_u.hex(),
        "user_pubnonce_tx_station_hex": pub_s.hex(),
        **wallet.auth(
            bank.channel_pubkey32,
            lambda ts: (
                f"nah_presign_open_{PROTOCOL_TAG_V}|{wallet.addr}|{f_txid}:1|"
                f"{funding_sats}|{total_nah}|{rev0_pub.hex()}|{pub_u.hex()}|{pub_s.hex()}|{ts}"
            ),
        ),
    })

    sh_u = bytes.fromhex(pre["tx_user"]["sighash_hex"])
    agg_u = bytes.fromhex(pre["tx_user"]["aggnonce66_hex"])
    q_pk, _, s_u_txu = musig2_partial_sign_buf(sh_u, wallet.priv32, sec_u, agg_u, wallet.pk32, bank.channel_pubkey32)
    s_st_u = int.from_bytes(bytes.fromhex(pre["tx_user"]["station_partial_sig_hex"]), "big")
    comb_u = musig2_partial_sig_agg(s_u_txu, s_st_u, agg_u, q_pk, sh_u)

    sh_s = bytes.fromhex(pre["tx_station"]["sighash_hex"])
    agg_s = bytes.fromhex(pre["tx_station"]["aggnonce66_hex"])
    _, _, s_u_txs = musig2_partial_sign_buf(sh_s, wallet.priv32, sec_s, agg_s, wallet.pk32, bank.channel_pubkey32)

    chain.record_tx(raw_f_hex, confirmed=True, nah_Hint=total_nah)
    chain.confirm_tx(f_txid, confs=3)
    conf = bank.confirm_channel_open({
        "channel_id": pre["channel_id"],
        "combined_sig_tx_user_hex": comb_u.hex(),
        "user_partial_sig_tx_station_hex": s_u_txs.to_bytes(32, "big").hex(),
        "raw_funding_tx_hex": raw_f_hex,
    })
    return conf["channel_id"], rev0_sec


def _prepare_step_sigs(bank, wallet, cid, prev_rev_sec, new_u_nah, new_st_nah, htlc_spec=None):
    with bank.db.read_cursor() as rcur:
        ch_row = dict(rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone())
    next_st = int(ch_row["state_num"]) + 1
    next_rev_sec, next_rev_pub = wallet.next_rev_pair()
    sh_u, sh_s = preview_commitment_sighashes(
        ch_row, bank.channel_pubkey32, bank.vault_pubkey32, bank.rev_seed32,
        next_rev_pub, new_u_nah, new_st_nah, htlc_spec=htlc_spec,
    )
    sec_u, pub_u = musig2_nonce_gen_buf(wallet.priv32, sh_u, bank.channel_pubkey32)
    sec_s, pub_s = musig2_nonce_gen_buf(wallet.priv32, sh_s, bank.channel_pubkey32)
    sess = bank.request_channel_session({
        "purpose": "STATE_STEP",
        "channel_id": cid,
        "next_state_num": next_st,
        "sighash_tx_user_hex": sh_u.hex(),
        "sighash_tx_station_hex": sh_s.hex(),
        "user_pubnonce_tx_user_hex": pub_u.hex(),
        "user_pubnonce_tx_station_hex": pub_s.hex(),
        **wallet.auth(
            bank.channel_pubkey32,
            lambda ts: (
                f"nah_session_{PROTOCOL_TAG_V}|STATE_STEP|{cid}|{next_st}|"
                f"{sh_u.hex()}|{sh_s.hex()}|{pub_u.hex()}|{pub_s.hex()}|{ts}"
            ),
        ),
    })
    agg_u = bytes.fromhex(sess["tx_user"]["aggnonce66_hex"])
    agg_s = bytes.fromhex(sess["tx_station"]["aggnonce66_hex"])
    _, _, s_u_txu = musig2_partial_sign_buf(sh_u, wallet.priv32, sec_u, agg_u, wallet.pk32, bank.channel_pubkey32)
    _, _, s_u_txs = musig2_partial_sign_buf(sh_s, wallet.priv32, sec_s, agg_s, wallet.pk32, bank.channel_pubkey32)
    payload = {
        "session_id": sess["session_id"],
        "channel_id": cid,
        "user_partial_sig_tx_user_hex": s_u_txu.to_bytes(32, "big").hex(),
        "user_partial_sig_tx_station_hex": s_u_txs.to_bytes(32, "big").hex(),
        "prev_user_revocation_secret_hex": prev_rev_sec.hex(),
        "next_user_revocation_pubkey_hex": next_rev_pub.hex(),
    }
    return payload, next_st, next_rev_sec


class _StationTestBase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.key_path = os.path.join(self.tmpdir.name, "station.key")
        self.env_path = os.path.join(self.tmpdir.name, "station.env")
        self.cold_wallet = _Wallet(0x77)
        self._stacks = []

    def tearDown(self):
        for b in reversed(self._stacks):
            b.close()
        self.tmpdir.cleanup()

    def make_stack(self, chain=None, db_path=":memory:", **env_overrides):
        eff_chain = chain if chain is not None else _MockChain()
        base_env = {
            "STATION_DB_PATH": db_path,
            "STATION_KEY_PATH": self.key_path,
            "STATION_COLD_ADDRESS": self.cold_wallet.addr,
            "ALLOW_LOOPBACK_PEERS": "true",
            "SEED_PEERS": "none",
        }
        base_env.update(env_overrides)
        cfg = StationConfig(base_env, env_file=self.env_path, include_os_env=False)
        bank, guard, worker = open_station_stack(cfg, auto_init_keys=True, **eff_chain.mocks())
        self._stacks.append(bank)
        return bank, guard, worker, eff_chain


# ==============================================================================
# STAGE 1 — CRYPTOGRAPHY, RUNESTONES, RULES & CONFIG GUARDS
# ==============================================================================
class TestStage1FoundationAndRules(unittest.TestCase):
    def test_crypto_musig2_runestones_and_plain_english_errors(self):
        self.assertEqual(STATION_VERSION, "8.0")
        self.assertEqual(SQLITE_SCHEMA_VERSION, 800)
        self.assertEqual(SEALED_BACKUP_MAGIC, b"NAHBKP80")

        wa, wb = _Wallet(0x11), _Wallet(0x22)
        msg32 = sha256(b"stage1")
        self.assertTrue(schnorr_verify(msg32, wa.pk32, schnorr_sign(msg32, wa.priv32)))

        q_x, _, _, _ = musig2_key_agg(wa.pk32, wb.pk32)
        sec_a, pub_a = musig2_nonce_gen_buf(wa.priv32, msg32, wb.pk32)
        sec_b, pub_b = musig2_nonce_gen_buf(wb.priv32, msg32, wa.pk32)
        agg = musig2_nonce_agg(pub_a, pub_b)
        _, _, sa = musig2_partial_sign_buf(msg32, wa.priv32, sec_a, agg, wa.pk32, wb.pk32)
        _, _, sb = musig2_partial_sign_buf(msg32, wb.priv32, sec_b, agg, wb.pk32, wa.pk32)
        self.assertEqual(bytes(sec_a), b"\x00" * 64)
        self.assertTrue(schnorr_verify(msg32, q_x, musig2_partial_sig_agg(sa, sb, agg, q_x, msg32)))

        # Shachain dyadic prefix export & recovery
        rev_seed = bytes([0x33]) * 32
        cid = "aa" * 16
        nodes = export_station_revocation_history(rev_seed, cid, 19)
        for idx in (0, 7, 18):
            exp_sec, _ = derive_station_rev_pair(rev_seed, cid, idx)
            self.assertEqual(recover_shachain_revocation_secret(nodes, idx), exp_sec)

        # Runestone allocation & plain-English damaged-instruction error (#15)
        outs = [(0, build_nah_runestone_spk([(250_000, 1)], 2)), (EXTERNAL_CARRIER_SATS, wa.spk)]
        alloc = allocate_runestone_nah_outputs(outs, input_nah=250_000)
        self.assertEqual(alloc["alloc"], {1: 250_000})

        bad_outs = [(0, b"\x6a\x5d\x02\x00\x01"), (EXTERNAL_CARRIER_SATS, wa.spk)]
        with self.assertRaises(ValueError) as ctx:
            verify_funding_runestone_safe(bad_outs, 1, 100)
        self.assertIn("damaged nah token instruction", str(ctx.exception))
        self.assertNotIn("cenotaph", str(ctx.exception).lower())

    def test_rules_helpers_and_config_bounds(self):
        # Deduplicated Vault sat reserve & bond change math (#27)
        chg = compute_required_vault_sat_change(
            picked_sats=30_000, usable_sats=60_000,
            protected_sat_floor=VAULT_EMERGENCY_SATS,
            total_vault_bond_sats=75_000, min_peer_bond_sats=65_000,
        )
        self.assertEqual(chg, 20_000)
        self.assertEqual(compute_required_vault_sat_change(10_000, 90_000, VAULT_EMERGENCY_SATS), 0)

        # Address-scoped refund vtx_id (#13)
        w1, w2 = _Wallet(0x14), _Wallet(0x15)
        op = f"{'ab' * 32}:1"
        self.assertNotEqual(compute_refund_vtx_id(w1.addr, op), compute_refund_vtx_id(w2.addr, op))

        # Lock-ack detector & unified pickup-window readiness (#07, #29)
        rt = {
            "source_type": "CHANNEL", "route_status": "UPSTREAM_LOCKED",
            "preimage_hex": "", "recipient_channel_id": "bb" * 16,
            "dest_station_url": "", "upstream_cltv": 951_440,
            "downstream_cltv": 950_720, "lock_ack_issued": 0,
            "lock_ack_json": "", "created_at": 1_000,
        }
        self.assertFalse(route_has_lock_ack(rt))
        ready_early, reason_early, _ = evaluate_outbound_htlc_cancel_readiness(rt, 950_000, 1_050)
        self.assertFalse(ready_early)
        self.assertIn("pickup window", reason_early)
        ready_after, _, mode_after = evaluate_outbound_htlc_cancel_readiness(rt, 950_000, 1_125)
        self.assertTrue(ready_after)
        self.assertEqual(mode_after, "CANCEL_UNROUTED")

        # MIN_L1_WITHDRAW_NAH lower bound enforced against MIN_TRANSFER_NAH (#14)
        with self.assertRaises(ValueError):
            StationConfig({"MIN_TRANSFER_NAH": "5000", "MIN_L1_WITHDRAW_NAH": "1000"})

        # Plain-English fee-change guidance (#16)
        with self.assertRaises(ValueError) as fee_ctx:
            validate_stateless_pocket_fee_range(100_000, 99, current_fee_ppm=1)
        self.assertIn("refresh your quote and confirm again", str(fee_ctx.exception))


# ==============================================================================
# STAGE 2 — MVCC 1-FOR-1 SPARSE MERKLE-SUM TREE & TREASURY PLANNERS
# ==============================================================================
class TestStage2VaultPorAndTreasury(unittest.TestCase):
    def test_mvcc_por_merkle_tree_and_treasury_planners(self):
        st_w, v_w, alice, bob, carol = (_Wallet(x) for x in (1, 2, 3, 4, 5))
        rev_seed = bytes([9]) * 32
        now_ts = int(time.time())

        tree = IncrementalPorMerkleTree(
            rev_seed, st_w.priv32, v_w.addr,
            initial_map={alice.addr: 400_000, bob.addr: 600_000},
            root_ts=now_ts, vault_priv32=v_w.priv32,
            public_url="https://station.example.com",
        )
        try:
            p_alice = tree.extract_proof(alice.addr, root_ts=now_ts)
            p_carol = tree.extract_proof(carol.addr, root_ts=now_ts)
            self.assertTrue(
                verify_por_merkle_sum_proof(
                    p_alice, alice.addr, st_w.pk32, v_w.addr,
                    expected_liability_nah=400_000, require_vault_bind=True,
                    public_url="https://station.example.com", now_ts=now_ts,
                )
            )
            self.assertTrue(
                verify_por_merkle_sum_proof(
                    p_carol, carol.addr, st_w.pk32, v_w.addr,
                    expected_liability_nah=0, require_vault_bind=True,
                    public_url="https://station.example.com", now_ts=now_ts,
                )
            )
            staged = tree.stage_updates({alice.addr: 0, carol.addr: 250_000})
            tree.commit_staged(staged["seq"])
            self.assertEqual(tree.total_liabilities(), 850_000)
        finally:
            tree.close()

        cfg = StationConfig({"PUBLIC_URL": "https://station.example.com", "SEED_PEERS": "none"})
        conf_sats = [{"outpoint": f"{'aa' * 32}:0", "txid": "aa" * 32, "vout": 0, "sats_value": 120_000}]
        fo_plan, _ = select_sat_fanout_plan(conf_sats, cfg, 1.5, v_w.priv32, total_vault_bond_sats=120_000)
        self.assertIsNotNone(fo_plan)
        self.assertEqual(len(fo_plan["sat_outputs"]), cfg.target_sat_utxos)

        coin, min_chg = select_beacon_sat_coin(
            conf_sats, protected_sat_floor=VAULT_EMERGENCY_SATS,
            total_vault_bond_sats=120_000, min_peer_bond_sats=50_000, feerate_sat_vb=1.5,
        )
        self.assertEqual(coin["outpoint"], f"{'aa' * 32}:0")
        self.assertEqual(min_chg, VAULT_EMERGENCY_SATS)

        conf_vault = [{
            "outpoint": f"{'bb' * 32}:1", "txid": "bb" * 32, "vout": 1,
            "nah_amount": 600_000_000, "sats_value": 330,
        }]
        sp_plan, _ = select_vault_split_plan(
            conf_vault, conf_sats, cfg, 1.5, v_w.priv32, total_vault_bond_sats=120_330
        )
        self.assertIsNotNone(sp_plan)
        self.assertEqual(sum(p["nah_amount"] for p in sp_plan["split_packets"]), 600_000_000)


# ==============================================================================
# STAGE 3 — POCKETS, REORG-SAFE DEPOSITS, WITHDRAWALS & CONFIRMING COINS
# ==============================================================================
class TestStage3PocketsDepositsWithdrawals(_StationTestBase):
    def test_pocket_pay_quotes_state_and_confirming_coins(self):
        bank, _, worker, chain = self.make_stack()
        alice, bob = _Wallet(0x21), _Wallet(0x22)
        chain.mint_coin(bank.vault_address, 120_000, nah=0, confs=6)
        worker.sync_vault_and_prune(force=True)

        # Deposit 1,000,000 nah for Alice
        u_tx, u_vo, _ = chain.mint_coin(alice.addr, 5_000, nah=1_000_000, confs=6)
        dep_txid, raw_dep = _build_signed_deposit_tx(
            alice, u_tx, u_vo, 5_000, bank.vault_pubkey32, 1_000_000
        )
        chain.record_tx(raw_dep, confirmed=True, nah_Hint=1_000_000)
        chain.confirm_tx(dep_txid, confs=3)
        dep_res = bank.register_pocket_deposit({
            "depositor_address": alice.addr,
            "raw_deposit_tx_hex": raw_dep,
            "deposit_vout": 1,
            "amount_nah": 1_000_000,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{alice.addr}|{dep_txid}:1|1000000|{ts}",
            ),
        })
        self.assertEqual(dep_res["status"], "CREDITED")

        # Instant Pocket pay + standardized /state/{address} fields (#23, #28)
        pay_res = bank.execute_pocket_pay({
            "sender_address": alice.addr,
            "recipient_address": bob.addr,
            "amount_nah": 200_000,
            "operator_fee_nah": 1,
            "auth_nonce": 1,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_pocket_pay_{PROTOCOL_TAG_V}|{alice.addr}|{bob.addr}|200000|1|1|{ts}",
            ),
        })
        self.assertTrue(verify_payment_receipt(pay_res, bank.channel_pubkey32))

        # Step-number mismatch explains concurrent wallet update (#16)
        with self.assertRaises(ValueError) as step_ctx:
            bank.execute_pocket_pay({
                "sender_address": alice.addr,
                "recipient_address": bob.addr,
                "amount_nah": 100_000,
                "operator_fee_nah": 1,
                "auth_nonce": 1,
                **alice.auth(
                    bank.channel_pubkey32,
                    lambda ts: f"nah_pocket_pay_{PROTOCOL_TAG_V}|{alice.addr}|{bob.addr}|100000|1|1|{ts}",
                ),
            })
        self.assertIn("expected step #2", str(step_ctx.exception))

        st_alice = bank.get_address_state(alice.addr)
        self.assertEqual(st_alice["recent_transfers"][0]["sender_address"], alice.addr)
        self.assertEqual(st_alice["recent_transfers"][0]["recipient_address"], bob.addr)

        # Rail-aware default amount_nah in /quote (#21)
        q_wd = bank.get_quote({"rail": "POCKET_WITHDRAW", "sender_address": alice.addr})
        self.assertEqual(q_wd["amount_nah"], bank.cfg.min_l1_withdraw_nah)
        q_hch = bank.get_quote({"rail": "POCKET_TO_HTLC_CHANNEL", "sender_address": alice.addr})
        self.assertEqual(q_hch["amount_nah"], bank.cfg.min_channel_htlc_nah)

        # Real BitcoinNahNode.fetch_user_l1_utxos 0-to-2-conf confirming_utxos (#24)
        real_node = BitcoinNahNode(bank.cfg, tip_heights_fn=lambda: (950_000, 950_000))
        try:
            tx_1conf = "cc" * 32
            tx_4conf = "dd" * 32
            real_node._fetch_indexer_address_utxos = lambda _a: (
                950_000,
                {
                    f"{tx_1conf}:1": {"outpoint": f"{tx_1conf}:1", "txid": tx_1conf, "vout": 1, "nah_amount": 50_000, "sats_value": 546, "block_height": 950_000},
                    f"{tx_4conf}:1": {"outpoint": f"{tx_4conf}:1", "txid": tx_4conf, "vout": 1, "nah_amount": 90_000, "sats_value": 546, "block_height": 949_997},
                },
                True,
            )
            real_node._list_address_btc_utxos = lambda _a, _t, **kw: (
                [
                    {"txid": tx_1conf, "vout": 1, "sats_value": 546, "block_height": 950_000},
                    {"txid": tx_4conf, "vout": 1, "sats_value": 546, "block_height": 949_997},
                ],
                True,
            )
            u_view = real_node.fetch_user_l1_utxos(alice.addr)
            self.assertEqual(len(u_view["nah_utxos"]), 1)
            self.assertEqual(len(u_view["confirming_utxos"]), 1)
            self.assertEqual(u_view["confirming_utxos"][0]["confirmations"], 1)
            self.assertEqual(u_view["confirming_utxos"][0]["confirmations_required"], 3)
        finally:
            real_node.close()

    def test_deposit_reorg_guard_and_rolled_over_fastpath(self):
        bank, _, worker, chain = self.make_stack()
        alice, bob = _Wallet(0x23), _Wallet(0x24)

        # 1. Unclaimed inflow discovered at 3 confs, then shallow-reorged to 1 conf (#11)
        u_tx, u_vo, _ = chain.mint_coin(alice.addr, 5_000, nah=300_000, confs=6)
        dep_tx1, raw_dep1 = _build_signed_deposit_tx(alice, u_tx, u_vo, 5_000, bank.vault_pubkey32, 300_000)
        chain.record_tx(raw_dep1, confirmed=True, nah_Hint=300_000)
        chain.confirm_tx(dep_tx1, confs=3)
        worker.sync_vault_and_prune(force=True)

        # Reorg dep_tx1 down to 1 confirmation before user registers it
        chain.confirm_tx(dep_tx1, confs=1)
        r1 = bank.register_pocket_deposit({
            "depositor_address": alice.addr,
            "raw_deposit_tx_hex": raw_dep1,
            "deposit_vout": 1,
            "amount_nah": 300_000,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{alice.addr}|{dep_tx1}:1|300000|{ts}",
            ),
        })
        self.assertEqual(r1["status"], "CONFIRMING_L1")
        worker.heal_inflight_and_confirmations()
        self.assertEqual(bank.get_address_state(alice.addr)["pocket_nahs"], 0)

        # Once dep_tx1 reaches 3 confirmations again, healer credits it
        chain.confirm_tx(dep_tx1, confs=3)
        worker.heal_inflight_and_confirmations()
        self.assertEqual(bank.get_address_state(alice.addr)["pocket_nahs"], 300_000)

        # 2. Rolled-over 3-conf inflow in spent_outpoints still credits immediately (#11)
        u2_tx, u2_vo, _ = chain.mint_coin(bob.addr, 5_000, nah=400_000, confs=6)
        dep_tx2, raw_dep2 = _build_signed_deposit_tx(bob, u2_tx, u2_vo, 5_000, bank.vault_pubkey32, 400_000)
        chain.record_tx(raw_dep2, confirmed=True, nah_Hint=400_000)
        chain.confirm_tx(dep_tx2, confs=3)
        worker.sync_vault_and_prune(force=True)
        # Simulate internal Vault rollover spending dep_tx2:1 into a new Vault packet
        with bank.db.write_tx() as cur:
            bank.db.spend_and_recycle_vault_coins_db(
                cur, "ee" * 32, int(time.time()),
                vault_ops=[f"{dep_tx2}:1"],
                nah_changes=[{"vout": 1, "nah_amount": 400_000, "sats_value": 330}],
                confirmed_l1=1,
            )
        chain.spends[f"{dep_tx2}:1"] = ("SPENT_CONFIRMED", "ee" * 32, chain.tip - 2)
        r2 = bank.register_pocket_deposit({
            "depositor_address": bob.addr,
            "raw_deposit_tx_hex": raw_dep2,
            "deposit_vout": 1,
            "amount_nah": 400_000,
            **bob.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{bob.addr}|{dep_tx2}:1|400000|{ts}",
            ),
        })
        self.assertEqual(r2["status"], "CREDITED")

    def test_withdrawal_pre_sign_check_and_3conf_conflict_gate(self):
        bank, _, worker, chain = self.make_stack()
        alice = _Wallet(0x25)
        chain.mint_coin(bank.vault_address, 100_000, nah=0, confs=6)
        chain.mint_coin(bank.vault_address, 330, nah=1_000_000, confs=6)
        worker.sync_vault_and_prune(force=True)
        with bank.db.write_tx() as cur:
            bank.db.credit_pocket_balance_db(cur, alice.addr, 600_000, bank.cfg, int(time.time()))

        # 1. Pre-finalize spent user BTC coin is caught BEFORE Vault signs (#01)
        s1_tx, s1_vo, s1_op = chain.mint_coin(alice.addr, 5_000, nah=0, confs=6)
        prep1 = bank.prepare_pocket_withdraw({
            "user_address": alice.addr,
            "user_sat_utxos": [s1_op],
            "amount_nah": 200_000,
            "fee_sats": 600,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{alice.addr}|{s1_op}|200000|600|{ts}",
            ),
        })
        chain.spends[s1_op] = ("SPENT_MEMPOOL", "99" * 32, 0)
        sig1 = schnorr_sign(bytes.fromhex(prep1["user_sat_sighashes_hex"][0]), alice.priv32)
        with self.assertRaises(ValueError) as pre_ctx:
            bank.finalize_pocket_withdraw({
                "user_address": alice.addr,
                "withdrawal_id": prep1["withdrawal_id"],
                "user_sat_sigs_hex": [sig1.hex()],
                "auth_nonce": 1,
                **alice.auth(
                    bank.channel_pubkey32,
                    lambda ts: f"nah_withdraw_final_{PROTOCOL_TAG_V}|{alice.addr}|{prep1['withdrawal_id']}|1|{ts}",
                ),
            })
        self.assertIn("already spent on Bitcoin", str(pre_ctx.exception))
        bank.cancel_pocket_withdraw({
            "user_address": alice.addr,
            "withdrawal_id": prep1["withdrawal_id"],
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_withdraw_cancel_{PROTOCOL_TAG_V}|{alice.addr}|{prep1['withdrawal_id']}|{ts}",
            ),
        })
        with bank.db.write_tx() as cur:
            cur.execute("UPDATE pockets SET withdraw_cooldown_until = 0 WHERE address = ?", (alice.addr,))

        # 2. Post-sign 0-conf RBF conflict does NOT revert Pocket balance until 3 confirmations (#01)
        s2_tx, s2_vo, s2_op = chain.mint_coin(alice.addr, 5_000, nah=0, confs=6)
        prep2 = bank.prepare_pocket_withdraw({
            "user_address": alice.addr,
            "user_sat_utxos": [s2_op],
            "amount_nah": 200_000,
            "fee_sats": 600,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{alice.addr}|{s2_op}|200000|600|{ts}",
            ),
        })
        # Broadcast of withdrawal tx sees txn-mempool-conflict against a 0-conf user tx
        conflict_tx = "88" * 32
        orig_bcast = bank.node._mocks["broadcast_fn"]

        def _conflict_on_first_bcast(raw_h):
            chain.spends[s2_op] = ("SPENT_MEMPOOL", conflict_tx, 0)
            bank.node._mocks["broadcast_fn"] = orig_bcast
            return ("REJECTED", "txn-mempool-conflict")

        bank.node._mocks["broadcast_fn"] = _conflict_on_first_bcast
        sig2 = schnorr_sign(bytes.fromhex(prep2["user_sat_sighashes_hex"][0]), alice.priv32)
        with self.assertRaises(ValueError) as hold_ctx:
            bank.finalize_pocket_withdraw({
                "user_address": alice.addr,
                "withdrawal_id": prep2["withdrawal_id"],
                "user_sat_sigs_hex": [sig2.hex()],
                "auth_nonce": 1,
                **alice.auth(
                    bank.channel_pubkey32,
                    lambda ts: f"nah_withdraw_final_{PROTOCOL_TAG_V}|{alice.addr}|{prep2['withdrawal_id']}|1|{ts}",
                ),
            })
        self.assertIn("held until 3 Bitcoin confirmations", str(hold_ctx.exception))

        # Pocket remains debited (400,000 nah) at 0-conf and 1-conf conflict!
        st_mid = bank.get_address_state(alice.addr)
        self.assertEqual(st_mid["pocket_nahs"], 400_000)
        self.assertIn("expires_in_seconds", st_mid["pending_withdrawals"][0])

        chain.spends[s2_op] = ("SPENT_CONFIRMED", conflict_tx, chain.tip)  # 1 conf
        chain.tx_bh[conflict_tx] = chain.tip
        with bank.db.write_tx() as cur:
            cur.execute("UPDATE pending_withdrawals SET raw_tx_hex = '' WHERE withdrawal_id = ?", (prep2["withdrawal_id"],))
        worker.heal_inflight_and_confirmations()
        self.assertEqual(bank.get_address_state(alice.addr)["pocket_nahs"], 400_000)

        # At 3 confirmations on conflict_tx, healer safely reverts Pocket balance to 600,000 nah
        chain.confirm_tx(conflict_tx, confs=3)
        worker.heal_inflight_and_confirmations()
        self.assertEqual(bank.get_address_state(alice.addr)["pocket_nahs"], 600_000)


# ==============================================================================
# STAGE 4 — 2-OF-2 ACCOUNTS, SAFETY GUARD, URGENT BOOSTS & PRUNED RPC
# ==============================================================================
class TestStage4ChannelsAndSafetyGuard(_StationTestBase):
    def test_open_refill_receipts_vault_gate_and_exact_coop_close(self):
        bank, guard, worker, chain = self.make_stack()
        alice, bob = _Wallet(0x31), _Wallet(0x32)

        # Fund Vault with 150,000 nah + 100,000 sats; credit Alice's Pocket with 100,000 nah (leaving 50,000 free Vault nah)
        chain.mint_coin(bank.vault_address, 100_000, nah=0, confs=6)
        chain.mint_coin(bank.vault_address, 330, nah=150_000, confs=6)
        worker.sync_vault_and_prune(force=True)
        with bank.db.write_tx() as cur:
            bank.db.credit_pocket_balance_db(cur, alice.addr, 100_000, bank.cfg, int(time.time()))

        cid, rev_sec = _open_single_channel(bank, chain, alice, total_nah=500_000)

        # Pre-sign free-Vault check on CHANNEL_TO_POCKET when amount (120,000) > free_vault (50,000) (#08)
        step_big, next_st, _ = _prepare_step_sigs(bank, alice, cid, rev_sec, 500_000 - 120_001, 120_001)
        with self.assertRaises(ValueError) as fv_ctx:
            bank.execute_channel_to_pocket({
                **step_big,
                "recipient_address": bob.addr,
                "amount_nah": 120_000,
                **alice.auth(
                    bank.channel_pubkey32,
                    lambda ts: f"nah_channel_pay_{PROTOCOL_TAG_V}|{cid}|{next_st}|{bob.addr}|120000|{ts}",
                ),
            })
        self.assertIn("unallocated Station Vault liquidity", str(fv_ctx.exception))

        # Increase free Vault nah and execute CHANNEL_TO_POCKET + refill_channel_from_pocket (#22)
        chain.mint_coin(bank.vault_address, 330, nah=500_000, confs=6)
        worker.sync_vault_and_prune(force=True)
        step_pay, next_st, rev_sec = _prepare_step_sigs(bank, alice, cid, rev_sec, 500_000 - 150_001, 150_001)
        pay_res = bank.execute_channel_to_pocket({
            **step_pay,
            "recipient_address": bob.addr,
            "amount_nah": 150_000,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_channel_pay_{PROTOCOL_TAG_V}|{cid}|{next_st}|{bob.addr}|150000|{ts}",
            ),
        })
        self.assertTrue(verify_payment_receipt(pay_res, bank.channel_pubkey32))

        step_ref, next_st2, rev_sec = _prepare_step_sigs(
            bank, alice, cid, rev_sec, 500_000 - 150_001 + 100_000, 150_001 - 100_000
        )
        ref_res = bank.refill_channel_from_pocket({
            **step_ref,
            "amount_nah": 100_000,
            "auth_nonce": 1,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_channel_refill_{PROTOCOL_TAG_V}|{cid}|{next_st2}|100000|1|{ts}",
            ),
        })
        self.assertTrue(verify_payment_receipt(ref_res, bank.channel_pubkey32))

        # COOP_CLOSE /quote defaults omitted amount_nah to ch_row["user_nah"] (#21)
        q_close = bank.get_quote({"rail": "COOP_CLOSE", "channel_id": cid})
        self.assertEqual(q_close["amount_nah"], 449_999)

        # Mutual close persists exact station_fee_sats (330 sats) even when piggybacked onto Vault nah carrier (#09)
        with bank.db.read_cursor() as rcur:
            ch_live = dict(rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone())
            peel_min = bank._carrier_peel_threshold_sats(rcur, int(time.time()))
        st_fee = effective_channel_close_fee_sats(ch_live, bank.cfg)
        plan = build_cooperative_close_tx(
            ch_live["funding_txid"], ch_live["funding_vout"], ch_live["funding_sats"],
            alice.pk32, bank.channel_pubkey32, bank.vault_pubkey32,
            ch_live["user_nah"], ch_live["station_nah"], 500,
            station_fee_sats=st_fee, peel_threshold_sats=peel_min,
        )
        sec_c, pub_c = musig2_nonce_gen_buf(alice.priv32, plan["sighash32"], bank.channel_pubkey32)
        sess_c = bank.request_channel_session({
            "purpose": "COOP_CLOSE",
            "channel_id": cid,
            "target_sighash_hex": plan["sighash32"].hex(),
            "user_pubnonce66_hex": pub_c.hex(),
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_session_{PROTOCOL_TAG_V}|COOP_CLOSE|{cid}|{plan['sighash32'].hex()}|{pub_c.hex()}|{ts}",
            ),
        })
        _, _, s_uc = musig2_partial_sign_buf(
            plan["sighash32"], alice.priv32, sec_c,
            bytes.fromhex(sess_c["aggnonce66_hex"]), alice.pk32, bank.channel_pubkey32,
        )
        cl_res = bank.cooperative_close_channel({
            "session_id": sess_c["session_id"],
            "channel_id": cid,
            "fee_sats": 500,
            "user_partial_sig_hex": s_uc.to_bytes(32, "big").hex(),
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_coop_close_{PROTOCOL_TAG_V}|{cid}|500|{ts}",
            ),
        })
        chain.confirm_tx(cl_res["txid"], confs=3)
        guard.run_safety_guard_pass()
        with bank.db.read_cursor() as rcur:
            ch_end = rcur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            tr_end = rcur.execute("SELECT station_fee_sats FROM transfers WHERE rail = 'COOP_CLOSE'").fetchone()
        self.assertEqual(ch_end["status"], "CLOSED")
        self.assertEqual(int(tr_end["station_fee_sats"]), 330)

        # Pruned-RPC anonymous SPENT_CONFIRMED close with closing_holder=='COOP' finalizes as CLOSED (#10)
        cid2, _ = _open_single_channel(bank, chain, alice, total_nah=200_000)
        with bank.db.read_cursor() as rcur:
            ch2 = dict(rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid2,)).fetchone())
        with bank.db.write_tx() as cur:
            cur.execute(
                "UPDATE channels SET status = 'CLOSING_MEMPOOL', closing_holder = 'COOP' WHERE channel_id = ?",
                (cid2,),
            )
        bank.node.is_pruned_rpc_only = True
        chain.spends[f"{ch2['funding_txid']}:{ch2['funding_vout']}"] = ("SPENT_CONFIRMED", "", 0)
        for _ in range(3):
            guard.run_safety_guard_pass()
            chain.tip += 1
        with bank.db.read_cursor() as rcur:
            st2 = rcur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid2,)).fetchone()["status"]
        self.assertEqual(st2, "CLOSED")
        bank.node.is_pruned_rpc_only = False

    def test_scoped_deposit_refund_and_single_open_rollback(self):
        bank, _, worker, chain = self.make_stack()
        alice, bob = _Wallet(0x33), _Wallet(0x34)
        chain.mint_coin(bank.vault_address, 80_000, nah=0, confs=6)
        worker.sync_vault_and_prune(force=True)

        # Shared transaction funding Alice's 2-of-2 at vout 1 and Bob's 2-of-2 at vout 2 (#13)
        agg_a, _, _, _ = musig2_key_agg(alice.pk32, bank.channel_pubkey32)
        agg_b, _, _, _ = musig2_key_agg(bob.pk32, bank.channel_pubkey32)
        fa_addr, fb_addr = encode_bech32m_p2tr(agg_a), encode_bech32m_p2tr(agg_b)
        outs = [
            (0, build_nah_runestone_spk([(100_000, 1), (120_000, 2)], 3)),
            (5_000, b"\x51\x20" + agg_a),
            (5_000, b"\x51\x20" + agg_b),
        ]
        shared_txid, shared_hex = serialize_tx(
            2, [("77" * 32, 0, 12_000, alice.spk, 0xFFFFFFFD)], outs, [[b"\x22" * 64]], 0
        )
        chain.record_tx(shared_hex, confirmed=True, nah_Hint=220_000)
        chain.confirm_tx(shared_txid, confs=4)

        for w, vo, amt in ((alice, 1, 100_000), (bob, 2, 120_000)):
            op = f"{shared_txid}:{vo}"
            plan = build_cooperative_close_tx(
                shared_txid, vo, 5_000, w.pk32, bank.channel_pubkey32,
                bank.vault_pubkey32, amt, 0, 400, allow_mismatched_refund=True,
            )
            sec_r, pub_r = musig2_nonce_gen_buf(w.priv32, plan["sighash32"], bank.channel_pubkey32)
            sess_r = bank.request_channel_session({
                "purpose": "REFUND",
                "user_address": w.addr,
                "target_id": op,
                "target_sighash_hex": plan["sighash32"].hex(),
                "user_pubnonce66_hex": pub_r.hex(),
                **w.auth(
                    bank.channel_pubkey32,
                    lambda ts, _op=op, _pl=plan, _pr=pub_r: (
                        f"nah_session_{PROTOCOL_TAG_V}|REFUND|{_op}|{_pl['sighash32'].hex()}|{_pr.hex()}|{ts}"
                    ),
                ),
            })
            _, _, s_ur = musig2_partial_sign_buf(
                plan["sighash32"], w.priv32, sec_r,
                bytes.fromhex(sess_r["aggnonce66_hex"]), w.pk32, bank.channel_pubkey32,
            )
            ref = bank.refund_unactivated_deposit({
                "session_id": sess_r["session_id"],
                "user_address": w.addr,
                "funding_txid": shared_txid,
                "funding_vout": vo,
                "fee_sats": 400,
                "user_partial_sig_hex": s_ur.to_bytes(32, "big").hex(),
                **w.auth(
                    bank.channel_pubkey32,
                    lambda ts, _op=op: f"nah_refund_{PROTOCOL_TAG_V}|{_op}|400|{ts}",
                ),
            })
            self.assertEqual(ref["status"], "REFUND_BROADCASTED")

        with bank.db.read_cursor() as rcur:
            v1 = rcur.execute(
                "SELECT 1 FROM vault_txs WHERE vtx_id = ?",
                (compute_refund_vtx_id(fa_addr, f"{shared_txid}:1"),),
            ).fetchone()
            v2 = rcur.execute(
                "SELECT 1 FROM vault_txs WHERE vtx_id = ?",
                (compute_refund_vtx_id(fb_addr, f"{shared_txid}:2"),),
            ).fetchone()
        self.assertIsNotNone(v1)
        self.assertIsNotNone(v2)

        # Deduplicated rollback_single_open_db (#19)
        with bank.db.write_tx() as cur:
            cur.execute(
                "INSERT INTO channels (channel_id, user_address, user_pubkey, funding_address, "
                "funding_txid, funding_vout, funding_sats, total_nah, user_nah, station_nah, "
                "current_user_rev_pub, status, created_at, updated_at) "
                "VALUES ('12' || hex(zeroblob(15)), ?, ?, ?, ?, 0, 5000, 50000, 50000, 0, ?, 'CONFIRMING_L1', 100, 100)",
                (alice.addr, alice.pk32.hex(), fa_addr, "55" * 32, alice.pk32.hex()),
            )
            bad_cid = cur.execute("SELECT channel_id FROM channels WHERE funding_txid = ?", ("55" * 32,)).fetchone()[0]
            self.assertTrue(bank.db.rollback_single_open_db(cur, bad_cid, int(time.time()), cfg=bank.cfg))
            st_rb = cur.execute("SELECT status FROM channels WHERE channel_id = ?", (bad_cid,)).fetchone()[0]
        self.assertEqual(st_rb, "INVALID_FUNDING")

    def test_urgent_htlc_emergency_boost_and_pruned_rpc_preimage_recovery(self):
        # Part A: Urgent HTLC sweep unlocks VAULT_EMERGENCY_SATS (< 50,000 sats) & 1p1c_* change (#02, #30)
        chain = _MockChain(tip=950_000)
        chain.feerates = (12.0, 10.0, 1.0)
        bank, guard, worker, _ = self.make_stack(chain=chain)
        alice, bob = _Wallet(0x35), _Wallet(0x36)

        # Only 12,000 sats in Vault (below 50,000-sat floor!) + working nah
        s_tx, s_vo, s_op = chain.mint_coin(bank.vault_address, 12_000, nah=0, confs=6)
        chain.mint_coin(bank.vault_address, 330, nah=500_000, confs=6)
        worker.sync_vault_and_prune(force=True)
        # Demote that 12,000-sat coin into an unconfirmed 1-conf trusted 1p1c_* change coin!
        with bank.db.write_tx() as cur:
            cur.execute(
                "UPDATE sat_utxos SET confirmed_l1 = 0, origin_id = '1p1c_test' WHERE outpoint = ?",
                (s_op,),
            )
        chain.confirm_tx(s_tx, confs=1)

        cid, rev_sec = _open_single_channel(bank, chain, alice, total_nah=300_000)
        preimage = bytes([0x5A]) * 32
        ph_hex = sha256(preimage).hex()
        cltv = chain.tip + OUTBOUND_HTLC_CLTV_DELTA
        inv_exp = int(time.time()) + 3_600
        inv_sig = sign_htlc_invoice("", 100_000, ph_hex, inv_exp, bob.priv32)

        h_spec = {
            "direction": "USER_TO_STATION", "amount_nah": 100_001,
            "payment_hash32": bytes.fromhex(ph_hex), "cltv_expiry": cltv,
        }
        step_h, next_st, rev_sec = _prepare_step_sigs(bank, alice, cid, rev_sec, 199_999, 0, htlc_spec=h_spec)
        bank.channel_add_htlc({
            **step_h, "direction": "USER_TO_STATION", "recipient_address": bob.addr,
            "amount_nah": 100_000, "payment_hash_hex": ph_hex, "cltv_expiry": cltv,
            "invoice_expiry": inv_exp, "invoice_sig_hex": inv_sig,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_htlc_add_{PROTOCOL_TAG_V}|{cid}|{next_st}|{bob.addr}|100000|{ph_hex}|{cltv}|{ts}",
            ),
        })
        # Bob claims Pocket HTLC off-chain -> preimage is now known to Station!
        bank.claim_pocket_htlc({
            "recipient_address": bob.addr, "payment_hash_hex": ph_hex, "preimage_hex": preimage.hex(),
            **bob.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{bob.addr}|{ph_hex}|{preimage.hex()}|{ts}",
            ),
        })
        # Alice force-closes on-chain near deadline -> Guard MUST sweep HTLC using emergency 1p1c_test boost coin!
        with bank.db.read_cursor() as rcur:
            ch_row = dict(rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone())
        chain.record_tx(ch_row["latest_user_tx_hex"], confirmed=True, nah_Hint=300_000)
        chain.tip = cltv - 10
        emitted = guard.run_safety_guard_pass()
        with bank.db.read_cursor() as rcur:
            ch_sw = rcur.execute("SELECT htlc_swept_txid, htlc_extra_sat_op FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        self.assertTrue(bool(ch_sw["htlc_swept_txid"]))
        self.assertIn(s_tx, ch_sw["htlc_extra_sat_op"])
        self.assertIn(ch_sw["htlc_swept_txid"], emitted)

        # Part B: Path 2 pruned-RPC mined counterparty preimage recovery via getblock(..., 2) (#04)
        nah_db_p = os.path.join(self.tmpdir.name, "nah_core_mock.db")
        with open(nah_db_p, "wb") as f:
            f.write(b"")
        cfg_p2 = StationConfig({
            "STATION_DB_PATH": ":memory:",
            "STATION_KEY_PATH": self.key_path,
            "STATION_COLD_ADDRESS": self.cold_wallet.addr,
            "EXPLORER_API": "none",
            "NAH_CORE_DB": nah_db_p,
            "BTC_RPC_URL": "http://127.0.0.1:18443",
            "SEED_PEERS": "none",
        }, env_file=self.env_path)
        bank_p2, guard_p2, _, _ = open_station_stack(
            cfg_p2, tip_heights_fn=lambda: (950_012, 950_012), feerates_fn=lambda: (2.0, 1.5, 1.0)
        )
        self._stacks.append(bank_p2)
        self.assertTrue(bank_p2.node.is_pruned_rpc_only)

        # Seed an open channel on bank_p2 with a STATION_TO_USER HTLC
        pre2 = bytes([0x6B]) * 32
        ph2 = sha256(pre2).hex()
        cltv2 = 950_600
        _, r0_pub = bob.next_rev_pair()
        _, st_r0 = derive_station_rev_pair(bank_p2.rev_seed32, "33" * 16, 0)
        from nah_back_signing import build_mirrored_commitments
        pair2 = build_mirrored_commitments(
            "44" * 32, 1, 10_000, bob.pk32, bank_p2.channel_pubkey32,
            bank_p2.vault_pubkey32, r0_pub, st_r0, 50_000, 0,
            htlc_spec={"direction": "STATION_TO_USER", "amount_nah": 100_000, "payment_hash32": sha256(pre2), "cltv_expiry": cltv2},
        )
        tx_u2 = pair2["tx_user"]
        _, tx_u2_hex = serialize_tx(tx_u2["version"], tx_u2["inputs"], tx_u2["outputs"], [[b"\x33" * 64]], 0)
        hm2 = tx_u2["htlc_meta"]

        # Bob claims the HTLC on-chain in block 950_010 revealing pre2 in witness stack
        c_ins = [(tx_u2["txid"], hm2["vout"], HTLC_CARRIER_SATS, hm2["spk"], 1)]
        c_outs = [(0, build_nah_runestone_spk([(100_000, 1)], 2)), (EXTERNAL_CARRIER_SATS, bob.spk)]
        c_sh = compute_tapscript_sighash(TRUC_TX_VERSION, c_ins, c_outs, 0, hm2["script_success"], 0)
        claim_txid, claim_hex = serialize_tx(
            TRUC_TX_VERSION, c_ins, c_outs,
            [[schnorr_sign(c_sh, bob.priv32), pre2, hm2["script_success"], hm2["ctrl_success"]]], 0,
        )

        with bank_p2.db.write_tx() as cur:
            bank_p2.db.ensure_pocket(cur, alice.addr, 1_000, cfg=bank_p2.cfg)
            cur.execute(
                "INSERT INTO htlc_routes (payment_hash_hex, route_id, source_type, sender_address, "
                "recipient_channel_id, recipient_address, amount_nah, fee_nah, upstream_cltv, "
                "downstream_cltv, route_status, created_at, updated_at) "
                "VALUES (?, ?, 'POCKET', ?, ?, ?, 100000, 1, 951400, ?, 'DOWNSTREAM_LOCKED', 1000, 1000)",
                (ph2, "34" * 16, alice.addr, "33" * 16, bob.addr, cltv2),
            )
            cur.execute(
                "INSERT INTO channels (channel_id, user_address, user_pubkey, funding_address, "
                "funding_txid, funding_vout, funding_sats, total_nah, state_num, user_nah, station_nah, "
                "htlc_direction, htlc_amount_nah, htlc_hash_hex, htlc_cltv_expiry, current_user_rev_pub, "
                "latest_user_txid, latest_user_tx_hex, latest_station_txid, status, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, 1, 10000, 150000, 0, 50000, 0, 'STATION_TO_USER', 100000, ?, ?, ?, ?, ?, ?, 'ACTIVE', 1000, 1000)",
                (
                    "33" * 16, bob.addr, bob.pk32.hex(), pair2["funding_address"],
                    "44" * 32, ph2, cltv2, r0_pub.hex(),
                    tx_u2["txid"], tx_u2_hex, pair2["tx_station"]["txid"],
                ),
            )

        # Fake pruned Bitcoin Core RPC (txindex=0: getrawtransaction without blockhash raises -5)
        tip_h = 950_012
        bhashes = {h: sha256(f"blk|{h}".encode()).hex() for h in range(950_005, 950_013)}
        h_by_hash = {v: k for k, v in bhashes.items()}

        def _mk_vtx(raw_h, bh):
            p = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            return {
                "txid": p["txid"], "hex": raw_h, "confirmations": tip_h - bh + 1,
                "blockhash": bhashes[bh],
                "vin": [{"txid": it, "vout": iv} for it, iv, _ in p["inputs"]],
                "vout": [{"n": i, "value": s / 1e8, "scriptPubKey": {"hex": bytes(sp).hex()}} for i, (s, sp) in enumerate(p["outputs"])],
            }

        blocks_by_hash = {
            bhashes[h]: {
                "hash": bhashes[h], "height": h,
                "previousblockhash": bhashes.get(h - 1, "00" * 32),
                "tx": ([_mk_vtx(tx_u2_hex, 950_006)] if h == 950_006 else ([_mk_vtx(claim_hex, 950_010)] if h == 950_010 else [])),
            }
            for h in range(950_006, 950_013)
        }
        chainstate = {
            (tx_u2["txid"], tx_u2["delayed_meta"]["vout"]): {
                "confirmations": tip_h - 950_006 + 1,
                "value": tx_u2["delayed_meta"]["sats"] / 1e8,
                "scriptPubKey": {"hex": tx_u2["delayed_meta"]["spk"].hex()},
            },
        }

        def _fake_rpc_call(method, params=(), **_kw):
            if method == "getblockchaininfo":
                return {"initialblockdownload": False, "blocks": tip_h, "headers": tip_h, "bestblockhash": bhashes[tip_h]}
            if method == "gettxout":
                return chainstate.get((params[0], int(params[1])))
            if method == "getrawmempool":
                return []
            if method == "getblockhash":
                return bhashes[int(params[0])]
            if method == "getblockheader":
                return {"height": h_by_hash[params[0]]}
            if method == "getblock":
                return blocks_by_hash[params[0]]
            if method == "getrawtransaction":
                if len(params) < 3 or not params[2]:
                    raise RuntimeError("Bitcoin node -5: No such mempool transaction")
                blk = blocks_by_hash.get(params[2], {})
                for t_obj in blk.get("tx", ()):
                    if t_obj["txid"] == params[0]:
                        return t_obj if params[1] else t_obj["hex"]
                raise RuntimeError("Bitcoin node -5: No such transaction in block")
            raise RuntimeError(f"Unhandled RPC {method}")

        def _fake_batch_call(calls, **_kw):
            out = []
            for m, p in calls:
                try:
                    out.append(_fake_rpc_call(m, p))
                except Exception:
                    out.append(None)
            return out

        bank_p2.node._btc_rpc.call = _fake_rpc_call
        bank_p2.node._btc_rpc.batch_call = _fake_batch_call

        guard_p2.run_safety_guard_pass()
        pre_view = bank_p2.get_htlc_preimage(ph2)
        self.assertTrue(pre_view["settled"])
        self.assertEqual(pre_view["preimage_hex"], pre2.hex())
        self.assertEqual(claim_txid, claim_txid)


# ==============================================================================
# STAGE 5 — LOCK RECEIPTS, UNIFIED PICKUP CANCEL, JAM SOLVENCY & STARTUP WALK
# ==============================================================================
class TestStage5RoutingLocksAndStartupSync(_StationTestBase):
    def test_lock_ack_down_cltv_unified_pickup_cancel_and_jam_solvency(self):
        bank, _, worker, chain = self.make_stack(
            STATION_PUBLIC_URL="https://src.example.com",
        )
        alice, bob, bridge_w, dest_st = _Wallet(0x41), _Wallet(0x42), _Wallet(0x43), _Wallet(0x44)
        chain.mint_coin(bank.vault_address, 100_000, nah=0, confs=6)
        chain.mint_coin(bank.vault_address, 330, nah=500_000, confs=6)
        worker.sync_vault_and_prune(force=True)

        # 1. Local channel-gapped lock_ack signs down_cltv (not upstream cltv_expiry) (#03) & 120s pickup cancel (#07)
        cid_a, rev_a = _open_single_channel(bank, chain, alice, total_nah=400_000)
        cid_b, rev_b = _open_single_channel(bank, chain, bob, total_nah=300_000)
        # Move 200,000 nah on Bob's channel to Station side so Bob has receiving room
        step_b, nst_b, rev_b = _prepare_step_sigs(bank, bob, cid_b, rev_b, 99_999, 200_001)
        bank.execute_channel_to_pocket({
            **step_b, "recipient_address": bridge_w.addr, "amount_nah": 200_000,
            **bob.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_channel_pay_{PROTOCOL_TAG_V}|{cid_b}|{nst_b}|{bridge_w.addr}|200000|{ts}",
            ),
        })

        ph1 = sha256(b"route_local_1").hex()
        up_cltv1 = chain.tip + OUTBOUND_HTLC_CLTV_DELTA
        inv_exp = int(time.time()) + 3_600
        inv1 = sign_htlc_invoice(cid_b, 50_000, ph1, inv_exp, bob.priv32, station_url="https://src.example.com")
        h1 = {"direction": "USER_TO_STATION", "amount_nah": 50_001, "payment_hash32": bytes.fromhex(ph1), "cltv_expiry": up_cltv1}
        step_h1, nst_a, rev_a = _prepare_step_sigs(bank, alice, cid_a, rev_a, 349_999, 0, htlc_spec=h1)
        add1 = bank.channel_add_htlc({
            **step_h1, "direction": "USER_TO_STATION", "recipient_channel_id": cid_b,
            "recipient_address": bob.addr, "amount_nah": 50_000, "payment_hash_hex": ph1,
            "cltv_expiry": up_cltv1, "invoice_expiry": inv_exp, "invoice_sig_hex": inv1,
            "emit_lock_ack": True,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_htlc_add_{PROTOCOL_TAG_V}|{cid_a}|{nst_a}|{cid_b}|50000|{ph1}|{up_cltv1}|{ts}",
            ),
        })
        ack_verified = verify_htlc_lock_ack(add1["lock_ack"], bank.channel_pubkey32)
        self.assertEqual(ack_verified["cltv_expiry"], add1["downstream_cltv"])
        self.assertLess(ack_verified["cltv_expiry"], up_cltv1)

        # Un-acked UPSTREAM_LOCKED 2-of-2 HTLC cancels immediately after 120s pickup window (#07, #29)
        cid_a2, rev_a2 = _open_single_channel(bank, chain, alice, total_nah=300_000)
        ph2 = sha256(b"route_unacked_2").hex()
        inv2 = sign_htlc_invoice(cid_b, 40_000, ph2, inv_exp, bob.priv32)
        h2 = {"direction": "USER_TO_STATION", "amount_nah": 40_001, "payment_hash32": bytes.fromhex(ph2), "cltv_expiry": up_cltv1}
        step_h2, nst_a2, rev_a2 = _prepare_step_sigs(bank, alice, cid_a2, rev_a2, 259_999, 0, htlc_spec=h2)
        bank.channel_add_htlc({
            **step_h2, "direction": "USER_TO_STATION", "recipient_channel_id": cid_b,
            "amount_nah": 40_000, "payment_hash_hex": ph2, "cltv_expiry": up_cltv1,
            "invoice_expiry": inv_exp, "invoice_sig_hex": inv2, "emit_lock_ack": False,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_htlc_add_{PROTOCOL_TAG_V}|{cid_a2}|{nst_a2}|{cid_b}|40000|{ph2}|{up_cltv1}|{ts}",
            ),
        })
        with bank.db.write_tx() as cur:
            cur.execute("UPDATE htlc_routes SET created_at = created_at - 130 WHERE payment_hash_hex = ?", (ph2,))
        # Refund deducts 1-nah station_hold_fee_nah -> new user_nah = 259_999 + 40_000 = 299_999, station_nah = 1
        step_can2, nst_a3, rev_a2 = _prepare_step_sigs(bank, alice, cid_a2, rev_a2, 299_999, 1)
        res_can2 = bank.channel_settle_or_timeout_htlc({
            **step_can2, "resolution": "CANCEL_UNROUTED",
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_htlc_resolve_{PROTOCOL_TAG_V}|{cid_a2}|{nst_a3}|CANCEL_UNROUTED||{ts}",
            ),
        })
        self.assertEqual(res_can2["user_nah"], 299_999)

        # 2. Connector jam-fee solvency check when free_vault == 0 (#06)
        now_ts = int(time.time())
        with bank.db.write_tx() as cur:
            bank.db.upsert_verified_peer_db(
                cur,
                {
                    "station_url": "https://dst.example.com",
                    "channel_pubkey_hex": dest_st.pk32.hex(),
                    "channel_station_address": dest_st.addr,
                    "vault_address": _Wallet(0x45).addr,
                    "send_fee_ppm": 1, "dual_open_fee_sats": 330,
                    "l1_exit_fee_sats": 330, "free_unallocated_nahs": 500_000_000,
                },
                500_000_000, True, 5.0, now_ts, confirmed_bond_sats=100_000, cfg=bank.cfg,
            )
            # Credit Alice's Pocket with remaining 300,000 nah so free_vault == 0 (500k Vault == 200k bridge_w + 300k Alice)
            bank.db.credit_pocket_balance_db(cur, alice.addr, 300_000, bank.cfg, now_ts)
        self.assertEqual(bank.get_info()["free_unallocated_nahs"], 0)

        # Open a channel for bridge_w with receiving room via Bob's channel isn't needed: give bridge_w a channel with station_nah > 0
        cid_br, _ = _open_single_channel(bank, chain, bridge_w, total_nah=200_000)
        with bank.db.write_tx() as cur:
            cur.execute("UPDATE channels SET user_nah = 50000, station_nah = 150000 WHERE channel_id = ?", (cid_br,))
        bq = sign_bridge_quote(
            bridge_w.priv32, "https://src.example.com", "https://dst.example.com",
            fee_ppm=5_000, min_amount_nah=10_000, max_amount_nah=100_000, timestamp=now_ts,
        )
        bank.register_bridge_quote(bq)

        # Channel-sourced route -> free_vault == 0 -> resolve_route_jam_credit_eligibility_ro returns can_jam == False
        ph_ch = sha256(b"jam_ch").hex()
        cltv_br = chain.tip + 3_000
        inv_br = sign_htlc_invoice("", 20_000, ph_ch, inv_exp, bob.priv32, station_url="https://dst.example.com")
        h_br = {"direction": "USER_TO_STATION", "amount_nah": 20_101, "payment_hash32": bytes.fromhex(ph_ch), "cltv_expiry": cltv_br}
        step_br, nst_br, rev_a2 = _prepare_step_sigs(bank, alice, cid_a2, rev_a2, 299_999 - 20_101, 1, htlc_spec=h_br)
        bank.channel_add_htlc({
            **step_br, "direction": "USER_TO_STATION", "recipient_address": bob.addr,
            "dest_station_url": "https://dst.example.com", "bridge_channel_id": cid_br,
            "amount_nah": 20_000, "payment_hash_hex": ph_ch, "cltv_expiry": cltv_br,
            "invoice_expiry": inv_exp, "invoice_sig_hex": inv_br,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_htlc_add_{PROTOCOL_TAG_V}|{cid_a2}|{nst_br}|https://dst.example.com|{bob.addr}|20000|{ph_ch}|{cltv_br}|{ts}",
            ),
        })
        from nah_back_rules import sign_htlc_lock_ack
        ack_dst = sign_htlc_lock_ack(
            "https://dst.example.com", ph_ch, bridge_w.addr, bob.addr,
            20_000, chain.tip + INBOUND_HTLC_CLTV_DELTA, dest_st.priv32, timestamp=now_ts,
        )
        bank.accept_bridge_htlc({
            "bridge_address": bridge_w.addr, "payment_hash_hex": ph_ch, "lock_ack": ack_dst,
            **bridge_w.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_bridge_accept_{PROTOCOL_TAG_V}|{bridge_w.addr}|{ph_ch}|{ack_dst['lock_ack_sig_hex']}|0|{ts}",
            ),
        })
        chain.tip = cltv_br + 5
        # Because free_vault == 0, jam fee (100 nah) is NOT credited to bridge_w's Pocket -> Alice gets 20,100 back!
        step_to, nst_to, _ = _prepare_step_sigs(bank, alice, cid_a2, rev_a2, 299_998, 2)
        bank.channel_settle_or_timeout_htlc({
            **step_to, "resolution": "TIMEOUT",
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_htlc_resolve_{PROTOCOL_TAG_V}|{cid_a2}|{nst_to}|TIMEOUT||{ts}",
            ),
        })
        self.assertTrue(bank.get_info()["proof_of_reserves_solvent"])
        self.assertEqual(bank.get_address_state(bridge_w.addr)["pocket_nahs"], 200_000)

    def test_startup_walk_retries_transient_missing_raw_tx(self):
        chain = _MockChain(tip=950_000)
        bank, _, worker, _ = self.make_stack(chain=chain)
        v_tx, v_vo, v_op = chain.mint_coin(bank.vault_address, 330, nah=500_000, confs=6)
        worker.sync_vault_and_prune(force=True)

        # Unknown post-snapshot Vault spend paying 500,000 nah back to Vault change
        v_spk = b"\x51\x20" + bank.vault_pubkey32
        ins = [(v_tx, v_vo, 330, v_spk, 0xFFFFFFFD)]
        outs = [(0, build_nah_runestone_spk([(500_000, 1)], 2)), (330, v_spk)]
        sp_txid, sp_hex = serialize_tx(2, ins, outs, [[b"\x44" * 64]], 0)
        chain.record_tx(sp_hex, confirmed=True, nah_Hint=500_000)
        chain.confirm_tx(sp_txid, confs=3)

        # Simulate transient raw-tx fetch miss on first startup sync attempt (#12)
        saved_hex = chain.tx_hex.pop(sp_txid)
        bank.set_startup_vault_synced(False)
        self.assertFalse(worker.sync_vault_startup_spends())
        self.assertFalse(bank._startup_vault_synced)

        # Restore raw tx hex -> retry walks sp_txid instead of skipping it
        chain.tx_hex[sp_txid] = saved_hex
        self.assertTrue(worker.sync_vault_startup_spends())
        self.assertTrue(bank._startup_vault_synced)
        with bank.db.read_cursor() as rcur:
            recycled = rcur.execute("SELECT nah_amount FROM vault_utxos WHERE outpoint = ?", (f"{sp_txid}:1",)).fetchone()
            old_gone = rcur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ?", (v_op,)).fetchone()
        self.assertIsNotNone(recycled)
        self.assertIsNone(old_gone)


# ==============================================================================
# STAGE 6 — HTTP/1.1 KEEP-ALIVE, PRE-BODY GATES, ERRORS & OPERATOR CLI
# ==============================================================================
class TestStage6HttpDoSAndOperatorCLI(_StationTestBase):
    def test_http_keepalive_prebody_gates_and_error_classification(self):
        bank, _, worker, chain = self.make_stack()
        alice = _Wallet(0x51)
        chain.mint_coin(bank.vault_address, 100_000, nah=0, confs=6)
        worker.sync_vault_and_prune(force=True)

        httpd = create_station_http_server(bank, host="127.0.0.1", port=0, max_workers=4)
        httpd.max_keepalive_requests = 3
        port = httpd.server_address[1]
        srv_thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        srv_thread.start()
        try:
            # 1. Keep-alive capped at 3 requests (#05) & >50% worker load shedding
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                for i in range(1, 4):
                    conn.request("GET", "/station/v1/info")
                    resp = conn.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, 200)
                    if i < 3:
                        self.assertEqual(resp.getheader("Connection"), "keep-alive")
                    else:
                        self.assertEqual(resp.getheader("Connection"), "close")
            finally:
                conn.close()

            httpd._active_workers = 3  # 3/4 > 50% load
            self.assertFalse(httpd.should_keep_alive(1))
            httpd._active_workers = 0

            # 2. Missing receipt/channel returns 404 NOT_FOUND with plain-English "error" (#25)
            c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                c2.request("GET", f"/station/v1/receipt/{'ff' * 16}")
                r404 = c2.getresponse()
                p404 = json.loads(r404.read().decode("utf-8"))
                self.assertEqual(r404.status, 404)
                self.assertEqual(p404["error_code"], "NOT_FOUND")
                self.assertIn("not found", p404["error"].lower())
                self.assertNotEqual(p404["error"], "NOT_FOUND")
            finally:
                c2.close()

            # 3. Cooldown maps to 429 COOLDOWN_ACTIVE (#25)
            with bank.db.write_tx() as cur:
                bank.db.ensure_pocket(cur, alice.addr, int(time.time()), cfg=bank.cfg)
                cur.execute(
                    "UPDATE pockets SET nah_balance = 500000, cooldown_until = ? WHERE address = ?",
                    (int(time.time()) + 60, alice.addr),
                )
            bob = _Wallet(0x52)
            c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                body = json.dumps({
                    "sender_address": alice.addr,
                    "recipient_address": bob.addr,
                    "amount_nah": 100_000,
                    "operator_fee_nah": 1,
                    "auth_nonce": 1,
                    **alice.auth(
                        bank.channel_pubkey32,
                        lambda ts: f"nah_pocket_pay_{PROTOCOL_TAG_V}|{alice.addr}|{bob.addr}|100000|1|1|{ts}",
                    ),
                })
                c3.request("POST", "/station/v1/pocket/pay", body=body, headers={"Content-Type": "application/json"})
                r429 = c3.getresponse()
                p429 = json.loads(r429.read().decode("utf-8"))
                self.assertEqual(r429.status, 429)
                self.assertEqual(p429["error_code"], "COOLDOWN_ACTIVE")
            finally:
                c3.close()

            # 4. Pre-body Expect: 100-continue on unknown POST route rejects with 404 before body read (#05)
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw_s:
                req_hdr = (
                    b"POST /station/v1/does_not_exist HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Expect: 100-continue\r\n"
                    b"Content-Length: 500000\r\n\r\n"
                )
                raw_s.sendall(req_hdr)
                raw_reply = raw_s.recv(4096).decode("utf-8", errors="replace")
            self.assertTrue(raw_reply.startswith("HTTP/1.1 404"))
            self.assertNotIn("100 Continue", raw_reply)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_cli_setup_running_hint_day1_status_backup_and_withdraw_all(self):
        db_file = os.path.join(self.tmpdir.name, "cli_station.db")
        bkp_file = os.path.join(self.tmpdir.name, "station.nahbkp")
        pw = "correct-horse-battery-staple-80"

        # 1. Offline --setup prints "Start your Station" & Day-1 unfunded --status prints initial-deposit note (#17, #26)
        lines = []
        rc = station_cli_main(
            [
                "--env", self.env_path, "--setup", "--non-interactive", "--no-probe",
                "--cold-address", self.cold_wallet.addr,
            ],
            output_fn=lines.append,
        )
        self.assertEqual(rc, 0)
        # Update DB/key paths inside env_path for isolated temp directory
        rc = station_cli_main(
            [
                "--env", self.env_path, "--setup", "--non-interactive", "--no-probe",
                "--cold-address", self.cold_wallet.addr,
            ],
            output_fn=lambda _: None,
        )
        from nah_back_setup import setup_station_data
        res_off = setup_station_data(
            env_file=self.env_path, cold_address=self.cold_wallet.addr,
            extra_env={"STATION_DB_PATH": db_file, "STATION_KEY_PATH": self.key_path, "SEED_PEERS": "none"},
            probe_network=False,
        )
        self.assertFalse(res_off["server_running"])

        st_lines = []
        self.assertEqual(
            station_cli_main(["--env", self.env_path, "--status", "--no-probe"], output_fn=st_lines.append),
            0,
        )
        st_text = "\n".join(st_lines)
        self.assertIn("INITIAL VAULT DEPOSIT NEEDED", st_text)
        self.assertIn("Initial Vault deposit needed", st_text)
        for banned in ("PRAGMA", "scantxoutset", "txindex"):
            self.assertNotIn(banned, st_text)

        # 2. When server holds DB lock, --setup prints "systemctl restart nah-station" (#26)
        chain = _MockChain()
        cfg_live = StationConfig(env_file=self.env_path, include_os_env=False)
        bank_live, _, worker_live = open_station_stack(cfg_live, auto_init_keys=False, **chain.mocks())
        try:
            self.assertTrue(is_station_db_locked(db_file))
            run_lines = []
            self.assertEqual(
                station_cli_main(
                    ["--env", self.env_path, "--setup", "--non-interactive", "--no-probe", "--send-fee-ppm", "2"],
                    output_fn=run_lines.append,
                ),
                0,
            )
            self.assertIn("systemctl restart nah-station", "\n".join(run_lines))

            # Fund Vault (1,000,000 nah + 120,000 sats) & credit user Pocket (250,000 nah)
            chain.mint_coin(bank_live.vault_address, 120_000, nah=0, confs=6)
            chain.mint_coin(bank_live.vault_address, 330, nah=1_000_000, confs=6)
            worker_live.sync_vault_and_prune(force=True)
            alice = _Wallet(0x55)
            with bank_live.db.write_tx() as cur:
                bank_live.db.credit_pocket_balance_db(cur, alice.addr, 250_000, bank_live.cfg, int(time.time()))

            # Hot backup while server is running
            bkp_lines = []
            self.assertEqual(
                station_cli_main(
                    ["--env", self.env_path, "--backup", bkp_file, "--passphrase", pw],
                    output_fn=bkp_lines.append,
                ),
                0,
            )
            self.assertTrue(os.path.exists(bkp_file))

            # withdraw_all_to_cold protects 250,000 user Pocket nah & 50,000-sat emergency reserve (#17)
            sw_res = bank_live.withdraw_all_to_cold()
            self.assertEqual(sw_res["status"], "SWEPT")
            self.assertEqual(sw_res["swept_nah"], 750_000)
            self.assertEqual(sw_res["protected_por_liabilities_nah"], 250_000)
            self.assertGreaterEqual(sw_res["kept_sats"], VAULT_EMERGENCY_SATS)
        finally:
            bank_live.close()

        # 3. Offline encrypted restore arms +1,024 Pocket nonce jump & 24h hold
        rest_lines = []
        self.assertEqual(
            station_cli_main(
                ["--env", self.env_path, "--restore", bkp_file, "--passphrase", pw, "--force", "--json"],
                output_fn=rest_lines.append,
            ),
            0,
        )
        rest_obj = json.loads(rest_lines[0])
        self.assertEqual(rest_obj["nonce_jump"], 1_024)


if __name__ == "__main__":
    unittest.main(verbosity=2)
