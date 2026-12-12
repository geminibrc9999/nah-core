#!/usr/bin/env python3
"""
nah_back_test.py (v8.0 — Concise 6-Stage Offline Verification Suite)
Zero-dependency deterministic stdlib test suite covering cryptographic
primitives, ord Runestone tag parity, fee/route rules, MVCC 1-for-1 Sparse
Merkle-Sum proofs, non-cannibalizing Cold sweeps, reorg-safe Pocket deposits
and withdrawals, 2-of-2 accounts, BIP-431-safe Safety Guard sweeps, pruned-RPC
active-chain preimage recovery, topological 4-hop peer Vault bonds, HTTP/1.1
HEAD/proxy/DoS guards, and 0700-isolated operator CLI workflows.
"""

import email.message
import http.client
import json
import os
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
    _encode_leb128, allocate_runestone_nah_outputs, build_nah_runestone_spk,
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
    sign_bridge_quote, sign_htlc_invoice, sign_htlc_lock_ack,
    validate_stateless_pocket_fee_range, verify_htlc_lock_ack,
    verify_payment_receipt,
)
from nah_back_signing import (
    build_cooperative_close_tx, build_mirrored_commitments,
    preview_commitment_sighashes,
)
from nah_back_vault import (
    IncrementalPorMerkleTree, select_beacon_sat_coin, select_cold_sweep_plan,
    select_sat_fanout_plan, select_vault_split_plan,
    verify_por_merkle_sum_proof,
)
from nah_back_network import BitcoinNahNode
from nah_back_setup import (
    StationConfig, is_station_db_locked, render_systemd_service_unit,
    setup_station_data,
)
from nah_back_station import (
    create_station_http_server, main as station_cli_main, open_station_stack,
    resolve_client_ip,
)


# ==============================================================================
# COMPACT OFFLINE TEST HARNESS (WALLETS, IN-MEMORY TIMECHAIN & CEREMONY HELPERS)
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
    """Deterministic offline Bitcoin + nah explorer mock supporting reorgs, mempool & spends."""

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
        prev_bh = int(self.tx_bh.get(txid, 0))
        bh = prev_bh if prev_bh > 0 else (self.tip if confirmed else 0)
        is_conf = (bh > 0)
        self.tx_hex[txid] = raw_hex
        self.tx_bh[txid] = bh
        in_nah = 0
        for in_tx, in_vo, _ in ptx["inputs"]:
            iop = f"{in_tx}:{int(in_vo)}"
            if iop in self.utxos:
                in_nah += int(self.utxos[iop]["nah"])
            self.spends[iop] = ("SPENT_CONFIRMED" if is_conf else "SPENT_MEMPOOL", txid, bh)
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
        bh = (self.tip - int(confs) + 1) if int(confs) > 0 else 0
        self.tx_bh[tl] = bh
        st = "SPENT_CONFIRMED" if bh > 0 else "SPENT_MEMPOOL"
        for op, u in self.utxos.items():
            if op.startswith(f"{tl}:"):
                u["bh"] = bh
        for iop, (_, sp_tx, _) in list(self.spends.items()):
            if sp_tx == tl:
                self.spends[iop] = (st, tl, bh)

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

        def _is_funded_by(tx_low, clean_exp_addr):
            raw_h = self.tx_hex.get(tx_low, "")
            if not raw_h:
                return False
            try:
                ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            except ValueError:
                return False
            for in_tx, in_vo, _ in ptx["inputs"]:
                u = self.utxos.get(f"{in_tx}:{int(in_vo)}")
                if u is not None and u["addr"] == clean_exp_addr:
                    return True
            return False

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
            "is_tx_funded_by_fn": _is_funded_by,
            "fetch_beacons_fn": lambda: [],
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
# STAGE 1 — CRYPTOGRAPHY, ORD RUNESTONE PARITY, RULES & CONFIG GUARDS
# ==============================================================================
class TestStage1FoundationAndRules(unittest.TestCase):
    def test_crypto_musig2_ord_runestones_and_plain_english_errors(self):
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

        # ord Runestone parity: inactive Flag::Terms (2) + Premine tag (6) without Etching is NOT a cenotaph
        rs_payload = b"".join(_encode_leb128(x) for x in (2, 2, 6, 500, 0, RUNE_BLOCK, RUNE_TX, 250_000, 1))
        rs_spk = b"\x6a\x5d" + bytes([len(rs_payload)]) + rs_payload
        outs = [(0, rs_spk), (EXTERNAL_CARRIER_SATS, wa.spk)]
        alloc = allocate_runestone_nah_outputs(outs, input_nah=250_000)
        self.assertEqual(alloc["status"], "OK")
        self.assertEqual(alloc["alloc"], {1: 250_000})

        bad_outs = [(0, b"\x6a\x5d\x02\x00\x01"), (EXTERNAL_CARRIER_SATS, wa.spk)]
        with self.assertRaises(ValueError) as ctx:
            verify_funding_runestone_safe(bad_outs, 1, 100)
        self.assertIn("damaged nah token instruction", str(ctx.exception))
        self.assertNotIn("cenotaph", str(ctx.exception).lower())

    def test_rules_helpers_and_config_bounds(self):
        chg = compute_required_vault_sat_change(
            picked_sats=30_000, usable_sats=60_000,
            protected_sat_floor=VAULT_EMERGENCY_SATS,
            total_vault_bond_sats=75_000, min_peer_bond_sats=65_000,
        )
        self.assertEqual(chg, 20_000)
        self.assertEqual(compute_required_vault_sat_change(10_000, 90_000, VAULT_EMERGENCY_SATS), 0)

        w1, w2 = _Wallet(0x14), _Wallet(0x15)
        op = f"{'ab' * 32}:1"
        self.assertNotEqual(compute_refund_vtx_id(w1.addr, op), compute_refund_vtx_id(w2.addr, op))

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

        with self.assertRaises(ValueError):
            StationConfig({"MIN_TRANSFER_NAH": "5000", "MIN_L1_WITHDRAW_NAH": "1000"})
        with self.assertRaises(ValueError):
            StationConfig({"PROXY_IP_HEADER": "X-Spoofed-Header"})
        with self.assertRaises(ValueError) as fee_ctx:
            validate_stateless_pocket_fee_range(100_000, 99, current_fee_ppm=1)
        self.assertIn("refresh your quote and confirm again", str(fee_ctx.exception))


# ==============================================================================
# STAGE 2 — MVCC 1-FOR-1 SPARSE MERKLE-SUM TREE & NON-CANNIBALIZING TREASURY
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

        # Sat-only Cold sweep when 11-input nah batch < cold_sweep_min_nahs never merges Vault nah packets
        cfg_sw = StationConfig({
            "VAULT_KEEP_NAHS": "0", "COLD_SWEEP_MIN_NAHS": "1000000000",
            "VAULT_KEEP_SATS": "100000", "COLD_SWEEP_MIN_SATS": "25000", "SEED_PEERS": "none",
        })
        small_pkts = [
            {"outpoint": f"{i + 1:064x}:1", "txid": f"{i + 1:064x}", "vout": 1, "nah_amount": 80_000_000, "sats_value": 330}
            for i in range(15)
        ]
        big_sat = [{"outpoint": f"{'ee' * 32}:0", "txid": "ee" * 32, "vout": 0, "sats_value": 160_000}]
        sw_plan, _ = select_cold_sweep_plan(
            small_pkts, big_sat, 0, 0, cfg_sw, 1.5, v_w.priv32, carol.pk32
        )
        self.assertIsNotNone(sw_plan)
        self.assertEqual(sw_plan["swept_nah"], 0)
        self.assertGreaterEqual(sw_plan["swept_sats"], 25_000)
        self.assertEqual(sw_plan["spent_outpoints"], [f"{'ee' * 32}:0"])


# ==============================================================================
# STAGE 3 — POCKETS, REORG-SAFE DEPOSITS, WITHDRAWALS & CONFIRMING COINS
# ==============================================================================
class TestStage3PocketsDepositsWithdrawals(_StationTestBase):
    def test_pocket_pay_quotes_state_and_confirming_coins(self):
        bank, _, worker, chain = self.make_stack()
        alice, bob = _Wallet(0x21), _Wallet(0x22)
        chain.mint_coin(bank.vault_address, 120_000, nah=0, confs=6)
        worker.sync_vault_and_prune(force=True)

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

        q_wd = bank.get_quote({"rail": "POCKET_WITHDRAW", "sender_address": alice.addr})
        self.assertEqual(q_wd["amount_nah"], bank.cfg.min_l1_withdraw_nah)
        q_hch = bank.get_quote({"rail": "POCKET_TO_HTLC_CHANNEL", "sender_address": alice.addr})
        self.assertEqual(q_hch["amount_nah"], bank.cfg.min_channel_htlc_nah)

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

    def test_deposit_reorg_guard_rolled_over_verification_and_lock_release(self):
        bank, _, worker, chain = self.make_stack()
        alice, bob, carol = _Wallet(0x23), _Wallet(0x24), _Wallet(0x26)

        # 1. Unrolled inflow reorged to 1 conf stays CONFIRMING_L1 until 3 confs
        u_tx, u_vo, _ = chain.mint_coin(alice.addr, 5_000, nah=300_000, confs=6)
        dep_tx1, raw_dep1 = _build_signed_deposit_tx(alice, u_tx, u_vo, 5_000, bank.vault_pubkey32, 300_000)
        chain.record_tx(raw_dep1, confirmed=True, nah_Hint=300_000)
        chain.confirm_tx(dep_tx1, confs=3)
        worker.sync_vault_and_prune(force=True)

        chain.confirm_tx(dep_tx1, confs=1)
        r1 = bank.register_pocket_deposit({
            "depositor_address": alice.addr, "raw_deposit_tx_hex": raw_dep1,
            "deposit_vout": 1, "amount_nah": 300_000,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{alice.addr}|{dep_tx1}:1|300000|{ts}",
            ),
        })
        self.assertEqual(r1["status"], "CONFIRMING_L1")
        chain.confirm_tx(dep_tx1, confs=3)
        worker.heal_inflight_and_confirmations()
        self.assertEqual(bank.get_address_state(alice.addr)["pocket_nahs"], 300_000)

        # 2. Rolled-over inflow in spent_outpoints ALSO re-verifies 3-conf finality against shallow reorgs
        u2_tx, u2_vo, _ = chain.mint_coin(bob.addr, 5_000, nah=400_000, confs=6)
        dep_tx2, raw_dep2 = _build_signed_deposit_tx(bob, u2_tx, u2_vo, 5_000, bank.vault_pubkey32, 400_000)
        chain.record_tx(raw_dep2, confirmed=True, nah_Hint=400_000)
        chain.confirm_tx(dep_tx2, confs=3)
        worker.sync_vault_and_prune(force=True)

        with bank.db.write_tx() as cur:
            bank.db.spend_and_recycle_vault_coins_db(
                cur, "ee" * 32, int(time.time()),
                vault_ops=[f"{dep_tx2}:1"],
                nah_changes=[{"vout": 1, "nah_amount": 400_000, "sats_value": 330}],
                confirmed_l1=0,
            )
        # Reorg dep_tx2 to 1 conf with 0-conf spender -> MUST wait in CONFIRMING_L1!
        chain.confirm_tx(dep_tx2, confs=1)
        chain.spends[f"{dep_tx2}:1"] = ("SPENT_MEMPOOL", "ee" * 32, 0)
        r2_reorg = bank.register_pocket_deposit({
            "depositor_address": bob.addr, "raw_deposit_tx_hex": raw_dep2,
            "deposit_vout": 1, "amount_nah": 400_000,
            **bob.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{bob.addr}|{dep_tx2}:1|400000|{ts}",
            ),
        })
        self.assertEqual(r2_reorg["status"], "CONFIRMING_L1")
        worker.heal_inflight_and_confirmations()
        self.assertEqual(bank.get_address_state(bob.addr)["pocket_nahs"], 0)

        # Once spender confirms at 3 confs, healer credits Bob
        chain.spends[f"{dep_tx2}:1"] = ("SPENT_CONFIRMED", "ee" * 32, chain.tip - 2)
        worker.heal_inflight_and_confirmations()
        self.assertEqual(bank.get_address_state(bob.addr)["pocket_nahs"], 400_000)

        # 3. Failed 0-conf deposit immediately releases user_outpoint_locks
        u3_tx, u3_vo, u3_op = chain.mint_coin(carol.addr, 5_000, nah=350_000, confs=6)
        dep_tx3, raw_dep3 = _build_signed_deposit_tx(carol, u3_tx, u3_vo, 5_000, bank.vault_pubkey32, 350_000)
        chain.record_tx(raw_dep3, confirmed=False, nah_Hint=350_000)
        r3 = bank.register_pocket_deposit({
            "depositor_address": carol.addr, "raw_deposit_tx_hex": raw_dep3,
            "deposit_vout": 1, "amount_nah": 350_000,
            **carol.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{carol.addr}|{dep_tx3}:1|350000|{ts}",
            ),
        })
        self.assertEqual(r3["status"], "CONFIRMING_L1")
        chain.evict_tx(dep_tx3)
        chain.reject_next_broadcast = "bad-txns-inputs-missingorspent"
        worker.heal_inflight_and_confirmations()
        avail_ops = [u["outpoint"] for u in bank.get_address_utxos(carol.addr)["nah_utxos"]]
        self.assertIn(u3_op, avail_ops)

    def test_withdrawal_pre_sign_check_and_3conf_conflict_gate(self):
        bank, _, worker, chain = self.make_stack()
        alice = _Wallet(0x25)
        chain.mint_coin(bank.vault_address, 100_000, nah=0, confs=6)
        chain.mint_coin(bank.vault_address, 330, nah=1_000_000, confs=6)
        worker.sync_vault_and_prune(force=True)
        with bank.db.write_tx() as cur:
            bank.db.credit_pocket_balance_db(cur, alice.addr, 600_000, bank.cfg, int(time.time()))

        s1_tx, s1_vo, s1_op = chain.mint_coin(alice.addr, 5_000, nah=0, confs=6)
        prep1 = bank.prepare_pocket_withdraw({
            "user_address": alice.addr, "user_sat_utxos": [s1_op],
            "amount_nah": 200_000, "fee_sats": 600,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{alice.addr}|{s1_op}|200000|600|{ts}",
            ),
        })
        chain.spends[s1_op] = ("SPENT_MEMPOOL", "99" * 32, 0)
        sig1 = schnorr_sign(bytes.fromhex(prep1["user_sat_sighashes_hex"][0]), alice.priv32)
        with self.assertRaises(ValueError) as pre_ctx:
            bank.finalize_pocket_withdraw({
                "user_address": alice.addr, "withdrawal_id": prep1["withdrawal_id"],
                "user_sat_sigs_hex": [sig1.hex()], "auth_nonce": 1,
                **alice.auth(
                    bank.channel_pubkey32,
                    lambda ts: f"nah_withdraw_final_{PROTOCOL_TAG_V}|{alice.addr}|{prep1['withdrawal_id']}|1|{ts}",
                ),
            })
        self.assertIn("already spent on Bitcoin", str(pre_ctx.exception))
        bank.cancel_pocket_withdraw({
            "user_address": alice.addr, "withdrawal_id": prep1["withdrawal_id"],
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_withdraw_cancel_{PROTOCOL_TAG_V}|{alice.addr}|{prep1['withdrawal_id']}|{ts}",
            ),
        })
        with bank.db.write_tx() as cur:
            cur.execute("UPDATE pockets SET withdraw_cooldown_until = 0 WHERE address = ?", (alice.addr,))

        s2_tx, s2_vo, s2_op = chain.mint_coin(alice.addr, 5_000, nah=0, confs=6)
        prep2 = bank.prepare_pocket_withdraw({
            "user_address": alice.addr, "user_sat_utxos": [s2_op],
            "amount_nah": 200_000, "fee_sats": 600,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{alice.addr}|{s2_op}|200000|600|{ts}",
            ),
        })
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
                "user_address": alice.addr, "withdrawal_id": prep2["withdrawal_id"],
                "user_sat_sigs_hex": [sig2.hex()], "auth_nonce": 1,
                **alice.auth(
                    bank.channel_pubkey32,
                    lambda ts: f"nah_withdraw_final_{PROTOCOL_TAG_V}|{alice.addr}|{prep2['withdrawal_id']}|1|{ts}",
                ),
            })
        self.assertIn("held until 3 Bitcoin confirmations", str(hold_ctx.exception))
        self.assertEqual(bank.get_address_state(alice.addr)["pocket_nahs"], 400_000)

        chain.spends[s2_op] = ("SPENT_CONFIRMED", conflict_tx, chain.tip)
        chain.tx_bh[conflict_tx] = chain.tip
        with bank.db.write_tx() as cur:
            cur.execute("UPDATE pending_withdrawals SET raw_tx_hex = '' WHERE withdrawal_id = ?", (prep2["withdrawal_id"],))
        worker.heal_inflight_and_confirmations()
        self.assertEqual(bank.get_address_state(alice.addr)["pocket_nahs"], 400_000)

        chain.confirm_tx(conflict_tx, confs=3)
        worker.heal_inflight_and_confirmations()
        self.assertEqual(bank.get_address_state(alice.addr)["pocket_nahs"], 600_000)


# ==============================================================================
# STAGE 4 — 2-OF-2 ACCOUNTS, RBF COOP CLOSES, V2 SWEEPS & PRUNED RPC
# ==============================================================================
class TestStage4ChannelsAndSafetyGuard(_StationTestBase):
    def test_open_refill_receipts_vault_gate_and_rbf_coop_close(self):
        bank, guard, worker, chain = self.make_stack()
        alice, bob = _Wallet(0x31), _Wallet(0x32)

        chain.mint_coin(bank.vault_address, 100_000, nah=0, confs=6)
        chain.mint_coin(bank.vault_address, 330, nah=150_000, confs=6)
        worker.sync_vault_and_prune(force=True)
        with bank.db.write_tx() as cur:
            bank.db.credit_pocket_balance_db(cur, alice.addr, 100_000, bank.cfg, int(time.time()))

        cid, rev_sec = _open_single_channel(bank, chain, alice, total_nah=500_000)

        step_big, next_st, _ = _prepare_step_sigs(bank, alice, cid, rev_sec, 500_000 - 120_001, 120_001)
        with self.assertRaises(ValueError) as fv_ctx:
            bank.execute_channel_to_pocket({
                **step_big, "recipient_address": bob.addr, "amount_nah": 120_000,
                **alice.auth(
                    bank.channel_pubkey32,
                    lambda ts: f"nah_channel_pay_{PROTOCOL_TAG_V}|{cid}|{next_st}|{bob.addr}|120000|{ts}",
                ),
            })
        self.assertIn("unallocated Station Vault liquidity", str(fv_ctx.exception))

        chain.mint_coin(bank.vault_address, 330, nah=500_000, confs=6)
        worker.sync_vault_and_prune(force=True)
        step_pay, next_st, rev_sec = _prepare_step_sigs(bank, alice, cid, rev_sec, 500_000 - 150_001, 150_001)
        pay_res = bank.execute_channel_to_pocket({
            **step_pay, "recipient_address": bob.addr, "amount_nah": 150_000,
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
            **step_ref, "amount_nah": 100_000, "auth_nonce": 1,
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_channel_refill_{PROTOCOL_TAG_V}|{cid}|{next_st2}|100000|1|{ts}",
            ),
        })
        self.assertTrue(verify_payment_receipt(ref_res, bank.channel_pubkey32))

        q_close = bank.get_quote({"rail": "COOP_CLOSE", "channel_id": cid})
        self.assertEqual(q_close["amount_nah"], 449_999)

        # Broadcast mutual close #1 (fee=500) AND RBF mutual close #2 (fee=700), then confirm #1 anonymously
        with bank.db.read_cursor() as rcur:
            ch_live = dict(rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone())
            peel_min = bank._carrier_peel_threshold_sats(rcur, int(time.time()))
        st_fee = effective_channel_close_fee_sats(ch_live, bank.cfg)

        def _cosign_close(fee_val):
            pl = build_cooperative_close_tx(
                ch_live["funding_txid"], ch_live["funding_vout"], ch_live["funding_sats"],
                alice.pk32, bank.channel_pubkey32, bank.vault_pubkey32,
                ch_live["user_nah"], ch_live["station_nah"], fee_val,
                station_fee_sats=st_fee, peel_threshold_sats=peel_min,
            )
            sc, pc = musig2_nonce_gen_buf(alice.priv32, pl["sighash32"], bank.channel_pubkey32)
            ss = bank.request_channel_session({
                "purpose": "COOP_CLOSE", "channel_id": cid,
                "target_sighash_hex": pl["sighash32"].hex(), "user_pubnonce66_hex": pc.hex(),
                **alice.auth(
                    bank.channel_pubkey32,
                    lambda ts: f"nah_session_{PROTOCOL_TAG_V}|COOP_CLOSE|{cid}|{pl['sighash32'].hex()}|{pc.hex()}|{ts}",
                ),
            })
            _, _, s_u = musig2_partial_sign_buf(
                pl["sighash32"], alice.priv32, sc,
                bytes.fromhex(ss["aggnonce66_hex"]), alice.pk32, bank.channel_pubkey32,
            )
            return bank.cooperative_close_channel({
                "session_id": ss["session_id"], "channel_id": cid,
                "fee_sats": fee_val, "user_partial_sig_hex": s_u.to_bytes(32, "big").hex(),
                **alice.auth(
                    bank.channel_pubkey32,
                    lambda ts: f"nah_coop_close_{PROTOCOL_TAG_V}|{cid}|{fee_val}|{ts}",
                ),
            })

        cl_res1 = _cosign_close(500)
        cl_res2 = _cosign_close(700)
        self.assertNotEqual(cl_res1["txid"], cl_res2["txid"])

        f_op = f"{ch_live['funding_txid']}:{ch_live['funding_vout']}"
        chain.evict_tx(cl_res2["txid"])
        chain.record_tx(cl_res1["raw_tx_hex"], confirmed=True, nah_Hint=500_000)
        chain.confirm_tx(cl_res1["txid"], confs=3)
        chain.spends[f_op] = ("SPENT_CONFIRMED", "", chain.tip - 2)
        guard.run_safety_guard_pass()

        with bank.db.read_cursor() as rcur:
            ch_end = rcur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid,)).fetchone()
            tr_end = rcur.execute("SELECT station_fee_sats FROM transfers WHERE rail = 'COOP_CLOSE'").fetchone()
            rec_v = rcur.execute("SELECT nah_amount FROM vault_utxos WHERE txid = ?", (cl_res1["txid"],)).fetchone()
        self.assertEqual(ch_end["status"], "CLOSED")
        self.assertEqual(int(tr_end["station_fee_sats"]), 330)
        self.assertEqual(int(rec_v["nah_amount"]), 50_001)

        # Pruned-RPC anonymous SPENT_CONFIRMED COOP close finalizes as CLOSED after 3 blocks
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
                "purpose": "REFUND", "user_address": w.addr, "target_id": op,
                "target_sighash_hex": plan["sighash32"].hex(), "user_pubnonce66_hex": pub_r.hex(),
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
                "session_id": sess_r["session_id"], "user_address": w.addr,
                "funding_txid": shared_txid, "funding_vout": vo, "fee_sats": 400,
                "user_partial_sig_hex": s_ur.to_bytes(32, "big").hex(),
                **w.auth(
                    bank.channel_pubkey32,
                    lambda ts, _op=op: f"nah_refund_{PROTOCOL_TAG_V}|{_op}|400|{ts}",
                ),
            })
            self.assertEqual(ref["status"], "REFUND_BROADCASTED")

        with bank.db.read_cursor() as rcur:
            v1 = rcur.execute("SELECT 1 FROM vault_txs WHERE vtx_id = ?", (compute_refund_vtx_id(fa_addr, f"{shared_txid}:1"),)).fetchone()
            v2 = rcur.execute("SELECT 1 FROM vault_txs WHERE vtx_id = ?", (compute_refund_vtx_id(fb_addr, f"{shared_txid}:2"),)).fetchone()
        self.assertIsNotNone(v1)
        self.assertIsNotNone(v2)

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

    def test_urgent_htlc_v2_sweep_onchain_cancelled_safety_and_pruned_rpc_reorg(self):
        # Part A: Urgent HTLC sweep unlocks 1-conf 1p1c_test emergency coin & builds a BIP-431-safe version=2 tx
        chain = _MockChain(tip=950_000)
        chain.feerates = (12.0, 10.0, 1.0)
        bank, guard, worker, _ = self.make_stack(chain=chain)
        alice, bob = _Wallet(0x35), _Wallet(0x36)

        s_tx, _, s_op = chain.mint_coin(bank.vault_address, 12_000, nah=0, confs=6)
        chain.mint_coin(bank.vault_address, 330, nah=500_000, confs=6)
        worker.sync_vault_and_prune(force=True)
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
        bank.claim_pocket_htlc({
            "recipient_address": bob.addr, "payment_hash_hex": ph_hex, "preimage_hex": preimage.hex(),
            **bob.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{bob.addr}|{ph_hex}|{preimage.hex()}|{ts}",
            ),
        })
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
        self.assertEqual(parse_raw_segwit_tx(chain.tx_hex[ch_sw["htlc_swept_txid"]], consensus_permissive=True)["version"], 2)

        # Part B: Pruned-RPC orphaned-block eviction, detached-route no-double-credit & CANCELLED POCKET safety
        nah_db_p = os.path.join(self.tmpdir.name, "nah_core_mock.db")
        with open(nah_db_p, "wb") as f:
            f.write(b"")
        cfg_p2 = StationConfig({
            "STATION_DB_PATH": ":memory:", "STATION_KEY_PATH": self.key_path,
            "STATION_COLD_ADDRESS": self.cold_wallet.addr, "EXPLORER_API": "none",
            "NAH_CORE_DB": nah_db_p, "BTC_RPC_URL": "http://127.0.0.1:18443", "SEED_PEERS": "none",
        }, env_file=self.env_path)
        bank_p2, guard_p2, _, _ = open_station_stack(
            cfg_p2, tip_heights_fn=lambda: (950_012, 950_012), feerates_fn=lambda: (2.0, 1.5, 1.0)
        )
        self._stacks.append(bank_p2)

        pre2, pre3 = bytes([0x6B]) * 32, bytes([0x7C]) * 32
        ph2, ph3 = sha256(pre2).hex(), sha256(pre3).hex()
        cltv2 = 950_600
        _, r0_pub = bob.next_rev_pair()

        def _mk_st_to_user_claim(ch_hex, f_tx_hex, pre_b):
            _, st_r0 = derive_station_rev_pair(bank_p2.rev_seed32, ch_hex, 0)
            pr = build_mirrored_commitments(
                f_tx_hex, 1, 10_000, bob.pk32, bank_p2.channel_pubkey32,
                bank_p2.vault_pubkey32, r0_pub, st_r0, 50_000, 0,
                htlc_spec={"direction": "STATION_TO_USER", "amount_nah": 100_000, "payment_hash32": sha256(pre_b), "cltv_expiry": cltv2},
            )
            tu = pr["tx_user"]
            _, tu_hex = serialize_tx(tu["version"], tu["inputs"], tu["outputs"], [[b"\x33" * 64]], 0)
            hm = tu["htlc_meta"]
            ci = [(tu["txid"], hm["vout"], HTLC_CARRIER_SATS, hm["spk"], 1)]
            co = [(0, build_nah_runestone_spk([(100_000, 1)], 2)), (EXTERNAL_CARRIER_SATS, bob.spk)]
            cs = compute_tapscript_sighash(TRUC_TX_VERSION, ci, co, 0, hm["script_success"], 0)
            _, c_hex = serialize_tx(
                TRUC_TX_VERSION, ci, co,
                [[schnorr_sign(cs, bob.priv32), pre_b, hm["script_success"], hm["ctrl_success"]]], 0,
            )
            return pr, tu, tu_hex, hm, c_hex

        pair2, tx_u2, tx_u2_hex, hm2, claim2_hex = _mk_st_to_user_claim("33" * 16, "44" * 32, pre2)
        pair3, tx_u3, tx_u3_hex, _, claim3_hex = _mk_st_to_user_claim("35" * 16, "46" * 32, pre3)

        with bank_p2.db.write_tx() as cur:
            bank_p2.db.ensure_pocket(cur, alice.addr, 1_000, cfg=bank_p2.cfg)
            # ph2 has recipient_channel_id='' (detached) -> from_onchain=True MUST NOT double-credit Bob's Pocket!
            cur.execute(
                "INSERT INTO htlc_routes (payment_hash_hex, route_id, source_type, sender_address, "
                "recipient_channel_id, recipient_address, amount_nah, fee_nah, upstream_cltv, "
                "downstream_cltv, route_status, created_at, updated_at) "
                "VALUES (?, ?, 'POCKET', ?, '', ?, 100000, 1, 951400, ?, 'DOWNSTREAM_LOCKED', 1000, 1000)",
                (ph2, "34" * 16, alice.addr, bob.addr, cltv2),
            )
            # ph3 is POCKET-sourced & CANCELLED -> from_onchain=True MUST record pre3 without crashing Guard!
            cur.execute(
                "INSERT INTO htlc_routes (payment_hash_hex, route_id, source_type, sender_address, "
                "recipient_channel_id, recipient_address, amount_nah, fee_nah, upstream_cltv, "
                "downstream_cltv, route_status, created_at, updated_at) "
                "VALUES (?, ?, 'POCKET', ?, '', ?, 100000, 1, 951400, ?, 'CANCELLED', 1000, 1000)",
                (ph3, "36" * 16, alice.addr, bob.addr, cltv2),
            )
            for cid_i, pr_i, ftx_i, ph_i, tu_i, tuh_i in (
                ("33" * 16, pair2, "44" * 32, ph2, tx_u2, tx_u2_hex),
                ("35" * 16, pair3, "46" * 32, ph3, tx_u3, tx_u3_hex),
            ):
                cur.execute(
                    "INSERT INTO channels (channel_id, user_address, user_pubkey, funding_address, "
                    "funding_txid, funding_vout, funding_sats, total_nah, state_num, user_nah, station_nah, "
                    "htlc_direction, htlc_amount_nah, htlc_hash_hex, htlc_cltv_expiry, current_user_rev_pub, "
                    "latest_user_txid, latest_user_tx_hex, latest_station_txid, status, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, 1, 10000, 150000, 0, 50000, 0, 'STATION_TO_USER', 100000, ?, ?, ?, ?, ?, ?, 'ACTIVE', 1000, 1000)",
                    (
                        cid_i, bob.addr, bob.pk32.hex(), pr_i["funding_address"],
                        ftx_i, ph_i, cltv2, r0_pub.hex(),
                        tu_i["txid"], tuh_i, pr_i["tx_station"]["txid"],
                    ),
                )

        tip_h = 950_012
        bhashes = {h: sha256(f"blk|{h}".encode()).hex() for h in range(950_005, 950_013)}
        h_by_hash = {v: k for k, v in bhashes.items()}
        orphan_bhash = "ab" * 32

        # Poison _scanned_blocks / _block_spends with a disconnected orphan block (confirmations = -1)
        op_htlc2 = f"{tx_u2['txid']}:{hm2['vout']}"
        bank_p2.node._btc_rpc._scanned_blocks[orphan_bhash] = (950_010, bhashes[950_009], (op_htlc2,))
        bank_p2.node._btc_rpc._block_spends[op_htlc2] = ("dead" * 16, 950_010, orphan_bhash)

        def _mk_vtx(raw_h, bh):
            p = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            return {
                "txid": p["txid"], "hex": raw_h, "confirmations": tip_h - bh + 1,
                "blockhash": bhashes[bh],
                "vin": [{"txid": it, "vout": iv} for it, iv, _ in ptx_ins(p)],
                "vout": [{"n": i, "value": s / 1e8, "scriptPubKey": {"hex": bytes(sp).hex()}} for i, (s, sp) in enumerate(p["outputs"])],
            }

        def ptx_ins(p):
            return p["inputs"]

        blocks_by_hash = {
            bhashes[h]: {
                "hash": bhashes[h], "height": h, "confirmations": tip_h - h + 1,
                "previousblockhash": bhashes.get(h - 1, "00" * 32),
                "tx": (
                    [_mk_vtx(tx_u2_hex, 950_006), _mk_vtx(tx_u3_hex, 950_006)] if h == 950_006
                    else ([_mk_vtx(claim2_hex, 950_010), _mk_vtx(claim3_hex, 950_010)] if h == 950_010 else [])
                ),
            }
            for h in range(950_006, 950_013)
        }
        chainstate = {
            (tu["txid"], tu["delayed_meta"]["vout"]): {
                "confirmations": tip_h - 950_006 + 1,
                "value": tu["delayed_meta"]["sats"] / 1e8,
                "scriptPubKey": {"hex": tu["delayed_meta"]["spk"].hex()},
            }
            for tu in (tx_u2, tx_u3)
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
                if params[0] == orphan_bhash:
                    return {"height": 950_010, "confirmations": -1}
                bh_i = h_by_hash[params[0]]
                return {"height": bh_i, "confirmations": tip_h - bh_i + 1}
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

        bank_p2.node._btc_rpc.call = _fake_rpc_call
        bank_p2.node._btc_rpc.batch_call = lambda calls, **_kw: [
            (_fake_rpc_call(m, p) if m != "__err__" else None) for m, p in calls
        ]

        guard_p2.run_safety_guard_pass()
        self.assertTrue(bank_p2.is_safety_guard_healthy())
        self.assertNotIn(orphan_bhash, bank_p2.node._btc_rpc._scanned_blocks)
        self.assertEqual(bank_p2.get_htlc_preimage(ph2)["preimage_hex"], pre2.hex())
        self.assertEqual(bank_p2.get_htlc_preimage(ph3)["preimage_hex"], pre3.hex())
        self.assertEqual(bank_p2.get_address_state(bob.addr)["pocket_nahs"], 0)


# ==============================================================================
# STAGE 5 — LOCK RECEIPTS, PICKUP CANCEL, JAM SOLVENCY, 4-HOP BONDS & WALK
# ==============================================================================
class TestStage5RoutingLocksAndStartupSync(_StationTestBase):
    def test_lock_ack_down_cltv_pickup_cancel_jam_solvency_and_4hop_bond(self):
        bank, _, worker, chain = self.make_stack(STATION_PUBLIC_URL="https://src.example.com")
        alice, bob, bridge_w, dest_st = _Wallet(0x41), _Wallet(0x42), _Wallet(0x43), _Wallet(0x44)
        chain.mint_coin(bank.vault_address, 100_000, nah=0, confs=6)
        chain.mint_coin(bank.vault_address, 330, nah=500_000, confs=6)
        worker.sync_vault_and_prune(force=True)

        cid_a, rev_a = _open_single_channel(bank, chain, alice, total_nah=400_000)
        cid_b, rev_b = _open_single_channel(bank, chain, bob, total_nah=300_000)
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
        step_can2, nst_a3, rev_a2 = _prepare_step_sigs(bank, alice, cid_a2, rev_a2, 299_999, 1)
        res_can2 = bank.channel_settle_or_timeout_htlc({
            **step_can2, "resolution": "CANCEL_UNROUTED",
            **alice.auth(
                bank.channel_pubkey32,
                lambda ts: f"nah_htlc_resolve_{PROTOCOL_TAG_V}|{cid_a2}|{nst_a3}|CANCEL_UNROUTED||{ts}",
            ),
        })
        self.assertEqual(res_can2["user_nah"], 299_999)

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
            bank.db.credit_pocket_balance_db(cur, alice.addr, 300_000, bank.cfg, now_ts)
        self.assertEqual(bank.get_info()["free_unallocated_nahs"], 0)

        cid_br, _ = _open_single_channel(bank, chain, bridge_w, total_nah=200_000)
        with bank.db.write_tx() as cur:
            cur.execute("UPDATE channels SET user_nah = 50000, station_nah = 150000 WHERE channel_id = ?", (cid_br,))
        bq = sign_bridge_quote(
            bridge_w.priv32, "https://src.example.com", "https://dst.example.com",
            fee_ppm=5_000, min_amount_nah=10_000, max_amount_nah=100_000, timestamp=now_ts,
        )
        bank.register_bridge_quote(bq)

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

        # Topological order-independent 4-hop peer Vault bond verification
        peer_v = _Wallet(0x49)
        real_node = BitcoinNahNode(bank.cfg, tip_heights_fn=lambda: (950_000, 950_000))
        try:
            root_tx = "10" * 32
            tx1, h1 = serialize_tx(
                2, [(root_tx, 1, 100_000, peer_v.spk, 0xFFFFFFFD)],
                [(0, build_nah_runestone_spk([(190_000_000, 1), (10_000_000, 2)], 3)), (80_000, peer_v.spk), (19_000, peer_v.spk)],
                [[b"\x11" * 64]], 0,
            )
            tx_map = {tx1: h1}
            spent_meta = {(root_tx, 1): (100_000, 949_995), (tx1, 2): (19_000, 0)}
            prev_t, prev_v, cur_s = tx1, 2, 19_000
            for _ in range(4):
                nxt_s = cur_s - 1_000
                nt, nh = serialize_tx(
                    2, [(prev_t, prev_v, cur_s, peer_v.spk, 0xFFFFFFFD)],
                    [(0, build_nah_runestone_spk([(10_000_000, 1)], 2)), (nxt_s, peer_v.spk)],
                    [[b"\x11" * 64]], 0,
                )
                tx_map[nt] = nh
                spent_meta[(nt, 1)] = (nxt_s, 0)
                prev_t, prev_v, cur_s = nt, 1, nxt_s
            tx5 = prev_t
            real_node._fetch_indexer_address_utxos = lambda _a: (
                950_000,
                {f"{root_tx}:1": {"outpoint": f"{root_tx}:1", "txid": root_tx, "vout": 1, "nah_amount": 200_000_000, "sats_value": 100_000, "block_height": 949_995}},
                True,
            )
            # List hop-5 tx5:1 BEFORE hop-1 tx1:1 to verify shallower hop-1 backing is never poisoned
            real_node._list_address_btc_utxos = lambda _a, _t, **kw: (
                [{"txid": tx5, "vout": 1, "sats_value": cur_s, "block_height": 0}, {"txid": tx1, "vout": 1, "sats_value": 80_000, "block_height": 0}],
                True,
            )
            real_node.fetch_raw_tx_safe = lambda tl, **kw: tx_map.get(tl, "")
            real_node._get_tx_output_detail = lambda tl, vi, **kw: (
                {"exists": True, "spent": True, "sats_value": spent_meta[(tl, int(vi))][0], "spk": peer_v.spk, "block_height": spent_meta[(tl, int(vi))][1], "raw_hex": ""}
                if (tl, int(vi)) in spent_meta else {"exists": False, "spent": False, "sats_value": -1, "spk": b"", "block_height": 0, "raw_hex": ""}
            )
            b_nah, b_sats = real_node.verify_peer_vault_bond(peer_v.addr)
            self.assertEqual(b_nah, 190_000_000)
            self.assertGreaterEqual(b_sats, 80_000)
        finally:
            real_node.close()

    def test_startup_walk_retries_transient_missing_raw_tx(self):
        chain = _MockChain(tip=950_000)
        bank, _, worker, _ = self.make_stack(chain=chain)
        v_tx, v_vo, v_op = chain.mint_coin(bank.vault_address, 330, nah=500_000, confs=6)
        worker.sync_vault_and_prune(force=True)

        v_spk = b"\x51\x20" + bank.vault_pubkey32
        ins = [(v_tx, v_vo, 330, v_spk, 0xFFFFFFFD)]
        outs = [(0, build_nah_runestone_spk([(500_000, 1)], 2)), (330, v_spk)]
        sp_txid, sp_hex = serialize_tx(2, ins, outs, [[b"\x44" * 64]], 0)
        chain.record_tx(sp_hex, confirmed=True, nah_Hint=500_000)
        chain.confirm_tx(sp_txid, confs=3)

        saved_hex = chain.tx_hex.pop(sp_txid)
        bank.set_startup_vault_synced(False)
        self.assertFalse(worker.sync_vault_startup_spends())
        self.assertFalse(bank._startup_vault_synced)

        chain.tx_hex[sp_txid] = saved_hex
        self.assertTrue(worker.sync_vault_startup_spends())
        self.assertTrue(bank._startup_vault_synced)
        with bank.db.read_cursor() as rcur:
            recycled = rcur.execute("SELECT nah_amount FROM vault_utxos WHERE outpoint = ?", (f"{sp_txid}:1",)).fetchone()
            old_gone = rcur.execute("SELECT 1 FROM vault_utxos WHERE outpoint = ?", (v_op,)).fetchone()
        self.assertIsNotNone(recycled)
        self.assertIsNone(old_gone)


# ==============================================================================
# STAGE 6 — HTTP/1.1 HEAD, PROXY IP, PRE-BODY GATES & 0700 OPERATOR CLI
# ==============================================================================
class TestStage6HttpDoSAndOperatorCLI(_StationTestBase):
    def test_http_keepalive_head_proxy_ip_prebody_gates_and_errors(self):
        bank, _, worker, chain = self.make_stack()
        alice, bob = _Wallet(0x51), _Wallet(0x52)
        chain.mint_coin(bank.vault_address, 100_000, nah=0, confs=6)
        chain.mint_coin(bank.vault_address, 330, nah=1_000_000, confs=6)
        worker.sync_vault_and_prune(force=True)

        # Multi-header X-Forwarded-For anti-shadowing & PROXY_IP_HEADER pinning
        cfg_auto = StationConfig({"TRUST_PROXY_HEADERS": "true", "SEED_PEERS": "none"})
        hdrs_multi = email.message.Message()
        hdrs_multi.add_header("X-Forwarded-For", "198.51.100.10")
        hdrs_multi.add_header("X-Forwarded-For", "203.0.113.42")
        self.assertEqual(resolve_client_ip("127.0.0.1", headers=hdrs_multi, cfg=cfg_auto), "203.0.113.42")

        cfg_xri = StationConfig({"TRUST_PROXY_HEADERS": "true", "PROXY_IP_HEADER": "X-Real-IP", "SEED_PEERS": "none"})
        hdrs_xri = email.message.Message()
        hdrs_xri.add_header("X-Forwarded-For", "198.51.100.99")
        hdrs_xri.add_header("X-Real-IP", "203.0.113.77")
        self.assertEqual(resolve_client_ip("127.0.0.1", headers=hdrs_xri, cfg=cfg_xri), "203.0.113.77")

        httpd = create_station_http_server(bank, host="127.0.0.1", port=0, max_workers=4)
        httpd.max_keepalive_requests = 3
        port = httpd.server_address[1]
        srv_thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        srv_thread.start()
        try:
            # 1. HEAD /healthz + Keep-alive capped at 3 requests & >50% worker load shedding
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                conn.request("HEAD", "/healthz")
                rh = conn.getresponse()
                self.assertEqual(rh.status, 200)
                self.assertEqual(rh.read(), b"")
                self.assertGreater(int(rh.getheader("Content-Length") or "0"), 0)

                for i in range(2, 4):
                    conn.request("GET", "/station/v1/info")
                    resp = conn.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(
                        resp.getheader("Connection"),
                        ("keep-alive" if i < 3 else "close"),
                    )
            finally:
                conn.close()

            httpd._active_workers = 3
            self.assertFalse(httpd.should_keep_alive(1))
            httpd._active_workers = 0

            # 2. Missing receipt returns 404 NOT_FOUND with plain-English "error"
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

            # 3. Solvent Pocket cooldown maps to 429 COOLDOWN_ACTIVE
            now_ts = int(time.time())
            with bank.db.write_tx() as cur:
                bank.db.credit_pocket_balance_db(cur, alice.addr, 500_000, bank.cfg, now_ts)
                cur.execute(
                    "UPDATE pockets SET cooldown_until = ? WHERE address = ?",
                    (now_ts + 60, alice.addr),
                )
            c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                body = json.dumps({
                    "sender_address": alice.addr, "recipient_address": bob.addr,
                    "amount_nah": 100_000, "operator_fee_nah": 1, "auth_nonce": 1,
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

            # 4. Pre-body Expect: 100-continue on unknown POST route rejects with 404 before body read
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw_s:
                raw_s.sendall(
                    b"POST /station/v1/does_not_exist HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Expect: 100-continue\r\n"
                    b"Content-Length: 500000\r\n\r\n"
                )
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

        res_off = setup_station_data(
            env_file=self.env_path, cold_address=self.cold_wallet.addr,
            extra_env={"STATION_DB_PATH": db_file, "STATION_KEY_PATH": self.key_path, "SEED_PEERS": "none"},
            probe_network=False,
        )
        self.assertFalse(res_off["server_running"])

        cfg_unit = StationConfig(env_file=self.env_path, include_os_env=False)
        unit_txt = render_systemd_service_unit(cfg_unit, service_user="nahop")
        self.assertIn("LimitNOFILE=65535", unit_txt)
        self.assertIn("ReadWritePaths=", unit_txt)

        st_lines = []
        self.assertEqual(
            station_cli_main(["--env", self.env_path, "--status", "--no-probe"], output_fn=st_lines.append),
            0,
        )
        st_text = "\n".join(st_lines)
        self.assertIn("INITIAL VAULT DEPOSIT NEEDED", st_text)
        for banned in ("PRAGMA", "scantxoutset", "txindex"):
            self.assertNotIn(banned, st_text)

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

            chain.mint_coin(bank_live.vault_address, 120_000, nah=0, confs=6)
            chain.mint_coin(bank_live.vault_address, 330, nah=1_000_000, confs=6)
            worker_live.sync_vault_and_prune(force=True)
            alice = _Wallet(0x55)
            with bank_live.db.write_tx() as cur:
                bank_live.db.credit_pocket_balance_db(cur, alice.addr, 250_000, bank_live.cfg, int(time.time()))

            self.assertEqual(
                station_cli_main(
                    ["--env", self.env_path, "--backup", bkp_file, "--passphrase", pw],
                    output_fn=lambda _: None,
                ),
                0,
            )
            self.assertTrue(os.path.exists(bkp_file))
            self.assertFalse(any(n.startswith(".tmp.") for n in os.listdir(self.tmpdir.name)))

            sw_res = bank_live.withdraw_all_to_cold()
            self.assertEqual(sw_res["status"], "SWEPT")
            self.assertEqual(sw_res["swept_nah"], 750_000)
            self.assertEqual(sw_res["protected_por_liabilities_nah"], 250_000)
            self.assertGreaterEqual(sw_res["kept_sats"], VAULT_EMERGENCY_SATS)
        finally:
            bank_live.close()

        rest_lines = []
        self.assertEqual(
            station_cli_main(
                ["--env", self.env_path, "--restore", bkp_file, "--passphrase", pw, "--force", "--json"],
                output_fn=rest_lines.append,
            ),
            0,
        )
        self.assertEqual(json.loads(rest_lines[0])["nonce_jump"], 1_024)
        self.assertFalse(any(n.startswith(".tmp.") for n in os.listdir(self.tmpdir.name)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
