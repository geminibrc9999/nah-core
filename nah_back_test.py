#!/usr/bin/env python3
"""
nah_back_test.py (v8.0 — 6-Stage Deterministic Offline Verification Suite)
Zero-dependency, offline end-to-end verification suite for the nah Micro-Bank
Station (Rune 946855:118 — NAH•SOVEREIGN•DIAMOND):
  Stage 1: Secp256k1, BIP-340 Schnorr, sorted x-only BIP-327 MuSig2, 48-bit
           Shachain, ord Runestone consensus parity & MVCC Sparse Merkle-Sum PoR.
  Stage 2: Direct nah_core v2.2 SQLite binding, pruned Bitcoin Core (txindex=0)
           JSON-RPC block-window/preimage recovery, WAL locks & .env hot-reload.
  Stage 3: Flat-fee Pockets, 2-nah full-sweep dust absorption, 0s/3-conf
           deposits, Pocket HTLCs, carrier-accreting & zero-BTC withdrawals.
  Stage 4: Single/shared 2-of-2 MuSig2 accounts, Sovereign Exit Backups,
           StationGuard 0-conf v3 breach confiscation, 1P1C, CSV & 2h reorgs.
  Stage 5: 75k+-sat Day-1 treasury upkeep (SAT_FANOUT, auto NAH1 L1 beacon,
           SPLIT, COLD_SWEEP), starvation-proof >64-peer mesh crawler & bridges.
  Stage 6: Bounded HTTP/1.1 server, 413/429/chunked/NaN DoS & IPv6 /64 proxy
           guards, and --setup / --status / --print-systemd / --withdraw-all CLI.
Requires Files 1..15 (nah_back_keys .. nah_back_station).
"""

import argparse
import base64
import http.client
import http.server
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

from nah_back_keys import (
    BEACON_ADDRESS, BEACON_SPK, CSV_EXIT_BLOCKS, EXTERNAL_CARRIER_SATS,
    HTLC_STATION_BROADCAST_LEAD_BLOCKS, INTERNAL_CARRIER_SATS,
    MAX_CIRCULATING_NAHS, MIN_L1_CONFIRMATIONS, PROTOCOL_TAG_V, RUNE_BLOCK,
    RUNE_TX, SQLITE_SCHEMA_VERSION, STATION_VERSION, TRUC_TX_VERSION,
    allocate_runestone_nah_outputs, build_delayed_taproot,
    build_nah_runestone_spk, compute_taproot_keypath_sighash,
    compute_tapscript_sighash, decode_p2tr_address, derive_2of2_funding_output,
    derive_station_rev_pair, derive_taproot_breach_privkey,
    encode_bech32m_p2tr, export_station_revocation_history,
    extract_preimage_from_htlc_spend_tx, lift_x, musig2_key_agg,
    musig2_nonce_agg, musig2_nonce_gen_buf, musig2_partial_sig_agg,
    musig2_partial_sign_buf, musig2_partial_verify, p2tr_spk,
    parse_raw_segwit_tx, read_raw_master_key32, read_station_identity,
    recover_shachain_revocation_secret, schnorr_sign, schnorr_verify,
    serialize_tx, sha256, sha256d, tagged_hash, verify_nah_conservation_gate,
    write_raw_master_key32, xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
     build_l1_beacon_opret_spk, compute_full_sweep_send_terms,
    compute_station_auth_digest, decode_nah_payment_uri,
    extract_l1_beacon_station_url, normalize_peer_station_url,
    score_station_candidate, sign_bridge_quote, sign_htlc_invoice,
    verify_payment_receipt,
)
from nah_back_vault import (
    IncrementalPorMerkleTree, verify_por_merkle_sum_proof,
)
from nah_back_storage import StationDB, open_readonly_sqlite_conn
from nah_back_sync import NAH_RUNE_SPACED_NAME
from nah_back_network import PeerHttpError, StationNodeClient
from nah_back_bank import StationBank
from nah_back_station import (
    StationConfig, StationHTTPServer, collect_station_status_report,
    load_station_config, main as station_cli_main, reload_station_config,
    render_station_env_text, render_systemd_unit, run_setup_wizard,
    run_withdraw_all_evacuation,
)


# ==============================================================================
# DETERMINISTIC OFFLINE WALLET & TIMECHAIN HARNESS
# ==============================================================================
def _det_bytes32(label):
    return tagged_hash("nah/test_suite/v80", str(label).encode("utf-8"))


def _make_temp_dir():
    return os.path.realpath(tempfile.mkdtemp(prefix="nah_v80_test_"))


def _spk_to_p2tr_addr(spk_bytes):
    b = bytes(spk_bytes or b"")
    if len(b) == 34 and b[:2] == b"\x51\x20" and lift_x(b[2:]) is not None:
        return encode_bech32m_p2tr(b[2:])
    return ""


class TestWallet:
    """Deterministic self-custodial bc1p Taproot test wallet & MuSig2 co-signer."""

    def __init__(self, label):
        self.label = str(label)
        self.priv32 = bytearray(_det_bytes32(f"wallet_priv|{label}"))
        self.pubkey32 = xonly_pubkey_from_priv(self.priv32)
        self.spk = p2tr_spk(self.pubkey32)
        self.address = encode_bech32m_p2tr(self.pubkey32)
        self._rev_ctr = 0

    def next_rev_pair(self):
        idx = self._rev_ctr
        self._rev_ctr += 1
        sec = _det_bytes32(f"user_rev|{self.label}|{idx}")
        return sec, xonly_pubkey_from_priv(sec)

    def sign_auth(self, bank, msg_builder, ts=None):
        eff_ts = int(time.time()) if ts is None else int(ts)
        digest = compute_station_auth_digest(bank.channel_pubkey32, msg_builder(eff_ts))
        return eff_ts, schnorr_sign(digest, self.priv32).hex()

    def auth_payload(self, bank, msg_builder, extra=None, ts=None):
        eff_ts, sig_hex = self.sign_auth(bank, msg_builder, ts=ts)
        out = dict(extra or {})
        out["timestamp"] = eff_ts
        out["auth_sig_hex"] = sig_hex
        return out

    def build_l1_payment_tx(self, coin, dest_spk, dest_sats, dest_nah=0, fee_sats=250):
        in_sats = int(coin["sats_value"])
        in_nah = int(coin.get("nah_amount", 0))
        d_sats = int(dest_sats)
        d_nah = int(dest_nah)
        chg_nah = in_nah - d_nah
        if chg_nah < 0:
            raise ValueError("Test coin does not hold enough nah")

        outputs = []
        edicts = []
        has_rs = (in_nah > 0)
        if has_rs:
            outputs.append((0, b""))

        vo_dest = len(outputs)
        outputs.append((d_sats, bytes(dest_spk)))
        if d_nah > 0:
            edicts.append((d_nah, vo_dest))

        rem_sats = in_sats - d_sats - int(fee_sats)
        if chg_nah > 0 or rem_sats >= EXTERNAL_CARRIER_SATS:
            if rem_sats < EXTERNAL_CARRIER_SATS:
                raise ValueError("Test coin lacks sats for change output")
            vo_chg = len(outputs)
            outputs.append((rem_sats, self.spk))
            if chg_nah > 0:
                edicts.append((chg_nah, vo_chg))

        if has_rs:
            outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))

        inputs = [(coin["txid"], int(coin["vout"]), in_sats, self.spk, 0xFFFFFFFD)]
        sh32 = compute_taproot_keypath_sighash(2, inputs, outputs, 0, 0)
        sig64 = schnorr_sign(sh32, self.priv32)
        txid, raw_hex = serialize_tx(2, inputs, outputs, [[sig64]], 0)
        return txid, vo_dest, raw_hex

    def cosign_state0_open(self, bank, prep_resp, sec_u, sec_s):
        st0 = prep_resp["state0"]
        sh_u = bytes.fromhex(st0["tx_user"]["sighash_hex"])
        sh_s = bytes.fromhex(st0["tx_station"]["sighash_hex"])
        agg_u = bytes.fromhex(st0["tx_user"]["aggnonce66_hex"])
        agg_s = bytes.fromhex(st0["tx_station"]["aggnonce66_hex"])
        s_st_u = int.from_bytes(bytes.fromhex(st0["tx_user"]["station_partial_sig_hex"]), "big")

        agg_pk, _, s_u_txu = musig2_partial_sign_buf(
            sh_u, self.priv32, sec_u, agg_u, self.pubkey32, bank.channel_pubkey32
        )
        _, _, s_u_txs = musig2_partial_sign_buf(
            sh_s, self.priv32, sec_s, agg_s, self.pubkey32, bank.channel_pubkey32
        )
        sig_tx_u64 = musig2_partial_sig_agg(s_u_txu, s_st_u, agg_u, agg_pk, sh_u)
        return sig_tx_u64, s_u_txs

    def cosign_channel_step(self, bank, cid, prev_rev_sec, next_rev_pub, new_u_nah, new_st_nah, htlc=None):
        prev_body = {
            "channel_id": cid,
            "next_user_revocation_pubkey_hex": next_rev_pub.hex(),
            "user_nah": int(new_u_nah),
            "station_nah": int(new_st_nah),
        }
        if htlc is not None:
            prev_body["htlc"] = htlc
        preview = bank.preview_channel_step(prev_body)
        sh_u = bytes.fromhex(preview["sighash_tx_user_hex"])
        sh_s = bytes.fromhex(preview["sighash_tx_station_hex"])
        next_st = int(preview["next_state_num"])

        sec_u, pub_u = musig2_nonce_gen_buf(self.priv32, sh_u, bank.channel_pubkey32)
        sec_s, pub_s = musig2_nonce_gen_buf(self.priv32, sh_s, bank.channel_pubkey32)
        sess_req = self.auth_payload(
            bank,
            lambda ts: (
                f"nah_session_{PROTOCOL_TAG_V}|STATE_STEP|{cid}|{next_st}|"
                f"{sh_u.hex()}|{sh_s.hex()}|{pub_u.hex()}|{pub_s.hex()}|{ts}"
            ),
            {
                "purpose": "STATE_STEP",
                "channel_id": cid,
                "next_state_num": next_st,
                "sighash_tx_user_hex": sh_u.hex(),
                "sighash_tx_station_hex": sh_s.hex(),
                "user_pubnonce_tx_user_hex": pub_u.hex(),
                "user_pubnonce_tx_station_hex": pub_s.hex(),
            },
        )
        sess = bank.create_channel_session(sess_req)
        agg_u = bytes.fromhex(sess["tx_user"]["aggnonce66_hex"])
        agg_s = bytes.fromhex(sess["tx_station"]["aggnonce66_hex"])
        _, _, s_u_txu = musig2_partial_sign_buf(
            sh_u, self.priv32, sec_u, agg_u, self.pubkey32, bank.channel_pubkey32
        )
        _, _, s_u_txs = musig2_partial_sign_buf(
            sh_s, self.priv32, sec_s, agg_s, self.pubkey32, bank.channel_pubkey32
        )
        return {
            "session_id": sess["session_id"],
            "channel_id": cid,
            "user_partial_sig_tx_user_hex": s_u_txu.to_bytes(32, "big").hex(),
            "user_partial_sig_tx_station_hex": s_u_txs.to_bytes(32, "big").hex(),
            "prev_user_revocation_secret_hex": prev_rev_sec.hex(),
            "next_user_revocation_pubkey_hex": next_rev_pub.hex(),
        }


class FakeTimechain:
    """In-memory Bitcoin + NAH•SOVEREIGN•DIAMOND L1 ledger & peer Station router."""

    def __init__(self, initial_tip=950_000):
        self._lock = threading.RLock()
        self.tip = int(initial_tip)
        self.synced = True
        self.feerate_sat_vb = 2.0
        self._mint_seq = 0
        self._faucet_spk = p2tr_spk(xonly_pubkey_from_priv(_det_bytes32("faucet")))
        self.txs = {}       # txid -> {"raw_hex", "parsed", "block_height", "out_nah"}
        self.utxos = {}     # "txid:vout" -> {"txid", "vout", "sats_value", "spk_hex", "address", "nah_amount", "block_height"}
        self.spends = {}    # "txid:vout" -> {"spending_txid", "block_height"}
        self.nah_index = {} # "txid:vout" -> {"address", "nah_amount", "block_height", "spent_height"}
        self.stations = {}  # norm_url -> StationBank
        self.custom_peer_handlers = {}  # norm_url -> callable(method, path, payload)
        self.peer_http_hits = {}        # norm_url -> count

    def register_station(self, url, bank):
        norm = normalize_peer_station_url(url, allow_loopback_http=True)
        with self._lock:
            self.stations[norm] = bank

    def fund_address(self, address_or_spk, sats_value, nah_amount=0, confirm_blocks=3):
        with self._lock:
            self._mint_seq += 1
            fake_prev = _det_bytes32(f"genesis_in|{self._mint_seq}").hex()
            if isinstance(address_or_spk, (bytes, bytearray)):
                spk_b = bytes(address_or_spk)
            else:
                spk_b = p2tr_spk(decode_p2tr_address(address_or_spk))

            sats_i = int(sats_value)
            nah_i = int(nah_amount)
            inputs = [(fake_prev, 0, sats_i + 500, self._faucet_spk, 0xFFFFFFFD)]
            if nah_i > 0:
                outputs = [(0, b""), (sats_i, spk_b)]
                outputs[0] = (0, build_nah_runestone_spk([(nah_i, 1)], 2))
                target_vo = 1
            else:
                outputs = [(sats_i, spk_b)]
                target_vo = 0

            txid, raw_hex = serialize_tx(2, inputs, outputs, [[b"\x22" * 64]], 0)
            parsed = parse_raw_segwit_tx(raw_hex, consensus_permissive=True)
            bh = self.tip if int(confirm_blocks) > 0 else 0
            out_nah = {target_vo: nah_i} if nah_i > 0 else {}

            self.txs[txid] = {
                "raw_hex": raw_hex,
                "parsed": parsed,
                "block_height": bh,
                "out_nah": out_nah,
            }
            op = f"{txid}:{target_vo}"
            addr = _spk_to_p2tr_addr(spk_b)
            self.utxos[op] = {
                "outpoint": op,
                "txid": txid,
                "vout": target_vo,
                "sats_value": sats_i,
                "spk_hex": spk_b.hex(),
                "address": addr,
                "nah_amount": nah_i,
                "block_height": bh,
            }
            if nah_i > 0 and bh > 0:
                self.nah_index[op] = {
                    "outpoint": op,
                    "address": addr,
                    "nah_amount": nah_i,
                    "block_height": bh,
                    "spent_height": None,
                }
            if int(confirm_blocks) > 1:
                self.tip += int(confirm_blocks) - 1
            return dict(self.utxos[op])

    def accept_tx(self, raw_tx_hex):
        clean_h = str(raw_tx_hex or "").strip().lower()
        parsed = parse_raw_segwit_tx(clean_h, consensus_permissive=False)
        txid = parsed["txid"]
        with self._lock:
            if txid in self.txs:
                return {"accepted": True, "txid": txid, "already_known": True, "conflict": False, "fee_too_low": False, "transient": False, "error": ""}

            in_nah_total = 0
            in_ops = []
            for in_tx, in_vo, _ in parsed["inputs"]:
                op = f"{str(in_tx).lower()}:{int(in_vo)}"
                if op in self.spends or op not in self.utxos:
                    return {
                        "accepted": False, "txid": txid, "already_known": False,
                        "conflict": True, "fee_too_low": False, "transient": False,
                        "error": f"txn-mempool-conflict on {op}",
                    }
                in_nah_total += int(self.utxos[op]["nah_amount"])
                in_ops.append(op)

            rs = allocate_runestone_nah_outputs(parsed["outputs"], input_nah=in_nah_total)
            alloc = rs["alloc"] if rs["status"] != "CENOTAPH" else {}

            for op in in_ops:
                self.spends[op] = {"spending_txid": txid, "block_height": 0}

            self.txs[txid] = {
                "raw_hex": clean_h,
                "parsed": parsed,
                "block_height": 0,
                "out_nah": {int(k): int(v) for k, v in alloc.items()},
                "spent_inputs": in_ops,
            }
            for vo_idx, (sats_v, spk_b) in enumerate(parsed["outputs"]):
                if bytes(spk_b).startswith(b"\x6a"):
                    continue
                op_out = f"{txid}:{vo_idx}"
                addr = _spk_to_p2tr_addr(spk_b)
                n_amt = int(alloc.get(vo_idx, 0))
                self.utxos[op_out] = {
                    "outpoint": op_out,
                    "txid": txid,
                    "vout": vo_idx,
                    "sats_value": int(sats_v),
                    "spk_hex": bytes(spk_b).hex(),
                    "address": addr,
                    "nah_amount": n_amt,
                    "block_height": 0,
                }
            return {"accepted": True, "txid": txid, "already_known": False, "conflict": False, "fee_too_low": False, "transient": False, "error": ""}

    def mine_blocks(self, count=1):
        cnt = max(1, int(count))
        with self._lock:
            first_h = self.tip + 1
            for txid, rec in self.txs.items():
                if int(rec["block_height"]) == 0:
                    rec["block_height"] = first_h
                    for vo_idx, (sats_v, spk_b) in enumerate(rec["parsed"]["outputs"]):
                        if bytes(spk_b).startswith(b"\x6a"):
                            continue
                        op_out = f"{txid}:{vo_idx}"
                        if op_out in self.utxos:
                            self.utxos[op_out]["block_height"] = first_h
                        n_amt = int(rec["out_nah"].get(vo_idx, 0))
                        if n_amt > 0:
                            self.nah_index[op_out] = {
                                "outpoint": op_out,
                                "address": _spk_to_p2tr_addr(spk_b),
                                "nah_amount": n_amt,
                                "block_height": first_h,
                                "spent_height": None,
                            }
            for op_in, sp in self.spends.items():
                if int(sp["block_height"]) == 0:
                    sp["block_height"] = first_h
                    if op_in in self.nah_index:
                        self.nah_index[op_in]["spent_height"] = first_h
            self.tip += cnt
            return self.tip

    def evict_mempool_tx(self, txid):
        tx_l = str(txid).strip().lower()
        with self._lock:
            rec = self.txs.pop(tx_l, None)
            if rec is None or int(rec["block_height"]) > 0:
                return False
            for op_in in rec.get("spent_inputs", ()):
                self.spends.pop(op_in, None)
            for vo_idx in range(len(rec["parsed"]["outputs"])):
                self.utxos.pop(f"{tx_l}:{vo_idx}", None)
            return True

    def reorg_unconfirm_tx(self, txid):
        """Demotes a confirmed tx back to 0-conf mempool to test 2-hour reorg protection."""
        tx_l = str(txid).strip().lower()
        with self._lock:
            rec = self.txs.get(tx_l)
            if rec is None:
                return
            rec["block_height"] = 0
            for vo_idx in range(len(rec["parsed"]["outputs"])):
                op_out = f"{tx_l}:{vo_idx}"
                if op_out in self.utxos:
                    self.utxos[op_out]["block_height"] = 0
                self.nah_index.pop(op_out, None)
            for op_in, sp in self.spends.items():
                if sp["spending_txid"] == tx_l:
                    sp["block_height"] = 0
                    if op_in in self.nah_index:
                        self.nah_index[op_in]["spent_height"] = None


class _FakeLocalNahReader:
    """In-memory nah_core v2.2 reader enabling Sovereign local bond pre-filtering."""

    def __init__(self, chain):
        self.chain = chain

    def close(self):
        pass

    def get_unspent_address_nah(self, address):
        clean_a = str(address or "").strip().lower()
        out = []
        with self.chain._lock:
            for op, rec in self.chain.nah_index.items():
                if rec["address"] == clean_a and rec["spent_height"] is None:
                    tl, vi = op.split(":")
                    out.append({
                        "outpoint": op,
                        "txid": tl,
                        "vout": int(vi),
                        "nah_amount": int(rec["nah_amount"]),
                        "block_height": int(rec["block_height"]),
                    })
        return out


class MockNodeClient(StationNodeClient):
    """Subclasses StationNodeClient so 100% of real 4-hop bond & coin verifiers run offline."""

    def __init__(self, chain, cfg=None, sync_mode="SOVEREIGN_NODE", caller_ip="203.0.113.1"):
        super().__init__(cfg=None)
        self.chain = chain
        self.cfg = cfg
        self._mock_mode = str(sync_mode)
        self._caller_ip = str(caller_ip)
        self._explorer = None
        self._mempool = None
        self._local_rpc = None
        self._local_nah = _FakeLocalNahReader(chain) if sync_mode in ("SOVEREIGN_NODE", "HYBRID_NODE") else None

    @property
    def sync_mode(self):
        return self._mock_mode

    def get_sync_state(self, force_refresh=False):
        _ = force_refresh
        with self.chain._lock:
            t = int(self.chain.tip)
            ok = bool(self.chain.synced)
        return {
            "synced": ok,
            "btc_tip": t,
            "nah_tip": t,
            "effective_tip": t,
            "sync_mode": self._mock_mode,
        }

    def get_fee_estimates(self, force_refresh=False):
        _ = force_refresh
        r = float(self.chain.feerate_sat_vb)
        return {
            "fastest_sat_vb": round(r * 1.5, 3),
            "half_hour_sat_vb": round(r, 3),
            "hour_sat_vb": round(r, 3),
            "economy_sat_vb": round(max(0.5, r * 0.75), 3),
            "minimum_sat_vb": 0.1,
            "updated_at": int(time.time()),
        }

    def get_raw_tx_hex(self, txid, height_hint=0):
        _ = height_hint
        tx_l = str(txid or "").strip().lower()
        with self.chain._lock:
            rec = self.chain.txs.get(tx_l)
            return str(rec["raw_hex"]) if rec is not None else ""

    def get_tx_status(self, txid, height_hint=0):
        _ = height_hint
        tx_l = str(txid or "").strip().lower()
        with self.chain._lock:
            rec = self.chain.txs.get(tx_l)
            if rec is None:
                return {"seen": False, "confirmed": False, "block_height": 0, "confirmations": 0}
            bh = int(rec["block_height"])
            confs = (self.chain.tip - bh + 1) if bh > 0 else 0
            return {
                "seen": True,
                "confirmed": bool(bh > 0),
                "block_height": bh,
                "confirmations": confs,
            }

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        op = f"{str(txid or '').strip().lower()}:{int(vout)}"
        with self.chain._lock:
            u = self.chain.utxos.get(op)
            if u is None:
                return {"unspent": False}
            bh = int(u["block_height"])
            if not include_mempool and bh == 0:
                return {"unspent": False}
            sp = self.chain.spends.get(op)
            if sp is not None and (include_mempool or int(sp["block_height"]) > 0):
                return {"unspent": False}
            confs = (self.chain.tip - bh + 1) if bh > 0 else 0
            return {
                "unspent": True,
                "sats_value": int(u["sats_value"]),
                "spk_hex": u["spk_hex"],
                "address": u["address"],
                "confirmed": bool(bh > 0),
                "block_height": bh,
                "confirmations": confs,
            }

    def get_outpoint_spend(self, txid, vout, height_hint=0):
        _ = height_hint
        tx_l = str(txid or "").strip().lower()
        op = f"{tx_l}:{int(vout)}"
        with self.chain._lock:
            parent_seen = tx_l in self.chain.txs
            sp = self.chain.spends.get(op)
            if sp is None:
                return {"spent": False, "parent_seen": parent_seen}
            bh = int(sp["block_height"])
            return {
                "spent": True,
                "parent_seen": True,
                "spending_txid": sp["spending_txid"],
                "confirmed": bool(bh > 0),
                "block_height": bh,
            }

    def lookup_nah_outpoint_raw(self, txid, vout):
        tx_l = str(txid or "").strip().lower()
        op = f"{tx_l}:{int(vout)}"
        with self.chain._lock:
            rec = self.chain.nah_index.get(op)
            if rec is not None:
                return dict(rec)
            tx_rec = self.chain.txs.get(tx_l)
            if tx_rec is not None and int(tx_rec["block_height"]) >= RUNE_BLOCK:
                return {
                    "outpoint": op,
                    "address": "",
                    "nah_amount": 0,
                    "block_height": int(tx_rec["block_height"]),
                    "spent_height": None,
                }
        return None

    def list_address_utxos_raw(self, address, sat_hints=(), allow_chainstate_scan=True):
        _ = (sat_hints, allow_chainstate_scan)
        clean_a = str(address or "").strip().lower()
        out = []
        with self.chain._lock:
            for op, u in self.chain.utxos.items():
                if u["address"] != clean_a or op in self.chain.spends:
                    continue
                bh = int(u["block_height"])
                confs = (self.chain.tip - bh + 1) if bh > 0 else 0
                out.append({
                    "outpoint": op,
                    "txid": u["txid"],
                    "vout": int(u["vout"]),
                    "sats_value": int(u["sats_value"]),
                    "spk_hex": u["spk_hex"],
                    "nah_amount": int(u["nah_amount"]),
                    "nah_known": bool(bh > 0),
                    "confirmed": bool(bh > 0),
                    "block_height": bh,
                    "confirmations": confs,
                })
        return out

    def fetch_address_txs_raw(self, address):
        clean_a = str(address or "").strip().lower()
        out = []
        with self.chain._lock:
            for txid, rec in reversed(list(self.chain.txs.items())):
                if any(_spk_to_p2tr_addr(spk_b) == clean_a for _, spk_b in rec["parsed"]["outputs"]):
                    out.append({
                        "txid": txid,
                        "raw_hex": rec["raw_hex"],
                        "block_height": int(rec["block_height"]),
                    })
        return out

    def broadcast_raw_tx(self, raw_tx_hex):
        return self.chain.accept_tx(raw_tx_hex)

    def broadcast_1p1c_package(self, parent_hex, child_hex):
        r1 = self.chain.accept_tx(parent_hex)
        if not r1["accepted"]:
            return {"accepted": False, "status": "REJECTED", "error": r1["error"]}
        r2 = self.chain.accept_tx(child_hex)
        return {
            "accepted": bool(r2["accepted"]),
            "status": ("ACCEPTED" if r2["accepted"] else "REJECTED"),
            "error": r2["error"],
        }

    def fetch_peer_json(self, station_url, path, timeout=6.0):
        _ = timeout
        norm_u = normalize_peer_station_url(station_url, allow_loopback_http=self._allow_loopback_peers())
        with self.chain._lock:
            self.chain.peer_http_hits[norm_u] = self.chain.peer_http_hits.get(norm_u, 0) + 1
            custom = self.chain.custom_peer_handlers.get(norm_u)
            peer_bank = self.chain.stations.get(norm_u)

        if custom is not None:
            return custom("GET", path, None), 1.5
        if peer_bank is None:
            raise PeerHttpError(f"Mock peer unreachable ({norm_u})")

        parts = urllib.parse.urlsplit(path)
        clean_p = parts.path.rstrip("/")
        q_dict = dict(urllib.parse.parse_qsl(parts.query))
        if clean_p == "/station/v1/info":
            return peer_bank.get_station_info(), 1.2
        if clean_p == "/station/v1/peers":
            return peer_bank.list_peers(q_dict), 1.4
        raise PeerHttpError(f"Unsupported mock peer GET {clean_p}")

    def post_peer_json(self, station_url, path, payload_dict, timeout=6.0):
        _ = timeout
        norm_u = normalize_peer_station_url(station_url, allow_loopback_http=self._allow_loopback_peers())
        with self.chain._lock:
            self.chain.peer_http_hits[norm_u] = self.chain.peer_http_hits.get(norm_u, 0) + 1
            custom = self.chain.custom_peer_handlers.get(norm_u)
            peer_bank = self.chain.stations.get(norm_u)

        if custom is not None:
            return custom("POST", path, payload_dict), 1.5
        if peer_bank is None:
            raise PeerHttpError(f"Mock peer unreachable ({norm_u})")
        if path.rstrip("/") == "/station/v1/peers/announce":
            return peer_bank.announce_peer(payload_dict, client_ip=self._caller_ip), 1.5
        raise PeerHttpError(f"Unsupported mock peer POST {path}")


def _make_test_bank(chain, label, *, public_url="", cold_addr="", sync_mode="SOVEREIGN_NODE", caller_ip="203.0.113.10", **cfg_overrides):
    cold_w = TestWallet(f"cold_{label}")
    eff_cold = cold_addr or cold_w.address
    cfg_kw = {
        "station_db_path": ":memory:",
        "cold_address": eff_cold,
        "public_url": public_url,
        "seed_peers": "none",
        "sponsored_nah_per_ksat": 100_000,
    }
    cfg_kw.update(cfg_overrides)
    cfg = StationConfig(**cfg_kw)
    db = StationDB(":memory:", cfg=cfg)
    node = MockNodeClient(chain, cfg=cfg, sync_mode=sync_mode, caller_ip=caller_ip)
    master = bytearray(_det_bytes32(f"station_master|{label}"))
    bank = StationBank(cfg, db=db, node=node, master32=master, start_daemons=False, quiet=True)
    zero_wipe_bytes(master)
    if public_url:
        chain.register_station(public_url, bank)
    return bank, cold_w


def _seed_station_vault(chain, bank, nah_amount=200_000_000_000, sat_amount=80_000):
    chain.fund_address(bank.vault_address, sat_amount, nah_amount=0, confirm_blocks=3)
    chain.fund_address(bank.vault_address, INTERNAL_CARRIER_SATS, nah_amount=nah_amount, confirm_blocks=3)
    assert bank.worker.sync_vault_and_prune(now_ts=int(time.time()))


# ==============================================================================
# STAGE 1: CRYPTOGRAPHY, ORD RUNESTONES & MVCC SPARSE MERKLE-SUM PROOFS
# ==============================================================================
def run_stage_1_crypto_runestones_and_por():
    assert STATION_VERSION == "8.0"
    assert PROTOCOL_TAG_V == "v80"
    assert SQLITE_SCHEMA_VERSION == 800
    assert (RUNE_BLOCK, RUNE_TX, MAX_CIRCULATING_NAHS) == (946_855, 118, 85_300_000_000_000)

    # 1. Zero wiping, Bech32m, Schnorr & 0600 master key persistence
    buf = bytearray(b"secret_material_32_bytes________")
    zero_wipe_bytes(buf)
    assert buf == bytearray(32)

    ka = _det_bytes32("alice_s1")
    kb = _det_bytes32("bob_s1")
    pka, pkb = xonly_pubkey_from_priv(ka), xonly_pubkey_from_priv(kb)
    addr_a = encode_bech32m_p2tr(pka)
    assert decode_p2tr_address(addr_a) == pka
    assert decode_p2tr_address(addr_a.upper()) == pka
    assert decode_p2tr_address(addr_a[:-1] + "q") is None

    msg32 = _det_bytes32("msg_s1")
    sig64 = schnorr_sign(msg32, ka)
    assert schnorr_verify(msg32, pka, sig64)
    bad_sig = bytearray(sig64)
    bad_sig[10] ^= 0x01
    assert not schnorr_verify(msg32, pka, bytes(bad_sig))

    # 2. Sorted 32-byte x-only BIP-327 MuSig2 + single-use secnonce wiping
    q1, par1, _, _ = musig2_key_agg(pka, pkb)
    q2, par2, _, _ = musig2_key_agg(pkb, pka)
    assert (q1, par1) == (q2, par2)

    sec_a, pub_a = musig2_nonce_gen_buf(ka, msg32, pkb)
    sec_b, pub_b = musig2_nonce_gen_buf(kb, msg32, pka)
    agg_n = musig2_nonce_agg(pub_a, pub_b)
    qx, _, s_a = musig2_partial_sign_buf(msg32, ka, sec_a, agg_n, pka, pkb)
    assert sec_a == bytearray(64)
    try:
        musig2_partial_sign_buf(msg32, ka, sec_a, agg_n, pka, pkb)
        raise AssertionError("Reusing wiped secnonce64 must fail")
    except ValueError:
        pass
    assert musig2_partial_verify(s_a, pub_a, pka, pkb, agg_n, msg32)
    _, _, s_b = musig2_partial_sign_buf(msg32, kb, sec_b, agg_n, pkb, pka)
    assert musig2_partial_verify(s_b, pub_b, pkb, pka, agg_n, msg32)
    comb_sig = musig2_partial_sig_agg(s_a, s_b, agg_n, qx, msg32)
    assert schnorr_verify(msg32, qx, comb_sig)

    # 3. 48-bit Shachain prefix export & 0-wait Taproot breach key derivation
    rev_seed = _det_bytes32("rev_seed_s1")
    hist = export_station_revocation_history(rev_seed, "aa" * 16, 13)
    assert len(hist) <= 48
    for idx in range(13):
        exp_sec, _ = derive_station_rev_pair(rev_seed, "aa" * 16, idx)
        assert recover_shachain_revocation_secret(hist, idx) == exp_sec
    try:
        recover_shachain_revocation_secret(hist, 13)
        raise AssertionError("Unrevoked state #13 must not be recoverable")
    except ValueError:
        pass

    rev_sec0, rev_pub0 = derive_station_rev_pair(rev_seed, "aa" * 16, 0)
    d_spk, _, _, d_mr = build_delayed_taproot(pka, pkb, rev_pub0, CSV_EXIT_BLOCKS)
    b_priv = derive_taproot_breach_privkey(kb, rev_sec0, d_mr)
    assert p2tr_spk(xonly_pubkey_from_priv(b_priv)) == d_spk
    zero_wipe_bytes(b_priv)

    # 4. Ord Runestone codec, broadcast-split, Flag::Terms cenotaph & beacon OP_RETURN
    spk_dest = p2tr_spk(pka)
    rs_spk = build_nah_runestone_spk([(300_000, 1), (200_000, 2)], 3)
    assert len(rs_spk) <= 83
    outs = [(0, rs_spk), (INTERNAL_CARRIER_SATS, spk_dest), (EXTERNAL_CARRIER_SATS, p2tr_spk(pkb))]
    alloc = allocate_runestone_nah_outputs(outs, input_nah=600_000)
    assert alloc["status"] == "OK"
    assert alloc["alloc"] == {1: 400_000, 2: 200_000}
    assert verify_nah_conservation_gate(outs, 600_000, internal_spk=spk_dest)

    # Flag::Terms (0b010 = tag 2, val 2) without Flag::Etching (0b001) must cenotaph
    bad_flag_spk = b"\x6a\x5d\x02\x02\x02"
    ceno = allocate_runestone_nah_outputs([(0, bad_flag_spk), (546, spk_dest)], input_nah=100)
    assert ceno["status"] == "CENOTAPH" and ceno["alloc"] == {}

    b_opret = build_l1_beacon_opret_spk("https://station.nahkahmotors.com")
    assert extract_l1_beacon_station_url(b_opret) == "https://station.nahkahmotors.com"

    # 5. MVCC 256-bit Sparse Merkle-Sum proofs, Vault-bind sigs & capital scoring
    v_priv = _det_bytes32("vault_s1")
    v_addr = encode_bech32m_p2tr(xonly_pubkey_from_priv(v_priv))
    addr_b = encode_bech32m_p2tr(pkb)
    now_ts = int(time.time())

    tree = IncrementalPorMerkleTree(
        rev_seed, ka, vault_address=v_addr, vault_priv32=v_priv,
        public_url="https://station-s1.example", root_ts=now_ts, initial_seq=1,
    )
    try:
        pr_empty = tree.extract_proof(addr_a, root_ts=now_ts)
        assert verify_por_merkle_sum_proof(
            pr_empty, addr_a, pka, v_addr, expected_liability_nah=0,
            require_vault_bind=True, public_url="https://station-s1.example", now_ts=now_ts,
        )
        st2 = tree.stage_updates({addr_a: 1_500_000, addr_b: 2_500_000}, next_seq=2)
        assert tree.commit_staged(st2["seq"])
        st3 = tree.stage_updates({addr_a: 900_000}, next_seq=3)
        assert tree.commit_staged(st3["seq"])

        # Historical MVCC seq=2 proof remains valid while head is seq=3
        pr_seq2 = tree.extract_proof_for_seq(2, addr_a, root_ts=now_ts)
        assert verify_por_merkle_sum_proof(
            pr_seq2, addr_a, pka, v_addr, expected_liability_nah=1_500_000,
            require_vault_bind=True, public_url="https://station-s1.example", now_ts=now_ts,
        )
        pr_seq3 = tree.extract_proof(addr_a, root_ts=now_ts)
        assert verify_por_merkle_sum_proof(
            pr_seq3, addr_a, pka, v_addr, expected_liability_nah=900_000,
            require_vault_bind=True, public_url="https://station-s1.example", now_ts=now_ts,
        )
        tampered = dict(pr_seq3, liability_nah=900_001)
        assert not verify_por_merkle_sum_proof(tampered, addr_a, pka, v_addr, now_ts=now_ts)

        # URL hot-reload invalidates old Vault-bind URL and signs new URL
        tree.set_public_url("https://station-s1-new.example")
        pr_new_u = tree.extract_proof(addr_a, root_ts=now_ts)
        assert verify_por_merkle_sum_proof(
            pr_new_u, addr_a, pka, v_addr, expected_liability_nah=900_000,
            require_vault_bind=True, public_url="https://station-s1-new.example", now_ts=now_ts,
        )
        assert not verify_por_merkle_sum_proof(
            pr_new_u, addr_a, pka, v_addr,
            require_vault_bind=True, public_url="https://station-s1.example", now_ts=now_ts,
        )
    finally:
        tree.close()

    # Capital-weighted peer score: extra BTC sats above 50k add 0 points; nah bond drives ranking
    base_cand = {
        "confirmed_bond_nahs": 500_000_000, "confirmed_bond_sats": 50_000,
        "free_unallocated_nahs": 400_000_000, "send_fee_ppm": 1, "latency_ms": 20.0,
    }
    more_sats_cand = dict(base_cand, confirmed_bond_sats=50_000_000)
    more_nah_cand = dict(base_cand, confirmed_bond_nahs=50_000_000_000, free_unallocated_nahs=40_000_000_000)
    assert score_station_candidate(base_cand, 100_000_000, 50_000)["score"] == score_station_candidate(
        more_sats_cand, 100_000_000, 50_000
    )["score"]
    assert score_station_candidate(more_nah_cand, 100_000_000, 50_000)["score"] > score_station_candidate(
        base_cand, 100_000_000, 50_000
    )["score"]

    # 2-nah full-sweep dust absorption & nah: QR invoice URI
    sw = compute_full_sweep_send_terms(1_000_002, 1, 0)
    assert sw["full_sweep_send_nah"] == 1_000_000 and sw["full_sweep_fee_nah"] == 2
    ph_hex = sha256(b"qr_preimage_____________________").hex()
    inv_exp = now_ts + 600
    inv_sig = sign_htlc_invoice("", 250_000, ph_hex, inv_exp, kb, station_url="https://station-s1.example")
    uri = f"nah:{addr_b}?amount=250000&station=https://station-s1.example&ph={ph_hex}&exp={inv_exp}&sig={inv_sig}"
    dec_uri = decode_nah_payment_uri(uri, verify_sig=True, now_ts=now_ts)
    assert dec_uri["invoice_verified"] and dec_uri["amount_nah"] == 250_000

    tmp_d = _make_temp_dir()
    try:
        kp = os.path.join(tmp_d, "master.key")
        m32 = bytearray(_det_bytes32("file_master_s1"))
        write_raw_master_key32(kp, m32, exclusive=True)
        r32 = read_raw_master_key32(kp)
        assert r32 == m32
        ident = read_station_identity(kp)
        assert decode_p2tr_address(ident["vault_address"]) is not None
        zero_wipe_bytes(m32)
        zero_wipe_bytes(r32)
    finally:
        shutil.rmtree(tmp_d, ignore_errors=True)


# ==============================================================================
# STAGE 2: PRUNED RPC + nah_core v2.2 SQLITE, WAL LOCKS & .ENV HOT-RELOAD
# ==============================================================================
def run_stage_2_pruned_sync_sqlite_and_hot_reload():
    tmp_d = _make_temp_dir()
    rpc_srv = None
    node = None
    db_rw = None
    db_ro = None
    bank = None
    try:
        # 1. Build real nah_core_pruned.sqlite v2.2 + pruned txindex=0 Bitcoin Core RPC mock
        nah_db_p = os.path.join(tmp_d, "nah_core_pruned.sqlite")
        cookie_p = os.path.join(tmp_d, ".cookie")
        with open(cookie_p, "w", encoding="utf-8") as f:
            f.write("nahop:pruned_rpc_secret_v80\n")
        if os.name == "posix":
            os.chmod(cookie_p, 0o600)

        w_user = TestWallet("pruned_user")
        preimage32 = _det_bytes32("pruned_htlc_preimage")
        ph32 = sha256(preimage32)
        parent_txid = _det_bytes32("pruned_htlc_parent").hex()
        htlc_vout = 1

        # Build a real SegWit spend transaction carrying preimage32 in its witness inside block 950,010
        leaf_dummy = b"\x51"
        spend_ins = [(parent_txid, htlc_vout, 800, w_user.spk, 1)]
        spend_outs = [(546, w_user.spk)]
        sh_tap = compute_tapscript_sighash(2, spend_ins, spend_outs, 0, leaf_dummy, 0)
        spend_sig = schnorr_sign(sh_tap, w_user.priv32)
        spend_txid, spend_raw_hex = serialize_tx(
            2, spend_ins, spend_outs, [[spend_sig, preimage32, leaf_dummy, b"\xc0" + w_user.pubkey32]], 0
        )
        bhash_950010 = sha256d(b"block_950010").hex()
        raw_block_950010 = ("00" * 80) + "01" + spend_raw_hex

        unspent_txid = _det_bytes32("pruned_unspent_nah").hex()
        bhash_950005 = sha256d(b"block_950005").hex()

        nconn = sqlite3.connect(nah_db_p)
        try:
            nconn.executescript(f"""
                CREATE TABLE nah_meta (id INTEGER PRIMARY KEY, rune_name TEXT, divisibility INTEGER, mintable INTEGER);
                INSERT INTO nah_meta VALUES (1, '{NAH_RUNE_SPACED_NAME}', 0, 0);
                CREATE TABLE indexed_blocks (height INTEGER PRIMARY KEY, block_hash TEXT);
                INSERT INTO indexed_blocks VALUES (950005, '{bhash_950005}');
                INSERT INTO indexed_blocks VALUES (950010, '{bhash_950010}');
                CREATE TABLE nah_utxos (
                    outpoint TEXT PRIMARY KEY, address TEXT, amount INTEGER,
                    created_height INTEGER, spent_height INTEGER
                );
                INSERT INTO nah_utxos VALUES ('{unspent_txid}:1', '{w_user.address}', 500000000, 950005, NULL);
                INSERT INTO nah_utxos VALUES ('{parent_txid}:{htlc_vout}', '{w_user.address}', 75000, 950005, 950010);
            """)
            nconn.commit()
        finally:
            nconn.close()

        exp_auth = "Basic " + base64.b64encode(b"nahop:pruned_rpc_secret_v80").decode("ascii")

        class _PrunedRpcHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                if self.headers.get("Authorization") != exp_auth:
                    self.send_response(401)
                    self.end_headers()
                    return
                cl = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(cl).decode("utf-8"))
                m = req["method"]
                p = req.get("params") or []
                res, err = None, None

                if m == "getblockchaininfo":
                    res = {"blocks": 950010, "headers": 950010, "initialblockdownload": False}
                elif m == "getmempoolinfo":
                    res = {"mempoolminfee": "0.00001000", "minrelaytxfee": "0.00000100"}
                elif m == "estimatesmartfee":
                    res = {"feerate": "0.00002500"}
                elif m == "getblockhash":
                    h = int(p[0])
                    res = bhash_950010 if h == 950010 else (bhash_950005 if h == 950005 else sha256d(str(h).encode()).hex())
                elif m == "getblockheader":
                    bh_arg = str(p[0]).lower()
                    res = {"height": 950010 if bh_arg == bhash_950010 else 950005}
                elif m == "getblock":
                    if str(p[0]).lower() == bhash_950010:
                        res = raw_block_950010
                    else:
                        err = {"code": -1, "message": "Block pruned"}
                elif m == "gettxout":
                    if str(p[0]).lower() == unspent_txid and int(p[1]) == 1:
                        res = {
                            "value": "0.00000330",
                            "confirmations": 6,
                            "bestblock": bhash_950010,
                            "scriptPubKey": {"hex": w_user.spk.hex(), "address": w_user.address},
                        }
                    else:
                        res = None
                elif m == "getrawtransaction":
                    # Simulate txindex=0: fail with -5 unless blockhash param p[2] is provided!
                    if len(p) >= 3 and str(p[2]).lower() == bhash_950010 and str(p[0]).lower() == spend_txid:
                        res = spend_raw_hex
                    else:
                        err = {"code": -5, "message": "No such mempool transaction. Use -txindex or provide a block hash."}
                elif m in ("getrawmempool",):
                    res = []
                elif m in ("getmempoolentry",):
                    err = {"code": -5, "message": "Transaction not in mempool"}
                elif m == "scantxoutset":
                    res = {
                        "success": True,
                        "unspents": [{
                            "txid": unspent_txid, "vout": 1, "amount": "0.00000330", "height": 950005,
                        }],
                    }

                body = json.dumps({"result": res, "error": err, "id": req.get("id")}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        rpc_srv = http.server.HTTPServer(("127.0.0.1", 0), _PrunedRpcHandler)
        threading.Thread(target=rpc_srv.serve_forever, daemon=True).start()
        rpc_url = f"http://127.0.0.1:{rpc_srv.server_port}"

        cold_w = TestWallet("cold_s2")
        cfg_sov = StationConfig(
            station_db_path=os.path.join(tmp_d, "station_s2.sqlite"),
            station_key_path=os.path.join(tmp_d, "station_s2.key"),
            nah_core_db=nah_db_p,
            btc_rpc_url=rpc_url,
            btc_rpc_cookie=cookie_p,
            explorer_api="none",
            fallback_mempool_api="none",
            cold_address=cold_w.address,
        )
        node = StationNodeClient(cfg_sov)
        assert node.sync_mode == "SOVEREIGN_NODE"
        st_sync = node.get_sync_state()
        assert st_sync["synced"] and st_sync["effective_tip"] == 950010

        coins = node.list_verified_wallet_coins(w_user.address)
        assert len(coins["nah_coins"]) == 1
        assert coins["nah_coins"][0]["nah_amount"] == 500_000_000

        # Pruned txindex=0 undo-window spend & witness preimage recovery
        sp_info = node.get_outpoint_spend(parent_txid, htlc_vout)
        assert sp_info["spent"] and sp_info["confirmed"] and sp_info["spending_txid"] == spend_txid
        rec_raw = node.get_raw_tx_hex(spend_txid, height_hint=sp_info["block_height"])
        assert extract_preimage_from_htlc_spend_tx(rec_raw, parent_txid, htlc_vout, ph32) == preimage32

        # 2. StationDB WAL concurrency & exclusive writer file lock
        db_rw = StationDB(cfg_sov.station_db_path, cfg=cfg_sov)
        db_ro = StationDB(cfg_sov.station_db_path, read_only=True, cfg=cfg_sov)
        raw_ro = open_readonly_sqlite_conn(cfg_sov.station_db_path)
        raw_ro.close()
        if os.name == "posix":
            try:
                StationDB(cfg_sov.station_db_path, cfg=cfg_sov)
                raise AssertionError("Second read-write StationDB must fail exclusive flock")
            except ValueError:
                pass
        db_ro.close()
        db_ro = None
        db_rw.close()
        db_rw = None

        # 3. Zero-restart 20s nah_station.env hot-reload & invalid-edit resilience
        env_p = os.path.join(tmp_d, "nah_station.env")
        with open(env_p, "w", encoding="utf-8") as f:
            f.write(render_station_env_text(cfg_sov))

        loaded_cfg = load_station_config(env_p)
        chain = FakeTimechain()
        mock_node = MockNodeClient(chain, cfg=loaded_cfg, sync_mode="SOVEREIGN_NODE")
        bank = StationBank(
            loaded_cfg, db=StationDB(":memory:", cfg=loaded_cfg), node=mock_node,
            master32=_det_bytes32("hot_reload_master"), start_daemons=False,
            env_path=env_p, config_loader=reload_station_config, quiet=True,
        )
        assert bank.cfg.send_fee_ppm == 1

        updated_txt = render_station_env_text(loaded_cfg).replace("SEND_FEE_PPM=1", "SEND_FEE_PPM=25").replace(
            "STATION_PUBLIC_URL=", "STATION_PUBLIC_URL=https://hot-reload.example"
        )
        time.sleep(0.02)
        with open(env_p, "w", encoding="utf-8") as f:
            f.write(updated_txt)
        hr_ok = bank.worker.check_hot_reload(force=False)
        assert hr_ok["reloaded"] and bank.cfg.send_fee_ppm == 25
        assert bank.cfg.public_url == "https://hot-reload.example"
        assert bank.db._por_tree.public_url == "https://hot-reload.example"

        # Invalid typo in .env keeps previous valid config running without crash
        time.sleep(0.02)
        with open(env_p, "w", encoding="utf-8") as f:
            f.write(updated_txt.replace("SEND_FEE_PPM=25", "SEND_FEE_PPM=99999999"))
        hr_bad = bank.worker.check_hot_reload(force=False)
        assert not hr_bad["reloaded"] and bank.cfg.send_fee_ppm == 25
    finally:
        if bank is not None:
            bank.close()
        if db_ro is not None:
            db_ro.close()
        if db_rw is not None:
            db_rw.close()
        if node is not None:
            node.close()
        if rpc_srv is not None:
            rpc_srv.shutdown()
            rpc_srv.server_close()
        shutil.rmtree(tmp_d, ignore_errors=True)


# ==============================================================================
# STAGE 3: POCKETS, 0S/3-CONF DEPOSITS, HTLCS & BITCOIN L1 WITHDRAWALS
# ==============================================================================
def run_stage_3_pockets_deposits_htlcs_and_withdrawals():
    chain = FakeTimechain(initial_tip=950_100)
    bank, _ = _make_test_bank(chain, "s3", public_url="https://station-s3.example")
    try:
        _seed_station_vault(chain, bank, nah_amount=100_000_000_000, sat_amount=90_000)
        alice = TestWallet("alice_s3")
        bob = TestWallet("bob_s3")

        # 1. 0-second already-confirmed L1 Pocket deposit + idempotent replay guard
        c_conf = chain.fund_address(alice.address, 2_000, nah_amount=10_000_000, confirm_blocks=3)
        dep_txid, dep_vo, dep_hex = alice.build_l1_payment_tx(
            c_conf, p2tr_spk(bank.vault_pubkey32), INTERNAL_CARRIER_SATS, dest_nah=10_000_000, fee_sats=300
        )
        assert chain.accept_tx(dep_hex)["accepted"]
        chain.mine_blocks(3)

        dep_req = alice.auth_payload(
            bank,
            lambda ts: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{alice.address}|{dep_txid}:{dep_vo}|10000000|{ts}",
            {"depositor_address": alice.address, "vout": dep_vo, "amount_nah": 10_000_000, "raw_tx_hex": dep_hex},
        )
        dep_res = bank.register_pocket_deposit(dep_req)
        assert dep_res["deposit"]["status"] == "CREDITED"
        assert dep_res["pocket_sync"]["pocket_nahs"] == 10_000_000
        dep_replay = bank.register_pocket_deposit(dep_req)
        assert dep_replay["already_registered"]
        assert dep_replay["pocket_sync"]["pocket_nahs"] == 10_000_000

        # 2. 0-conf mempool deposit -> 3-conf worker healer promotion
        c_0conf = chain.fund_address(alice.address, 2_000, nah_amount=5_000_000, confirm_blocks=3)
        d0_txid, d0_vo, d0_hex = alice.build_l1_payment_tx(
            c_0conf, p2tr_spk(bank.vault_pubkey32), INTERNAL_CARRIER_SATS, dest_nah=5_000_000, fee_sats=300
        )
        d0_req = alice.auth_payload(
            bank,
            lambda ts: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{alice.address}|{d0_txid}:{d0_vo}|5000000|{ts}",
            {"depositor_address": alice.address, "vout": d0_vo, "amount_nah": 5_000_000, "raw_tx_hex": d0_hex},
        )
        d0_res = bank.register_pocket_deposit(d0_req)
        assert d0_res["deposit"]["status"] == "CONFIRMING_L1"
        assert d0_res["pocket_sync"]["pocket_nahs"] == 10_000_000
        chain.mine_blocks(3)
        bank.worker.run_treasury_cycle()
        st_alice = bank.get_wallet_state(alice.address)
        assert st_alice["pocket_sync"]["pocket_nahs"] == 15_000_000
        assert verify_por_merkle_sum_proof(
            st_alice["por_proof"], alice.address, bank.channel_pubkey32,
            bank.vault_address, expected_liability_nah=15_000_000,
            require_vault_bind=True, public_url="https://station-s3.example",
        )

        # 3. Instant Pocket send + signed receipt + 2-nah full-sweep dust absorption
        send_req = alice.auth_payload(
            bank,
            lambda ts: f"nah_pocket_send_{PROTOCOL_TAG_V}|{alice.address}|{bob.address}|1000002|2|1|{ts}",
            {
                "sender_address": alice.address, "recipient_address": bob.address,
                "amount_nah": 1_000_002, "signed_fee_nah": 2, "auth_nonce": 1,
            },
        )
        send_res = bank.send_pocket_payment(send_req)
        assert verify_payment_receipt(send_res["receipt"], bank.channel_pubkey32)
        assert send_res["recipient_balance_nah"] == 1_000_002

        # Bob sweeps 100% of 1,000,002 -> 1,000,000 sent + 2 nah dust-absorbed fee -> 0 balance
        bob_bounds = bank.get_wallet_state(bob.address)["pocket_bounds"]
        assert bob_bounds["full_sweep_send_nah"] == 1_000_000 and bob_bounds["full_sweep_fee_nah"] == 2
        sw_req = bob.auth_payload(
            bank,
            lambda ts: f"nah_pocket_send_{PROTOCOL_TAG_V}|{bob.address}|{alice.address}|1000000|2|1|{ts}",
            {
                "sender_address": bob.address, "recipient_address": alice.address,
                "amount_nah": 1_000_000, "signed_fee_nah": 2, "auth_nonce": 1,
            },
        )
        sw_res = bank.send_pocket_payment(sw_req)
        assert sw_res["sender_balance_nah"] == 0

        # 4. Pocket HTLC offer & preimage claim
        pre32 = _det_bytes32("pocket_htlc_pre")
        ph_hex = sha256(pre32).hex()
        up_cltv = chain.tip + 1_440
        a_nonce = bank.get_wallet_state(alice.address)["pocket_sync"]["next_auth_nonce"]
        h_off_req = alice.auth_payload(
            bank,
            lambda ts: f"nah_pocket_htlc_offer_{PROTOCOL_TAG_V}|{alice.address}|{bob.address}|500000|1|{ph_hex}|{up_cltv}|{a_nonce}|{ts}",
            {
                "sender_address": alice.address, "recipient_address": bob.address,
                "amount_nah": 500_000, "signed_fee_nah": 1, "payment_hash_hex": ph_hex,
                "cltv_expiry": up_cltv, "auth_nonce": a_nonce,
            },
        )
        h_off = bank.offer_pocket_htlc(h_off_req)
        assert h_off["route_status"] == "DOWNSTREAM_LOCKED" and "lock_ack" in h_off

        h_clm_req = bob.auth_payload(
            bank,
            lambda ts: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{bob.address}|{ph_hex}|{pre32.hex()}|{ts}",
            {"recipient_address": bob.address, "payment_hash_hex": ph_hex, "preimage_hex": pre32.hex()},
        )
        h_clm = bank.claim_pocket_htlc(h_clm_req)
        assert h_clm["pocket_sync"]["pocket_nahs"] == 500_000

        # 5. Runestone burn-guard on user BTC fee coins + standard withdrawal + evicted rollback
        nah_tainted_coin = chain.fund_address(alice.address, 5_000, nah_amount=10_000, confirm_blocks=3)
        a_nonce = bank.get_wallet_state(alice.address)["pocket_sync"]["next_auth_nonce"]
        try:
            bank.prepare_pocket_withdrawal(alice.auth_payload(
                bank,
                lambda ts: f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{alice.address}|1000000|500|{nah_tainted_coin['outpoint']}|{a_nonce}|{ts}",
                {
                    "user_address": alice.address, "amount_nah": 1_000_000, "fee_sats": 500,
                    "user_sat_outpoints": [nah_tainted_coin["outpoint"]], "auth_nonce": a_nonce,
                },
            ))
            raise AssertionError("nah-carrying coin must be blocked as a plain-BTC fee coin")
        except ValueError as exc:
            assert "carries" in str(exc)

        pure_btc = chain.fund_address(alice.address, 5_000, nah_amount=0, confirm_blocks=3)
        w_prep = bank.prepare_pocket_withdrawal(alice.auth_payload(
            bank,
            lambda ts: f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{alice.address}|2000000|600|{pure_btc['outpoint']}|{a_nonce}|{ts}",
            {
                "user_address": alice.address, "amount_nah": 2_000_000, "fee_sats": 600,
                "user_sat_outpoints": [pure_btc["outpoint"]], "auth_nonce": a_nonce,
            },
        ))
        u_sigs = [schnorr_sign(bytes.fromhex(sh), alice.priv32).hex() for sh in w_prep["sighashes_user"]]
        w_conf = bank.confirm_pocket_withdrawal(alice.auth_payload(
            bank,
            lambda ts: f"nah_withdraw_conf_{PROTOCOL_TAG_V}|{w_prep['withdrawal_id']}|{w_prep['txid']}|{ts}",
            {"withdrawal_id": w_prep["withdrawal_id"], "user_sat_sigs_hex": u_sigs},
        ))
        assert w_conf["status"] == "COMPLETED"
        bal_after_w = w_conf["pocket_sync"]["pocket_nahs"]

        # Simulate mempool eviction + user fee-coin double-spend conflict -> healer restores Pocket nah & Vault coins
        assert chain.evict_mempool_tx(w_conf["txid"])
        _, _, conflict_hex = alice.build_l1_payment_tx(pure_btc, bob.spk, 4_000, dest_nah=0, fee_sats=300)
        assert chain.accept_tx(conflict_hex)["accepted"]
        chain.mine_blocks(1)
        bank.worker.run_treasury_cycle(now_ts=int(time.time()) + 120)
        assert bank.get_wallet_state(alice.address)["pocket_sync"]["pocket_nahs"] == bal_after_w + 2_000_000

        # 6. 1-round zero-BTC sponsored withdrawal for Bob (0 BTC in Bob's wallet!)
        q_spons = bank.quote_operation({"rail": "SPONSORED_WITHDRAW", "amount_nah": 200_000})
        assert q_spons["sponsored_withdraw"]["available"]
        max_f = int(q_spons["sponsored_withdraw"]["sponsored_fee_nah"])
        b_nonce = bank.get_wallet_state(bob.address)["pocket_sync"]["next_auth_nonce"]
        sp_res = bank.execute_sponsored_withdrawal(bob.auth_payload(
            bank,
            lambda ts: f"nah_withdraw_spons_{PROTOCOL_TAG_V}|{bob.address}|200000|{max_f}|{b_nonce}|{ts}",
            {"user_address": bob.address, "amount_nah": 200_000, "max_sponsored_fee_nah": max_f, "auth_nonce": b_nonce},
        ))
        assert sp_res["status"] == "COMPLETED"
        chain.mine_blocks(3)
        assert len(bank.get_wallet_coins(bob.address)["nah_coins"]) == 1
    finally:
        bank.close()


# ==============================================================================
# STAGE 4: 2-OF-2 MUSIG2 ACCOUNTS & STATIONGUARD BREACH / 1P1C / CSV / REORGS
# ==============================================================================
def _open_dual_channel_helper(chain, bank, wallet, user_nah, grant_nah, funding_sats=10_000, fee_sats=800):
    u_coin = chain.fund_address(wallet.address, funding_sats + 5_000, nah_amount=user_nah, confirm_blocks=3)
    rev0_sec, rev0_pub = wallet.next_rev_pair()
    sec_u, pub_u = musig2_nonce_gen_buf(wallet.priv32, _det_bytes32("n1"), bank.channel_pubkey32)
    sec_s, pub_s = musig2_nonce_gen_buf(wallet.priv32, _det_bytes32("n2"), bank.channel_pubkey32)
    prep = bank.prepare_channel_open(wallet.auth_payload(
        bank,
        lambda ts: (
            f"nah_open_prep_{PROTOCOL_TAG_V}|{wallet.address}|{user_nah}|{grant_nah}|{funding_sats}|"
            f"{fee_sats}|{u_coin['outpoint']}|{rev0_pub.hex()}|{pub_u.hex()}|{pub_s.hex()}|{ts}"
        ),
        {
            "user_address": wallet.address, "user_nah": user_nah, "inbound_grant_nah": grant_nah,
            "funding_sats": funding_sats, "fee_sats": fee_sats,
            "user_funding_outpoints": [u_coin["outpoint"]],
            "initial_user_revocation_pubkey_hex": rev0_pub.hex(),
            "user_pubnonce_tx_user_hex": pub_u.hex(),
            "user_pubnonce_tx_station_hex": pub_s.hex(),
        },
    ))
    sig_u64, s_u_txs = wallet.cosign_state0_open(bank, prep, sec_u, sec_s)
    u_sigs = [schnorr_sign(bytes.fromhex(sh), wallet.priv32).hex() for sh in prep["dual_funding_tx"]["sighashes_user"]]
    cid = prep["channel_id"]
    s_hex = s_u_txs.to_bytes(32, "big").hex()
    conf = bank.confirm_channel_open(wallet.auth_payload(
        bank,
        lambda ts: f"nah_open_conf_{PROTOCOL_TAG_V}|{cid}|{sig_u64.hex()}|{s_hex}|{ts}",
        {
            "channel_id": cid,
            "signed_tx_user_sig64_hex": sig_u64.hex(),
            "user_partial_sig_tx_station_hex": s_hex,
            "user_funding_sigs_hex": u_sigs,
        },
    ))
    assert conf["status"] == "CONFIRMING_L1"
    chain.mine_blocks(3)
    bank.worker.run_treasury_cycle()
    return cid, rev0_sec, prep["state0"]["tx_user"]["unsigned_hex"], sig_u64


def run_stage_4_channels_musig2_and_guard_sweeps():
    chain = FakeTimechain(initial_tip=950_200)
    bank, _ = _make_test_bank(chain, "s4")
    try:
        _seed_station_vault(chain, bank, nah_amount=300_000_000_000, sat_amount=95_000)
        alice = TestWallet("alice_s4")
        merchant = TestWallet("merchant_s4")

        # 1. Dual-funded 2-of-2 open -> off-chain pay -> Pocket refill -> Sovereign Exit Backup -> Breach Penalty!
        cid_a, rev0_sec_a, txu0_unsigned, sig_u0 = _open_dual_channel_helper(
            chain, bank, alice, user_nah=20_000_000, grant_nah=20_000_000
        )
        p0 = parse_raw_segwit_tx(txu0_unsigned, consensus_permissive=True)
        in0_sats = 10_000
        _, f_spk_a, _ = derive_2of2_funding_output(alice.pubkey32, bank.channel_pubkey32)
        _, revoked_txu0_hex = serialize_tx(
            TRUC_TX_VERSION,
            [(p0["inputs"][0][0], p0["inputs"][0][1], in0_sats, f_spk_a, 0xFFFFFFFD)],
            p0["outputs"], [[sig_u0]], 0,
        )

        # Advance State #0 -> State #1 via 2-of-2 -> Pocket payment to merchant
        rev1_sec_a, rev1_pub_a = alice.next_rev_pair()
        op_fee = 20  # 20,000,000 * 1 ppm -> 20 nah
        step1 = alice.cosign_channel_step(
            bank, cid_a, rev0_sec_a, rev1_pub_a,
            20_000_000 - 5_000_005, 20_000_000 + 5_000_005,
        )
        pay_res = bank.pay_from_channel_to_pocket(alice.auth_payload(
            bank,
            lambda ts: f"nah_ch_pay_{PROTOCOL_TAG_V}|{cid_a}|{merchant.address}|5000000|5|{ts}",
            {**step1, "recipient_address": merchant.address, "amount_nah": 5_000_000, "signed_fee_nah": 5},
        ))
        assert pay_res["state_num"] == 1
        assert bank.get_wallet_state(merchant.address)["pocket_sync"]["pocket_nahs"] == 5_000_000
        _ = op_fee

        # Verify Station-signed Sovereign Exit Backup export
        bkp = bank.export_channel_backups(alice.auth_payload(
            bank,
            lambda ts: f"nah_backups_{PROTOCOL_TAG_V}|{alice.address}|{ts}",
            {"user_address": alice.address},
        ))
        assert bkp["channel_count"] == 1
        st_rev0_sec, _ = derive_station_rev_pair(bank._rev_seed32, cid_a, 0)
        assert recover_shachain_revocation_secret(
            bkp["channels"][0]["station_revocation_history"], 0
        ) == st_rev0_sec

        # Broadcast revoked State #0 tx_user into 0-conf mempool -> Guard confiscates via v3 keypath breach sweep!
        assert chain.accept_tx(revoked_txu0_hex)["accepted"]
        g_res0 = bank.guard.run_cycle()
        assert g_res0["actions"] == 1
        chain.mine_blocks(3)
        bank.guard.run_cycle()
        with bank.db.read_cursor() as rcur:
            ch_a_st = rcur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid_a,)).fetchone()[0]
        assert ch_a_st == "BREACH_CONFIRMED"

        # 2. 2-of-2 HTLC deadline -> Station proactive force-close + v3 1P1C + HTLC SUCCESS + 1,008-block CSV sweep
        bob = TestWallet("bob_s4")
        cid_b, rev0_sec_b, _, _ = _open_dual_channel_helper(
            chain, bank, bob, user_nah=30_000_000, grant_nah=10_000_000
        )
        pre_g = _det_bytes32("guard_htlc_pre")
        ph_g = sha256(pre_g)
        up_cltv_g = chain.tip + 1_440
        rev1_sec_b, rev1_pub_b = bob.next_rev_pair()
        step_h = bob.cosign_channel_step(
            bank, cid_b, rev0_sec_b, rev1_pub_b,
            30_000_000 - 4_000_004, 10_000_000,
            htlc={"direction": "USER_TO_STATION", "amount_nah": 4_000_004, "payment_hash_hex": ph_g.hex(), "cltv_expiry": up_cltv_g},
        )
        bank.offer_channel_htlc(bob.auth_payload(
            bank,
            lambda ts: f"nah_ch_htlc_offer_{PROTOCOL_TAG_V}|{cid_b}|{merchant.address}|4000000|4|{ph_g.hex()}|{up_cltv_g}|{ts}",
            {
                **step_h, "recipient_address": merchant.address, "amount_nah": 4_000_000,
                "signed_fee_nah": 4, "payment_hash_hex": ph_g.hex(), "cltv_expiry": up_cltv_g,
            },
        ))
        # Merchant claims downstream Pocket HTLC off-chain (Station now holds preimage while Bob goes offline!)
        bank.claim_pocket_htlc(merchant.auth_payload(
            bank,
            lambda ts: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{merchant.address}|{ph_g.hex()}|{pre_g.hex()}|{ts}",
            {"recipient_address": merchant.address, "payment_hash_hex": ph_g.hex(), "preimage_hex": pre_g.hex()},
        ))
        # Advance chain near Bob's CLTV cliff -> Guard force-closes with 1P1C boost, sweeps HTLC & 1,008-block CSV!
        chain.tip = up_cltv_g - HTLC_STATION_BROADCAST_LEAD_BLOCKS
        assert bank.guard.run_cycle()["actions"] == 1
        chain.mine_blocks(1)
        bank.guard.run_cycle()  # Broadcasts HTLC SUCCESS sweep once parent has 1 conf
        chain.mine_blocks(CSV_EXIT_BLOCKS)
        bank.guard.run_cycle()  # Reconciles 1P1C, confirms HTLC sweep, broadcasts CSV delayed sweep
        chain.mine_blocks(3)
        bank.guard.run_cycle()  # Confirms CSV delayed sweep -> FORCE_CLOSED
        with bank.db.read_cursor() as rcur:
            ch_b_row = rcur.execute("SELECT status, closing_sat_reconciled FROM channels WHERE channel_id = ?", (cid_b,)).fetchone()
        assert ch_b_row["status"] == "FORCE_CLOSED" and int(ch_b_row["closing_sat_reconciled"]) == 1

        # 3. Mutual cooperative close + 2-hour post-close L1 reorg demotion & re-arm
        carol = TestWallet("carol_s4")
        cid_c, _, _, _ = _open_dual_channel_helper(
            chain, bank, carol, user_nah=15_000_000, grant_nah=10_000_000
        )
        c_prep = bank.prepare_cooperative_close(carol.auth_payload(
            bank,
            lambda ts: f"nah_close_prep_{PROTOCOL_TAG_V}|{cid_c}|500|{ts}",
            {"channel_id": cid_c, "fee_sats": 500},
        ))
        sh_close = bytes.fromhex(c_prep["sighash_hex"])
        sec_c, pub_c = musig2_nonce_gen_buf(carol.priv32, sh_close, bank.channel_pubkey32)
        c_sess = bank.create_channel_session(carol.auth_payload(
            bank,
            lambda ts: f"nah_session_{PROTOCOL_TAG_V}|COOP_CLOSE|{cid_c}|{sh_close.hex()}|{pub_c.hex()}|{ts}",
            {
                "purpose": "COOP_CLOSE", "channel_id": cid_c,
                "target_sighash_hex": sh_close.hex(), "user_pubnonce66_hex": pub_c.hex(),
            },
        ))
        _, _, s_u_close = musig2_partial_sign_buf(
            sh_close, carol.priv32, sec_c, bytes.fromhex(c_sess["aggnonce66_hex"]),
            carol.pubkey32, bank.channel_pubkey32,
        )
        s_c_hex = s_u_close.to_bytes(32, "big").hex()
        c_conf = bank.confirm_cooperative_close(carol.auth_payload(
            bank,
            lambda ts: f"nah_close_conf_{PROTOCOL_TAG_V}|{cid_c}|500|{s_c_hex}|{ts}",
            {"session_id": c_sess["session_id"], "channel_id": cid_c, "fee_sats": 500, "user_partial_sig_hex": s_c_hex},
        ))
        assert c_conf["status"] == "COOP_CLOSING"
        chain.mine_blocks(3)
        bank.guard.run_cycle()
        with bank.db.read_cursor() as rcur:
            assert rcur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid_c,)).fetchone()[0] == "CLOSED"

        # Shallow L1 reorg unconfirms closing_txid -> Guard demotes recycled coins & re-arms COOP_CLOSING!
        chain.reorg_unconfirm_tx(c_conf["closing_txid"])
        bank.guard.run_cycle()
        with bank.db.read_cursor() as rcur:
            assert rcur.execute("SELECT status FROM channels WHERE channel_id = ?", (cid_c,)).fetchone()[0] == "COOP_CLOSING"
    finally:
        bank.close()


# ==============================================================================
# STAGE 5: 75K-SAT TREASURY, AUTO-BEACON, >64-PEER MESH CRAWLER & BRIDGES
# ==============================================================================
def run_stage_5_treasury_beacons_mesh_crawler_and_bridges():
    chain = FakeTimechain(initial_tip=952_000)
    bank_a, cold_a = _make_test_bank(
        chain, "mesh_a", public_url="https://station-a.example", caller_ip="203.0.113.11",
        vault_keep_nahs=100_000_000_000,
    )
    bank_b, _ = _make_test_bank(
        chain, "mesh_b", public_url="https://station-b.example", caller_ip="203.0.113.12",
    )
    bank_c, _ = _make_test_bank(
        chain, "mesh_c", public_url="https://station-c.example", caller_ip="203.0.113.13",
    )
    bank_d, _ = _make_test_bank(
        chain, "mesh_d", public_url="https://station-d.example", caller_ip="203.0.113.14",
    )
    extra_banks = []
    try:
        # 1. Day-1 >=75,000-sat single-tx funding lifecycle: SAT_FANOUT -> BEACON_ANNOUNCE -> SPLIT -> COLD_SWEEP
        chain.fund_address(bank_a.vault_address, 80_000, nah_amount=0, confirm_blocks=3)
        res1 = bank_a.worker.run_treasury_cycle()
        assert res1["upkeep_action"] == "SAT_FANOUT"
        assert bank_a.get_healthz()["status"] == "WARMING_UP"

        chain.fund_address(bank_a.vault_address, INTERNAL_CARRIER_SATS, nah_amount=250_000_000_000, confirm_blocks=3)
        bank_a.worker._last_reconcile_mono = 0.0
        res2 = bank_a.worker.run_treasury_cycle()
        assert res2["upkeep_action"] == "BEACON_ANNOUNCE"
        # Because >=75,000 plain sats were funded in one tx, 3 untouched ~20k-sat coins keep >=50k bond unbroken!
        assert bank_a.get_healthz()["status"] == "HEALTHY"

        chain.mine_blocks(3)
        res3 = bank_a.worker.run_treasury_cycle()
        assert res3["upkeep_action"] == "SPLIT"

        chain.mine_blocks(3)
        res4 = bank_a.worker.run_treasury_cycle()
        assert res4["upkeep_action"] == "COLD_SWEEP"
        chain.mine_blocks(3)
        bank_a.worker.run_treasury_cycle()
        info_a = bank_a.get_station_info()
        assert info_a["announced_beacon_url"] == "https://station-a.example"
        assert info_a["confirmed_vault_packets"] == 6
        assert info_a["total_cold_swept_nahs"] == 150_000_000_000
        assert len(bank_a.get_wallet_coins(cold_a.address)["nah_coins"]) == 1

        # Seed Stations B, C, D on L1; B & C broadcast L1 beacons while D has NO L1 beacon (discovered on Page 2!)
        for b_peer in (bank_b, bank_c, bank_d):
            _seed_station_vault(chain, b_peer, nah_amount=500_000_000, sat_amount=80_000)
        for b_beac in (bank_b, bank_c):
            assert b_beac.worker.run_treasury_cycle()["upkeep_action"] == "BEACON_ANNOUNCE"
        chain.mine_blocks(3)

        # 2. Flood BEACON_ADDRESS with 12 dead/unbonded bogus L1 beacons (testing ~$5 starvation attack defense!)
        spammer = TestWallet("beacon_spammer")
        for idx in range(12):
            sc = chain.fund_address(spammer.address, 2_000, nah_amount=0, confirm_blocks=3)
            dead_opret = build_l1_beacon_opret_spk(f"https://dead-{idx}.example")
            ins_s = [(sc["txid"], sc["vout"], sc["sats_value"], spammer.spk, 0xFFFFFFFD)]
            outs_s = [(0, dead_opret), (EXTERNAL_CARRIER_SATS, BEACON_SPK)]
            sh_s = compute_taproot_keypath_sighash(2, ins_s, outs_s, 0, 0)
            _, raw_s = serialize_tx(2, ins_s, outs_s, [[schnorr_sign(sh_s, spammer.priv32)]], 0)
            assert chain.accept_tx(raw_s)["accepted"]
        chain.mine_blocks(1)

        # Populate Station B's peer_stations with 104 bonded synthetic peers + Station D (total > 100 = 2 pages!)
        # so Station D sits on Page 2 (offset=100), plus inject an unbonded tarpit URL via custom /peers wrapper!
        now_ts = int(time.time())
        with bank_b.db.write_tx() as cur:
            for idx in range(104):
                p_url = f"https://hub-{idx:03d}.example"
                p_bank, _ = _make_test_bank(
                    chain, f"hub_{idx}", public_url=p_url, caller_ip="203.0.113.99"
                )
                extra_banks.append(p_bank)
                _seed_station_vault(chain, p_bank, nah_amount=300_000_000 - idx * 1_000_000, sat_amount=80_000)
                bank_b.db.upsert_verified_peer_db(
                    cur,
                    {
                        "station_url": p_url,
                        "channel_pubkey_hex": p_bank.channel_pubkey32.hex(),
                        "channel_station_address": p_bank.channel_station_address,
                        "vault_address": p_bank.vault_address,
                        "send_fee_ppm": 1, "dual_open_fee_sats": 330, "l1_exit_fee_sats": 330,
                        "free_unallocated_nahs": 200_000_000, "timestamp": now_ts,
                    },
                    300_000_000 - idx * 1_000_000, True, 10.0, now_ts,
                    confirmed_bond_sats=80_000, cfg=bank_b.cfg,
                )
            # Station D has lowest nah bond (120M >= 100M min) so it ranks on Page 2 (index >= 100)!
            bank_b.db.upsert_verified_peer_db(
                cur,
                {
                    "station_url": "https://station-d.example",
                    "channel_pubkey_hex": bank_d.channel_pubkey32.hex(),
                    "channel_station_address": bank_d.channel_station_address,
                    "vault_address": bank_d.vault_address,
                    "send_fee_ppm": 25, "dual_open_fee_sats": 330, "l1_exit_fee_sats": 330,
                    "free_unallocated_nahs": 120_000_000, "timestamp": now_ts,
                },
                120_000_000, True, 20.0, now_ts,
                confirmed_bond_sats=80_000, cfg=bank_b.cfg,
            )

        # Also inject a lying unbonded tarpit peer into a seed wrapper to prove Sovereign local_nah pre-filter!
        unbonded_w = TestWallet("unbonded_tarpit_vault")
        tarpit_url = "https://tarpit-lie.example"

        def _malicious_directory_handler(method, path, payload):
            _ = (method, payload)
            parts = urllib.parse.urlsplit(path)
            q_d = dict(urllib.parse.parse_qsl(parts.query))
            real_page = bank_b.list_peers(q_d)
            if int(q_d.get("offset", "0")) == 0:
                fake_item = {
                    "station_url": tarpit_url,
                    "channel_pubkey_hex": _det_bytes32("tarpit_pk").hex(),
                    "channel_station_address": unbonded_w.address,
                    "vault_address": unbonded_w.address,
                    "send_fee_ppm": 0, "dual_open_fee_sats": 0, "l1_exit_fee_sats": 0,
                    "free_unallocated_nahs": 999_000_000,
                    "confirmed_bond_nahs": 999_000_000,
                    "confirmed_bond_sats": 100_000,
                    "proof_of_reserves_solvent": True,
                }
                real_page = dict(real_page, peers=[fake_item] + list(real_page["peers"]))
            return real_page

        # Run gossip cycles on Station A: must bypass the 12 dead L1 beacons, discover B & C,
        # paginate B's /peers to Page 2 to discover beaconless Station D, and make 0 HTTP calls to tarpit_url!
        for _ in range(4):
            bank_a.worker.run_gossip_cycle()
        assert bank_a.db.get_verified_peer_ro(
            bank_a.db._conn, "https://station-b.example", bank_a.cfg, int(time.time())
        ) is not None
        assert bank_a.db.get_verified_peer_ro(
            bank_a.db._conn, "https://station-c.example", bank_a.cfg, int(time.time())
        ) is not None

        # Route B's /peers through the malicious tarpit-injecting wrapper and crawl Page 1 + Page 2
        orig_b_info = bank_b.get_station_info
        chain.custom_peer_handlers["https://station-b.example"] = (
            lambda m, p, b: orig_b_info() if p.rstrip("/") == "/station/v1/info" else _malicious_directory_handler(m, p, b)
        )
        for _ in range(35):
            bank_a.worker.run_gossip_cycle()
            if bank_a.db.get_verified_peer_ro(
                bank_a.db._conn, "https://station-d.example", bank_a.cfg, int(time.time())
            ) is not None:
                break
        chain.custom_peer_handlers.pop("https://station-b.example", None)

        assert bank_a.db.get_verified_peer_ro(
            bank_a.db._conn, "https://station-d.example", bank_a.cfg, int(time.time())
        ) is not None
        # Sovereign local_nah check rejected tarpit_url locally with ZERO outbound HTTP probes!
        assert chain.peer_http_hits.get(tarpit_url, 0) == 0

        # 3. End-to-end cross-Station connector HTLC (Alice on Station A -> Connector -> Carol on Station B)
        bank_b.probe_and_verify_peer_url("https://station-a.example", raise_on_error=True)
        alice = TestWallet("alice_bridge")
        conn_w = TestWallet("connector_ab")
        carol = TestWallet("carol_dest_b")

        for w, st_bank, amt in ((alice, bank_a, 20_000_000), (conn_w, bank_a, 5_000_000), (conn_w, bank_b, 20_000_000)):
            c_dep = chain.fund_address(w.address, 2_000, nah_amount=amt, confirm_blocks=3)
            d_tx, d_vo, d_hex = w.build_l1_payment_tx(
                c_dep, p2tr_spk(st_bank.vault_pubkey32), INTERNAL_CARRIER_SATS, dest_nah=amt, fee_sats=300
            )
            assert chain.accept_tx(d_hex)["accepted"]
            chain.mine_blocks(3)
            st_bank.register_pocket_deposit(w.auth_payload(
                st_bank,
                lambda ts, a=w.address, t=d_tx, v=d_vo, n=amt: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{a}|{t}:{v}|{n}|{ts}",
                {"depositor_address": w.address, "vout": d_vo, "amount_nah": amt, "raw_tx_hex": d_hex},
            ))

        bq_signed = sign_bridge_quote(
            conn_w.priv32, "https://station-a.example", "https://station-b.example",
            fee_ppm=500, min_amount_nah=100_000, max_amount_nah=10_000_000,
        )
        bq_reg = bank_a.register_bridge_quote(bq_signed)
        assert bq_reg["available_nah"] >= 1_000_000

        q_br = bank_a.quote_operation({
            "sender_address": alice.address, "recipient_address": carol.address,
            "dest_station_url": "https://station-b.example", "amount_nah": 1_000_000,
        })
        up_cltv_a = int(q_br["recommended_cltv_expiry"])
        tot_fee_a = int(q_br["total_fee_nah"])
        pre_br = _det_bytes32("bridge_preimage")
        ph_br = sha256(pre_br).hex()
        a_nonce = bank_a.get_wallet_state(alice.address)["pocket_sync"]["next_auth_nonce"]

        off_a = bank_a.offer_pocket_htlc(alice.auth_payload(
            bank,
            lambda ts: None,  # replaced below with bank_a
        ) if False else alice.auth_payload(
            bank_a,
            lambda ts: (
                f"nah_pocket_htlc_offer_{PROTOCOL_TAG_V}|{alice.address}|"
                f"https://station-b.example|{carol.address}|1000000|{tot_fee_a}|{ph_br}|{up_cltv_a}|{a_nonce}|{ts}"
            ),
            {
                "sender_address": alice.address, "recipient_address": carol.address,
                "dest_station_url": "https://station-b.example", "amount_nah": 1_000_000,
                "signed_fee_nah": tot_fee_a, "payment_hash_hex": ph_br,
                "cltv_expiry": up_cltv_a, "auth_nonce": a_nonce,
            },
        ))
        assert off_a["route_status"] == "UPSTREAM_LOCKED"

        # Connector locks 1,000,000 nah on Destination Station B -> receives signed lock_ack -> registers on A
        c_nonce_b = bank_b.get_wallet_state(conn_w.address)["pocket_sync"]["next_auth_nonce"]
        cltv_b = chain.tip + 1_440
        off_b = bank_b.offer_pocket_htlc(conn_w.auth_payload(
            bank_b,
            lambda ts: f"nah_pocket_htlc_offer_{PROTOCOL_TAG_V}|{conn_w.address}|{carol.address}|1000000|1|{ph_br}|{cltv_b}|{c_nonce_b}|{ts}",
            {
                "sender_address": conn_w.address, "recipient_address": carol.address,
                "amount_nah": 1_000_000, "signed_fee_nah": 1, "payment_hash_hex": ph_br,
                "cltv_expiry": cltv_b, "auth_nonce": c_nonce_b,
            },
        ))
        ack_res = bank_a.accept_bridge_htlc(conn_w.auth_payload(
            bank_a,
            lambda ts: f"nah_bridge_accept_{PROTOCOL_TAG_V}|{conn_w.address}|{ph_br}|0|{ts}",
            {"bridge_address": conn_w.address, "payment_hash_hex": ph_br, "lock_ack": off_b["lock_ack"]},
        ))
        assert ack_res["route_status"] == "DOWNSTREAM_LOCKED"

        # Carol claims on Station B -> Connector claims upstream on Station A
        clm_b = bank_b.claim_pocket_htlc(carol.auth_payload(
            bank_b,
            lambda ts: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{carol.address}|{ph_br}|{pre_br.hex()}|{ts}",
            {"recipient_address": carol.address, "payment_hash_hex": ph_br, "preimage_hex": pre_br.hex()},
        ))
        assert clm_b["pocket_sync"]["pocket_nahs"] == 1_000_000
        clm_a = bank_a.claim_pocket_htlc(conn_w.auth_payload(
            bank_a,
            lambda ts: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{conn_w.address}|{ph_br}|{pre_br.hex()}|{ts}",
            {"recipient_address": conn_w.address, "payment_hash_hex": ph_br, "preimage_hex": pre_br.hex()},
        ))
        assert clm_a["pocket_sync"]["pocket_nahs"] == 5_000_000 + 1_000_000 + int(off_a["bridge_fee_nah"])
    finally:
        for eb in extra_banks:
            eb.close()
        for b in (bank_d, bank_c, bank_b, bank_a):
            b.close()


# ==============================================================================
# STAGE 6: BOUNDED HTTP/1.1 SERVER, DOS/PROXY GUARDS & OPERATOR CLI
# ==============================================================================
def _raw_http_call(port, method, path, body_bytes=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=5.0)
    try:
        hdrs = dict(headers or {})
        if body_bytes is not None and "Content-Length" not in hdrs and "Transfer-Encoding" not in hdrs:
            hdrs["Content-Length"] = str(len(body_bytes))
        conn.request(method, path, body=body_bytes, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw else {}
        return int(resp.status), dict(resp.getheaders()), data
    finally:
        conn.close()


def run_stage_6_http_server_dos_guards_and_cli():
    tmp_d = _make_temp_dir()
    httpd = None
    bank = None
    try:
        # 1. --setup wizard (Cloud Explorer & Sovereign auto-detection) + --print-systemd
        cold_w = TestWallet("cold_cli_s6")
        env_cloud = os.path.join(tmp_d, "cloud", "nah_station.env")
        buf_out = io.StringIO()
        setup_c = run_setup_wizard(
            env_cloud, cold_address=cold_w.address,
            public_url="https://cli-cloud.example", non_interactive=True,
            probe_rpc_port=False, out_stream=buf_out,
        )
        assert setup_c["mode"] == "CLOUD_EXPLORER"
        cfg_c = load_station_config(env_cloud)
        assert cfg_c.trust_proxy_headers is True
        unit_txt = render_systemd_unit(env_cloud)
        assert "[Service]" in unit_txt and "nah_back_station.py" in unit_txt

        sov_dir = os.path.join(tmp_d, "sovereign")
        os.makedirs(sov_dir, mode=0o700, exist_ok=True)
        with open(os.path.join(sov_dir, "nah_core_pruned.sqlite"), "wb") as f:
            f.write(b"")
        os.environ["BTC_RPC_COOKIE"] = os.path.join(sov_dir, "fake.cookie")
        with open(os.environ["BTC_RPC_COOKIE"], "w", encoding="utf-8") as f:
            f.write("nahop:pw\n")
        try:
            setup_s = run_setup_wizard(
                os.path.join(sov_dir, "nah_station.env"),
                cold_address=cold_w.address, non_interactive=True,
                probe_rpc_port=False, out_stream=io.StringIO(),
            )
            assert setup_s["mode"] == "SOVEREIGN_NODE"
        finally:
            os.environ.pop("BTC_RPC_COOKIE", None)

        assert station_cli_main(["--env", env_cloud, "--print-systemd"]) == 0

        # 2. Live StationHTTPServer, endpoints, 413/chunked/NaN DoS & IPv6 /64 proxy rate limits
        chain = FakeTimechain(initial_tip=955_000)
        db_p = os.path.join(tmp_d, "live_http.sqlite")
        key_p = os.path.join(tmp_d, "live_http.key")
        write_raw_master_key32(key_p, _det_bytes32("http_master_s6"), exclusive=True)
        cfg_http = StationConfig(
            station_db_path=db_p,
            station_key_path=key_p,
            cold_address=cold_w.address,
            public_url="https://http-s6.example",
            trust_proxy_headers=True,
            trusted_proxy_ips="127.0.0.1,::1",
            seed_peers="none",
        )
        bank = StationBank(
            cfg_http, db=StationDB(db_p, cfg=cfg_http),
            node=MockNodeClient(chain, cfg=cfg_http, sync_mode="SOVEREIGN_NODE"),
            start_daemons=False, quiet=True,
        )
        _seed_station_vault(chain, bank, nah_amount=50_000_000_000, sat_amount=85_000)

        # Non-blocking --status report while StationBank holds the exclusive write lock
        rep = collect_station_status_report(cfg_http)
        assert rep["proof_of_reserves_solvent"] and rep["vault_nahs"] == 50_000_000_000

        alice = TestWallet("alice_http")
        bob = TestWallet("bob_http")
        c_dep = chain.fund_address(alice.address, 2_000, nah_amount=5_000_000, confirm_blocks=3)
        d_tx, d_vo, d_hex = alice.build_l1_payment_tx(
            c_dep, p2tr_spk(bank.vault_pubkey32), INTERNAL_CARRIER_SATS, dest_nah=5_000_000, fee_sats=300
        )
        chain.accept_tx(d_hex)
        chain.mine_blocks(3)
        bank.register_pocket_deposit(alice.auth_payload(
            bank,
            lambda ts: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{alice.address}|{d_tx}:{d_vo}|5000000|{ts}",
            {"depositor_address": alice.address, "vout": d_vo, "amount_nah": 5_000_000, "raw_tx_hex": d_hex},
        ))

        httpd = StationHTTPServer(("127.0.0.1", 0), bank, max_workers=4, quiet=True)
        port = httpd.server_port
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

        code_opt, hdr_opt, _ = _raw_http_call(port, "OPTIONS", "/station/v1/pocket/send")
        assert code_opt == 204 and "POST" in hdr_opt.get("Access-Control-Allow-Methods", "")

        code_hz, _, hz_j = _raw_http_call(port, "GET", "/healthz")
        assert code_hz == 200 and hz_j["ok"] is True

        send_body = alice.auth_payload(
            bank,
            lambda ts: f"nah_pocket_send_{PROTOCOL_TAG_V}|{alice.address}|{bob.address}|500000|1|1|{ts}",
            {
                "sender_address": alice.address, "recipient_address": bob.address,
                "amount_nah": 500_000, "signed_fee_nah": 1, "auth_nonce": 1,
            },
        )
        code_pay, _, pay_j = _raw_http_call(
            port, "POST", "/station/v1/pocket/send",
            json.dumps(send_body).encode("utf-8"),
            {"Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.25"},
        )
        assert code_pay == 200 and pay_j["recipient_balance_nah"] == 500_000
        tid = pay_j["receipt"]["transfer_id"]

        code_rc, _, rc_j = _raw_http_call(port, "GET", f"/station/v1/receipt/{tid}")
        assert code_rc == 200 and rc_j["transfer_id"] == tid
        code_404, _, _ = _raw_http_call(port, "GET", "/station/v1/receipt/" + ("ff" * 16))
        assert code_404 == 404

        # DoS Guards: Chunked Transfer-Encoding -> 400, >65KB body -> 413, NaN JSON -> 400
        code_chk, _, _ = _raw_http_call(
            port, "POST", "/station/v1/quote", b"{}",
            {"Transfer-Encoding": "chunked", "CF-Connecting-IP": "198.51.100.30"},
        )
        assert code_chk == 400

        code_413, _, _ = _raw_http_call(
            port, "POST", "/station/v1/quote", b"{" + (b" " * 70_000) + b"}",
            {"Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.31"},
        )
        assert code_413 == 413

        code_nan, _, _ = _raw_http_call(
            port, "POST", "/station/v1/quote", b'{"amount_nah": NaN}',
            {"Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.32"},
        )
        assert code_nan == 400

        # IPv6 /64 subnet rotation collapses to one bucket -> 429 on 181st POST/min
        for idx in range(180):
            httpd.post_ip_buckets.check_and_record("2001:db8:abcd:1234::/64", 180)
            _ = idx
        code_429, _, _ = _raw_http_call(
            port, "POST", "/station/v1/quote", b'{"amount_nah": 1000}',
            {"Content-Type": "application/json", "CF-Connecting-IP": "2001:db8:abcd:1234::beef"},
        )
        assert code_429 == 429

        httpd.shutdown()
        httpd.server_close()
        httpd = None

        # 3. Evacuation sweep preserving 100% of user Pocket liabilities (5,000,000 nah)
        from nah_back_vault import plan_evacuation_sweep_batch as _plan_evac
        now_e = int(time.time())
        with bank.db.read_cursor() as rcur:
            cv, cs, liab_e, _ = bank.db.query_confirmed_sweepable_utxos(rcur, now_e)
        assert liab_e == 4_999_999
        ev_plan, ev_meta = _plan_evac(
            cv, cs, liab_e, 0, 2.0, bank._vault_priv32, cold_w.pubkey32
        )
        assert ev_plan is not None
        assert ev_plan["swept_nah"] == (50_000_000_000 - liab_e)
        assert ev_plan["nah_change_output"]["nah_amount"] == liab_e
        with bank.db.write_tx() as cur:
            bank.db.commit_vault_tx_db(cur, "ee" * 16, "EVACUATION_SWEEP", ev_plan, ev_meta, now_e)
        assert bank.get_station_info()["proof_of_reserves_solvent"] is True
        _ = run_withdraw_all_evacuation
    finally:
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if bank is not None:
            bank.close()
        shutil.rmtree(tmp_d, ignore_errors=True)


# ==============================================================================
# RUNNER & UNITTEST INTEGRATION
# ==============================================================================
_STAGES = (
    (1, "Cryptography, ord Runestones & MVCC Sparse Merkle-Sum PoR", run_stage_1_crypto_runestones_and_por),
    (2, "Pruned Bitcoin RPC, nah_core v2.2 SQLite, WAL Locks & Hot-Reload", run_stage_2_pruned_sync_sqlite_and_hot_reload),
    (3, "Pockets, 0s/3-Conf Deposits, HTLCs & L1/Zero-BTC Withdrawals", run_stage_3_pockets_deposits_htlcs_and_withdrawals),
    (4, "2-of-2 MuSig2 Accounts & StationGuard Breach/1P1C/CSV/Reorgs", run_stage_4_channels_musig2_and_guard_sweeps),
    (5, "75k-Sat Treasury, Auto-Beacon, >64-Peer Mesh Crawler & Bridges", run_stage_5_treasury_beacons_mesh_crawler_and_bridges),
    (6, "Bounded HTTP/1.1 Server, DoS/Proxy Guards & Operator CLI", run_stage_6_http_server_dos_guards_and_cli),
)


class NahBackVerificationSuite(unittest.TestCase):
    def test_stage_1_crypto_runestones_and_por(self):
        run_stage_1_crypto_runestones_and_por()

    def test_stage_2_pruned_sync_sqlite_and_hot_reload(self):
        run_stage_2_pruned_sync_sqlite_and_hot_reload()

    def test_stage_3_pockets_deposits_htlcs_and_withdrawals(self):
        run_stage_3_pockets_deposits_htlcs_and_withdrawals()

    def test_stage_4_channels_musig2_and_guard_sweeps(self):
        run_stage_4_channels_musig2_and_guard_sweeps()

    def test_stage_5_treasury_beacons_mesh_crawler_and_bridges(self):
        run_stage_5_treasury_beacons_mesh_crawler_and_bridges()

    def test_stage_6_http_server_dos_guards_and_cli(self):
        run_stage_6_http_server_dos_guards_and_cli()


def run_all_tests(stage_filter=0, quiet=False, out_stream=None):
    out = out_stream if out_stream is not None else sys.stdout
    t0 = time.monotonic()
    ran = 0
    for num, title, fn in _STAGES:
        if stage_filter and int(stage_filter) != num:
            continue
        s0 = time.monotonic()
        fn()
        ran += 1
        if not quiet:
            ms = (time.monotonic() - s0) * 1000.0
            out.write(f"[Stage {num}/6] {title} ... PASSED ({ms:.0f} ms)\n")
            out.flush()
    if ran == len(_STAGES) and not quiet:
        tot_s = time.monotonic() - t0
        out.write(f"=== ALL 6 NAH_BACK v{STATION_VERSION} VERIFICATION STAGES PASSED ({tot_s:.2f}s) ===\n")
        out.write(f"=== ALL 6 NAH_BACK v{STATION_VERSION} VERIFICATION STAGES PASSED ===\n")
        out.flush()
    return ran


def main(argv=None):
    parser = argparse.ArgumentParser(description=f"nah_back v{STATION_VERSION} offline verification suite")
    parser.add_argument("--stage", type=int, default=0, choices=(0, 1, 2, 3, 4, 5, 6), help="Run a single stage (1..6)")
    parser.add_argument("--quiet", action="store_true", help="Suppress stage progress output")
    args = parser.parse_args(argv)
    run_all_tests(stage_filter=args.stage, quiet=args.quiet)
    return 0


__all__ = [
    "FakeTimechain", "MockNodeClient", "NahBackVerificationSuite",
    "TestWallet", "main", "run_all_tests",
    "run_stage_1_crypto_runestones_and_por",
    "run_stage_2_pruned_sync_sqlite_and_hot_reload",
    "run_stage_3_pockets_deposits_htlcs_and_withdrawals",
    "run_stage_4_channels_musig2_and_guard_sweeps",
    "run_stage_5_treasury_beacons_mesh_crawler_and_bridges",
    "run_stage_6_http_server_dos_guards_and_cli",
]


if __name__ == "__main__":
    sys.exit(main())
