#!/usr/bin/env python3
"""
nah_back_test.py (v8.0 — 6-Stage Offline Verification Suite)
Zero-dependency offline verification suite for the Sovereign-First nah Micro-Bank
Station (Rune 946855:118 — NAH•SOVEREIGN•DIAMOND):
  Stage 1: Secp256k1, BIP-340/327 MuSig2 nonce-wipe, Shachain, ord Runestone
           consensus parity, and Vault-bound MVCC Sparse Merkle-Sum PoR proofs.
  Stage 2: Direct nah_core.py v2.2 SQLite binding (nah_utxos, indexed_blocks,
           nah_meta), Sovereign vs. Cloud --setup auto-detection, and live 20s
           nah_station.env hot-reloading (including bad-syntax resilience).
  Stage 3: Instant 3-conf operator Vault top-ups, 0-conf -> 3-conf Pocket
           deposits, flat-fee transfers, 2-nah full-sweep dust absorption, and
           standard + zero-BTC sponsored Bitcoin withdrawals.
  Stage 4: Shared-liquidity 2-of-2 opens, instant 2-of-2-to-Pocket payments,
           0-fee Pocket-to-2-of-2 refills, 2-of-2-to-Pocket HTLC claim/collapse,
           Station-signed Sovereign Exit Backups, and carrier-accreting closes.
  Stage 5: 24/7 StationGuard 0-conf BIP-431 v3 breach confiscation and 1,008-
           block CSV delayed-output unilateral force-close recovery.
  Stage 6: Self-verified automatic L1 NAH1 directory beacons, capital-weighted
           peer gossip, cross-Station connectors, DoS-guarded HTTP/1.1 & CLI.
Requires Files 1..14 (and integrates with nah_core.py v2.2 when present).
"""

import collections
import http.client
import io
import json
import os
import sqlite3
import tempfile
import threading
import time
from unittest import mock

from nah_back_keys import (
    BEACON_ADDRESS, CHANNEL_BACKUP_DOMAIN_TAG, CSV_EXIT_BLOCKS,
    EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, MAX_OP_RETURN_RELAY_BYTES,
    PROTOCOL_TAG_V, RUNE_BLOCK, RUNE_TX, STATION_VERSION,
    allocate_runestone_nah_outputs, build_nah_runestone_spk,
    compute_taproot_keypath_sighash, decode_p2tr_address,
    derive_2of2_funding_output, derive_station_rev_pair, encode_bech32m_p2tr,
    export_station_revocation_history, lift_x, musig2_key_agg,
    musig2_nonce_agg, musig2_nonce_gen_buf, musig2_partial_sig_agg,
    musig2_partial_sign_buf, p2tr_spk, parse_raw_segwit_tx,
    recover_shachain_revocation_secret, schnorr_sign, schnorr_verify,
    serialize_tx, sha256, tagged_hash, xonly_pubkey_from_priv,
)
from nah_back_rules import (
    compute_pocket_send_fee_nah, compute_station_auth_digest,
    sign_bridge_quote, verify_payment_receipt,
)
from nah_back_vault import IncrementalPorMerkleTree, verify_por_merkle_sum_proof
from nah_back_sync import NAH_RUNE_SPACED_NAME, _LocalNahSqliteReader
from nah_back_network import (
    StationNodeClient, peer_http_get_json, peer_http_post_json,
)
import nah_back_bank
from nah_back_bank import StationBank
import nah_back_station
from nah_back_station import (
    StationConfig, StationHTTPServer, detect_local_sovereign_node,
    load_station_config, main as station_cli_main, reload_station_config,
    render_station_env_text, render_systemd_unit, run_setup_wizard,
)


# ==============================================================================
# DETERMINISTIC IN-MEMORY TIMECHAIN & WALLET SIGNING HELPERS
# ==============================================================================
def _det_priv(seed_byte):
    return bytes([int(seed_byte) & 0xFF]) * 32


def _wallet_identity(seed_byte):
    priv = _det_priv(seed_byte)
    pk = xonly_pubkey_from_priv(priv)
    addr = encode_bech32m_p2tr(pk)
    return priv, pk, addr


def _sign_auth(user_priv32, station_pubkey32, msg_fn, ts=None):
    eff_ts = int(time.time()) if ts is None else int(ts)
    digest = compute_station_auth_digest(station_pubkey32, msg_fn(eff_ts))
    return eff_ts, schnorr_sign(digest, user_priv32).hex()


def _leb128(n):
    out = bytearray()
    v = int(n)
    while True:
        b = v & 0x7F
        v >>= 7
        out.append((b | 0x80) if v else b)
        if not v:
            return bytes(out)


class _SimTimechainNode(StationNodeClient):
    """Offline Bitcoin + NAH•SOVEREIGN•DIAMOND simulator running real StationNodeClient verifiers."""

    def __init__(self, cfg=None, start_tip=950_100):
        super().__init__(cfg)
        self._sim_lock = threading.RLock()
        self.tip = int(start_tip)
        self._mint_seq = 1
        self.utxos = {}
        self.spends = {}
        self.txs = {}
        self.addr_txs = collections.defaultdict(list)
        self.feerate_override = None

    @property
    def sync_mode(self):
        return "SOVEREIGN_NODE"

    def get_sync_state(self, force_refresh=False):
        _ = force_refresh
        with self._sim_lock:
            return {
                "synced": True,
                "btc_tip": self.tip,
                "nah_tip": self.tip,
                "effective_tip": self.tip,
                "sync_mode": "SOVEREIGN_NODE",
            }

    def is_indexer_synced(self):
        return True

    def get_consensus_tip(self):
        with self._sim_lock:
            return self.tip

    def require_synced_tip(self):
        with self._sim_lock:
            return self.tip

    def get_fee_estimates(self, force_refresh=False):
        _ = force_refresh
        with self._sim_lock:
            if isinstance(self.feerate_override, dict):
                return {**self.feerate_override, "updated_at": int(time.time())}
            return {
                "fastest_sat_vb": 3.0,
                "half_hour_sat_vb": 2.0,
                "hour_sat_vb": 1.5,
                "economy_sat_vb": 1.0,
                "minimum_sat_vb": 0.2,
                "updated_at": int(time.time()),
            }

    def mint_confirmed_utxo(self, address, sats_value, nah_amount=0, confs=6):
        """Mints a real SegWit genesis transaction confirmed at (tip - confs + 1)."""
        with self._sim_lock:
            target_pk = decode_p2tr_address(address)
            target_spk = p2tr_spk(target_pk)
            clean_a = address.strip().lower()

            seq_i = self._mint_seq
            self._mint_seq += 1
            fake_prev = (f"{seq_i:064x}", 0, int(sats_value) + 500, target_spk, 0xFFFFFFFF)

            n_amt = int(nah_amount)
            if n_amt > 0:
                rs_spk = build_nah_runestone_spk([(n_amt, 1)], 2)
                outs = [(0, rs_spk), (int(sats_value), target_spk)]
                target_vo = 1
            else:
                outs = [(int(sats_value), target_spk)]
                target_vo = 0

            txid, raw_hex = serialize_tx(2, [fake_prev], outs, [[b"\x33" * 64]], 0)
            parsed = parse_raw_segwit_tx(raw_hex, consensus_permissive=True)
            bh = max(RUNE_BLOCK + 1, self.tip - max(1, int(confs)) + 1)

            self.txs[txid] = {
                "txid": txid,
                "raw_hex": raw_hex,
                "block_height": bh,
                "parsed": parsed,
            }
            for vo_idx, (sv, spk_b) in enumerate(outs):
                op = f"{txid}:{vo_idx}"
                is_target = (vo_idx == target_vo)
                self.utxos[op] = {
                    "outpoint": op,
                    "txid": txid,
                    "vout": vo_idx,
                    "sats_value": int(sv),
                    "spk_hex": bytes(spk_b).hex(),
                    "address": (clean_a if is_target else ""),
                    "nah_amount": (n_amt if is_target else 0),
                    "block_height": bh,
                    "spent_height": None,
                }
            self.addr_txs[clean_a].append(txid)
            return dict(self.utxos[f"{txid}:{target_vo}"])

    def mine_blocks(self, count=1):
        """Confirms mempool txs in the next block and advances tip by count in O(mempool)."""
        cnt = max(1, int(count))
        with self._sim_lock:
            first_bh = self.tip + 1
            for txid, rec in self.txs.items():
                if int(rec["block_height"]) == 0:
                    rec["block_height"] = first_bh
                    for vo_idx in range(len(rec["parsed"]["outputs"])):
                        op = f"{txid}:{vo_idx}"
                        if op in self.utxos:
                            self.utxos[op]["block_height"] = first_bh
                    for it, iv, _ in rec["parsed"]["inputs"]:
                        iop = f"{str(it).lower()}:{int(iv)}"
                        if iop in self.spends and self.spends[iop]["spending_txid"] == txid:
                            self.spends[iop]["block_height"] = first_bh
                        if iop in self.utxos:
                            self.utxos[iop]["spent_height"] = first_bh
            self.tip += cnt
            return self.tip

    def _evict_unconfirmed_tx_locked(self, old_txid):
        rec = self.txs.pop(old_txid, None)
        if rec is None:
            return
        for vo_idx in range(len(rec["parsed"]["outputs"])):
            self.utxos.pop(f"{old_txid}:{vo_idx}", None)
        for it, iv, _ in rec["parsed"]["inputs"]:
            iop = f"{str(it).lower()}:{int(iv)}"
            if iop in self.spends and self.spends[iop]["spending_txid"] == old_txid:
                self.spends.pop(iop, None)

    def broadcast_raw_tx(self, raw_tx_hex):
        clean_h = str(raw_tx_hex or "").strip().lower()
        parsed = parse_raw_segwit_tx(clean_h, consensus_permissive=False)
        txid = parsed["txid"]

        with self._sim_lock:
            if txid in self.txs:
                return {
                    "accepted": True, "txid": txid, "already_known": True,
                    "conflict": False, "fee_too_low": False, "transient": False, "error": "",
                }

            evict_txids = set()
            in_nah = 0
            for it, iv, _ in parsed["inputs"]:
                iop = f"{str(it).lower()}:{int(iv)}"
                u = self.utxos.get(iop)
                if u is None:
                    return {
                        "accepted": False, "txid": txid, "already_known": False,
                        "conflict": True, "fee_too_low": False, "transient": False,
                        "error": f"missingorspent ({iop})",
                    }
                sp = self.spends.get(iop)
                if sp is not None:
                    if int(sp["block_height"]) > 0:
                        return {
                            "accepted": False, "txid": txid, "already_known": False,
                            "conflict": True, "fee_too_low": False, "transient": False,
                            "error": "txn-mempool-conflict (confirmed spend)",
                        }
                    evict_txids.add(sp["spending_txid"])
                in_nah += int(u["nah_amount"])

            for old_tx in evict_txids:
                self._evict_unconfirmed_tx_locked(old_tx)

            rs = allocate_runestone_nah_outputs(parsed["outputs"], input_nah=in_nah)
            alloc = rs["alloc"] if rs["status"] != "CENOTAPH" else {}

            for it, iv, _ in parsed["inputs"]:
                self.spends[f"{str(it).lower()}:{int(iv)}"] = {
                    "spending_txid": txid,
                    "block_height": 0,
                }

            seen_addrs = set()
            for vo_idx, (sats_v, spk_b) in enumerate(parsed["outputs"]):
                raw_spk = bytes(spk_b)
                addr = ""
                if len(raw_spk) == 34 and raw_spk[:2] == b"\x51\x20" and lift_x(raw_spk[2:]) is not None:
                    addr = encode_bech32m_p2tr(raw_spk[2:])
                n_amt = int(alloc.get(vo_idx, 0))
                op = f"{txid}:{vo_idx}"
                self.utxos[op] = {
                    "outpoint": op,
                    "txid": txid,
                    "vout": vo_idx,
                    "sats_value": int(sats_v),
                    "spk_hex": raw_spk.hex(),
                    "address": addr,
                    "nah_amount": n_amt,
                    "block_height": 0,
                    "spent_height": None,
                }
                if addr and addr not in seen_addrs:
                    seen_addrs.add(addr)
                    self.addr_txs[addr].append(txid)

            self.txs[txid] = {
                "txid": txid,
                "raw_hex": clean_h,
                "block_height": 0,
                "parsed": parsed,
            }
            return {
                "accepted": True, "txid": txid, "already_known": False,
                "conflict": False, "fee_too_low": False, "transient": False, "error": "",
            }

    def broadcast_1p1c_package(self, parent_hex, child_hex):
        r1 = self.broadcast_raw_tx(parent_hex)
        if not r1["accepted"]:
            return {"accepted": False, "status": "REJECTED", "error": r1["error"]}
        r2 = self.broadcast_raw_tx(child_hex)
        return {
            "accepted": bool(r2["accepted"]),
            "status": ("ACCEPTED" if r2["accepted"] else "REJECTED"),
            "error": r2["error"],
        }

    def get_raw_tx_hex(self, txid, height_hint=0):
        _ = height_hint
        with self._sim_lock:
            rec = self.txs.get(str(txid or "").strip().lower())
            return rec["raw_hex"] if rec is not None else ""

    def get_tx_status(self, txid, height_hint=0):
        _ = height_hint
        with self._sim_lock:
            rec = self.txs.get(str(txid or "").strip().lower())
            if rec is None:
                return {"seen": False, "confirmed": False, "block_height": 0, "confirmations": 0}
            bh = int(rec["block_height"])
            confs = (self.tip - bh + 1) if bh > 0 else 0
            return {"seen": True, "confirmed": bool(bh > 0), "block_height": bh, "confirmations": confs}

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        with self._sim_lock:
            op = f"{str(txid or '').strip().lower()}:{int(vout)}"
            u = self.utxos.get(op)
            if u is None or bytes.fromhex(u["spk_hex"]).startswith(b"\x6a"):
                return {"unspent": False}
            if not include_mempool and int(u["block_height"]) == 0:
                return {"unspent": False}
            sp = self.spends.get(op)
            if sp is not None and (include_mempool or int(sp["block_height"]) > 0):
                return {"unspent": False}
            bh = int(u["block_height"])
            confs = (self.tip - bh + 1) if bh > 0 else 0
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
        with self._sim_lock:
            tx_l = str(txid or "").strip().lower()
            op = f"{tx_l}:{int(vout)}"
            sp = self.spends.get(op)
            if sp is not None:
                bh = int(sp["block_height"])
                return {
                    "spent": True,
                    "parent_seen": True,
                    "spending_txid": sp["spending_txid"],
                    "confirmed": bool(bh > 0),
                    "block_height": bh,
                }
            return {"spent": False, "parent_seen": bool(tx_l in self.txs or op in self.utxos)}

    def lookup_nah_outpoint_raw(self, txid, vout):
        with self._sim_lock:
            op = f"{str(txid or '').strip().lower()}:{int(vout)}"
            u = self.utxos.get(op)
            if u is None or int(u["block_height"]) == 0:
                return None
            return {
                "outpoint": op,
                "address": u["address"],
                "nah_amount": int(u["nah_amount"]),
                "block_height": int(u["block_height"]),
                "spent_height": u["spent_height"],
            }

    def list_address_utxos_raw(self, address, sat_hints=(), allow_chainstate_scan=True):
        _ = (sat_hints, allow_chainstate_scan)
        clean_a = str(address or "").strip().lower()
        with self._sim_lock:
            out = []
            for op, u in self.utxos.items():
                if u["address"] != clean_a or op in self.spends:
                    continue
                if bytes.fromhex(u["spk_hex"]).startswith(b"\x6a"):
                    continue
                bh = int(u["block_height"])
                confs = (self.tip - bh + 1) if bh > 0 else 0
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
        with self._sim_lock:
            return [
                {
                    "txid": txid,
                    "raw_hex": self.txs[txid]["raw_hex"],
                    "block_height": int(self.txs[txid]["block_height"]),
                }
                for txid in reversed(self.addr_txs.get(clean_a, ()))
                if txid in self.txs
            ]


# ==============================================================================
# USER WALLET 2-OF-2 SIGNING CEREMONY HELPERS FOR TESTS
# ==============================================================================
def _open_dual_2of2_channel(bank, user_priv, user_pk, user_addr, u_rev_seed, u_coins, user_nah, grant_nah, funding_sats=5_000, fee_sats=1_200):
    _, u_rev0_pub = derive_station_rev_pair(u_rev_seed, "user_local", 0)
    sec_u, pub_u = musig2_nonce_gen_buf(user_priv, b"\x11" * 32, bank.channel_pubkey32)
    sec_s, pub_s = musig2_nonce_gen_buf(user_priv, b"\x22" * 32, bank.channel_pubkey32)
    ops = [c["outpoint"] for c in u_coins]
    ops_csv = ",".join(ops)

    ts, sig = _sign_auth(
        user_priv, bank.channel_pubkey32,
        lambda t: (
            f"nah_open_prep_{PROTOCOL_TAG_V}|{user_addr}|{user_nah}|{grant_nah}|{funding_sats}|"
            f"{fee_sats}|{ops_csv}|{u_rev0_pub.hex()}|{pub_u.hex()}|{pub_s.hex()}|{t}"
        ),
    )
    prep = bank.prepare_channel_open({
        "user_address": user_addr,
        "user_nah": user_nah,
        "inbound_grant_nah": grant_nah,
        "funding_sats": funding_sats,
        "fee_sats": fee_sats,
        "user_funding_outpoints": ops,
        "initial_user_revocation_pubkey_hex": u_rev0_pub.hex(),
        "user_pubnonce_tx_user_hex": pub_u.hex(),
        "user_pubnonce_tx_station_hex": pub_s.hex(),
        "timestamp": ts,
        "auth_sig_hex": sig,
    })

    cid = prep["channel_id"]
    sh_u = bytes.fromhex(prep["state0"]["tx_user"]["sighash_hex"])
    agg_u = bytes.fromhex(prep["state0"]["tx_user"]["aggnonce66_hex"])
    s_st_u = int.from_bytes(bytes.fromhex(prep["state0"]["tx_user"]["station_partial_sig_hex"]), "big")
    agg_pk, _, s_u_txu = musig2_partial_sign_buf(sh_u, user_priv, sec_u, agg_u, user_pk, bank.channel_pubkey32)
    assert sec_u == bytearray(64), "MuSig2 secret nonce must be wiped in place"
    sig_tx_u64 = musig2_partial_sig_agg(s_u_txu, s_st_u, agg_u, agg_pk, sh_u)

    sh_s = bytes.fromhex(prep["state0"]["tx_station"]["sighash_hex"])
    agg_s = bytes.fromhex(prep["state0"]["tx_station"]["aggnonce66_hex"])
    _, _, s_u_txs = musig2_partial_sign_buf(sh_s, user_priv, sec_s, agg_s, user_pk, bank.channel_pubkey32)
    s_u_txs_hex = s_u_txs.to_bytes(32, "big").hex()

    f_sigs = [
        schnorr_sign(bytes.fromhex(sh_h), user_priv).hex()
        for sh_h in prep["dual_funding_tx"]["sighashes_user"]
    ]
    ts2, sig2 = _sign_auth(
        user_priv, bank.channel_pubkey32,
        lambda t: f"nah_open_conf_{PROTOCOL_TAG_V}|{cid}|{sig_tx_u64.hex()}|{s_u_txs_hex}|{t}",
    )
    conf = bank.confirm_channel_open({
        "channel_id": cid,
        "signed_tx_user_sig64_hex": sig_tx_u64.hex(),
        "user_partial_sig_tx_station_hex": s_u_txs_hex,
        "user_funding_sigs_hex": f_sigs,
        "timestamp": ts2,
        "auth_sig_hex": sig2,
    })
    assert conf["status"] == "CONFIRMING_L1" and conf["broadcast_accepted"] is True
    return cid


def _sign_channel_step_bundle(bank, cid, cur_state, user_priv, user_pk, u_rev_seed, new_u_nah, new_st_nah, htlc_dict=None):
    prev_rev_sec, _ = derive_station_rev_pair(u_rev_seed, "user_local", cur_state)
    _, next_rev_pub = derive_station_rev_pair(u_rev_seed, "user_local", cur_state + 1)

    prev_res = bank.preview_channel_step({
        "channel_id": cid,
        "next_user_revocation_pubkey_hex": next_rev_pub.hex(),
        "user_nah": new_u_nah,
        "station_nah": new_st_nah,
        "htlc": htlc_dict,
    })
    next_st = int(prev_res["next_state_num"])
    sh_u_hex = prev_res["sighash_tx_user_hex"]
    sh_s_hex = prev_res["sighash_tx_station_hex"]

    sec_u, pub_u = musig2_nonce_gen_buf(user_priv, bytes.fromhex(sh_u_hex), bank.channel_pubkey32)
    sec_s, pub_s = musig2_nonce_gen_buf(user_priv, bytes.fromhex(sh_s_hex), bank.channel_pubkey32)

    ts, sig = _sign_auth(
        user_priv, bank.channel_pubkey32,
        lambda t: (
            f"nah_session_{PROTOCOL_TAG_V}|STATE_STEP|{cid}|{next_st}|"
            f"{sh_u_hex}|{sh_s_hex}|{pub_u.hex()}|{pub_s.hex()}|{t}"
        ),
    )
    sess = bank.create_channel_session({
        "purpose": "STATE_STEP",
        "channel_id": cid,
        "next_state_num": next_st,
        "sighash_tx_user_hex": sh_u_hex,
        "sighash_tx_station_hex": sh_s_hex,
        "user_pubnonce_tx_user_hex": pub_u.hex(),
        "user_pubnonce_tx_station_hex": pub_s.hex(),
        "timestamp": ts,
        "auth_sig_hex": sig,
    })

    _, _, s_u = musig2_partial_sign_buf(
        bytes.fromhex(sh_u_hex), user_priv, sec_u,
        bytes.fromhex(sess["tx_user"]["aggnonce66_hex"]), user_pk, bank.channel_pubkey32,
    )
    _, _, s_s = musig2_partial_sign_buf(
        bytes.fromhex(sh_s_hex), user_priv, sec_s,
        bytes.fromhex(sess["tx_station"]["aggnonce66_hex"]), user_pk, bank.channel_pubkey32,
    )
    return {
        "session_id": sess["session_id"],
        "channel_id": cid,
        "user_partial_sig_tx_user_hex": s_u.to_bytes(32, "big").hex(),
        "user_partial_sig_tx_station_hex": s_s.to_bytes(32, "big").hex(),
        "prev_user_revocation_secret_hex": prev_rev_sec.hex(),
        "next_user_revocation_pubkey_hex": next_rev_pub.hex(),
    }


# ==============================================================================
# 6 VERIFICATION STAGES
# ==============================================================================
def test_stage1_crypto_runestones_and_por():
    print("[Stage 1/6] Verifying secp256k1, MuSig2 wipe, Shachain, ord Runestones & MVCC PoR...")
    priv_a, pk_a, addr_a = _wallet_identity(0x11)
    priv_b, pk_b, addr_b = _wallet_identity(0x22)
    priv_v, _, addr_v = _wallet_identity(0x33)

    msg = sha256(b"nah-sovereign-v8")
    sig = schnorr_sign(msg, priv_a)
    assert schnorr_verify(msg, pk_a, sig) and not schnorr_verify(msg, pk_b, sig)

    agg_x, _, _, _ = musig2_key_agg(pk_a, pk_b)
    sec_a, pub_a = musig2_nonce_gen_buf(priv_a, msg, pk_b)
    sec_b, pub_b = musig2_nonce_gen_buf(priv_b, msg, pk_a)
    aggn = musig2_nonce_agg(pub_a, pub_b)
    _, _, s_a = musig2_partial_sign_buf(msg, priv_a, sec_a, aggn, pk_a, pk_b)
    _, _, s_b = musig2_partial_sign_buf(msg, priv_b, sec_b, aggn, pk_b, pk_a)
    assert sec_a == bytearray(64) and sec_b == bytearray(64)
    try:
        musig2_partial_sign_buf(msg, priv_a, sec_a, aggn, pk_a, pk_b)
        raise AssertionError("Reused wiped secnonce64 must fail")
    except ValueError:
        pass
    assert schnorr_verify(msg, agg_x, musig2_partial_sig_agg(s_a, s_b, aggn, agg_x, msg))

    # 48-bit Shachain prefix export & recovery
    rev_seed = _det_priv(0x44)
    cid = "aa" * 16
    exported = export_station_revocation_history(rev_seed, cid, 19)
    assert 1 <= len(exported) <= 48
    for idx in (0, 7, 18):
        exp_sec, _ = derive_station_rev_pair(rev_seed, cid, idx)
        assert recover_shachain_revocation_secret(exported, idx) == exp_sec

    # ord & nah_core v2.2 Runestone parity: valid split, 83-byte cap & conditional flag cenotaph
    rs_spk = build_nah_runestone_spk([(300, 1), (700, 2)], 3)
    assert len(rs_spk) <= MAX_OP_RETURN_RELAY_BYTES
    outs = [(0, rs_spk), (330, p2tr_spk(pk_a)), (330, p2tr_spk(pk_b))]
    alloc_res = allocate_runestone_nah_outputs(outs, input_nah=1_000)
    assert alloc_res["status"] == "OK" and alloc_res["alloc"] == {1: 300, 2: 700}

    bad_flag_body = _leb128(2) + _leb128(0b010) + _leb128(0) + _leb128(RUNE_BLOCK) + _leb128(RUNE_TX) + _leb128(100) + _leb128(1)
    bad_flag_spk = b"\x6a\x5d" + bytes([len(bad_flag_body)]) + bad_flag_body
    cen_res = allocate_runestone_nah_outputs([(0, bad_flag_spk), (546, p2tr_spk(pk_a))], input_nah=100)
    assert cen_res["status"] == "CENOTAPH" and cen_res["alloc"] == {}

    # MVCC Sparse Merkle-Sum PoR tree + hot-reloaded public_url Vault-bind proof
    now_ts = int(time.time())
    tree = IncrementalPorMerkleTree(
        rev_seed, priv_a, addr_v,
        initial_map={addr_a: 12_500_000},
        root_ts=now_ts, initial_seq=1, vault_priv32=priv_v,
        public_url="https://s1.example.com",
    )
    try:
        pr_inc = tree.extract_proof(addr_a, root_ts=now_ts)
        pr_non = tree.extract_proof(addr_b, root_ts=now_ts)
        assert verify_por_merkle_sum_proof(
            pr_inc, addr_a, pk_a, vault_address=addr_v,
            expected_liability_nah=12_500_000, require_vault_bind=True,
            public_url="https://s1.example.com", now_ts=now_ts,
        )
        assert verify_por_merkle_sum_proof(
            pr_non, addr_b, pk_a, vault_address=addr_v,
            expected_liability_nah=0, require_vault_bind=True,
            public_url="https://s1.example.com", now_ts=now_ts,
        )
        tree.set_public_url("https://s2.example.com")
        pr_reloaded = tree.extract_proof(addr_a, root_ts=now_ts)
        assert verify_por_merkle_sum_proof(
            pr_reloaded, addr_a, pk_a, vault_address=addr_v,
            expected_liability_nah=12_500_000, require_vault_bind=True,
            public_url="https://s2.example.com", now_ts=now_ts,
        )
    finally:
        tree.close()
    print("  -> Stage 1 PASS")


def test_stage2_nah_core_sqlite_setup_and_hot_reload():
    print("[Stage 2/6] Verifying nah_core v2.2 SQLite binding, Sovereign --setup & .env hot-reload...")
    _, _, cold_addr = _wallet_identity(0x50)
    _, _, vault_sample = _wallet_identity(0x51)

    with tempfile.TemporaryDirectory() as tmpdir:
        nah_db_p = os.path.join(tmpdir, "nah_core_pruned.sqlite")
        conn = sqlite3.connect(nah_db_p)
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute(
                "CREATE TABLE nah_meta (id INTEGER PRIMARY KEY CHECK (id = 1), "
                "etch_txid TEXT, rune_name TEXT, premine INTEGER, divisibility INTEGER, symbol TEXT, mintable INTEGER)"
            )
            conn.execute(
                "CREATE TABLE nah_utxos (outpoint TEXT PRIMARY KEY, address TEXT, "
                "amount INTEGER, created_height INTEGER, spent_height INTEGER DEFAULT NULL)"
            )
            conn.execute("CREATE TABLE indexed_blocks (height INTEGER PRIMARY KEY, block_hash TEXT)")
            conn.execute(
                "INSERT INTO nah_meta VALUES (1, ?, ?, 148300000000000, 0, '¤', 0)",
                ("aa" * 32, NAH_RUNE_SPACED_NAME),
            )
            tx1, tx2 = "11" * 32, "22" * 32
            conn.execute(
                "INSERT INTO nah_utxos VALUES (?, ?, 50000000000, 950010, NULL)",
                (f"{tx1}:1", vault_sample),
            )
            conn.execute(
                "INSERT INTO nah_utxos VALUES (?, ?, 15000000000, 950005, 950090)",
                (f"{tx2}:0", vault_sample),
            )
            conn.execute("INSERT INTO indexed_blocks VALUES (950100, ?)", ("bb" * 32,))
            conn.commit()
        finally:
            conn.close()

        reader = _LocalNahSqliteReader(nah_db_p)
        try:
            assert reader.get_synced_tip() == 950_100
            assert reader.get_block_hash(950_100) == "bb" * 32
            unsp = reader.get_unspent_address_nah(vault_sample)
            assert len(unsp) == 1 and unsp[0]["nah_amount"] == 50_000_000_000
            # Undo-window spent row (spent_height = 950090) remains queryable for 4-hop bond checks
            spent_rec = reader.get_outpoint_nah_record(tx2, 0)
            assert spent_rec is not None and spent_rec["spent_height"] == 950_090
            assert len(reader.find_tx_nah_records(tx1)) == 1
        finally:
            reader.close()

        # Sovereign auto-detection when nah_core_pruned.sqlite + RPC cookie exist
        cookie_p = os.path.join(tmpdir, "btc.cookie")
        with open(cookie_p, "w", encoding="utf-8") as f:
            f.write("__cookie__:secret\n")

        with mock.patch.dict(os.environ, {"BTC_RPC_COOKIE": cookie_p}, clear=False):
            det_sov = detect_local_sovereign_node(base_dir=tmpdir, probe_rpc_port=False)
            assert det_sov["mode"] == "SOVEREIGN_NODE" and det_sov["explorer_api"] == ""

            env_p = os.path.join(tmpdir, "nah_station.env")
            buf = io.StringIO()
            res = run_setup_wizard(
                env_p, cold_address=cold_addr,
                public_url="https://station.example.org",
                non_interactive=True, probe_rpc_port=False, out_stream=buf,
            )
            assert res["mode"] == "SOVEREIGN_NODE"
            cfg = load_station_config(env_p)
            assert cfg.explorer_api == "" and cfg.nah_core_db == nah_db_p
            assert cfg.public_url == "https://station.example.org"

        # Cloud VM fallback when no local node files exist
        with tempfile.TemporaryDirectory() as clouddir:
            with mock.patch.dict(os.environ, {"BTC_RPC_COOKIE": "", "NAH_DB_PATH": ""}, clear=False):
                det_vm = detect_local_sovereign_node(base_dir=clouddir, probe_rpc_port=False)
                assert det_vm["mode"] == "CLOUD_EXPLORER" and "nahkahmotors.com" in det_vm["explorer_api"]

        # Live 20s nah_station.env hot-reload & bad-edit resilience
        sim = _SimTimechainNode(cfg)
        bank = StationBank(
            cfg, node=sim, start_daemons=False,
            env_path=env_p, config_loader=reload_station_config, quiet=True,
        )
        try:
            assert bank.cfg.send_fee_ppm == 1 and bank.cfg.min_transfer_nah == 100
            edited_cfg = StationConfig(
                **{
                    "env_path": env_p,
                    "station_db_path": cfg.station_db_path,
                    "station_key_path": cfg.station_key_path,
                    "nah_core_db": cfg.nah_core_db,
                    "btc_rpc_url": cfg.btc_rpc_url,
                    "btc_rpc_cookie": cfg.btc_rpc_cookie,
                    "explorer_api": "",
                    "cold_address": cold_addr,
                    "public_url": "https://station.example.org",
                    "send_fee_ppm": 25,
                    "min_transfer_nah": 10,
                    "sponsored_nah_per_ksat": 50_000,
                }
            )
            with open(env_p, "w", encoding="utf-8") as f:
                f.write(render_station_env_text(edited_cfg))

            rl = bank.worker.check_hot_reload(force=True)
            assert rl["reloaded"] is True and "SEND_FEE_PPM" in rl["changed_keys"]
            assert bank.cfg.send_fee_ppm == 25 and bank.cfg.min_transfer_nah == 10

            # Corrupt .env mid-edit -> Station keeps running with previous valid config
            with open(env_p, "a", encoding="utf-8") as f:
                f.write("\nSEND_FEE_PPM=not_a_number\n")
            rl_bad = bank.worker.check_hot_reload(force=True)
            assert rl_bad["reloaded"] is False and bank.cfg.send_fee_ppm == 25
        finally:
            bank.close()
            sim.close()
    print("  -> Stage 2 PASS")


def test_stage3_pockets_deposits_topups_and_withdrawals():
    print("[Stage 3/6] Verifying instant operator top-ups, Pocket deposits, flat fees & withdrawals...")
    _, _, cold_addr = _wallet_identity(0x60)
    alice_priv, alice_pk, alice_addr = _wallet_identity(0x61)
    bob_priv, _, bob_addr = _wallet_identity(0x62)
    carol_priv, _, carol_addr = _wallet_identity(0x63)

    cfg = StationConfig(
        station_db_path=":memory:",
        explorer_api="https://api.nahkahmotors.com",
        cold_address=cold_addr,
        send_fee_ppm=10,
        sponsored_nah_per_ksat=100_000,
    )
    sim = _SimTimechainNode(cfg)
    bank = StationBank(cfg, node=sim, master32=_det_priv(0x69), start_daemons=False, quiet=True)
    try:
        # Operator Vault top-up: plain-BTC fee reserve (0 nah) + working nah liquidity activate at 3-conf
        sim.mint_confirmed_utxo(bank.vault_address, 250_000, nah_amount=0, confs=6)
        sim.mint_confirmed_utxo(bank.vault_address, INTERNAL_CARRIER_SATS, nah_amount=400_000_000_000, confs=6)
        assert bank.worker.sync_vault_and_prune() is True
        info0 = bank.get_station_info()
        assert info0["vault_nahs"] == 400_000_000_000 and info0["usable_sats"] == 250_000

        # 0-conf user Pocket deposit -> 3-conf automatic crediting
        alice_l1 = sim.mint_confirmed_utxo(alice_addr, 20_000, nah_amount=80_000_000, confs=6)
        dep_amt = 50_000_000
        rs_spk = build_nah_runestone_spk([(dep_amt, 1), (30_000_000, 2)], 3)
        dep_outs = [
            (0, rs_spk),
            (INTERNAL_CARRIER_SATS, p2tr_spk(bank.vault_pubkey32)),
            (20_000 - INTERNAL_CARRIER_SATS - 500, p2tr_spk(alice_pk)),
        ]
        dep_ins = [(alice_l1["txid"], alice_l1["vout"], alice_l1["sats_value"], p2tr_spk(alice_pk), 0xFFFFFFFD)]
        sh0 = compute_taproot_keypath_sighash(2, dep_ins, dep_outs, 0, 0)
        dep_txid, dep_hex = serialize_tx(2, dep_ins, dep_outs, [[schnorr_sign(sh0, alice_priv)]], 0)

        ts_d, sig_d = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{alice_addr}|{dep_txid}:1|{dep_amt}|{t}",
        )
        dep_res = bank.register_pocket_deposit({
            "depositor_address": alice_addr,
            "vout": 1,
            "amount_nah": dep_amt,
            "raw_tx_hex": dep_hex,
            "timestamp": ts_d,
            "auth_sig_hex": sig_d,
        })
        assert dep_res["deposit"]["status"] == "CONFIRMING_L1"
        assert bank.get_wallet_state(alice_addr)["pocket_sync"]["pocket_nahs"] == 0

        sim.mine_blocks(3)
        bank.worker.run_treasury_cycle()
        st_alice = bank.get_wallet_state(alice_addr)
        assert st_alice["pocket_sync"]["pocket_nahs"] == dep_amt
        assert verify_por_merkle_sum_proof(
            st_alice["por_proof"], alice_addr, bank.channel_pubkey32,
            vault_address=bank.vault_address, expected_liability_nah=dep_amt,
            require_vault_bind=True,
        )

        # Flat-fee Pocket transfer + hot-reloaded fee change + 1-nah full-sweep dust absorption
        pay_amt = 1_000_000
        _, _, fee1 = compute_pocket_send_fee_nah(pay_amt, bank.cfg.send_fee_ppm, 0)
        ts_p, sig_p = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_pocket_send_{PROTOCOL_TAG_V}|{alice_addr}|{bob_addr}|{pay_amt}|{fee1}|1|{t}",
        )
        pay_res = bank.send_pocket_payment({
            "sender_address": alice_addr,
            "recipient_address": bob_addr,
            "amount_nah": pay_amt,
            "signed_fee_nah": fee1,
            "auth_nonce": 1,
            "timestamp": ts_p,
            "auth_sig_hex": sig_p,
        })
        assert verify_payment_receipt(pay_res["receipt"], bank.channel_pubkey32)

        # Update send_fee_ppm to 50_000 ppm so Bob's 1,000,000-nah sweep exercises 1-nah dust absorption
        cfg_high = StationConfig(
            station_db_path=":memory:",
            explorer_api="https://api.nahkahmotors.com",
            cold_address=cold_addr,
            send_fee_ppm=50_000,
            sponsored_nah_per_ksat=100_000,
        )
        bank.update_config(cfg_high)
        bob_st = bank.get_wallet_state(bob_addr)
        fs_amt = bob_st["pocket_bounds"]["full_sweep_send_nah"]
        fs_fee = bob_st["pocket_bounds"]["full_sweep_fee_nah"]
        assert fs_amt > 0 and (fs_amt + fs_fee) == pay_amt
        ts_b, sig_b = _sign_auth(
            bob_priv, bank.channel_pubkey32,
            lambda t: f"nah_pocket_send_{PROTOCOL_TAG_V}|{bob_addr}|{carol_addr}|{fs_amt}|{fs_fee}|1|{t}",
        )
        bob_sweep = bank.send_pocket_payment({
            "sender_address": bob_addr,
            "recipient_address": carol_addr,
            "amount_nah": fs_amt,
            "signed_fee_nah": fs_fee,
            "auth_nonce": 1,
            "timestamp": ts_b,
            "auth_sig_hex": sig_b,
        })
        assert bob_sweep["sender_balance_nah"] == 0

        # Standard user-fee-coin withdrawal
        bank.update_config(cfg)
        alice_btc = sim.mint_confirmed_utxo(alice_addr, 15_000, nah_amount=0, confs=6)
        w_amt = 10_000_000
        w_fee = 1_000
        nonce_w = bank.get_wallet_state(alice_addr)["pocket_sync"]["next_auth_nonce"]
        ts_wp, sig_wp = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{alice_addr}|{w_amt}|{w_fee}|{alice_btc['outpoint']}|{nonce_w}|{t}",
        )
        w_prep = bank.prepare_pocket_withdrawal({
            "user_address": alice_addr,
            "amount_nah": w_amt,
            "fee_sats": w_fee,
            "user_sat_outpoints": [alice_btc["outpoint"]],
            "auth_nonce": nonce_w,
            "timestamp": ts_wp,
            "auth_sig_hex": sig_wp,
        })
        u_sigs = [schnorr_sign(bytes.fromhex(sh), alice_priv).hex() for sh in w_prep["sighashes_user"]]
        ts_wc, sig_wc = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_withdraw_conf_{PROTOCOL_TAG_V}|{w_prep['withdrawal_id']}|{w_prep['txid']}|{t}",
        )
        w_conf = bank.confirm_pocket_withdrawal({
            "withdrawal_id": w_prep["withdrawal_id"],
            "user_sat_sigs_hex": u_sigs,
            "timestamp": ts_wc,
            "auth_sig_hex": sig_wc,
        })
        assert w_conf["status"] == "COMPLETED"

        # Confirm SPLIT + SAT_FANOUT warmup cycle so parallel confirmed fee coins are active
        sim.mine_blocks(3)
        bank.worker.run_treasury_cycle()
        sim.mine_blocks(3)
        bank.worker.run_treasury_cycle()

        # Zero-BTC sponsored withdrawal for Carol (who holds 0 BTC fee coins!)
        carol_q = bank.quote_operation({"rail": "SPONSORED_WITHDRAW", "amount_nah": 500_000})
        assert carol_q["sponsored_withdraw"]["available"] is True
        max_sf = carol_q["sponsored_withdraw"]["sponsored_fee_nah"] + 50_000
        ts_sw, sig_sw = _sign_auth(
            carol_priv, bank.channel_pubkey32,
            lambda t: f"nah_withdraw_spons_{PROTOCOL_TAG_V}|{carol_addr}|500000|{max_sf}|1|{t}",
        )
        sw_res = bank.execute_sponsored_withdrawal({
            "user_address": carol_addr,
            "amount_nah": 500_000,
            "max_sponsored_fee_nah": max_sf,
            "auth_nonce": 1,
            "timestamp": ts_sw,
            "auth_sig_hex": sig_sw,
        })
        assert sw_res["status"] == "COMPLETED" and verify_payment_receipt(sw_res["receipt"], bank.channel_pubkey32)
    finally:
        bank.close()
        sim.close()
    print("  -> Stage 3 PASS")


def test_stage4_2of2_accounts_htlcs_backups_and_close():
    print("[Stage 4/6] Verifying 2-of-2 shared opens, instant pays, refills, HTLCs, Exit Kits & closes...")
    _, _, cold_addr = _wallet_identity(0x70)
    alice_priv, alice_pk, alice_addr = _wallet_identity(0x71)
    bob_priv, _, bob_addr = _wallet_identity(0x72)
    alice_rev_seed = _det_priv(0x73)

    cfg = StationConfig(
        station_db_path=":memory:",
        explorer_api="https://api.nahkahmotors.com",
        cold_address=cold_addr,
        send_fee_ppm=1,
    )
    sim = _SimTimechainNode(cfg)
    bank = StationBank(cfg, node=sim, master32=_det_priv(0x79), start_daemons=False, quiet=True)
    try:
        sim.mint_confirmed_utxo(bank.vault_address, 300_000, nah_amount=0, confs=6)
        sim.mint_confirmed_utxo(bank.vault_address, INTERNAL_CARRIER_SATS, nah_amount=500_000_000_000, confs=6)
        bank.worker.sync_vault_and_prune()

        # Seed Alice's Pocket via confirmed L1 deposit & L1 funding coin
        a_coin1 = sim.mint_confirmed_utxo(alice_addr, 25_000, nah_amount=60_000_000, confs=6)
        a_coin2 = sim.mint_confirmed_utxo(alice_addr, 15_000, nah_amount=20_000_000, confs=6)

        rs_d = build_nah_runestone_spk([(15_000_000, 1), (5_000_000, 2)], 3)
        d_outs = [
            (0, rs_d),
            (INTERNAL_CARRIER_SATS, p2tr_spk(bank.vault_pubkey32)),
            (15_000 - INTERNAL_CARRIER_SATS - 500, p2tr_spk(alice_pk)),
        ]
        d_ins = [(a_coin2["txid"], a_coin2["vout"], a_coin2["sats_value"], p2tr_spk(alice_pk), 0xFFFFFFFD)]
        d_sh = compute_taproot_keypath_sighash(2, d_ins, d_outs, 0, 0)
        d_txid, d_hex = serialize_tx(2, d_ins, d_outs, [[schnorr_sign(d_sh, alice_priv)]], 0)
        sim.broadcast_raw_tx(d_hex)
        sim.mine_blocks(3)
        ts_d, sig_d = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{alice_addr}|{d_txid}:1|15000000|{t}",
        )
        dep_fast = bank.register_pocket_deposit({
            "depositor_address": alice_addr, "vout": 1, "amount_nah": 15_000_000,
            "raw_tx_hex": d_hex, "timestamp": ts_d, "auth_sig_hex": sig_d,
        })
        assert dep_fast["deposit"]["status"] == "CREDITED"

        # Open shared-liquidity 2-of-2 channel (40M user nah + 50M Station inbound grant)
        cid = _open_dual_2of2_channel(
            bank, alice_priv, alice_pk, alice_addr, alice_rev_seed,
            [a_coin1], user_nah=40_000_000, grant_nah=50_000_000,
        )
        sim.mine_blocks(3)
        bank.worker.run_treasury_cycle()
        ch_state = bank.get_wallet_state(alice_addr)["channels"][0]
        assert ch_state["status"] == "ACTIVE" and ch_state["state_num"] == 0

        # Step #1: Instant 2-of-2 -> Bob Pocket payment (10M nah, fee = 10 nah at 1 ppm)
        pay_amt, op_fee = 10_000_000, 10
        step1 = _sign_channel_step_bundle(
            bank, cid, 0, alice_priv, alice_pk, alice_rev_seed,
            40_000_000 - (pay_amt + op_fee), 50_000_000 + (pay_amt + op_fee),
        )
        ts1, sig1 = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_ch_pay_{PROTOCOL_TAG_V}|{cid}|{bob_addr}|{pay_amt}|{op_fee}|{t}",
        )
        r_pay = bank.pay_from_channel_to_pocket({
            **step1, "recipient_address": bob_addr, "amount_nah": pay_amt,
            "signed_fee_nah": op_fee, "timestamp": ts1, "auth_sig_hex": sig1,
        })
        assert r_pay["state_num"] == 1 and bank.get_wallet_state(bob_addr)["pocket_sync"]["pocket_nahs"] == pay_amt

        # Step #2: 0-fee Pocket -> 2-of-2 refill (5M nah)
        ref_amt = 5_000_000
        cur_u, cur_st = r_pay["user_nah"], r_pay["station_nah"]
        step2 = _sign_channel_step_bundle(
            bank, cid, 1, alice_priv, alice_pk, alice_rev_seed,
            cur_u + ref_amt, cur_st - ref_amt,
        )
        ts2, sig2 = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_ch_refill_{PROTOCOL_TAG_V}|{cid}|{ref_amt}|1|{t}",
        )
        r_ref = bank.refill_channel_from_pocket({
            **step2, "amount_nah": ref_amt, "auth_nonce": 1,
            "timestamp": ts2, "auth_sig_hex": sig2,
        })
        assert r_ref["state_num"] == 2 and r_ref["receipt"]["operator_fee_nah"] == 0

        # Step #3 -> Bob Pocket HTLC Claim -> Step #4 HTLC Collapse
        preimage = _det_priv(0xAA)
        ph_hex = sha256(preimage).hex()
        h_deliv, h_fee = 2_000_000, 2
        h_tot = h_deliv + h_fee
        up_cltv = sim.tip + 1_600
        cur_u, cur_st = r_ref["user_nah"], r_ref["station_nah"]
        step3 = _sign_channel_step_bundle(
            bank, cid, 2, alice_priv, alice_pk, alice_rev_seed,
            cur_u - h_tot, cur_st,
            htlc_dict={
                "direction": "USER_TO_STATION",
                "amount_nah": h_tot,
                "payment_hash_hex": ph_hex,
                "cltv_expiry": up_cltv,
            },
        )
        ts3, sig3 = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_ch_htlc_offer_{PROTOCOL_TAG_V}|{cid}|{bob_addr}|{h_deliv}|{h_fee}|{ph_hex}|{up_cltv}|{t}",
        )
        r_hoffer = bank.offer_channel_htlc({
            **step3, "recipient_address": bob_addr, "amount_nah": h_deliv,
            "signed_fee_nah": h_fee, "payment_hash_hex": ph_hex,
            "cltv_expiry": up_cltv, "timestamp": ts3, "auth_sig_hex": sig3,
        })
        assert r_hoffer["state_num"] == 3

        ts_bc, sig_bc = _sign_auth(
            bob_priv, bank.channel_pubkey32,
            lambda t: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{bob_addr}|{ph_hex}|{preimage.hex()}|{t}",
        )
        r_bclaim = bank.claim_pocket_htlc({
            "recipient_address": bob_addr, "payment_hash_hex": ph_hex,
            "preimage_hex": preimage.hex(), "timestamp": ts_bc, "auth_sig_hex": sig_bc,
        })
        assert verify_payment_receipt(r_bclaim["receipt"], bank.channel_pubkey32)

        step4 = _sign_channel_step_bundle(
            bank, cid, 3, alice_priv, alice_pk, alice_rev_seed,
            cur_u - h_tot, cur_st + h_tot, htlc_dict=None,
        )
        ts4, sig4 = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_ch_htlc_collapse_{PROTOCOL_TAG_V}|{cid}|SETTLE|{ph_hex}|{preimage.hex()}|{t}",
        )
        r_col = bank.collapse_channel_htlc({
            **step4, "resolution": "SETTLE", "preimage_hex": preimage.hex(),
            "timestamp": ts4, "auth_sig_hex": sig4,
        })
        assert r_col["state_num"] == 4

        # Export & verify Station-signed Sovereign Exit Kit + Shachain history
        ts_bk, sig_bk = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_backups_{PROTOCOL_TAG_V}|{alice_addr}|{t}",
        )
        bkp = bank.export_channel_backups({
            "user_address": alice_addr, "timestamp": ts_bk, "auth_sig_hex": sig_bk,
        })
        assert bkp["channel_count"] == 1
        b_digest = tagged_hash(
            CHANNEL_BACKUP_DOMAIN_TAG,
            f"nah_backup_{PROTOCOL_TAG_V}|{alice_addr}|{bkp['exported_at']}|".encode("ascii"),
            json.dumps(bkp["channels"], sort_keys=True, separators=(",", ":")).encode("utf-8"),
        )
        assert schnorr_verify(b_digest, bank.channel_pubkey32, bytes.fromhex(bkp["backup_sig_hex"]))
        rec_st0, _ = derive_station_rev_pair(bank._rev_seed32, cid, 0)
        assert recover_shachain_revocation_secret(bkp["channels"][0]["station_revocation_history"], 0) == rec_st0

        # Mutual close -> 3-conf recycle back to Station Vault
        close_fee = 600
        ts_cp, sig_cp = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_close_prep_{PROTOCOL_TAG_V}|{cid}|{close_fee}|{t}",
        )
        c_prep = bank.prepare_cooperative_close({
            "channel_id": cid, "fee_sats": close_fee, "timestamp": ts_cp, "auth_sig_hex": sig_cp,
        })
        sec_c, pub_c = musig2_nonce_gen_buf(alice_priv, bytes.fromhex(c_prep["sighash_hex"]), bank.channel_pubkey32)
        ts_cs, sig_cs = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_session_{PROTOCOL_TAG_V}|COOP_CLOSE|{cid}|{c_prep['sighash_hex']}|{pub_c.hex()}|{t}",
        )
        c_sess = bank.create_channel_session({
            "purpose": "COOP_CLOSE", "channel_id": cid,
            "target_sighash_hex": c_prep["sighash_hex"],
            "user_pubnonce66_hex": pub_c.hex(),
            "timestamp": ts_cs, "auth_sig_hex": sig_cs,
        })
        _, _, s_uc = musig2_partial_sign_buf(
            bytes.fromhex(c_prep["sighash_hex"]), alice_priv, sec_c,
            bytes.fromhex(c_sess["aggnonce66_hex"]), alice_pk, bank.channel_pubkey32,
        )
        s_uc_hex = s_uc.to_bytes(32, "big").hex()
        ts_cc, sig_cc = _sign_auth(
            alice_priv, bank.channel_pubkey32,
            lambda t: f"nah_close_conf_{PROTOCOL_TAG_V}|{cid}|{close_fee}|{s_uc_hex}|{t}",
        )
        c_conf = bank.confirm_cooperative_close({
            "session_id": c_sess["session_id"], "channel_id": cid,
            "fee_sats": close_fee, "user_partial_sig_hex": s_uc_hex,
            "timestamp": ts_cc, "auth_sig_hex": sig_cc,
        })
        assert c_conf["status"] == "COOP_CLOSING"
        sim.mine_blocks(3)
        bank.guard.run_cycle()
        assert bank.get_wallet_state(alice_addr)["channels"][0]["status"] == "CLOSED"
    finally:
        bank.close()
        sim.close()
    print("  -> Stage 4 PASS")


def test_stage5_guard_breach_and_csv_recovery():
    print("[Stage 5/6] Verifying 24/7 StationGuard 0-conf breach confiscation & 1,008-block CSV recovery...")
    _, _, cold_addr = _wallet_identity(0x80)
    mal_priv, mal_pk, mal_addr = _wallet_identity(0x81)
    mal_rev_seed = _det_priv(0x82)
    idle_priv, idle_pk, idle_addr = _wallet_identity(0x83)
    idle_rev_seed = _det_priv(0x84)
    _, _, recip_addr = _wallet_identity(0x85)

    cfg = StationConfig(
        station_db_path=":memory:",
        explorer_api="https://api.nahkahmotors.com",
        cold_address=cold_addr,
        min_economical_sweep_nahs=10_000_000,
    )
    sim = _SimTimechainNode(cfg)
    bank = StationBank(cfg, node=sim, master32=_det_priv(0x89), start_daemons=False, quiet=True)
    try:
        sim.mint_confirmed_utxo(bank.vault_address, 150_000, nah_amount=0, confs=6)
        sim.mint_confirmed_utxo(bank.vault_address, 150_000, nah_amount=0, confs=6)
        sim.mint_confirmed_utxo(bank.vault_address, INTERNAL_CARRIER_SATS, nah_amount=500_000_000_000, confs=6)
        bank.worker.sync_vault_and_prune()

        # 1. 0-Conf Revoked Commitment Breach Confiscation
        m_coin = sim.mint_confirmed_utxo(mal_addr, 20_000, nah_amount=30_000_000, confs=6)
        cid_m = _open_dual_2of2_channel(
            bank, mal_priv, mal_pk, mal_addr, mal_rev_seed,
            [m_coin], user_nah=25_000_000, grant_nah=25_000_000,
        )
        sim.mine_blocks(3)
        bank.worker.run_treasury_cycle()

        ts_b0, sig_b0 = _sign_auth(
            mal_priv, bank.channel_pubkey32,
            lambda t: f"nah_backups_{PROTOCOL_TAG_V}|{mal_addr}|{t}",
        )
        state0_tx_user_hex = bank.export_channel_backups({
            "user_address": mal_addr, "timestamp": ts_b0, "auth_sig_hex": sig_b0,
        })["channels"][0]["latest_user_tx_hex"]

        # Advance Mallory to State #1 (revoking State #0!)
        step1 = _sign_channel_step_bundle(
            bank, cid_m, 0, mal_priv, mal_pk, mal_rev_seed,
            25_000_000 - 5_000_005, 25_000_000 + 5_000_005,
        )
        ts_m1, sig_m1 = _sign_auth(
            mal_priv, bank.channel_pubkey32,
            lambda t: f"nah_ch_pay_{PROTOCOL_TAG_V}|{cid_m}|{recip_addr}|5000000|5|{t}",
        )
        bank.pay_from_channel_to_pocket({
            **step1, "recipient_address": recip_addr, "amount_nah": 5_000_000,
            "signed_fee_nah": 5, "timestamp": ts_m1, "auth_sig_hex": sig_m1,
        })

        # Mallory broadcasts revoked State #0 tx_user into 0-conf mempool!
        b_cheated = sim.broadcast_raw_tx(state0_tx_user_hex)
        assert b_cheated["accepted"] is True

        g1 = bank.guard.run_cycle()
        assert g1["actions"] >= 1
        with bank.db.read_cursor() as rcur:
            rev_row = rcur.execute(
                "SELECT swept_penalty_txid FROM revocations WHERE channel_id = ? AND state_num = 0",
                (cid_m,),
            ).fetchone()
        assert rev_row is not None and len(rev_row["swept_penalty_txid"]) == 64

        sim.mine_blocks(3)
        bank.guard.run_cycle()
        bank.worker.run_treasury_cycle()
        ch_m_final = bank.get_wallet_state(mal_addr)["channels"][0]
        assert ch_m_final["status"] == "BREACH_CONFIRMED"

        # 2. Idle Zero-Volume Inbound Grant Force-Close + 1,008-Block CSV Recovery
        i_coin = sim.mint_confirmed_utxo(idle_addr, 20_000, nah_amount=10_000_000, confs=6)
        _open_dual_2of2_channel(
            bank, idle_priv, idle_pk, idle_addr, idle_rev_seed,
            [i_coin], user_nah=5_000_000, grant_nah=50_000_000,
        )
        sim.mine_blocks(3)
        bank.worker.run_treasury_cycle()

        future_ts = int(time.time()) + cfg.zero_volume_grant_idle_seconds + 60
        bank.guard.run_cycle(now_ts=future_ts)
        assert bank.get_wallet_state(idle_addr)["channels"][0]["status"] == "FORCE_CLOSING"

        # Advance 1,008 blocks so Station's delayed CSV output unlocks
        sim.mine_blocks(CSV_EXIT_BLOCKS)
        bank.guard.run_cycle(now_ts=future_ts + 120)
        sim.mine_blocks(3)
        bank.guard.run_cycle(now_ts=future_ts + 180)
        assert bank.get_wallet_state(idle_addr)["channels"][0]["status"] == "FORCE_CLOSED"
    finally:
        bank.close()
        sim.close()
    print("  -> Stage 5 PASS")


def test_stage6_auto_beacon_peers_http_and_cli():
    print("[Stage 6/6] Verifying auto-beacon, peer gossip, connectors, HTTP DoS guard & CLI...")
    _, _, cold1 = _wallet_identity(0x90)
    _, _, cold2 = _wallet_identity(0x91)
    conn_priv, _, conn_addr = _wallet_identity(0x92)

    base_kw = {
        "station_db_path": ":memory:",
        "explorer_api": "https://api.nahkahmotors.com",
        "allow_loopback_peers": True,
        "min_peer_bond_nahs": 100_000_000,
        "min_peer_bond_sats": 50_000,
    }
    cfg1_init = StationConfig(**base_kw, cold_address=cold1)
    cfg2_init = StationConfig(**base_kw, cold_address=cold2)
    shared_sim = _SimTimechainNode(cfg1_init)

    bank1 = StationBank(cfg1_init, node=shared_sim, master32=_det_priv(0x9A), start_daemons=False, quiet=True)
    bank2 = StationBank(cfg2_init, node=shared_sim, master32=_det_priv(0x9B), start_daemons=False, quiet=True)
    httpd1 = StationHTTPServer(("127.0.0.1", 0), bank1, max_workers=4, quiet=True)
    httpd2 = StationHTTPServer(("127.0.0.1", 0), bank2, max_workers=4, quiet=True)

    th1 = threading.Thread(target=httpd1.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    th2 = threading.Thread(target=httpd2.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    th1.start()
    th2.start()

    try:
        url1 = f"http://127.0.0.1:{httpd1.server_port}"
        url2 = f"http://127.0.0.1:{httpd2.server_port}"
        bank1.update_config(StationConfig(**base_kw, cold_address=cold1, public_url=url1, seed_peers=(url2,)))
        bank2.update_config(StationConfig(**base_kw, cold_address=cold2, public_url=url2, seed_peers=(url1,)))

        # Fund Sovereign Station1 with 200k plain sats + 600B nah; Station2 with 120k plain sats + 5B nah
        shared_sim.mint_confirmed_utxo(bank1.vault_address, 200_000, nah_amount=0, confs=6)
        shared_sim.mint_confirmed_utxo(bank1.vault_address, INTERNAL_CARRIER_SATS, nah_amount=600_000_000_000, confs=6)
        shared_sim.mint_confirmed_utxo(bank2.vault_address, 120_000, nah_amount=0, confs=6)
        shared_sim.mint_confirmed_utxo(bank2.vault_address, INTERNAL_CARRIER_SATS, nah_amount=5_000_000_000, confs=6)
        bank1.worker.sync_vault_and_prune()
        bank2.worker.sync_vault_and_prune()

        # Hands-off treasury cycle self-verifies url1/station/v1/info & broadcasts NAH1 L1 beacon!
        tc1 = bank1.worker.run_treasury_cycle()
        assert tc1["upkeep_action"] == "BEACON_ANNOUNCE"
        shared_sim.mine_blocks(3)
        beacons = shared_sim.scan_l1_directory_beacons()
        assert url1 in beacons["urls"]

        # Station2 discovers Station1 from BEACON_ADDRESS & pushes dual-key gossip back to Station1
        gc2 = bank2.worker.run_gossip_cycle()
        assert gc2["verified"] >= 1

        # Capital-weighted peer ranking over real HTTP: 600B Station1 outranks 5B Station2
        peers_resp, _ = peer_http_get_json(url2, "/station/v1/peers", allow_loopback_http=True)
        assert peers_resp["total"] == 2
        assert peers_resp["peers"][0]["station_url"] == url1
        assert peers_resp["peers"][1]["station_url"] == url2

        hz_resp, _ = peer_http_get_json(url1, "/station/v1/healthz", allow_loopback_http=True)
        assert hz_resp["ok"] is True

        # Cross-Station connector quote registration & /quote discovery over HTTP
        with bank2.db.write_tx() as cur:
            bank2.db.credit_pocket_balance_db(cur, conn_addr, 5_000_000, bank2.cfg, int(time.time()))
        bq_signed = sign_bridge_quote(
            conn_priv, url2, url1, fee_ppm=15,
            min_amount_nah=1_000, max_amount_nah=50_000_000,
            allow_loopback_http=True,
        )
        bq_res, _ = peer_http_post_json(url2, "/station/v1/bridges/quote", bq_signed, allow_loopback_http=True)
        assert bq_res["dest_station_url"] == url1

        q_res, _ = peer_http_get_json(
            url2,
            f"/station/v1/quote?amount_nah=50000&dest_station_url={url1}",
            allow_loopback_http=True,
        )
        assert q_res["bridge_id"] == bq_res["bridge_id"]

        # HTTP 413 payload-size DoS protection check
        raw_conn = http.client.HTTPConnection("127.0.0.1", httpd1.server_port, timeout=4.0)
        try:
            big_body = b'{"pad":"' + (b"x" * 70_000) + b'"}'
            raw_conn.request(
                "POST", "/station/v1/pocket/send", body=big_body,
                headers={"Content-Type": "application/json", "Content-Length": str(len(big_body))},
            )
            resp_413 = raw_conn.getresponse()
            resp_413.read()
            assert resp_413.status == 413
        finally:
            raw_conn.close()

        # CLI --print-systemd, --status --json, and --withdraw-all --yes
        with tempfile.TemporaryDirectory() as clidir:
            cli_env = os.path.join(clidir, "nah_station.env")
            run_setup_wizard(
                cli_env, cold_address=cold1, non_interactive=True,
                probe_rpc_port=False, out_stream=io.StringIO(),
            )
            unit_txt = render_systemd_unit(cli_env)
            assert "ExecStart=" in unit_txt and "nah-core.service" in unit_txt

            cli_cfg = load_station_config(cli_env)
            cli_ident = nah_back_station.read_station_identity(cli_cfg.station_key_path)
            cli_sim = _SimTimechainNode(cli_cfg)
            cli_sim.mint_confirmed_utxo(cli_ident["vault_address"], 150_000, nah_amount=0, confs=6)
            cli_sim.mint_confirmed_utxo(cli_ident["vault_address"], INTERNAL_CARRIER_SATS, nah_amount=2_000_000_000, confs=6)

            class _NoCloseSimProxy:
                def __getattr__(self, name):
                    if name == "close":
                        return lambda: None
                    return getattr(cli_sim, name)

            with mock.patch.object(nah_back_station, "StationNodeClient", return_value=_NoCloseSimProxy()), \
                 mock.patch.object(nah_back_bank, "StationNodeClient", return_value=_NoCloseSimProxy()), \
                 mock.patch("sys.stdout", new_callable=io.StringIO) as cap_out:
                assert station_cli_main(["--env", cli_env, "--status", "--json"]) == 0
                st_json = json.loads(cap_out.getvalue())
                assert st_json["vault_address"] == cli_ident["vault_address"]

                cap_out.seek(0)
                cap_out.truncate(0)
                assert station_cli_main(["--env", cli_env, "--withdraw-all", "--yes"]) == 0
                assert "Evacuation complete: 1 tx(s)" in cap_out.getvalue()
            cli_sim.close()
    finally:
        httpd1.shutdown()
        httpd2.shutdown()
        httpd1.server_close()
        httpd2.server_close()
        bank1.close()
        bank2.close()
        shared_sim.close()
    print("  -> Stage 6 PASS")


def run_all_tests():
    t0 = time.monotonic()
    print(f"=== Running nah Micro-Bank Station v{STATION_VERSION} Verification Suite ===")
    test_stage1_crypto_runestones_and_por()
    test_stage2_nah_core_sqlite_setup_and_hot_reload()
    test_stage3_pockets_deposits_topups_and_withdrawals()
    test_stage4_2of2_accounts_htlcs_backups_and_close()
    test_stage5_guard_breach_and_csv_recovery()
    test_stage6_auto_beacon_peers_http_and_cli()
    dt = time.monotonic() - t0
    print(f"=== ALL 6 NAH_BACK v{STATION_VERSION} VERIFICATION STAGES PASSED ({dt:.2f}s) ===")


if __name__ == "__main__":
    run_all_tests()
