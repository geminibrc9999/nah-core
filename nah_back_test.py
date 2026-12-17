#!/usr/bin/env python3
"""nah_back_test.py (v8.0 — Concise 6-Stage End-to-End Micro-Bank Station Verification Suite)
Pure-stdlib verification of cryptography, Runestones, MVCC PoR, Node/Failover, Pockets, 2-of-2 & HTTP/1.1."""

import base64
import contextlib
import http.client
import http.server
import json
import os
import secrets
import sqlite3
import tempfile
import threading
import unittest
import urllib.parse

import nah_core

from nah_back_keys import (
    BIP125_MIN_RBF_DELTA, CSV_EXIT_BLOCKS, EXTERNAL_CARRIER_SATS,
    HTLC_HOLDER_CSV_BLOCKS, INBOUND_HTLC_CLTV_DELTA, INTERNAL_CARRIER_SATS,
    MAX_CIRCULATING_NAHS, MAX_OP_RETURN_RELAY_BYTES, MAX_SPLIT_PACKETS,
    MIN_L1_CONFIRMATIONS, MuSigSessionPool, NAH_RUNE_SPACED_NAME,
    OUTBOUND_HTLC_CLTV_DELTA, P2A_ANCHOR_SATS, P2A_SPK, PROTOCOL_TAG_V,
    REORG_DEMOTED_MEMPOOL_DEPTH, RUNE_BLOCK, RUNE_TX, SQLITE_SCHEMA_VERSION,
    STATION_VERSION, ScopedNonceReplayRing, TRUC_TX_VERSION,
    TapSighashMidstate, addr_to_p2tr_spk, allocate_runestone_nah_outputs,
    assert_not_symlink, build_l1_beacon_opret_spk,
    build_mirrored_commitments, build_nah_runestone_spk, clean_hex64,
    close_quietly, compact_json, compute_por_root_digest,
    compute_station_auth_digest, compute_taproot_keypath_sighash,
    compute_tx_vsize, confirmed_depth, decode_p2tr_address,
    derive_2of2_funding_output, derive_station_rev_pair, encode_bech32m_p2tr,
    export_station_revocation_history, extract_l1_beacon_station_url,
    format_htlc_auth_target, format_station_auth_msg, musig2_key_agg,
    musig2_nonce_agg, musig2_nonce_gen_buf, musig2_partial_sig_agg,
    musig2_partial_sign_buf, musig2_partial_verify, outpoint_dict, p2tr_spk,
    parse_raw_segwit_tx, read_raw_master_key32, rebuild_channel_commitments,
    recover_shachain_revocation_secret, scalar_hex32, scan_raw_tx_outspends,
    schnorr_sign, schnorr_verify, serialize_tx, serialize_tx_with_vsize,
    sha256, sha256d, sign_htlc_invoice, spk_bytes_to_p2tr_address, unix_ts,
    verify_nah_conservation_gate, verify_payment_receipt,
    verify_por_root_envelope, write_raw_master_key32, xonly_pubkey_from_priv,
    zero_wipe_bytes,
)
from nah_back_rules import (
    HTTPS_SCHEME, HTTP_SCHEME, StationConfig, TERMINAL_RETENTION_SECONDS,
    compute_refund_vtx_id, parse_http_query_dict, reload_station_config,
    render_station_env_text, resolve_client_ip, score_station_candidate,
    sign_bridge_quote,
)
from nah_back_vault import (
    IncrementalPorMerkleTree, build_breach_penalty_sweep_tx,
    build_htlc_sweep_tx, plan_evacuation_sweep_batch,
    plan_next_treasury_upkeep, split_even_with_lead_remainder,
    verify_por_merkle_sum_proof,
)
from nah_back_data import StationDB, open_readonly_sqlite_conn
from nah_back_node import (
    PeerHttpError, StationNodeClient, SyncBackendError,
    make_broadcast_result, make_package_result, normalize_fee_rates_dict,
    tx_status_dict,
)
from nah_back_bank import StationBank, StationHTTPServer

__all__ = ("NahBackVerificationSuite", "run_all_tests")

_HTTP_LOOP = f"{HTTP_SCHEME}127.0.0.1"
_HTTPS_EX = f"{HTTPS_SCHEME}station.example.com"


# ==============================================================================
# DETERMINISTIC KEYRING, SIGNING HELPERS & IN-MEMORY BITCOIN L1 SIMULATOR
# ==============================================================================
def _det_wallet(label):
    priv = sha256(f"nah_v80_test_wallet|{label}".encode("utf-8"))
    pk = xonly_pubkey_from_priv(priv)
    return priv, pk, encode_bech32m_p2tr(pk), p2tr_spk(pk)


def _sign_auth(priv32, station_pubkey32, action, *parts, ts=None):
    eff_ts = unix_ts(ts)
    msg = format_station_auth_msg(action, *parts, ts=eff_ts)
    return {
        "timestamp": eff_ts,
        "auth_sig_hex": schnorr_sign(compute_station_auth_digest(station_pubkey32, msg), priv32).hex(),
    }


def _sign_p2tr_inputs_tx(signed_inputs, outputs, version=2):
    inputs = [
        (tx_l, int(vo), int(sats), p2tr_spk(xonly_pubkey_from_priv(priv)), 0xFFFFFFFD)
        for tx_l, vo, sats, priv in signed_inputs
    ]
    mid = TapSighashMidstate(version, inputs, outputs, 0)
    wits = [
        [schnorr_sign(compute_taproot_keypath_sighash(version, inputs, outputs, idx, 0, midstate=mid), priv)]
        for idx, (_, _, _, priv) in enumerate(signed_inputs)
    ]
    return serialize_tx(version, inputs, outputs, wits, 0)


def _sign_single_p2tr_spend_tx(prev_txid, prev_vout, prev_sats, prev_priv32, outputs, version=2):
    return _sign_p2tr_inputs_tx([(prev_txid, prev_vout, prev_sats, prev_priv32)], outputs, version=version)


def _register_pocket_deposit(bank, chain, u_priv, u_addr, amount_nah):
    amt = int(amount_nah)
    m_tx, m_vo, _ = chain.mint_utxo(u_addr, 12_000, nah_amount=amt, confirmed=True)
    d_tx, d_raw = _sign_single_p2tr_spend_tx(
        m_tx, m_vo, 12_000, u_priv,
        [(0, build_nah_runestone_spk([(amt, 1)], 2)), (INTERNAL_CARRIER_SATS, p2tr_spk(bank.vault_pubkey32))],
    )
    return bank.register_pocket_deposit({
        "depositor_address": u_addr, "vout": 1, "amount_nah": amt, "raw_tx_hex": d_raw,
        **_sign_auth(u_priv, bank.channel_pubkey32, "pocket_deposit", u_addr, f"{d_tx}:1", amt),
    })


class _MockBitcoinChain(StationNodeClient):
    """Deterministic in-memory Bitcoin L1 + Rune 946855:118 simulator riding StationNodeClient verifiers."""

    def __init__(self, start_tip=950_100, cfg=None):
        super().__init__(cfg=cfg)
        self._lock = threading.RLock()
        self.tip = int(start_tip)
        self.synced = True
        self.l1_outage = False
        self.reject_next_fee_low = False
        self.feerate_rates = normalize_fee_rates_dict(1.0, 2.0, 2.5, 3.0, 5.0)
        self.txs, self.utxos, self.spends, self.genesis_prevouts, self.peer_banks = {}, {}, {}, {}, {}
        self.peer_latencies = {}
        self._mint_seq = 0

    @property
    def sync_mode(self):
        return "SOVEREIGN_NODE"

    def register_peer_bank(self, url, bank):
        with self._lock:
            self.peer_banks[str(url).strip().rstrip("/")] = bank

    def set_peer_latency(self, url, latency_ms):
        with self._lock:
            self.peer_latencies[str(url).strip().rstrip("/")] = float(latency_ms)

    def mint_utxo(self, addr_or_spk, sats_value, nah_amount=0, *, confirmed=True, block_height=None):
        with self._lock:
            self._mint_seq += 1
            spk_b = (
                bytes(addr_or_spk)
                if isinstance(addr_or_spk, (bytes, bytearray, memoryview))
                else addr_to_p2tr_spk(addr_or_spk)
            )
            fake_in_tx = sha256(f"genesis_in|{self._mint_seq}".encode("ascii")).hex()
            sats_i, nah_i = int(sats_value), int(nah_amount)
            outs = (
                [(0, build_nah_runestone_spk([(nah_i, 1)], 2)), (sats_i, spk_b)]
                if nah_i > 0 else [(sats_i, spk_b)]
            )
            target_vo = 1 if nah_i > 0 else 0
            txid, raw_hex = serialize_tx(
                2, [(fake_in_tx, 0, sats_i + 1_000, spk_b, 0xFFFFFFFD)], outs, [[b"\x22" * 64]], 0
            )
            parsed = parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
            bh = (int(block_height) if block_height is not None else (self.tip - 10)) if confirmed else 0
            self.txs[txid] = {
                "raw_hex": raw_hex, "parsed": parsed, "block_height": bh,
                "fee_sats": 1_000, "nah_alloc": ({1: nah_i} if nah_i > 0 else {}), "input_ops": [],
            }
            op = f"{txid}:{target_vo}"
            rec = {
                "txid": txid, "vout": target_vo, "sats_value": sats_i,
                "spk_bytes": spk_b, "spk_hex": spk_b.hex(),
                "address": spk_bytes_to_p2tr_address(spk_b),
                "nah_amount": nah_i, "block_height": bh,
            }
            self.utxos[op] = dict(rec)
            self.genesis_prevouts[op] = dict(rec)
            return txid, target_vo, op

    def evict_mempool_tx(self, txid):
        tx_l = clean_hex64(txid)
        with self._lock:
            rec = self.txs.get(tx_l)
            if rec is None or int(rec["block_height"]) > 0:
                return False
            for vo_idx in range(len(rec["parsed"]["outputs"])):
                child_sp = self.spends.get(f"{tx_l}:{vo_idx}")
                if child_sp is not None:
                    self.evict_mempool_tx(child_sp["spending_txid"])
            for vo_idx in range(len(rec["parsed"]["outputs"])):
                op_out = f"{tx_l}:{vo_idx}"
                self.utxos.pop(op_out, None)
                self.genesis_prevouts.pop(op_out, None)
            for in_op in rec["input_ops"]:
                self.spends.pop(in_op, None)
                prev = self.genesis_prevouts.get(in_op)
                if prev is not None:
                    self.utxos[in_op] = dict(prev)
            self.txs.pop(tx_l, None)
            return True

    def set_tx_block_height(self, txid, block_height):
        tx_l, bh = clean_hex64(txid), max(0, int(block_height))
        with self._lock:
            rec = self.txs.get(tx_l)
            if rec is None:
                return False
            rec["block_height"] = bh
            for vo_idx in range(len(rec["parsed"]["outputs"])):
                op_out = f"{tx_l}:{vo_idx}"
                if op_out in self.utxos:
                    self.utxos[op_out]["block_height"] = bh
                if op_out in self.genesis_prevouts:
                    self.genesis_prevouts[op_out]["block_height"] = bh
            for in_op in rec["input_ops"]:
                if in_op in self.spends and self.spends[in_op]["spending_txid"] == tx_l:
                    self.spends[in_op]["block_height"] = bh
            return True

    def mine_blocks(self, count=1):
        with self._lock:
            for _ in range(max(0, int(count))):
                self.tip += 1
                for tx_l, rec in list(self.txs.items()):
                    if int(rec["block_height"]) == 0:
                        self.set_tx_block_height(tx_l, self.tip)
            return self.tip

    def get_sync_state(self, force_refresh=False):
        _ = force_refresh
        with self._lock:
            return {
                "synced": bool(self.synced), "btc_tip": self.tip, "nah_tip": self.tip,
                "effective_tip": (self.tip if self.synced else 0), "sync_mode": "SOVEREIGN_NODE",
            }

    def get_fee_estimates(self, force_refresh=False):
        _ = force_refresh
        with self._lock:
            return {**self.feerate_rates, "updated_at": unix_ts()}

    def get_raw_tx_hex(self, txid, height_hint=0):
        _ = height_hint
        with self._lock:
            rec = None if self.l1_outage else self.txs.get(clean_hex64(txid))
            return rec["raw_hex"] if rec is not None else ""

    def get_tx_status(self, txid, height_hint=0):
        _ = height_hint
        with self._lock:
            if self.l1_outage:
                return None
            rec = self.txs.get(clean_hex64(txid))
            if rec is None:
                return tx_status_dict()
            bh = int(rec["block_height"])
            return tx_status_dict(True, bh > 0, bh, (confirmed_depth(bh, self.tip) if bh > 0 else 0))

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        tx_l = clean_hex64(txid)
        if not tx_l:
            return {"unspent": False}
        op = f"{tx_l}:{int(vout)}"
        with self._lock:
            if self.l1_outage:
                return None
            if include_mempool:
                u = self.utxos.get(op)
            else:
                prev, sp = self.genesis_prevouts.get(op), self.spends.get(op)
                is_conf_spent = bool(sp is not None and int(sp["block_height"]) > 0)
                u = prev if (prev is not None and int(prev["block_height"]) > 0 and not is_conf_spent) else None
            if u is None:
                return {"unspent": False}
            bh = int(u["block_height"])
            return {
                "unspent": True, "sats_value": int(u["sats_value"]),
                "spk_hex": u["spk_hex"], "address": u["address"],
                "confirmed": bool(bh > 0), "block_height": bh,
                "confirmations": (confirmed_depth(bh, self.tip) if bh > 0 else 0),
            }

    def get_outpoint_spend(self, txid, vout, height_hint=0):
        _ = height_hint
        tx_l = clean_hex64(txid)
        if not tx_l:
            return {"spent": False, "parent_seen": False}
        op = f"{tx_l}:{int(vout)}"
        with self._lock:
            if self.l1_outage:
                return None
            sp = self.spends.get(op)
            if sp is not None:
                sp_bh = int(sp["block_height"])
                return {
                    "spent": True, "parent_seen": True, "spending_txid": sp["spending_txid"],
                    "confirmed": bool(sp_bh > 0), "block_height": sp_bh,
                }
            return {"spent": False, "parent_seen": (tx_l in self.txs)}

    def lookup_nah_outpoint_raw(self, txid, vout):
        tx_l = clean_hex64(txid)
        if not tx_l:
            return None
        op = f"{tx_l}:{int(vout)}"
        with self._lock:
            if self.l1_outage:
                return None
            prev = self.genesis_prevouts.get(op)
            if prev is None or int(prev["block_height"]) <= 0:
                return None
            sp = self.spends.get(op)
            return {
                "outpoint": op, "address": prev["address"], "nah_amount": int(prev["nah_amount"]),
                "block_height": int(prev["block_height"]),
                "spent_height": (int(sp["block_height"]) if (sp is not None and int(sp["block_height"]) > 0) else None),
            }

    def list_address_utxos_raw(self, address, sat_hints=(), allow_chainstate_scan=True):
        _ = (sat_hints, allow_chainstate_scan)
        clean_a = str(address or "").strip().lower()
        with self._lock:
            if self.l1_outage:
                return None
            return [
                outpoint_dict(
                    u["txid"], u["vout"], sats_value=int(u["sats_value"]), spk_hex=u["spk_hex"],
                    nah_amount=int(u["nah_amount"]), nah_known=(int(u["block_height"]) > 0),
                    confirmed=(int(u["block_height"]) > 0), block_height=int(u["block_height"]),
                    confirmations=(confirmed_depth(int(u["block_height"]), self.tip) if int(u["block_height"]) > 0 else 0),
                )
                for u in self.utxos.values() if u["address"] == clean_a
            ]

    def fetch_address_txs_raw(self, address):
        target_spk = addr_to_p2tr_spk(str(address or "").strip().lower())
        with self._lock:
            if self.l1_outage:
                return []
            return [
                {"txid": tid, "raw_hex": rec["raw_hex"], "block_height": int(rec["block_height"])}
                for tid, rec in self.txs.items()
                if any(bytes(spk) == target_spk for _, spk in rec["parsed"]["outputs"])
            ]

    def broadcast_raw_tx(self, raw_tx_hex):
        clean_h = str(raw_tx_hex or "").strip().lower()
        parsed = parse_raw_segwit_tx(clean_h, consensus_permissive=False)
        txid = parsed["txid"]

        with self._lock:
            if self.reject_next_fee_low:
                self.reject_next_fee_low = False
                return make_broadcast_result(txid, fee_too_low=True, error="mempool min fee not met")
            if txid in self.txs:
                return make_broadcast_result(txid, accepted=True, already_known=True)

            input_ops = [f"{str(it).lower()}:{int(iv)}" for it, iv, _ in parsed["inputs"]]
            conflict_txids, prev_recs = set(), []
            for in_op in input_ops:
                prev = self.genesis_prevouts.get(in_op)
                if prev is None:
                    return make_broadcast_result(txid, conflict=True, error="missingorspent")
                sp = self.spends.get(in_op)
                if sp is not None:
                    if int(sp["block_height"]) > 0:
                        return make_broadcast_result(txid, conflict=True, error="txn-mempool-conflict")
                    conflict_txids.add(sp["spending_txid"])
                elif in_op not in self.utxos:
                    return make_broadcast_result(txid, conflict=True, error="missingorspent")
                prev_recs.append(prev)

            in_sats = sum(int(p["sats_value"]) for p in prev_recs)
            out_sats = sum(int(v) for v, _ in parsed["outputs"])
            if in_sats < out_sats:
                return make_broadcast_result(txid, error="bad-txns-in-belowout")
            new_fee = in_sats - out_sats

            if conflict_txids:
                old_fee = sum(int(self.txs[ct]["fee_sats"]) for ct in conflict_txids if ct in self.txs)
                if new_fee < (old_fee + BIP125_MIN_RBF_DELTA):
                    return make_broadcast_result(txid, conflict=True, error="insufficientfee, rejecting replacement")
                for ct in list(conflict_txids):
                    self.evict_mempool_tx(ct)

            rs = allocate_runestone_nah_outputs(
                parsed["outputs"], input_nah=sum(int(p["nah_amount"]) for p in prev_recs)
            )
            alloc = rs["alloc"] if rs["status"] != "CENOTAPH" else {}

            for in_op in input_ops:
                self.utxos.pop(in_op, None)
                self.spends[in_op] = {"spending_txid": txid, "block_height": 0}

            self.txs[txid] = {
                "raw_hex": clean_h, "parsed": parsed, "block_height": 0,
                "fee_sats": new_fee, "nah_alloc": dict(alloc), "input_ops": input_ops,
            }
            for vo_idx, (val_sats, spk_b) in enumerate(parsed["outputs"]):
                raw_spk = bytes(spk_b)
                if raw_spk.startswith(b"\x6a"):
                    continue
                op_out = f"{txid}:{vo_idx}"
                rec = {
                    "txid": txid, "vout": vo_idx, "sats_value": int(val_sats),
                    "spk_bytes": raw_spk, "spk_hex": raw_spk.hex(),
                    "address": spk_bytes_to_p2tr_address(raw_spk),
                    "nah_amount": int(alloc.get(vo_idx, 0)), "block_height": 0,
                }
                self.utxos[op_out] = dict(rec)
                self.genesis_prevouts[op_out] = dict(rec)

            return make_broadcast_result(txid, accepted=True)

    def broadcast_1p1c_package(self, parent_hex, child_hex):
        r_p = self.broadcast_raw_tx(parent_hex)
        if not r_p["accepted"]:
            return make_package_result(False, error=r_p["error"])
        r_c = self.broadcast_raw_tx(child_hex)
        return make_package_result(r_c["accepted"], error=r_c["error"])

    def fetch_peer_json(self, station_url, path, timeout=6.0):
        _ = timeout
        base = str(station_url or "").strip().rstrip("/")
        with self._lock:
            peer = self.peer_banks.get(base)
            lat = float(self.peer_latencies.get(base, 1.25))
        if peer is None:
            raise PeerHttpError(f"Mock peer {base} unreachable")
        parts = urllib.parse.urlsplit(path)
        clean_p = parts.path.rstrip("/")
        if clean_p in ("/station/v1/info", "/info"):
            return json.loads(compact_json(peer.get_station_info())), lat
        if clean_p == "/station/v1/peers":
            return json.loads(compact_json(peer.list_peers(parse_http_query_dict(parts.query)))), lat
        raise PeerHttpError(f"Unsupported mock peer GET {clean_p}")

    def post_peer_json(self, station_url, path, payload_dict, timeout=6.0):
        _ = timeout
        base = str(station_url or "").strip().rstrip("/")
        with self._lock:
            peer = self.peer_banks.get(base)
            lat = float(self.peer_latencies.get(base, 1.25))
        if peer is None:
            raise PeerHttpError(f"Mock peer {base} unreachable")
        if urllib.parse.urlsplit(path).path.rstrip("/") == "/station/v1/peers/announce":
            return json.loads(compact_json(peer.announce_peer(payload_dict, client_ip="198.51.100.25"))), lat
        raise PeerHttpError(f"Unsupported mock peer POST {path}")


class _Client2of2Helper:
    """Drives client-side BIP-327 MuSig2 nonces, partial signatures & Shachain secrets."""

    def __init__(self, bank, user_priv32, label="client"):
        self.bank = bank
        self.priv32 = bytes(user_priv32)
        self.pk32 = xonly_pubkey_from_priv(self.priv32)
        self.address = encode_bech32m_p2tr(self.pk32)
        self.rev_seed = sha256(f"client_rev_seed|{label}".encode("utf-8"))

    def rev_pair(self, cid_tag, state_num):
        return derive_station_rev_pair(self.rev_seed, cid_tag, state_num)

    def _cosign_state0_bundle(self, prep, sec_u, sec_s):
        st_pk = self.bank.channel_pubkey32
        tx_u0, tx_s0 = prep["state0"]["tx_user"], prep["state0"]["tx_station"]
        sh_u0, agg_u0 = bytes.fromhex(tx_u0["sighash_hex"]), bytes.fromhex(tx_u0["aggnonce66_hex"])
        agg_pk, _, s_u0 = musig2_partial_sign_buf(sh_u0, self.priv32, sec_u, agg_u0, self.pk32, st_pk)
        s_st_u0 = int.from_bytes(bytes.fromhex(tx_u0["station_partial_sig_hex"]), "big")
        sig_u64 = musig2_partial_sig_agg(s_u0, s_st_u0, agg_u0, agg_pk, sh_u0)

        sh_s0, agg_s0 = bytes.fromhex(tx_s0["sighash_hex"]), bytes.fromhex(tx_s0["aggnonce66_hex"])
        _, _, s_s0 = musig2_partial_sign_buf(sh_s0, self.priv32, sec_s, agg_s0, self.pk32, st_pk)
        return sig_u64.hex(), scalar_hex32(s_s0)

    def open_dual_channel(self, user_nah, grant_nah, funding_sats, fee_sats, funding_ops):
        st_pk = self.bank.channel_pubkey32
        _, u_rev0_pub = self.rev_pair("pending_open", 0)
        sec_u, pub_u = musig2_nonce_gen_buf(self.priv32, b"open0_u", st_pk)
        sec_s, pub_s = musig2_nonce_gen_buf(self.priv32, b"open0_s", st_pk)
        funding_tok = f"{int(fee_sats)}|{','.join(funding_ops)}"
        prep = self.bank.prepare_channel_open({
            "user_address": self.address, "user_nah": int(user_nah),
            "inbound_grant_nah": int(grant_nah), "funding_sats": int(funding_sats),
            "fee_sats": int(fee_sats), "user_funding_outpoints": list(funding_ops),
            "initial_user_revocation_pubkey_hex": u_rev0_pub.hex(),
            "user_pubnonce_tx_user_hex": pub_u.hex(),
            "user_pubnonce_tx_station_hex": pub_s.hex(),
            **_sign_auth(
                self.priv32, st_pk, "open_prep",
                self.address, int(user_nah), int(grant_nah), int(funding_sats),
                funding_tok, u_rev0_pub.hex(), pub_u.hex(), pub_s.hex(),
            ),
        })
        cid = prep["channel_id"]
        sig_u_hex, s_s0_hex = self._cosign_state0_bundle(prep, sec_u, sec_s)
        u_f_sigs = [
            schnorr_sign(bytes.fromhex(sh_h), self.priv32).hex()
            for sh_h in prep["dual_funding_tx"]["sighashes_user"]
        ]
        conf = self.bank.confirm_channel_open({
            "channel_id": cid,
            "signed_tx_user_sig64_hex": sig_u_hex,
            "user_partial_sig_tx_station_hex": s_s0_hex,
            "user_funding_sigs_hex": u_f_sigs,
            **_sign_auth(self.priv32, st_pk, "open_conf", cid, sig_u_hex, s_s0_hex),
        })
        return cid, prep, conf

    def prepare_step_ctx(self, cid, cur_state_num, new_u_nah, new_st_nah, htlc_dict=None):
        st_pk = self.bank.channel_pubkey32
        prev_rev_sec, _ = self.rev_pair("pending_open" if int(cur_state_num) == 0 else cid, int(cur_state_num))
        _, next_rev_pub = self.rev_pair(cid, int(cur_state_num) + 1)

        prev = self.bank.preview_channel_step({
            "channel_id": cid,
            "next_user_revocation_pubkey_hex": next_rev_pub.hex(),
            "user_nah": int(new_u_nah),
            "station_nah": int(new_st_nah),
            "htlc": htlc_dict,
        })
        sh_u, sh_s = bytes.fromhex(prev["sighash_tx_user_hex"]), bytes.fromhex(prev["sighash_tx_station_hex"])
        sec_u, pub_u = musig2_nonce_gen_buf(self.priv32, sh_u, st_pk)
        sec_s, pub_s = musig2_nonce_gen_buf(self.priv32, sh_s, st_pk)
        next_num = int(prev["next_state_num"])

        sess = self.bank.create_channel_session({
            "purpose": "STATE_STEP", "channel_id": cid, "next_state_num": next_num,
            "sighash_tx_user_hex": sh_u.hex(), "sighash_tx_station_hex": sh_s.hex(),
            "user_pubnonce_tx_user_hex": pub_u.hex(), "user_pubnonce_tx_station_hex": pub_s.hex(),
            **_sign_auth(
                self.priv32, st_pk, "session", "STATE_STEP",
                cid, next_num, sh_u.hex(), sh_s.hex(), pub_u.hex(), pub_s.hex(),
            ),
        })
        _, _, s_u_txu = musig2_partial_sign_buf(
            sh_u, self.priv32, sec_u, bytes.fromhex(sess["tx_user"]["aggnonce66_hex"]), self.pk32, st_pk
        )
        _, _, s_u_txs = musig2_partial_sign_buf(
            sh_s, self.priv32, sec_s, bytes.fromhex(sess["tx_station"]["aggnonce66_hex"]), self.pk32, st_pk
        )
        return {
            "session_id": sess["session_id"],
            "channel_id": cid,
            "prev_user_revocation_secret_hex": prev_rev_sec.hex(),
            "next_user_revocation_pubkey_hex": next_rev_pub.hex(),
            "user_partial_sig_tx_user_hex": scalar_hex32(s_u_txu),
            "user_partial_sig_tx_station_hex": scalar_hex32(s_u_txs),
        }

    def cosign_single_2of2_session(self, purpose, target_id, sighash_hex, channel_id="", extra_body=None):
        st_pk = self.bank.channel_pubkey32
        sh32 = bytes.fromhex(sighash_hex)
        sec_n, pub_n = musig2_nonce_gen_buf(self.priv32, sh32, st_pk)
        req = {
            "purpose": purpose, "target_sighash_hex": sh32.hex(), "user_pubnonce66_hex": pub_n.hex(),
            **(extra_body or {}),
            **_sign_auth(self.priv32, st_pk, "session", purpose, target_id, sh32.hex(), pub_n.hex()),
        }
        if channel_id:
            req["channel_id"] = channel_id
        sess = self.bank.create_channel_session(req)
        _, _, s_u = musig2_partial_sign_buf(
            sh32, self.priv32, sec_n, bytes.fromhex(sess["aggnonce66_hex"]), self.pk32, st_pk
        )
        return sess["session_id"], scalar_hex32(s_u)


def _make_memory_bank(chain, *, cold_addr="", public_url="", master_seed=b"\x77" * 32, **cfg_kw):
    cfg = StationConfig(
        station_db_path=":memory:", station_key_path="",
        cold_address=(cold_addr or _det_wallet("default_cold_target")[2]),
        public_url=public_url, allow_loopback_peers=True, **cfg_kw,
    )
    bank = StationBank(
        cfg, db=StationDB(":memory:", cfg=cfg), node=chain,
        master32=master_seed, start_daemons=False, quiet=True,
    )
    bank._owns_db = True
    if public_url:
        chain.register_peer_bank(public_url, bank)
    return bank


def _fund_bank_vault(bank, chain, *, nah_packets=(400_000_000, 400_000_000), sat_coins=(120_000, 120_000)):
    for amt in nah_packets:
        chain.mint_utxo(bank.vault_address, INTERNAL_CARRIER_SATS, nah_amount=int(amt), confirmed=True)
    for sats in sat_coins:
        chain.mint_utxo(bank.vault_address, int(sats), nah_amount=0, confirmed=True)
    bank.worker.sync_vault_and_prune(now_ts=unix_ts())


# ==============================================================================
# 6-STAGE VERIFICATION SUITE (EXACTLY 6 UNITTEST STAGES REQUIRED BY CI)
# ==============================================================================
class NahBackVerificationSuite(unittest.TestCase):
    """Concise 6-stage pure-stdlib verification suite for nah Micro-Bank Station v8.0."""

    def test_stage1_cryptography_runestones_musig2_and_commitments(self):
        self.assertEqual((STATION_VERSION, PROTOCOL_TAG_V, SQLITE_SCHEMA_VERSION), ("8.0", "v80", 800))
        self.assertEqual((RUNE_BLOCK, RUNE_TX, NAH_RUNE_SPACED_NAME), (nah_core.NAH_BLOCK, nah_core.NAH_TX, nah_core.NAH_RUNE_NAME))

        with tempfile.TemporaryDirectory() as tmp:
            kp = os.path.join(tmp, "nah_station.key")
            raw_m = bytearray(secrets.token_bytes(32))
            write_raw_master_key32(kp, raw_m, exclusive=True)
            loaded_m = read_raw_master_key32(kp)
            self.assertEqual(bytes(loaded_m), bytes(raw_m))
            zero_wipe_bytes(raw_m, loaded_m)
            self.assertEqual(raw_m, bytearray(32))
            sym_p = os.path.join(tmp, "evil_link.key")
            os.symlink(kp, sym_p)
            with self.assertRaises(ValueError):
                assert_not_symlink(sym_p)

        a_priv, a_pk, a_addr, a_spk = _det_wallet("stage1_alice")
        b_priv, b_pk, _, _ = _det_wallet("stage1_bob")
        st_priv, st_pk, _, _ = _det_wallet("stage1_station")
        _, v_pk, _, v_spk = _det_wallet("stage1_vault")

        self.assertEqual((decode_p2tr_address(a_addr), spk_bytes_to_p2tr_address(a_spk)), (a_pk, a_addr))
        msg32 = sha256(b"satoshi_audit_v80")
        sig64 = schnorr_sign(msg32, a_priv)
        self.assertTrue(schnorr_verify(msg32, a_pk, sig64) and not schnorr_verify(msg32, b_pk, sig64))

        s_ins, s_outs = [("11" * 32, 0, 1_000, a_spk, 0xFFFFFFFD)], [(600, a_spk)]
        self.assertEqual(
            serialize_tx_with_vsize(2, s_ins, s_outs, [[sig64]], 0),
            (*serialize_tx(2, s_ins, s_outs, [[sig64]], 0), compute_tx_vsize(2, s_ins, s_outs, [[sig64]], 0)),
        )

        # BIP-327 MuSig2, nonce replay ring, session wiping & 48-bit Shachain
        q_ab, par_ab, _, _ = musig2_key_agg(a_pk, b_pk)
        self.assertEqual((q_ab, par_ab), musig2_key_agg(b_pk, a_pk)[:2])
        sec_a, pub_a = musig2_nonce_gen_buf(a_priv, msg32, b_pk)
        sec_b, pub_b = musig2_nonce_gen_buf(b_priv, msg32, a_pk)
        ring = ScopedNonceReplayRing(max_entries=256)
        ring.register(a_pk, pub_a)
        with self.assertRaises(ValueError):
            ring.register(a_pk, pub_a)

        agg_n = musig2_nonce_agg(pub_a, pub_b)
        _, _, s_a = musig2_partial_sign_buf(msg32, a_priv, sec_a, agg_n, a_pk, b_pk)
        _, _, s_b = musig2_partial_sign_buf(msg32, b_priv, sec_b, agg_n, b_pk, a_pk)
        self.assertEqual(sec_a, bytearray(64))
        self.assertTrue(musig2_partial_verify(s_a, pub_a, a_pk, b_pk, agg_n, msg32))
        self.assertTrue(schnorr_verify(msg32, q_ab, musig2_partial_sig_agg(s_a, s_b, agg_n, q_ab, msg32)))

        pool, sess_sec = MuSigSessionPool(max_sessions=64, ttl_sec=30.0), bytearray(b"\x55" * 64)
        pool.put("sid1", "COOP_CLOSE", {"secnonce64": sess_sec})
        pool.wipe_entry(pool.pop("sid1", "COOP_CLOSE"))
        self.assertEqual(sess_sec, bytearray(64))

        rev_seed = sha256(b"shachain_test_seed")
        exported = export_station_revocation_history(rev_seed, "aa" * 16, 2_049)
        for idx in (0, 511, 2_048):
            self.assertEqual(recover_shachain_revocation_secret(exported, idx), derive_station_rev_pair(rev_seed, "aa" * 16, idx)[0])

        # 7-way 85.3T L1/L2 Runestone parity (<= 83 bytes), cenotaph burn guard & L1 beacon
        amts7 = split_even_with_lead_remainder(MAX_CIRCULATING_NAHS, MAX_SPLIT_PACKETS)
        rs7 = build_nah_runestone_spk([(amt, idx + 1) for idx, amt in enumerate(amts7)], 8)
        self.assertLessEqual(len(rs7), MAX_OP_RETURN_RELAY_BYTES)
        outs7 = [(0, rs7)] + [(INTERNAL_CARRIER_SATS, v_spk) for _ in range(7)]
        l1_edicts, _, l1_etch = nah_core.parse_runestone(nah_core.extract_runestone([spk for _, spk in outs7]), 8, 1)
        self.assertIsNone(l1_etch)
        self.assertEqual(l1_edicts, [(RUNE_BLOCK, RUNE_TX, amt, idx + 1) for idx, amt in enumerate(amts7)])
        self.assertTrue(verify_nah_conservation_gate(outs7, MAX_CIRCULATING_NAHS, internal_spk=v_spk))
        with self.assertRaises(ValueError):
            verify_nah_conservation_gate([(0, b"\x6a\x5d\x02\x02\x08"), (EXTERNAL_CARRIER_SATS, a_spk)], 1_000)
        self.assertEqual(extract_l1_beacon_station_url(build_l1_beacon_opret_spk(_HTTPS_EX)), _HTTPS_EX)

        # Mirrored v3 TRUC commitments, 36-block holder HTLC CSV & 0-wait breach sweep
        u_rev_sec, u_rev_pub = derive_station_rev_pair(rev_seed, "u_rev", 0)
        _, st_rev_pub = derive_station_rev_pair(rev_seed, "st_rev", 0)
        ph32 = sha256(b"stage1_preimage_32_bytes________")
        pair = build_mirrored_commitments(
            "11" * 32, 0, 12_000, a_pk, st_pk, v_pk, u_rev_pub, st_rev_pub, 10_000_000, 5_000_000,
            htlc_spec={"direction": "USER_TO_STATION", "amount_nah": 2_000_000, "payment_hash32": ph32, "cltv_expiry": 952_500},
        )
        tx_u, tx_s = pair["tx_user"], pair["tx_station"]
        self.assertEqual((tx_u["version"], tx_u["outputs"][tx_u["p2a_vout"]]), (TRUC_TX_VERSION, (P2A_ANCHOR_SATS, P2A_SPK)))
        self.assertEqual((tx_u["htlc_meta"]["timeout_csv_blocks"], tx_s["htlc_meta"]["claim_csv_blocks"]), (HTLC_HOLDER_CSV_BLOCKS, HTLC_HOLDER_CSV_BLOCKS))

        dm, hm = tx_u["delayed_meta"], tx_u["htlc_meta"]
        pen = build_breach_penalty_sweep_tx(
            tx_u["txid"],
            [
                {"vout": dm["vout"], "sats": dm["sats"], "nah_amount": dm["nah_amount"], "spk_hex": dm["spk"].hex(), "merkle_root_hex": dm["merkle_root"].hex()},
                {"vout": hm["vout"], "sats": hm["sats"], "nah_amount": hm["nah_amount"], "spk_hex": hm["spk"].hex(), "merkle_root_hex": hm["merkle_root"].hex()},
            ],
            st_priv, u_rev_sec, v_pk, 2.0, parent_confirmed=False,
        )
        self.assertEqual((pen["nah_output"]["nah_amount"], scan_raw_tx_outspends(pen["raw_hex"])[0]), (12_000_000, pen["txid"]))

    def test_stage2_mvcc_por_tree_wal_sqlite_and_treasury_planners(self):
        st_priv, st_pk, _, _ = _det_wallet("stage2_station")
        v_priv, _, v_addr, _ = _det_wallet("stage2_vault")
        _, cold_pk, cold_addr, _ = _det_wallet("stage2_cold")
        u1_addr, u2_addr, u3_addr = (_det_wallet(f"stage2_u{i}")[2] for i in (1, 2, 3))
        rev_seed, now_ts = sha256(b"stage2_por_seed"), unix_ts()

        tree = IncrementalPorMerkleTree(
            rev_seed, st_priv, v_addr, initial_map={}, root_ts=now_ts,
            initial_seq=1, vault_priv32=v_priv, public_url=_HTTPS_EX,
        )
        try:
            empty_meta = tree.root_metadata(root_ts=now_ts)
            self.assertEqual(verify_por_root_envelope(empty_meta, st_pk, v_addr, require_vault_bind=True, public_url=_HTTPS_EX, now_ts=now_ts)[1], 0)
            self.assertTrue(verify_por_merkle_sum_proof(tree.extract_proof(u1_addr, root_ts=now_ts), u1_addr, st_pk, v_addr, expected_liability_nah=0, require_vault_bind=True, public_url=_HTTPS_EX, now_ts=now_ts))

            for bad_liab, bad_cnt in ((50, 0), (1, 2)):
                forged_sig = schnorr_sign(compute_por_root_digest(v_addr, empty_meta["por_root_hex"], bad_liab, bad_cnt, now_ts), st_priv).hex()
                with self.assertRaises(ValueError):
                    verify_por_root_envelope({**empty_meta, "por_total_liabilities_nah": bad_liab, "por_leaf_count": bad_cnt, "por_sig_hex": forged_sig}, st_pk, v_addr, now_ts=now_ts)

            tree.stage_updates({u1_addr: 12_500_000, u2_addr: 37_500_000}, next_seq=2)
            tree.commit_staged(2)
            p_u1 = tree.extract_proof(u1_addr, root_ts=now_ts)
            self.assertTrue(verify_por_merkle_sum_proof(p_u1, u1_addr, st_pk, v_addr, expected_liability_nah=12_500_000, require_vault_bind=True, public_url=_HTTPS_EX, now_ts=now_ts))
            self.assertTrue(verify_por_merkle_sum_proof(tree.extract_proof(u3_addr, root_ts=now_ts), u3_addr, st_pk, v_addr, expected_liability_nah=0, require_vault_bind=True, public_url=_HTTPS_EX, now_ts=now_ts))
            self.assertFalse(verify_por_merkle_sum_proof(dict(p_u1, liability_nah=12_500_001), u1_addr, st_pk, v_addr, now_ts=now_ts))

            tree.stage_updates({u1_addr: 0, u2_addr: 40_000_000}, next_seq=3)
            tree.commit_staged(3)
            self.assertEqual((tree.find_seq_matching_account(u1_addr, 12_500_000), tree.find_seq_matching_total(40_000_000)), (2, 3))
        finally:
            tree.close()

        with tempfile.TemporaryDirectory() as tmp:
            db_p = os.path.join(tmp, "stage2_wal.sqlite")
            cfg = StationConfig(
                station_db_path=db_p, station_key_path="", cold_address=cold_addr,
                target_vault_packets=4, target_sat_utxos=3,
                vault_keep_nahs=100_000_000, cold_sweep_min_nahs=50_000_000,
                vault_keep_sats=60_000, cold_sweep_min_sats=25_000,
            )
            with contextlib.closing(StationDB(db_p, cfg=cfg)) as sdb:
                sdb.init_por_tree(rev_seed, st_priv, v_addr, vault_priv32=v_priv)
                if os.name == "posix":
                    with self.assertRaises(ValueError):
                        StationDB(db_p, cfg=cfg)
                with sdb.write_tx() as cur:
                    sdb.credit_pocket_balance_db(cur, u1_addr, 5_000_000, cfg, now_ts)
                    sdb.credit_pocket_balance_db(cur, u2_addr, 8_000_000, cfg, now_ts)
                    sdb.debit_pocket_balance_db(cur, u1_addr, 5_000_000, cfg, now_ts, bump_nonce=True)
                with sdb.read_cursor() as rcur:
                    self.assertEqual((sdb.nonzero_pockets_count(rcur), sdb.total_pocket_liabilities(rcur)), (1, 8_000_000))

            with contextlib.closing(open_readonly_sqlite_conn(db_p)) as ro_c:
                self.assertEqual(ro_c.execute("PRAGMA user_version").fetchone()[0], SQLITE_SCHEMA_VERSION)

            lump_v = [outpoint_dict("21" * 32, 1, nah_amount=600_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1)]
            big_s = [outpoint_dict("22" * 32, 0, sats_value=150_000, confirmed_l1=1)]
            self.assertEqual(plan_next_treasury_upkeep(lump_v, big_s, 8_000_000, 0, 2.0, cfg, v_priv)[0], "SPLIT")

            split_v = [outpoint_dict(f"{30 + i:02d}" * 32, 1, nah_amount=150_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1) for i in range(4)]
            self.assertEqual(plan_next_treasury_upkeep(split_v, big_s, 8_000_000, 0, 2.0, cfg, v_priv)[0], "SAT_FANOUT")

            frag_v = [outpoint_dict(f"{40 + i:02d}" * 32, 1, nah_amount=25_000_000, sats_value=2_000, confirmed_l1=1) for i in range(6)]
            fan_s = [outpoint_dict(f"{50 + i:02d}" * 32, 0, sats_value=50_000, confirmed_l1=1) for i in range(3)]
            self.assertEqual(plan_next_treasury_upkeep(frag_v, fan_s, 8_000_000, 0, 2.0, cfg, v_priv)[0], "CONSOLIDATE")

            kind4, plan4, _ = plan_next_treasury_upkeep(split_v, fan_s, 8_000_000, 0, 2.0, cfg, v_priv)
            self.assertEqual((kind4, plan4["swept_nah"]), ("COLD_SWEEP", 492_000_000))
            evac_plan, _ = plan_evacuation_sweep_batch(split_v, fan_s, 8_000_000, 0, 2.0, v_priv, cold_pk)
            self.assertEqual((evac_plan["swept_nah"], evac_plan["nah_change_output"]["nah_amount"]), (592_000_000, 8_000_000))

    def test_stage3_sovereign_node_and_cloud_explorer_failover_safety(self):
        v_priv, _, v_addr, v_spk = _det_wallet("stage3_vault")
        u_priv, _, u_addr, u_spk = _det_wallet("stage3_user")
        bhash_tip, bhash_conf = sha256d(b"stage3_tip_950050").hex(), sha256d(b"stage3_blk_950040").hex()
        exp_auth = "Basic " + base64.b64encode(b"__cookie__:stage3_secret").decode("ascii")

        nah_txid, nah_raw = serialize_tx(
            2, [("aa" * 32, 0, 1_000, u_spk, 0xFFFFFFFD)],
            [(0, build_nah_runestone_spk([(50_000_000, 1)], 2)), (INTERNAL_CARRIER_SATS, u_spk)],
            [[b"\x11" * 64]], 0,
        )
        sat_txid, sat_raw = serialize_tx(
            2, [("bb" * 32, 0, 25_000, u_spk, 0xFFFFFFFD)], [(20_000, u_spk)], [[b"\x22" * 64]], 0
        )
        mp_spend_txid, mp_spend_raw = _sign_single_p2tr_spend_tx(sat_txid, 0, 20_000, u_priv, [(19_000, v_spk)])
        dummy_prefix = (
            (2).to_bytes(4, "little")
            + b"\x01" + (b"\x91" * 32) + (0).to_bytes(4, "little") + b"\x00\xfd\xff\xff\xff"
            + b"\x01" + (1_000).to_bytes(8, "little") + bytes([len(u_spk)]) + u_spk
        )
        mp_dummy_raws = {
            sha256d(raw_b)[::-1].hex(): raw_b.hex()
            for idx in range(1, 301)
            for raw_b in (dummy_prefix + idx.to_bytes(4, "little"),)
        }
        mp_spend_active, rpc_down = [False], [False]

        def _dispatch_rpc_one(req):
            m, p = req["method"], (req.get("params") or [])
            res, err = None, None
            if m == "getblockchaininfo":
                res = {"blocks": 950050, "headers": 950050, "initialblockdownload": False}
            elif m == "getblockhash":
                res = bhash_tip if int(p[0]) == 950050 else bhash_conf
            elif m == "getblockheader":
                res = {"height": (950050 if str(p[0]).lower() == bhash_tip else 950040)}
            elif m == "getmempoolinfo":
                res = {"mempoolminfee": "0.00001000", "minrelaytxfee": "0.00000100"}
            elif m == "estimatesmartfee":
                res = {"feerate": "0.00002500"}
            elif m == "getmempoolentry":
                err = {"code": -5, "message": "Transaction not in mempool"}
            elif m == "getrawmempool":
                res = list(mp_dummy_raws) + ([mp_spend_txid] if mp_spend_active[0] else [])
            elif m == "gettxout":
                op = f"{str(p[0]).lower()}:{int(p[1])}"
                inc_mp = bool(p[2]) if len(p) > 2 else True
                if op == f"{nah_txid}:1":
                    res = {"value": "0.00000330", "confirmations": 11, "bestblock": bhash_tip, "scriptPubKey": {"hex": u_spk.hex(), "address": u_addr}}
                elif op == f"{sat_txid}:0" and not (mp_spend_active[0] and inc_mp):
                    res = {"value": "0.00020000", "confirmations": 11, "bestblock": bhash_tip, "scriptPubKey": {"hex": u_spk.hex(), "address": u_addr}}
            elif m == "scantxoutset":
                res = {
                    "success": True, "bestblock": bhash_tip,
                    "unspents": [
                        {"txid": nah_txid, "vout": 1, "amount": "0.00000330", "height": 950040},
                        {"txid": sat_txid, "vout": 0, "amount": "0.00020000", "height": 950040},
                    ],
                }
            elif m == "getrawtransaction":
                tx_q, verbose = str(p[0]).lower(), bool(len(p) > 1 and p[1])
                if tx_q in (nah_txid, sat_txid):
                    raw_h = nah_raw if tx_q == nah_txid else sat_raw
                    res = {"txid": tx_q, "hex": raw_h, "confirmations": 11, "blockhash": bhash_conf} if verbose else raw_h
                elif tx_q == mp_spend_txid and mp_spend_active[0]:
                    res = {"txid": tx_q, "hex": mp_spend_raw} if verbose else mp_spend_raw
                elif tx_q in mp_dummy_raws and not verbose:
                    res = mp_dummy_raws[tx_q]
                else:
                    err = {"code": -5, "message": "No such mempool transaction"}
            elif m == "submitpackage":
                res = {"package_msg": "success", "tx-results": {"a": {}, "b": {}}}
            return {"result": res, "error": err, "id": req.get("id")}

        class _SovereignRpcHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                if rpc_down[0]:
                    self.send_response(503)
                    self.send_header("Content-Length", "11")
                    self.end_headers()
                    self.wfile.write(b"unavailable")
                    return
                if self.headers.get("Authorization") != exp_auth:
                    self.send_response(401)
                    self.end_headers()
                    return
                req_json = json.loads(self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8"))
                out_obj = [_dispatch_rpc_one(r) for r in req_json] if isinstance(req_json, list) else _dispatch_rpc_one(req_json)
                body = compact_json(out_obj).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        rpc_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SovereignRpcHandler)
        threading.Thread(target=rpc_srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                nah_db, ck_p = os.path.join(tmp, "nah_core_v22.sqlite"), os.path.join(tmp, ".cookie")
                with contextlib.closing(sqlite3.connect(nah_db)) as nc:
                    nc.executescript(f"""
                        CREATE TABLE nah_meta (id INTEGER PRIMARY KEY CHECK (id = 1), etch_txid TEXT, rune_name TEXT, premine INTEGER, divisibility INTEGER, symbol TEXT, mintable INTEGER);
                        INSERT INTO nah_meta VALUES (1, '{"00" * 32}', '{NAH_RUNE_SPACED_NAME}', 148300000000000, 0, 'NAH', 0);
                        CREATE TABLE nah_utxos (outpoint TEXT PRIMARY KEY, address TEXT, amount INTEGER, created_height INTEGER, spent_height INTEGER DEFAULT NULL);
                        INSERT INTO nah_utxos VALUES ('{nah_txid}:1', '{u_addr}', 50000000, 950040, NULL);
                        CREATE TABLE indexed_blocks (height INTEGER PRIMARY KEY, block_hash TEXT);
                        INSERT INTO indexed_blocks VALUES (950040, '{bhash_conf}');
                        INSERT INTO indexed_blocks VALUES (950050, '{bhash_tip}');
                    """)
                    nc.commit()
                with open(ck_p, "w", encoding="utf-8") as f:
                    f.write("__cookie__:stage3_secret\n")

                sov_cfg = StationConfig(
                    station_db_path=":memory:", station_key_path="", nah_core_db=nah_db,
                    btc_rpc_url=f"{_HTTP_LOOP}:{rpc_srv.server_port}", btc_rpc_cookie=ck_p,
                    explorer_api="none", fallback_mempool_api="none",
                )
                with contextlib.closing(StationNodeClient(sov_cfg)) as s_node:
                    self.assertEqual((s_node.is_indexer_synced(), s_node.sync_mode), (True, "SOVEREIGN_NODE"))
                    coins = s_node.list_verified_wallet_coins(u_addr)
                    self.assertEqual((coins["nah_coins"][0]["nah_amount"], len(coins["btc_fee_coins"])), (50_000_000, 1))
                    with self.assertRaises(ValueError):
                        s_node.verify_user_pure_btc_inputs(u_addr, [f"{nah_txid}:1"])
                    self.assertEqual(s_node.verify_user_pure_btc_inputs(u_addr, [f"{sat_txid}:0"])[0]["sats_value"], 20_000)
                    self.assertTrue(s_node.broadcast_1p1c_package(nah_raw, sat_raw)["accepted"])

                    s_node.get_sync_state(force_refresh=True)
                    rpc_down[0] = True
                    try:
                        self.assertIsNone(s_node.list_address_utxos_raw(u_addr, allow_chainstate_scan=False))
                        with self.assertRaises(SyncBackendError):
                            s_node.verify_peer_vault_bond(u_addr)
                    finally:
                        rpc_down[0] = False
                        s_node.get_sync_state(force_refresh=True)

                    mp_spend_active[0] = True
                    sp_mp = s_node.get_outpoint_spend(sat_txid, 0)
                    self.assertEqual((sp_mp["spent"], sp_mp["confirmed"], sp_mp["spending_txid"]), (True, False, mp_spend_txid))
                    mp_spend_active[0] = False
                    s_node._local_rpc._mp_last_sync_mono = 0.0
                    self.assertFalse(s_node.get_outpoint_spend(sat_txid, 0)["spent"])

                    with contextlib.closing(sqlite3.connect(nah_db)) as nc:
                        nc.execute("UPDATE indexed_blocks SET block_hash = ? WHERE height = 950050", ("ff" * 32,))
                        nc.commit()
                    self.assertFalse(s_node.get_sync_state(force_refresh=True)["synced"])
        finally:
            rpc_srv.shutdown()
            rpc_srv.server_close()

        # Cloud Explorer fail-closed /outspend 404 & FALLBACK_MEMPOOL_API failover
        tx_mempool, tx_broken, tx_spender = "cc" * 32, "dd" * 32, "ee" * 32
        common_routes = {
            "/blocks/tip/height": ("text/plain", b"950050"),
            "/nah/status": ("application/json", b'{"synced_height":950050}'),
            f"/tx/{tx_broken}": ("application/json", compact_json({"txid": tx_broken, "status": {"confirmed": True, "block_height": 950040}, "vout": [{"value": 15000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}]}).encode("utf-8")),
        }
        fallback_routes = {
            **common_routes,
            f"/tx/{tx_mempool}": ("application/json", compact_json({"txid": tx_mempool, "status": {"confirmed": False}, "vout": [{"value": 9000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}, {"value": 4000, "scriptpubkey": v_spk.hex(), "scriptpubkey_address": v_addr}]}).encode("utf-8")),
            f"/tx/{tx_mempool}/outspend/0": ("application/json", b'{"spent":false}'),
            f"/tx/{tx_mempool}/outspend/1": ("application/json", compact_json({"spent": True, "txid": tx_spender, "status": {"confirmed": False}}).encode("utf-8")),
        }

        def _make_exp_handler(routes):
            class _ExpHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    return

                def do_GET(self):
                    hit = routes.get(self.path.split("?", 1)[0])
                    code, (ctype, body) = (200, hit) if hit is not None else (404, ("application/json", b'{"error":"not found"}'))
                    self.send_response(code)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
            return _ExpHandler

        exp1 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_exp_handler(common_routes))
        exp2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_exp_handler(fallback_routes))
        threading.Thread(target=exp1.serve_forever, daemon=True).start()
        threading.Thread(target=exp2.serve_forever, daemon=True).start()
        try:
            cloud_cfg = StationConfig(
                station_db_path=":memory:", station_key_path="",
                explorer_api=f"{_HTTP_LOOP}:{exp1.server_port}",
                fallback_mempool_api=f"{_HTTP_LOOP}:{exp2.server_port}",
            )
            with contextlib.closing(StationNodeClient(cloud_cfg)) as c_node:
                self.assertEqual(c_node.get_live_outpoint(tx_mempool, 0)["sats_value"], 9_000)
                self.assertEqual(c_node.get_outpoint_spend(tx_mempool, 1)["spending_txid"], tx_spender)
                self.assertIsNone(c_node.get_live_outpoint(tx_broken, 0))
                self.assertIsNone(c_node.get_outpoint_spend(tx_broken, 0))
        finally:
            exp1.shutdown()
            exp1.server_close()
            exp2.shutdown()
            exp2.server_close()

        # 4-Hop Peer Vault Bond Auditor
        chain = _MockBitcoinChain()
        cur_tx, cur_vo, _ = chain.mint_utxo(v_addr, 90_000, nah_amount=300_000_000, confirmed=True)
        cur_sats = 90_000
        for _ in range(3):
            cur_sats -= 500
            cur_tx, raw_hop = _sign_single_p2tr_spend_tx(
                cur_tx, cur_vo, cur_sats + 500, v_priv,
                [(0, build_nah_runestone_spk([(300_000_000, 1)], 2)), (cur_sats, v_spk)],
            )
            self.assertTrue(chain.broadcast_raw_tx(raw_hop)["accepted"])
            cur_vo = 1
        ext_tx, ext_vo, _ = chain.mint_utxo(u_addr, 10_000, nah_amount=999_000_000, confirmed=False)
        _, raw_ext = _sign_single_p2tr_spend_tx(
            ext_tx, ext_vo, 10_000, u_priv, [(0, build_nah_runestone_spk([(999_000_000, 1)], 2)), (8_000, v_spk)]
        )
        self.assertTrue(chain.broadcast_raw_tx(raw_ext)["accepted"])
        bond_res = chain.verify_peer_vault_bond(v_addr, bond_utxo_hints=[f"{cur_tx}:{cur_vo}"])
        self.assertEqual((bond_res["confirmed_bond_nahs"], bond_res["confirmed_bond_sats"]), (300_000_000, cur_sats))

    def test_stage4_tier1_pockets_deposits_htlcs_and_l1_withdrawals(self):
        chain = _MockBitcoinChain()
        a_priv, _, a_addr, _ = _det_wallet("stage4_alice")
        b_priv, _, b_addr, b_spk = _det_wallet("stage4_bob")
        z_priv, _, z_addr, _ = _det_wallet("stage4_subfloor")

        with contextlib.closing(_make_memory_bank(
            chain, sponsored_nah_per_ksat=10_000, sponsored_max_feerate=25.0
        )) as bank:
            _fund_bank_vault(bank, chain)
            st_pk, v_spk = bank.channel_pubkey32, p2tr_spk(bank.vault_pubkey32)

            # 1. Pre-broadcast floor guard + multi-party PSBT anti-hijacking + 3-conf isolation
            z_tx, z_vo, _ = chain.mint_utxo(z_addr, 12_000, nah_amount=50_000, confirmed=True)
            bad_d_tx, bad_d_raw = _sign_single_p2tr_spend_tx(
                z_tx, z_vo, 12_000, z_priv,
                [(0, build_nah_runestone_spk([(50_000, 1)], 2)), (INTERNAL_CARRIER_SATS, v_spk)],
            )
            with self.assertRaises(ValueError):
                bank.register_pocket_deposit({
                    "depositor_address": z_addr, "vout": 1, "amount_nah": 50_000, "raw_tx_hex": bad_d_raw,
                    **_sign_auth(z_priv, st_pk, "pocket_deposit", z_addr, f"{bad_d_tx}:1", 50_000),
                })
            self.assertFalse(chain.get_tx_status(bad_d_tx)["seen"])

            psbt_a_tx, psbt_a_vo, _ = chain.mint_utxo(a_addr, INTERNAL_CARRIER_SATS, nah_amount=30_000_000, confirmed=True)
            psbt_b_tx, psbt_b_vo, _ = chain.mint_utxo(b_addr, 6_000, nah_amount=0, confirmed=True)
            psbt_txid, psbt_raw = _sign_p2tr_inputs_tx(
                [(psbt_a_tx, psbt_a_vo, INTERNAL_CARRIER_SATS, a_priv), (psbt_b_tx, psbt_b_vo, 6_000, b_priv)],
                [(0, build_nah_runestone_spk([(30_000_000, 1)], 3)), (INTERNAL_CARRIER_SATS, v_spk), (4_500, b_spk)],
            )
            with self.assertRaises(ValueError):
                bank.register_pocket_deposit({
                    "depositor_address": b_addr, "vout": 1, "amount_nah": 30_000_000, "raw_tx_hex": psbt_raw,
                    **_sign_auth(b_priv, st_pk, "pocket_deposit", b_addr, f"{psbt_txid}:1", 30_000_000),
                })
            dep_res = bank.register_pocket_deposit({
                "depositor_address": a_addr, "vout": 1, "amount_nah": 30_000_000, "raw_tx_hex": psbt_raw,
                **_sign_auth(a_priv, st_pk, "pocket_deposit", a_addr, f"{psbt_txid}:1", 30_000_000),
            })
            self.assertEqual((dep_res["deposit"]["status"], dep_res["pocket_sync"]["pocket_nahs"]), ("CONFIRMING_L1", 0))

            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.worker.run_treasury_cycle()
            st_alice = bank.get_wallet_state(a_addr)
            self.assertEqual(st_alice["pocket_sync"]["pocket_nahs"], 30_000_000)
            self.assertTrue(verify_por_merkle_sum_proof(
                st_alice["por_proof"], a_addr, st_pk, bank.vault_address,
                expected_liability_nah=30_000_000, require_vault_bind=True,
            ))

            # 2. Instant POCKET_TO_POCKET transfer + nonce replay rejection
            fee_nah = bank.quote_operation({"sender_address": a_addr, "recipient_address": b_addr, "amount_nah": 5_000_000})["operator_fee_nah"]
            send_res = bank.send_pocket_payment({
                "sender_address": a_addr, "recipient_address": b_addr, "amount_nah": 5_000_000,
                "signed_fee_nah": fee_nah, "auth_nonce": 1,
                **_sign_auth(a_priv, st_pk, "pocket_send", a_addr, b_addr, 5_000_000, fee_nah, 1),
            })
            self.assertTrue(verify_payment_receipt(send_res["receipt"], st_pk))
            with self.assertRaises(ValueError):
                bank.send_pocket_payment({
                    "sender_address": a_addr, "recipient_address": b_addr, "amount_nah": 5_000_000,
                    "signed_fee_nah": fee_nah, "auth_nonce": 1,
                    **_sign_auth(a_priv, st_pk, "pocket_send", a_addr, b_addr, 5_000_000, fee_nah, 1),
                })

            # 3. Pocket HTLC claim + expired Pocket HTLC refund
            pre1 = secrets.token_bytes(32)
            ph1, cltv1 = sha256(pre1).hex(), chain.tip + OUTBOUND_HTLC_CLTV_DELTA
            h_fee1 = bank.quote_operation({"rail": "POCKET_HTLC", "sender_address": a_addr, "recipient_address": b_addr, "amount_nah": 2_000_000})["total_fee_nah"]
            bank.offer_pocket_htlc({
                "sender_address": a_addr, "recipient_address": b_addr, "amount_nah": 2_000_000,
                "signed_fee_nah": h_fee1, "payment_hash_hex": ph1, "cltv_expiry": cltv1, "auth_nonce": 2,
                **_sign_auth(a_priv, st_pk, "pocket_htlc_offer", a_addr, b_addr, 2_000_000, h_fee1, ph1, cltv1, 2),
            })
            self.assertEqual(bank.claim_pocket_htlc({
                "recipient_address": b_addr, "payment_hash_hex": ph1, "preimage_hex": pre1.hex(),
                **_sign_auth(b_priv, st_pk, "pocket_htlc_claim", b_addr, ph1, pre1.hex()),
            })["pocket_sync"]["pocket_nahs"], 7_000_000)

            ph2, cltv2 = sha256(secrets.token_bytes(32)).hex(), chain.tip + OUTBOUND_HTLC_CLTV_DELTA
            h_fee2 = bank.quote_operation({"rail": "POCKET_HTLC", "sender_address": a_addr, "recipient_address": b_addr, "amount_nah": 1_000_000})["total_fee_nah"]
            bank.offer_pocket_htlc({
                "sender_address": a_addr, "recipient_address": b_addr, "amount_nah": 1_000_000,
                "signed_fee_nah": h_fee2, "payment_hash_hex": ph2, "cltv_expiry": cltv2, "auth_nonce": 3,
                **_sign_auth(a_priv, st_pk, "pocket_htlc_offer", a_addr, b_addr, 1_000_000, h_fee2, ph2, cltv2, 3),
            })
            chain.tip = cltv2 + 1
            self.assertTrue(bank.refund_pocket_htlc({
                "sender_address": a_addr, "payment_hash_hex": ph2,
                **_sign_auth(a_priv, st_pk, "pocket_htlc_refund", a_addr, ph2),
            })["refunded"])

            # 4. User-funded withdrawal + evicted COMPLETED rollback + zero-BTC sponsored withdrawal
            _, _, fee_op = chain.mint_utxo(b_addr, 15_000, nah_amount=0, confirmed=True)
            rec_wd_fee = bank.quote_operation({"rail": "POCKET_WITHDRAW", "amount_nah": 2_000_000})["standard_withdraw"]["recommended_fee_sats"]
            prep_wd = bank.prepare_pocket_withdrawal({
                "user_address": b_addr, "amount_nah": 2_000_000, "fee_sats": rec_wd_fee,
                "user_sat_outpoints": [fee_op], "auth_nonce": 1,
                **_sign_auth(b_priv, st_pk, "withdraw_prep", b_addr, 2_000_000, rec_wd_fee, fee_op, 1),
            })
            conf_wd = bank.confirm_pocket_withdrawal({
                "withdrawal_id": prep_wd["withdrawal_id"],
                "user_sat_sigs_hex": [schnorr_sign(bytes.fromhex(sh_h), b_priv).hex() for sh_h in prep_wd["sighashes_user"]],
                **_sign_auth(b_priv, st_pk, "withdraw_conf", prep_wd["withdrawal_id"], prep_wd["txid"]),
            })
            self.assertEqual((conf_wd["status"], conf_wd["pocket_sync"]["pocket_nahs"]), ("COMPLETED", 5_000_000))
            self.assertTrue(chain.evict_mempool_tx(conf_wd["txid"]))
            self.assertTrue(bank.inspect_and_revert_withdrawal(conf_wd["withdrawal_id"], b_conflict=True))
            self.assertEqual(bank.get_wallet_state(b_addr)["pocket_sync"]["pocket_nahs"], 7_000_000)

            nonce_a = bank.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
            max_sp_fee = bank.quote_operation({"rail": "SPONSORED_WITHDRAW", "amount_nah": 3_000_000})["sponsored_withdraw"]["sponsored_fee_nah"] + 500
            sp_res = bank.execute_sponsored_withdrawal({
                "user_address": a_addr, "amount_nah": 3_000_000, "max_sponsored_fee_nah": max_sp_fee, "auth_nonce": nonce_a,
                **_sign_auth(a_priv, st_pk, "withdraw_spons", a_addr, 3_000_000, max_sp_fee, nonce_a),
            })
            self.assertEqual(sp_res["status"], "COMPLETED")
            self.assertGreater(bank.get_station_info()["fee_schedule"]["sponsored_surge_bps"], 10_000)

    def test_stage5_tier2_2of2_musig2_accounts_guard_breach_and_sweeps(self):
        chain = _MockBitcoinChain()
        a_priv, _, a_addr, _ = _det_wallet("stage5_alice")
        b_priv, _, b_addr, _ = _det_wallet("stage5_bob")
        c_priv, _, c_addr, _ = _det_wallet("stage5_carol")
        d_priv, _, d_addr, _ = _det_wallet("stage5_dave")

        with contextlib.closing(_make_memory_bank(
            chain, min_economical_sweep_nahs=1_000_000
        )) as bank:
            _fund_bank_vault(bank, chain, nah_packets=(500_000_000, 500_000_000), sat_coins=(150_000, 150_000))
            st_pk = bank.channel_pubkey32
            alice = _Client2of2Helper(bank, a_priv, "stage5_alice")
            bob = _Client2of2Helper(bank, b_priv, "stage5_bob")
            carol = _Client2of2Helper(bank, c_priv, "stage5_carol")
            dave = _Client2of2Helper(bank, d_priv, "stage5_dave")

            _register_pocket_deposit(bank, chain, c_priv, c_addr, 10_000_000)
            _, _, a_f1 = chain.mint_utxo(a_addr, 40_000, nah_amount=25_000_000, confirmed=True)
            cid_a, _, _ = alice.open_dual_channel(25_000_000, 25_000_000, 12_000, 2_500, [a_f1])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.worker.run_treasury_cycle()

            # 1. 2-of-2 -> Pocket pay, 0-fee refill, tx_station sig withholding & backups
            fee_pay = bank.quote_operation({"rail": "CHANNEL_TO_POCKET", "sender_channel_id": cid_a, "recipient_address": a_addr, "amount_nah": 4_000_000})["operator_fee_nah"]
            pay_res = bank.pay_from_channel_to_pocket({
                **alice.prepare_step_ctx(cid_a, 0, 25_000_000 - (4_000_000 + fee_pay), 25_000_000 + 4_000_000 + fee_pay),
                "recipient_address": a_addr, "amount_nah": 4_000_000, "signed_fee_nah": fee_pay,
                **_sign_auth(a_priv, st_pk, "ch_pay", cid_a, a_addr, 4_000_000, fee_pay),
            })
            self.assertNotIn("station_partial_sig_hex", pay_res["tx_station"])

            refill_res = bank.refill_channel_from_pocket({
                **alice.prepare_step_ctx(cid_a, 1, pay_res["user_nah"] + 1_000_000, pay_res["station_nah"] - 1_000_000),
                "amount_nah": 1_000_000, "auth_nonce": 1,
                **_sign_auth(a_priv, st_pk, "ch_refill", cid_a, 1_000_000, 1),
            })
            self.assertEqual(bank.export_channel_backups({"user_address": a_addr, **_sign_auth(a_priv, st_pk, "backups", a_addr)})["channel_count"], 1)

            # 2. HTLC offer (#3) -> collapse (#4) -> broadcast revoked #3 -> off-chain step blocked -> 0-wait breach sweep
            ph_br = sha256(secrets.token_bytes(32)).hex()
            q_ch_h = bank.quote_operation({"rail": "CHANNEL_HTLC", "sender_channel_id": cid_a, "recipient_address": c_addr, "amount_nah": 2_000_000})
            up_cltv, tot_h_fee = q_ch_h["recommended_cltv_expiry"], q_ch_h["total_fee_nah"]
            tot_locked = 2_000_000 + tot_h_fee
            step3_res = bank.offer_channel_htlc({
                **alice.prepare_step_ctx(cid_a, 2, refill_res["user_nah"] - tot_locked, refill_res["station_nah"], htlc_dict={"direction": "USER_TO_STATION", "amount_nah": tot_locked, "payment_hash_hex": ph_br, "cltv_expiry": up_cltv}),
                "recipient_address": c_addr, "amount_nah": 2_000_000, "signed_fee_nah": tot_h_fee,
                "payment_hash_hex": ph_br, "cltv_expiry": up_cltv,
                **_sign_auth(a_priv, st_pk, "ch_htlc_offer", cid_a, c_addr, 2_000_000, tot_h_fee, ph_br, up_cltv),
            })
            revoked_raw = step3_res["tx_user"]["raw_tx_hex"]

            chain.tip = up_cltv + 2
            hold_f = bank.cfg.htlc_hold_fee_nah
            step4_res = bank.collapse_channel_htlc({
                **alice.prepare_step_ctx(cid_a, 3, step3_res["user_nah"] + (tot_locked - hold_f), step3_res["station_nah"] + hold_f),
                "resolution": "TIMEOUT",
                **_sign_auth(a_priv, st_pk, "ch_htlc_collapse", cid_a, "TIMEOUT", ph_br, ""),
            })
            self.assertTrue(chain.broadcast_raw_tx(revoked_raw)["accepted"])
            bad_step = alice.prepare_step_ctx(cid_a, 4, step4_res["user_nah"] - 100_001, step4_res["station_nah"] + 100_001)
            with self.assertRaises(ValueError):
                bank.pay_from_channel_to_pocket({
                    **bad_step, "recipient_address": c_addr, "amount_nah": 100_000, "signed_fee_nah": 1,
                    **_sign_auth(a_priv, st_pk, "ch_pay", cid_a, c_addr, 100_000, 1),
                })

            bank.guard.run_cycle()
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.guard.run_cycle()
            with bank.db.read_cursor() as rcur:
                self.assertEqual(bank.db.get_channel_ro(rcur, cid_a)["status"], "BREACH_CONFIRMED")

            # 3. On-Chain STATION_TO_USER HTLC Preimage Extraction by StationGuard
            _, _, c_f1 = chain.mint_utxo(c_addr, 40_000, nah_amount=10_000_000, confirmed=True)
            cid_e, _, _ = carol.open_dual_channel(10_000_000, 15_000_000, 12_000, 2_500, [c_f1])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.worker.run_treasury_cycle()

            pre_oc = secrets.token_bytes(32)
            ph_oc, inv_exp_e = sha256(pre_oc).hex(), unix_ts() + 3_600
            inv_sig_e = sign_htlc_invoice(cid_e, 2_000_000, ph_oc, inv_exp_e, c_priv)
            q_a2e = bank.quote_operation({
                "rail": "POCKET_HTLC", "sender_address": a_addr, "recipient_address": c_addr,
                "recipient_channel_id": cid_e, "amount_nah": 2_000_000,
                "payment_hash_hex": ph_oc, "invoice_expiry": inv_exp_e, "invoice_sig_hex": inv_sig_e,
            })
            nonce_a = bank.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
            bank.offer_pocket_htlc({
                "sender_address": a_addr, "recipient_address": c_addr, "recipient_channel_id": cid_e,
                "amount_nah": 2_000_000, "signed_fee_nah": q_a2e["total_fee_nah"], "payment_hash_hex": ph_oc,
                "cltv_expiry": q_a2e["recommended_cltv_expiry"], "invoice_expiry": inv_exp_e,
                "invoice_sig_hex": inv_sig_e, "auth_nonce": nonce_a,
                **_sign_auth(a_priv, st_pk, "pocket_htlc_offer", a_addr, cid_e, 2_000_000, q_a2e["total_fee_nah"], ph_oc, q_a2e["recommended_cltv_expiry"], nonce_a),
            })
            down_e = chain.tip + INBOUND_HTLC_CLTV_DELTA
            pull_e = bank.pull_inbound_channel_htlc({
                **carol.prepare_step_ctx(cid_e, 0, 10_000_000, 13_000_000, htlc_dict={"direction": "STATION_TO_USER", "amount_nah": 2_000_000, "payment_hash_hex": ph_oc, "cltv_expiry": down_e}),
                "payment_hash_hex": ph_oc, "cltv_expiry": down_e,
                **_sign_auth(c_priv, st_pk, "ch_htlc_pull", cid_e, ph_oc, down_e),
            })
            self.assertTrue(chain.broadcast_raw_tx(pull_e["tx_user"]["raw_tx_hex"])["accepted"])
            chain.mine_blocks(HTLC_HOLDER_CSV_BLOCKS)
            with bank.db.read_cursor() as rcur:
                tx_u_e = rebuild_channel_commitments(
                    bank.db.get_channel_ro(rcur, cid_e), st_pk, bank.vault_pubkey32, bank._rev_seed32
                )["tx_user"]
            claim_oc = build_htlc_sweep_tx(
                tx_u_e["txid"], tx_u_e["htlc_meta"], "SUCCESS", c_priv, carol.pk32, 2.0, preimage32=pre_oc
            )
            self.assertTrue(chain.broadcast_raw_tx(claim_oc["raw_hex"])["accepted"])
            bank.guard.run_cycle()
            with bank.db.read_cursor() as rcur:
                rt_oc = bank.db.get_htlc_route_ro(rcur, ph_oc)
            self.assertEqual((rt_oc["route_status"], rt_oc["preimage_hex"]), ("SETTLED", pre_oc.hex()))

            # 4. Cooperative Mutual Close + Reorg Quarantine & Unregistered 2-of-2 Deposit Refund
            _, _, c_f2 = chain.mint_utxo(c_addr, 40_000, nah_amount=12_000_000, confirmed=True)
            cid_c, _, _ = carol.open_dual_channel(12_000_000, 12_000_000, 10_000, 2_000, [c_f2])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.worker.run_treasury_cycle()

            prep_cl = bank.prepare_cooperative_close({
                "channel_id": cid_c, "fee_sats": 1_000, **_sign_auth(c_priv, st_pk, "close_prep", cid_c, 1_000)
            })
            sid_cl, sig_cl = carol.cosign_single_2of2_session("COOP_CLOSE", cid_c, prep_cl["sighash_hex"], channel_id=cid_c)
            conf_cl = bank.confirm_cooperative_close({
                "session_id": sid_cl, "channel_id": cid_c, "fee_sats": 1_000, "user_partial_sig_hex": sig_cl,
                **_sign_auth(c_priv, st_pk, "close_conf", cid_c, 1_000, sig_cl),
            })
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.guard.run_cycle()
            chain.set_tx_block_height(conf_cl["closing_txid"], 0)
            bank.guard.run_cycle()
            with bank.db.read_cursor() as rcur:
                self.assertEqual(bank.db.get_channel_ro(rcur, cid_c)["status"], "COOP_CLOSING")
                self.assertEqual(int(rcur.execute("SELECT mempool_depth FROM vault_utxos WHERE txid = ?", (conf_cl["closing_txid"],)).fetchone()[0]), REORG_DEMOTED_MEMPOOL_DEPTH)
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.guard.run_cycle()

            _, _, dep_2of2_c = derive_2of2_funding_output(carol.pk32, st_pk)
            _, _, stray_op = chain.mint_utxo(dep_2of2_c, 8_000, nah_amount=1_500_000, confirmed=True)
            prep_rf = bank.prepare_channel_refund({
                "user_address": c_addr, "funding_address": dep_2of2_c, "funding_outpoint": stray_op, "fee_sats": 800,
                **_sign_auth(c_priv, st_pk, "refund_prep", c_addr, dep_2of2_c, stray_op, 800),
            })
            sid_rf, sig_rf = carol.cosign_single_2of2_session(
                "REFUND", prep_rf["refund_id"], prep_rf["sighash_hex"],
                extra_body={"user_address": c_addr, "funding_address": dep_2of2_c, "funding_outpoint": stray_op},
            )
            self.assertTrue(bank.confirm_channel_refund({
                "session_id": sid_rf, "user_address": c_addr, "funding_address": dep_2of2_c,
                "funding_outpoint": stray_op, "fee_sats": 800, "user_partial_sig_hex": sig_rf,
                **_sign_auth(c_priv, st_pk, "refund_conf", c_addr, dep_2of2_c, stray_op, 800, sig_rf),
            })["broadcast_accepted"])

            # 5. Dual-Open Eviction -> 31d Blacklist/Hex Retention -> Resurrection -> Refund Blocked -> Grant Recovery
            b_u1_tx, b_u1_vo, b_u1 = chain.mint_utxo(b_addr, 40_000, nah_amount=15_000_000, confirmed=True)
            b_u2_tx, b_u2_vo, _ = chain.mint_utxo(b_addr, 20_000, nah_amount=0, confirmed=True)
            cid_res, _, conf_res = bob.open_dual_channel(15_000_000, 25_000_000, 12_000, 2_500, [b_u1])
            f_tx_res = conf_res["funding_txid"]
            saved_dual_hex = chain.get_raw_tx_hex(f_tx_res)

            _, raw_evict = _sign_p2tr_inputs_tx(
                [(b_u1_tx, b_u1_vo, 40_000, b_priv), (b_u2_tx, b_u2_vo, 20_000, b_priv)],
                [(0, build_nah_runestone_spk([(15_000_000, 1)], 2)), (56_000, p2tr_spk(bob.pk32))],
            )
            self.assertTrue(chain.broadcast_raw_tx(raw_evict)["accepted"])
            bank.worker.run_treasury_cycle()
            with bank.db.read_cursor() as rcur:
                self.assertEqual(bank.db.get_channel_ro(rcur, cid_res)["status"], "INVALID_FUNDING")

            bank.worker.sync_vault_and_prune(now_ts=unix_ts() + TERMINAL_RETENTION_SECONDS + 3_600)
            with bank.db.read_cursor() as rcur:
                ch_inv = bank.db.get_channel_ro(rcur, cid_res)
                self.assertTrue(bool(ch_inv and ch_inv["latest_station_tx_hex"]))
                self.assertIsNotNone(rcur.execute("SELECT 1 FROM blacklisted_outpoints WHERE outpoint = ?", (f"{f_tx_res}:1",)).fetchone())

            _, raw_kill = _sign_single_p2tr_spend_tx(b_u2_tx, b_u2_vo, 20_000, b_priv, [(15_000, p2tr_spk(bob.pk32))])
            self.assertTrue(chain.broadcast_raw_tx(raw_kill)["accepted"])
            self.assertTrue(chain.broadcast_raw_tx(saved_dual_hex)["accepted"])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)

            _, _, dep_2of2_b = derive_2of2_funding_output(bob.pk32, st_pk)
            res_op = f"{f_tx_res}:1"
            vtx_res = compute_refund_vtx_id(dep_2of2_b, res_op)
            _, pub_n_b = musig2_nonce_gen_buf(b_priv, b"\x33" * 32, st_pk)
            with self.assertRaises(ValueError):
                bank.create_channel_session({
                    "purpose": "REFUND", "user_address": b_addr,
                    "funding_address": dep_2of2_b, "funding_outpoint": res_op,
                    "target_sighash_hex": "33" * 32, "user_pubnonce66_hex": pub_n_b.hex(),
                    **_sign_auth(b_priv, st_pk, "session", "REFUND", vtx_res, "33" * 32, pub_n_b.hex()),
                })
            with self.assertRaises(ValueError):
                bank.prepare_channel_refund({
                    "user_address": b_addr, "funding_address": dep_2of2_b,
                    "funding_outpoint": res_op, "fee_sats": 800,
                    **_sign_auth(b_priv, st_pk, "refund_prep", b_addr, dep_2of2_b, res_op, 800),
                })

            bank.worker.run_treasury_cycle()
            with bank.db.read_cursor() as rcur:
                self.assertEqual(bank.db.get_channel_ro(rcur, cid_res)["status"], "FORCE_CLOSING")
            bank.guard.run_cycle()
            chain.mine_blocks(CSV_EXIT_BLOCKS)
            bank.guard.run_cycle()
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.guard.run_cycle()
            with bank.db.read_cursor() as rcur:
                ch_rec = bank.db.get_channel_ro(rcur, cid_res)
                self.assertEqual(ch_rec["status"], "FORCE_CLOSED")
                swept_row = rcur.execute(
                    "SELECT nah_amount, confirmed_l1 FROM vault_utxos WHERE txid = ?",
                    (ch_rec["station_delayed_swept_txid"],),
                ).fetchone()
                self.assertEqual((int(swept_row["nah_amount"]), int(swept_row["confirmed_l1"])), (25_000_000, 1))

            # 6. 1-Slot 2-of-2 HTLC Reservation, Unpulled Preimage Pocket Claim & Secondary-Channel Re-Pull
            _, _, d_f1 = chain.mint_utxo(d_addr, 40_000, nah_amount=10_000_000, confirmed=True)
            cid_d1, _, _ = dave.open_dual_channel(10_000_000, 15_000_000, 12_000, 2_500, [d_f1])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.worker.run_treasury_cycle()

            _, _, d_f2 = chain.mint_utxo(d_addr, 40_000, nah_amount=10_000_000, confirmed=True)
            cid_d2, _, _ = dave.open_dual_channel(10_000_000, 15_000_000, 12_000, 2_500, [d_f2])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.worker.run_treasury_cycle()

            pre_s1 = secrets.token_bytes(32)
            ph_s1, inv_exp_d = sha256(pre_s1).hex(), unix_ts() + 3_600
            inv_s1 = sign_htlc_invoice(cid_d1, 1_500_000, ph_s1, inv_exp_d, d_priv)
            q_s1 = bank.quote_operation({
                "rail": "POCKET_HTLC", "sender_address": c_addr, "recipient_address": d_addr,
                "recipient_channel_id": cid_d1, "amount_nah": 1_500_000,
                "payment_hash_hex": ph_s1, "invoice_expiry": inv_exp_d, "invoice_sig_hex": inv_s1,
            })
            bank.offer_pocket_htlc({
                "sender_address": c_addr, "recipient_address": d_addr, "recipient_channel_id": cid_d1,
                "amount_nah": 1_500_000, "signed_fee_nah": q_s1["total_fee_nah"], "payment_hash_hex": ph_s1,
                "cltv_expiry": q_s1["recommended_cltv_expiry"], "invoice_expiry": inv_exp_d,
                "invoice_sig_hex": inv_s1, "auth_nonce": 1,
                **_sign_auth(c_priv, st_pk, "pocket_htlc_offer", c_addr, cid_d1, 1_500_000, q_s1["total_fee_nah"], ph_s1, q_s1["recommended_cltv_expiry"], 1),
            })

            ph_s2 = sha256(secrets.token_bytes(32)).hex()
            inv_s2 = sign_htlc_invoice(cid_d1, 1_500_000, ph_s2, inv_exp_d, d_priv)
            with self.assertRaises(ValueError):
                bank.quote_operation({
                    "rail": "POCKET_HTLC", "sender_address": c_addr, "recipient_address": d_addr,
                    "recipient_channel_id": cid_d1, "amount_nah": 1_500_000,
                    "payment_hash_hex": ph_s2, "invoice_expiry": inv_exp_d, "invoice_sig_hex": inv_s2,
                })
            with self.assertRaises(ValueError):
                bank.offer_pocket_htlc({
                    "sender_address": c_addr, "recipient_address": d_addr, "recipient_channel_id": cid_d1,
                    "amount_nah": 1_500_000, "signed_fee_nah": q_s1["total_fee_nah"], "payment_hash_hex": ph_s2,
                    "cltv_expiry": q_s1["recommended_cltv_expiry"], "invoice_expiry": inv_exp_d,
                    "invoice_sig_hex": inv_s2, "auth_nonce": 2,
                    **_sign_auth(c_priv, st_pk, "pocket_htlc_offer", c_addr, cid_d1, 1_500_000, q_s1["total_fee_nah"], ph_s2, q_s1["recommended_cltv_expiry"], 2),
                })

            claim_s1 = bank.claim_pocket_htlc({
                "recipient_address": d_addr, "payment_hash_hex": ph_s1, "preimage_hex": pre_s1.hex(),
                **_sign_auth(d_priv, st_pk, "pocket_htlc_claim", d_addr, ph_s1, pre_s1.hex()),
            })
            self.assertEqual(claim_s1["pocket_sync"]["pocket_nahs"], 1_500_000)

            pre_s3 = secrets.token_bytes(32)
            ph_s3 = sha256(pre_s3).hex()
            inv_s3 = sign_htlc_invoice(cid_d1, 1_500_000, ph_s3, inv_exp_d, d_priv)
            q_s3 = bank.quote_operation({
                "rail": "POCKET_HTLC", "sender_address": c_addr, "recipient_address": d_addr,
                "recipient_channel_id": cid_d1, "amount_nah": 1_500_000,
                "payment_hash_hex": ph_s3, "invoice_expiry": inv_exp_d, "invoice_sig_hex": inv_s3,
            })
            bank.offer_pocket_htlc({
                "sender_address": c_addr, "recipient_address": d_addr, "recipient_channel_id": cid_d1,
                "amount_nah": 1_500_000, "signed_fee_nah": q_s3["total_fee_nah"], "payment_hash_hex": ph_s3,
                "cltv_expiry": q_s3["recommended_cltv_expiry"], "invoice_expiry": inv_exp_d,
                "invoice_sig_hex": inv_s3, "auth_nonce": 2,
                **_sign_auth(c_priv, st_pk, "pocket_htlc_offer", c_addr, cid_d1, 1_500_000, q_s3["total_fee_nah"], ph_s3, q_s3["recommended_cltv_expiry"], 2),
            })

            ph_dout = sha256(secrets.token_bytes(32)).hex()
            q_dout = bank.quote_operation({
                "rail": "CHANNEL_HTLC", "sender_channel_id": cid_d1,
                "recipient_address": c_addr, "amount_nah": 1_000_000,
            })
            cltv_dout, fee_dout = q_dout["recommended_cltv_expiry"], q_dout["total_fee_nah"]
            locked_dout = 1_000_000 + fee_dout
            bank.offer_channel_htlc({
                **dave.prepare_step_ctx(
                    cid_d1, 0, 10_000_000 - locked_dout, 15_000_000,
                    htlc_dict={"direction": "USER_TO_STATION", "amount_nah": locked_dout, "payment_hash_hex": ph_dout, "cltv_expiry": cltv_dout},
                ),
                "recipient_address": c_addr, "amount_nah": 1_000_000, "signed_fee_nah": fee_dout,
                "payment_hash_hex": ph_dout, "cltv_expiry": cltv_dout,
                **_sign_auth(d_priv, st_pk, "ch_htlc_offer", cid_d1, c_addr, 1_000_000, fee_dout, ph_dout, cltv_dout),
            })

            down_d2 = chain.tip + INBOUND_HTLC_CLTV_DELTA
            bank.pull_inbound_channel_htlc({
                **dave.prepare_step_ctx(
                    cid_d2, 0, 10_000_000, 13_500_000,
                    htlc_dict={"direction": "STATION_TO_USER", "amount_nah": 1_500_000, "payment_hash_hex": ph_s3, "cltv_expiry": down_d2},
                ),
                "payment_hash_hex": ph_s3, "cltv_expiry": down_d2,
                **_sign_auth(d_priv, st_pk, "ch_htlc_pull", cid_d2, ph_s3, down_d2),
            })
            col_d2 = bank.collapse_channel_htlc({
                **dave.prepare_step_ctx(cid_d2, 1, 11_500_000, 13_500_000),
                "resolution": "SETTLE", "preimage_hex": pre_s3.hex(),
                **_sign_auth(d_priv, st_pk, "ch_htlc_collapse", cid_d2, "SETTLE", ph_s3, pre_s3.hex()),
            })
            self.assertEqual((col_d2["resolution"], col_d2["user_nah"]), ("SETTLE", 11_500_000))

    def test_stage6_federated_mesh_bridges_hot_reload_and_keepalive_http(self):
        chain = _MockBitcoinChain()
        url_a, url_b, url_w = f"{_HTTP_LOOP}:18901", f"{_HTTP_LOOP}:18902", f"{_HTTP_LOOP}:18903"
        a_priv, _, a_addr, _ = _det_wallet("stage6_alice")
        d_priv, _, d_addr, _ = _det_wallet("stage6_dave")
        conn_priv, _, conn_addr, _ = _det_wallet("stage6_connector")
        c2_priv, _, c2_addr, _ = _det_wallet("stage6_ch_connector")
        cold_a, cold_b, cold_w = (
            _det_wallet("stage6_cold_a")[2],
            _det_wallet("stage6_cold_b")[2],
            _det_wallet("stage6_cold_w")[2],
        )

        with contextlib.closing(_make_memory_bank(
            chain, cold_addr=cold_a, public_url=url_a, master_seed=b"\x61" * 32
        )) as bank_a, contextlib.closing(_make_memory_bank(
            chain, cold_addr=cold_b, public_url=url_b, master_seed=b"\x62" * 32
        )) as bank_b:
            _fund_bank_vault(bank_a, chain)
            _fund_bank_vault(bank_b, chain)

            # 1. Dual-key peer announcements, L1 auto-beacon & live mesh gossip crawl
            self.assertTrue(bank_a.announce_peer(bank_b.build_signed_self_announcement(), client_ip="198.51.100.11")["verified"])
            self.assertTrue(bank_b.announce_peer(bank_a.build_signed_self_announcement(), client_ip="198.51.100.12")["verified"])
            self.assertEqual(bank_a.list_peers()["total"], 2)

            self.assertEqual(bank_a.worker.run_treasury_cycle()["upkeep_action"], "BEACON_ANNOUNCE")
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_a.worker.run_treasury_cycle()
            self.assertIn(url_a, chain.scan_l1_directory_beacons()["urls"])
            self.assertGreaterEqual(bank_a.worker.run_gossip_cycle()["verified"], 1)

            # 2. Cross-Station Connector Bridge HTLC routing + QR URI quote + atomic settlement
            for target_bank, u_priv, u_addr in ((bank_a, a_priv, a_addr), (bank_a, conn_priv, conn_addr), (bank_b, conn_priv, conn_addr)):
                _register_pocket_deposit(target_bank, chain, u_priv, u_addr, 20_000_000)
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_a.worker.run_treasury_cycle()
            bank_b.worker.run_treasury_cycle()

            bq_reg = bank_a.register_bridge_quote(
                sign_bridge_quote(conn_priv, url_a, url_b, 500, 10_000, 10_000_000, allow_loopback_http=True)
            )
            pre_br = secrets.token_bytes(32)
            ph_br, inv_exp = sha256(pre_br).hex(), unix_ts() + 3_600
            inv_sig = sign_htlc_invoice("", 2_000_000, ph_br, inv_exp, d_priv, station_url=url_b, allow_loopback_http=True)
            uri = f"nah:{d_addr}?amount=2000000&station={urllib.parse.quote(url_b, safe='')}&ph={ph_br}&exp={inv_exp}&sig={inv_sig}"

            q_br = bank_a.quote_operation({"uri": uri, "sender_address": a_addr})
            self.assertEqual((q_br["recommended_rail"], q_br["bridge_id"]), ("BRIDGE_POCKET_HTLC", bq_reg["bridge_id"]))
            rec_cltv, tot_fee_a = q_br["recommended_cltv_expiry"], q_br["total_fee_nah"]

            tgt_str = format_htlc_auth_target("", d_addr, url_b)
            offer_a = bank_a.offer_pocket_htlc({
                "sender_address": a_addr, "recipient_address": d_addr, "dest_station_url": url_b,
                "amount_nah": 2_000_000, "signed_fee_nah": tot_fee_a, "payment_hash_hex": ph_br,
                "cltv_expiry": rec_cltv, "invoice_expiry": inv_exp, "invoice_sig_hex": inv_sig, "auth_nonce": 1,
                **_sign_auth(a_priv, bank_a.channel_pubkey32, "pocket_htlc_offer", a_addr, tgt_str, 2_000_000, tot_fee_a, ph_br, rec_cltv, 1),
            })
            self.assertEqual(offer_a["route_status"], "UPSTREAM_LOCKED")

            cltv_b = chain.tip + OUTBOUND_HTLC_CLTV_DELTA
            fee_b = bank_b.quote_operation({"rail": "POCKET_HTLC", "sender_address": conn_addr, "recipient_address": d_addr, "amount_nah": 2_000_000})["total_fee_nah"]
            offer_b = bank_b.offer_pocket_htlc({
                "sender_address": conn_addr, "recipient_address": d_addr, "amount_nah": 2_000_000,
                "signed_fee_nah": fee_b, "payment_hash_hex": ph_br, "cltv_expiry": cltv_b, "auth_nonce": 1,
                **_sign_auth(conn_priv, bank_b.channel_pubkey32, "pocket_htlc_offer", conn_addr, d_addr, 2_000_000, fee_b, ph_br, cltv_b, 1),
            })
            self.assertEqual(bank_a.accept_bridge_htlc({
                "payment_hash_hex": ph_br, "bridge_address": conn_addr, "lock_ack": offer_b["lock_ack"], "downstream_cltv": 0,
                **_sign_auth(conn_priv, bank_a.channel_pubkey32, "bridge_accept", conn_addr, ph_br, 0),
            })["route_status"], "DOWNSTREAM_LOCKED")

            self.assertEqual(bank_b.claim_pocket_htlc({
                "recipient_address": d_addr, "payment_hash_hex": ph_br, "preimage_hex": pre_br.hex(),
                **_sign_auth(d_priv, bank_b.channel_pubkey32, "pocket_htlc_claim", d_addr, ph_br, pre_br.hex()),
            })["pocket_sync"]["pocket_nahs"], 2_000_000)
            self.assertEqual(bank_a.claim_pocket_htlc({
                "recipient_address": conn_addr, "payment_hash_hex": ph_br, "preimage_hex": pre_br.hex(),
                **_sign_auth(conn_priv, bank_a.channel_pubkey32, "pocket_htlc_claim", conn_addr, ph_br, pre_br.hex()),
            })["receipt"]["amount_nah"], 2_001_000)

            # 3. SyncBackendError peer por_solvent preservation & rejected dual-open user-coin un-tombstoning
            chain.l1_outage = True
            try:
                outage_probe = bank_a.probe_and_verify_peer_url(url_b, raise_on_error=False)
                self.assertTrue((not outage_probe["verified"]) and outage_probe.get("transient_local"))
                bank_a.worker.run_gossip_cycle()
                self.assertNotIn(url_b, bank_a.worker._failed_discovery_until)
            finally:
                chain.l1_outage = False
            self.assertEqual((bank_a.list_peers()["total"], bank_a.list_bridges()["count"]), (2, 1))

            _, _, a_dual_op = chain.mint_utxo(a_addr, 40_000, nah_amount=15_000_000, confirmed=True)
            alice_s6 = _Client2of2Helper(bank_a, a_priv, "stage6_alice_dual")
            chain.reject_next_fee_low = True
            with self.assertRaises(ValueError):
                alice_s6.open_dual_channel(15_000_000, 15_000_000, 10_000, 2_000, [a_dual_op])
            with bank_a.db.read_cursor() as rcur:
                self.assertIsNone(rcur.execute("SELECT 1 FROM spent_outpoints WHERE outpoint = ?", (a_dual_op,)).fetchone())
            self.assertTrue(alice_s6.open_dual_channel(15_000_000, 15_000_000, 10_000, 2_500, [a_dual_op])[2]["broadcast_accepted"])

            # 4. Block-2 .env hot-reload, invalid-config resilience & trusted proxy allowlist
            with tempfile.TemporaryDirectory() as tmp:
                hr_env = os.path.join(tmp, "hot.env")
                base_cfg = StationConfig(
                    env_path=hr_env, station_db_path=":memory:", station_key_path="",
                    cold_address=cold_a, public_url=url_a, allow_loopback_peers=True, send_fee_ppm=1,
                )
                bank_a.update_config(base_cfg)
                bank_a.worker._env_path = hr_env
                bank_a.worker._config_loader = reload_station_config
                updated_txt = render_station_env_text(base_cfg).replace("SEND_FEE_PPM=1", "SEND_FEE_PPM=25")
                with open(hr_env, "w", encoding="utf-8") as f:
                    f.write(updated_txt)
                self.assertTrue(bank_a.worker.check_hot_reload(force=True)["reloaded"])
                self.assertEqual(bank_a.cfg.send_fee_ppm, 25)

                with open(hr_env, "w", encoding="utf-8") as f:
                    f.write(updated_txt.replace("SEND_FEE_PPM=25", "SEND_FEE_PPM=bad"))
                self.assertFalse(bank_a.worker.check_hot_reload(force=True)["reloaded"])
                self.assertEqual(bank_a.cfg.send_fee_ppm, 25)

            proxy_cfg = StationConfig(
                station_db_path=":memory:", station_key_path="", cold_address=cold_a,
                trust_proxy_headers=True, trusted_proxy_ips=("127.0.0.1",),
            )
            self.assertEqual(resolve_client_ip("127.0.0.1", {"CF-Connecting-IP": "203.0.113.9"}, proxy_cfg), "203.0.113.9")
            self.assertEqual(resolve_client_ip("198.51.100.7", {"CF-Connecting-IP": "203.0.113.9"}, proxy_cfg), "198.51.100.7")

            # 5. Live HTTP/1.1 Keep-Alive socket reuse, strict path routing & 413 payload guard
            httpd = StationHTTPServer(("127.0.0.1", 0), bank_a, max_workers=8, quiet=True)
            threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)
            try:
                conn.request("OPTIONS", "/station/v1/info")
                r_opt = conn.getresponse()
                r_opt.read()
                self.assertEqual(r_opt.status, 204)
                first_sock = conn.sock

                conn.request("GET", "/healthz")
                r_hz = conn.getresponse()
                self.assertEqual((r_hz.status, json.loads(r_hz.read().decode("utf-8"))["ok"]), (200, True))
                self.assertIs(conn.sock, first_sock)

                nonce_now = bank_a.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
                fee_http = bank_a.quote_operation({"sender_address": a_addr, "recipient_address": conn_addr, "amount_nah": 100_000})["operator_fee_nah"]
                post_body = compact_json({
                    "sender_address": a_addr, "recipient_address": conn_addr, "amount_nah": 100_000,
                    "signed_fee_nah": fee_http, "auth_nonce": nonce_now,
                    **_sign_auth(a_priv, bank_a.channel_pubkey32, "pocket_send", a_addr, conn_addr, 100_000, fee_http, nonce_now),
                }).encode("utf-8")
                conn.request("POST", "/station/v1/pocket/send", body=post_body, headers={"Content-Type": "application/json", "Content-Length": str(len(post_body))})
                r_send = conn.getresponse()
                tid_http = json.loads(r_send.read().decode("utf-8"))["receipt"]["transfer_id"]
                self.assertEqual(r_send.status, 200)
                self.assertIs(conn.sock, first_sock)

                conn.request("GET", f"/station/v1/receipt/{tid_http}")
                r_rcpt = conn.getresponse()
                self.assertEqual((r_rcpt.status, json.loads(r_rcpt.read().decode("utf-8"))["transfer_id"]), (200, tid_http))
                self.assertIs(conn.sock, first_sock)

                conn.request("GET", f"/station/v1/receipt/{'ff' * 16}")
                r_404 = conn.getresponse()
                r_404.read()
                self.assertEqual(r_404.status, 404)

                conn2 = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)
                try:
                    conn2.putrequest("POST", "/station/v1/quote")
                    conn2.putheader("Content-Type", "application/json")
                    conn2.putheader("Content-Length", "999999")
                    conn2.endheaders()
                    r_413 = conn2.getresponse()
                    r_413.read()
                    self.assertEqual(r_413.status, 413)
                finally:
                    close_quietly(conn2)
            finally:
                close_quietly(conn)
                httpd.shutdown()
                httpd.server_close()

            # 6. Neighborhood-Bank Directory Ranking & Multi-Channel Cross-Station Connector Slot Failover
            bank_a.worker._env_path = ""
            chain.set_peer_latency(url_w, 185.0)
            with contextlib.closing(_make_memory_bank(
                chain, cold_addr=cold_w, public_url=url_w, master_seed=b"\x63" * 32
            )) as bank_w:
                _fund_bank_vault(
                    bank_w, chain,
                    nah_packets=(50_000_000_000, 50_000_000_000),
                    sat_coins=(120_000, 120_000),
                )
                self.assertTrue(bank_a.announce_peer(
                    bank_w.build_signed_self_announcement(), client_ip="198.51.100.13"
                )["verified"])
                self.assertEqual([p["station_url"] for p in bank_a.list_peers()["peers"]], [url_b, url_a, url_w])

                bank_a.update_config(StationConfig(
                    station_db_path=":memory:", station_key_path="",
                    cold_address=cold_a, public_url=url_a, allow_loopback_peers=True,
                    send_fee_ppm=1, max_pocket_nahs=25_000_000,
                ))
                ranked_urls = [p["station_url"] for p in bank_a.list_peers()["peers"]]
                self.assertEqual(ranked_urls, [url_a, url_b, url_w])

            sc_local = score_station_candidate({
                "confirmed_bond_nahs": 250_000_000, "confirmed_bond_sats": 80_000,
                "free_unallocated_nahs": 250_000_000, "send_fee_ppm": 1,
                "dual_open_fee_sats": 330, "l1_exit_fee_sats": 330, "latency_ms": 15.0,
            }, 100_000_000, 50_000)
            sc_whale = score_station_candidate({
                "confirmed_bond_nahs": 100_000_000_000, "confirmed_bond_sats": 80_000,
                "free_unallocated_nahs": 100_000_000_000, "send_fee_ppm": 50,
                "dual_open_fee_sats": 25_000, "l1_exit_fee_sats": 25_000, "latency_ms": 15.0,
            }, 100_000_000, 50_000)
            self.assertGreater(sc_local["score"], sc_whale["score"])

            c2_helper = _Client2of2Helper(bank_a, c2_priv, "stage6_c2")
            _register_pocket_deposit(bank_a, chain, c2_priv, c2_addr, 25_000_000)
            _register_pocket_deposit(bank_b, chain, c2_priv, c2_addr, 20_000_000)
            _, _, c2_f1 = chain.mint_utxo(c2_addr, 40_000, nah_amount=10_000_000, confirmed=True)
            cid_br1, _, _ = c2_helper.open_dual_channel(10_000_000, 15_000_000, 12_000, 2_500, [c2_f1])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_a.worker.run_treasury_cycle()
            bank_b.worker.run_treasury_cycle()

            _, _, c2_f2 = chain.mint_utxo(c2_addr, 40_000, nah_amount=10_000_000, confirmed=True)
            cid_br2, _, _ = c2_helper.open_dual_channel(10_000_000, 15_000_000, 12_000, 2_500, [c2_f2])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_a.worker.run_treasury_cycle()

            bq_c2 = bank_a.register_bridge_quote(
                sign_bridge_quote(c2_priv, url_a, url_b, 400, 10_000, 10_000_000, allow_loopback_http=True)
            )
            inv_exp_c = unix_ts() + 3_600
            pre_c1, pre_c2 = secrets.token_bytes(32), secrets.token_bytes(32)
            ph_c1, ph_c2 = sha256(pre_c1).hex(), sha256(pre_c2).hex()

            q_c1 = bank_a.quote_operation({
                "rail": "BRIDGE", "sender_address": a_addr, "recipient_address": d_addr,
                "dest_station_url": url_b, "amount_nah": 2_000_000, "bridge_id": bq_c2["bridge_id"],
            })
            inv_c1 = sign_htlc_invoice("", 2_000_000, ph_c1, inv_exp_c, d_priv, station_url=url_b, allow_loopback_http=True)
            nonce_a1 = bank_a.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
            bank_a.offer_pocket_htlc({
                "sender_address": a_addr, "recipient_address": d_addr, "dest_station_url": url_b,
                "bridge_id": bq_c2["bridge_id"], "amount_nah": 2_000_000,
                "signed_fee_nah": q_c1["total_fee_nah"], "payment_hash_hex": ph_c1,
                "cltv_expiry": q_c1["recommended_cltv_expiry"], "invoice_expiry": inv_exp_c,
                "invoice_sig_hex": inv_c1, "auth_nonce": nonce_a1,
                **_sign_auth(a_priv, bank_a.channel_pubkey32, "pocket_htlc_offer", a_addr, tgt_str, 2_000_000, q_c1["total_fee_nah"], ph_c1, q_c1["recommended_cltv_expiry"], nonce_a1),
            })

            q_c2 = bank_a.quote_operation({
                "rail": "BRIDGE", "sender_address": a_addr, "recipient_address": d_addr,
                "dest_station_url": url_b, "amount_nah": 2_000_000, "bridge_id": bq_c2["bridge_id"],
            })
            self.assertEqual({q_c1["target_channel_id"], q_c2["target_channel_id"]}, {cid_br1, cid_br2})
            inv_c2 = sign_htlc_invoice("", 2_000_000, ph_c2, inv_exp_c, d_priv, station_url=url_b, allow_loopback_http=True)
            nonce_a2 = bank_a.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
            bank_a.offer_pocket_htlc({
                "sender_address": a_addr, "recipient_address": d_addr, "dest_station_url": url_b,
                "bridge_id": bq_c2["bridge_id"], "amount_nah": 2_000_000,
                "signed_fee_nah": q_c2["total_fee_nah"], "payment_hash_hex": ph_c2,
                "cltv_expiry": q_c2["recommended_cltv_expiry"], "invoice_expiry": inv_exp_c,
                "invoice_sig_hex": inv_c2, "auth_nonce": nonce_a2,
                **_sign_auth(a_priv, bank_a.channel_pubkey32, "pocket_htlc_offer", a_addr, tgt_str, 2_000_000, q_c2["total_fee_nah"], ph_c2, q_c2["recommended_cltv_expiry"], nonce_a2),
            })

            with self.assertRaises(ValueError):
                bank_a.quote_operation({
                    "rail": "BRIDGE", "sender_address": a_addr, "recipient_address": d_addr,
                    "dest_station_url": url_b, "amount_nah": 2_000_000, "bridge_id": bq_c2["bridge_id"],
                })

            cltv_b2 = chain.tip + OUTBOUND_HTLC_CLTV_DELTA
            fee_b2 = bank_b.quote_operation({
                "rail": "POCKET_HTLC", "sender_address": c2_addr,
                "recipient_address": d_addr, "amount_nah": 2_000_000,
            })["total_fee_nah"]
            offer_b2 = bank_b.offer_pocket_htlc({
                "sender_address": c2_addr, "recipient_address": d_addr, "amount_nah": 2_000_000,
                "signed_fee_nah": fee_b2, "payment_hash_hex": ph_c2, "cltv_expiry": cltv_b2, "auth_nonce": 1,
                **_sign_auth(c2_priv, bank_b.channel_pubkey32, "pocket_htlc_offer", c2_addr, d_addr, 2_000_000, fee_b2, ph_c2, cltv_b2, 1),
            })
            ack_res2 = bank_a.accept_bridge_htlc({
                "payment_hash_hex": ph_c2, "bridge_address": c2_addr,
                "lock_ack": offer_b2["lock_ack"], "downstream_cltv": 0,
                **_sign_auth(c2_priv, bank_a.channel_pubkey32, "bridge_accept", c2_addr, ph_c2, 0),
            })
            self.assertEqual(ack_res2["route_status"], "UPSTREAM_LOCKED")

            bank_b.claim_pocket_htlc({
                "recipient_address": d_addr, "payment_hash_hex": ph_c2, "preimage_hex": pre_c2.hex(),
                **_sign_auth(d_priv, bank_b.channel_pubkey32, "pocket_htlc_claim", d_addr, ph_c2, pre_c2.hex()),
            })
            reimb_c2 = bank_a.claim_pocket_htlc({
                "recipient_address": c2_addr, "payment_hash_hex": ph_c2, "preimage_hex": pre_c2.hex(),
                **_sign_auth(c2_priv, bank_a.channel_pubkey32, "pocket_htlc_claim", c2_addr, ph_c2, pre_c2.hex()),
            })
            self.assertEqual(reimb_c2["receipt"]["amount_nah"], 2_000_800)


def run_all_tests(verbosity=2):
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NahBackVerificationSuite)
    return unittest.TextTestRunner(verbosity=verbosity).run(suite).wasSuccessful()


if __name__ == "__main__":
    raise SystemExit(0 if run_all_tests() else 1)
