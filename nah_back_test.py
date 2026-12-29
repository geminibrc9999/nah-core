#!/usr/bin/env python3
"""nah_back_test.py (v8.0 — Concise 5-Stage Merchant Micro-Bank & Free-Speech Forum Verification Suite)

LLM Architectural Contract:
- DAG Layer: 6 (offline test suite importing nah_core + nah_back_keys/bank/node/station/pocket).
- Coverage:
  Stage 1: Secp256k1, hedged BIP-340 Schnorr, 0600/symlink/.env guards, receipt fee binding, ord Runestones, SSRF & QR URIs.
  Stage 2: MVCC Sparse Merkle-Sum PoR tree (+ 250-step multi-Pocket fuzz), 0600 WAL/RO StationDB triggers, co-spend revert purge, broadcast staging & L1 planners.
  Stage 3: Sovereign pruned RPC + atomic nah_core WAL snapshot burn guard, fail-closed undo heights, Explorer redirects/quorum/vout-0 fee coins & deposit guards.
  Stage 4: Keyless Cold-QR counter checkout, PREPARED grief guard, partial/full 0-sat surge decay, pruned L1 exits, --doctor, proxy IP caps & RFC 9112/9110 HTTP/1.1.
  Stage 5: Zero-downtime forum schema migration, PoW Faucet, Sybil-proof Earned-Zap unlock, atomic 1-step posts/comments, /p/<post_id> OpenGraph cards, pagination & receipt retention.
"""

import base64
import contextlib
import http.client
import http.server
import io
import json
import os
import random
import secrets
import socket
import sqlite3
import stat
import tempfile
import threading
import unittest
import unittest.mock
import urllib.parse

import nah_core

from nah_back_keys import (
    BIP125_MIN_RBF_DELTA, DEFAULT_COLD_SPK, EXTERNAL_CARRIER_SATS,
    HTTPS_SCHEME, HTTP_SCHEME, INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS,
    MAX_OP_RETURN_RELAY_BYTES, MAX_SPLIT_PACKETS, MAX_VAULT_MEMPOOL_DEPTH,
    MIN_L1_CONFIRMATIONS, NAH_RUNE_SPACED_NAME, SQLITE_SCHEMA_VERSION,
    StationConfig, TapSighashMidstate, addr_to_p2tr_spk,
    allocate_runestone_nah_outputs, assert_not_symlink,
    build_nah_runestone_spk, clean_hex64, close_quietly, compact_json,
    compute_por_root_digest, compute_station_auth_digest,
    compute_taproot_keypath_sighash, conf_fields, decode_p2tr_address,
    encode_bech32m_p2tr, format_station_auth_msg, is_restricted_ip_address,
    load_station_config, normalize_station_url, open_readonly_sqlite_conn,
    outpoint_dict, p2tr_spk, parse_raw_segwit_tx, parse_strict_int,
    read_raw_master_key32, read_station_identity, render_station_env_text,
    resolve_client_ip, schnorr_sign, schnorr_verify, serialize_tx, sha256,
    sha256d, sign_ephemeral_receipt, spk_bytes_to_p2tr_address, unix_ts,
    verify_nah_conservation_gate, verify_payment_receipt,
    verify_por_root_envelope, verify_vault_bind_proof,
    write_raw_master_key32, xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_bank import (
    IncrementalPorMerkleTree, decode_nah_payment_uri,
    pack_treasury_meta_json, plan_evacuation_sweep_batch,
    plan_next_treasury_upkeep, split_even_with_lead_remainder,
    verify_and_assemble_signed_withdrawal, verify_por_merkle_sum_proof,
)
from nah_back_node import (
    StationNodeClient, SyncBackendError, make_broadcast_result,
    normalize_fee_rates_dict, tx_status_dict,
)
from nah_back_station import (
    SIGNAL_COMMENT_MAX_BODY_CHARS, SIGNAL_COMMENT_MIN_ZAP_NAH,
    SIGNAL_POST_MAX_BODY_CHARS, SIGNAL_POST_MIN_ZAP_NAH, StationDB,
    verify_pruned_3conf_finalization,
)
from nah_back_pocket import (
    StationBank, StationHTTPServer, run_station_doctor,
)

__all__ = ("NahBackVerificationSuite", "run_all_tests")

_HTTP_LOOP = f"{HTTP_SCHEME}127.0.0.1"
_HTTPS_SHOP = f"{HTTPS_SCHEME}pay.miamishop.example"


def _det_wallet(label):
    priv = sha256(f"nah_v80_test_wallet|{label}".encode("utf-8"))
    pk = xonly_pubkey_from_priv(priv)
    return priv, pk, encode_bech32m_p2tr(pk), p2tr_spk(pk)


def _dep_outputs(amount_nah, target_spk, *extra_outputs, carrier_sats=INTERNAL_CARRIER_SATS):
    outs = [(0, b""), (int(carrier_sats), bytes(target_spk)), *extra_outputs]
    outs[0] = (0, build_nah_runestone_spk([(int(amount_nah), 1)], len(outs)))
    return outs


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


def _reg_dep(bank, u_priv, u_addr, amount_nah, vout, raw_hex, txid):
    return bank.register_pocket_deposit({
        "depositor_address": u_addr, "vout": int(vout), "amount_nah": int(amount_nah), "raw_tx_hex": raw_hex,
        **_sign_auth(u_priv, bank.station_pubkey32, "pocket_deposit", u_addr, f"{txid}:{int(vout)}", int(amount_nah)),
    })


def _signed_send_req(s_priv, s_addr, r_addr, amount_nah, fee_nah, nonce, st_pk, **extra):
    amt, fee, step = int(amount_nah), int(fee_nah), int(nonce)
    return {
        "sender_address": s_addr, "recipient_address": r_addr,
        "amount_nah": amt, "signed_fee_nah": fee, "auth_nonce": step,
        **extra,
        **_sign_auth(s_priv, st_pk, "pocket_send", s_addr, r_addr, amt, fee, step),
    }


def _signed_board_post_pay_req(a_priv, a_addr, amount_nah, fee_nah, nonce, st_pk, **fields):
    amt, fee, step = int(amount_nah), int(fee_nah), int(nonce)
    return {
        "author_address": a_addr, "amount_nah": amt, "signed_fee_nah": fee, "auth_nonce": step,
        **fields,
        **_sign_auth(a_priv, st_pk, "board_post_pay", a_addr, amt, fee, step),
    }


def _signed_board_comment_pay_req(a_priv, a_addr, post_id, parent_id, amount_nah, fee_nah, nonce, st_pk, **fields):
    amt, fee, step = int(amount_nah), int(fee_nah), int(nonce)
    pid, par = str(post_id), str(parent_id or "")
    return {
        "author_address": a_addr, "post_id": pid, "parent_id": par,
        "amount_nah": amt, "signed_fee_nah": fee, "auth_nonce": step,
        **fields,
        **_sign_auth(a_priv, st_pk, "board_comment_pay", a_addr, pid, par, amt, fee, step),
    }


def _signed_prep_req(u_priv, u_addr, amount_nah, fee_sats, sat_ops, nonce, st_pk, recip_addr=None):
    amt, fee, step = int(amount_nah), int(fee_sats), int(nonce)
    ops = list(sat_ops)
    eff_r = u_addr if recip_addr is None else recip_addr
    req = {
        "user_address": u_addr, "amount_nah": amt, "fee_sats": fee,
        "user_sat_outpoints": ops, "auth_nonce": step,
        **_sign_auth(u_priv, st_pk, "withdraw_prep", u_addr, eff_r, amt, fee, ",".join(ops), step),
    }
    if recip_addr is not None:
        req["recipient_address"] = recip_addr
    return req


def _signed_conf_req(prep_res, u_priv, st_pk):
    wid = prep_res["withdrawal_id"]
    return {
        "withdrawal_id": wid,
        "user_sat_sigs_hex": [schnorr_sign(bytes.fromhex(sh_h), u_priv).hex() for sh_h in prep_res["sighashes_user"]],
        **_sign_auth(u_priv, st_pk, "withdraw_conf", wid, prep_res["txid"]),
    }


def _write_http_reply(handler, code, ctype, body=b""):
    handler.send_response(int(code))
    if ctype:
        handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    if body:
        handler.wfile.write(body)


def _http_req(conn, method, path, body_obj=None, extra_headers=None):
    body = compact_json(body_obj).encode("utf-8") if body_obj is not None else None
    hdrs = {"Content-Type": "application/json", "Content-Length": str(len(body))} if body is not None else {}
    if extra_headers:
        hdrs.update(extra_headers)
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    return resp.status, (json.loads(raw.decode("utf-8")) if raw else None), conn.sock


def _http_text_req(conn, method, path, extra_headers=None):
    conn.request(method, path, headers=dict(extra_headers or {}))
    resp = conn.getresponse()
    raw = resp.read()
    hdrs = {str(k).lower(): str(v) for k, v in resp.getheaders()}
    return resp.status, raw.decode("utf-8", errors="replace"), hdrs


def _raw_http_exchange(port, raw_req_bytes):
    with socket.create_connection(("127.0.0.1", int(port)), timeout=5.0) as sock:
        sock.sendall(raw_req_bytes)
        chunks = []
        while chunk := sock.recv(4096):
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")


class _MockBitcoinChain(StationNodeClient):
    def __init__(self, start_tip=950_100):
        super().__init__()
        self._lock = threading.RLock()
        self.tip = int(start_tip)
        self.feerate_rates = normalize_fee_rates_dict(1.0, 2.0, 2.5, 3.0, 5.0)
        self.txs, self.utxos, self.spends, self.genesis_prevouts = {}, {}, {}, {}
        self._mint_seq = 0

    @property
    def sync_mode(self):
        return "SOVEREIGN_NODE"

    def _tx_bh(self, txid):
        rec = self.txs.get(txid)
        return int(rec["block_height"]) if rec is not None else 0

    def _record_utxo(self, txid, vout, sats_value, spk_b, nah_amount):
        op = f"{txid}:{int(vout)}"
        rec = {
            "txid": txid, "vout": int(vout), "sats_value": int(sats_value),
            "spk_bytes": spk_b, "spk_hex": spk_b.hex(),
            "address": spk_bytes_to_p2tr_address(spk_b), "nah_amount": int(nah_amount),
        }
        self.utxos[op] = self.genesis_prevouts[op] = rec
        return op

    def mint_utxo(self, addr, sats_value, nah_amount=0, *, confirmed=True, block_height=None):
        with self._lock:
            self._mint_seq += 1
            spk_b = addr_to_p2tr_spk(addr)
            fake_in = sha256(f"genesis_in|{self._mint_seq}".encode("ascii")).hex()
            sats_i, nah_i = int(sats_value), int(nah_amount)
            outs = _dep_outputs(nah_i, spk_b, carrier_sats=sats_i) if nah_i > 0 else [(sats_i, spk_b)]
            vo = 1 if nah_i > 0 else 0
            txid, raw_hex = serialize_tx(2, [(fake_in, 0, sats_i + 1_000, spk_b, 0xFFFFFFFD)], outs, [[b"\x22" * 64]], 0)
            bh = (int(block_height) if block_height is not None else (self.tip - 10)) if confirmed else 0
            self.txs[txid] = {
                "raw_hex": raw_hex, "parsed": parse_raw_segwit_tx(raw_hex),
                "block_height": bh, "fee_sats": 1_000, "input_ops": [],
            }
            return txid, vo, self._record_utxo(txid, vo, sats_i, spk_b, nah_i)

    def evict_mempool_tx(self, txid):
        tx_l = clean_hex64(txid)
        with self._lock:
            rec = self.txs.get(tx_l)
            if rec is None or int(rec["block_height"]) > 0:
                return False
            n_outs = len(rec["parsed"]["outputs"])
            for vo_idx in range(n_outs):
                if child_tx := self.spends.get(f"{tx_l}:{vo_idx}"):
                    self.evict_mempool_tx(child_tx)
            for vo_idx in range(n_outs):
                op_out = f"{tx_l}:{vo_idx}"
                self.utxos.pop(op_out, None)
                self.genesis_prevouts.pop(op_out, None)
            for in_op in rec["input_ops"]:
                self.spends.pop(in_op, None)
                if (prev := self.genesis_prevouts.get(in_op)) is not None:
                    self.utxos[in_op] = prev
            self.txs.pop(tx_l, None)
            return True

    def mine_blocks(self, count=1):
        with self._lock:
            for _ in range(max(0, int(count))):
                self.tip += 1
                for rec in self.txs.values():
                    if int(rec["block_height"]) == 0:
                        rec["block_height"] = self.tip
            return self.tip

    def get_sync_state(self, force_refresh=False):
        _ = force_refresh
        with self._lock:
            return {
                "synced": True, "btc_tip": self.tip, "nah_tip": self.tip,
                "effective_tip": self.tip, "sync_mode": "SOVEREIGN_NODE",
            }

    def get_fee_estimates(self, force_refresh=False):
        _ = force_refresh
        with self._lock:
            return {**self.feerate_rates, "updated_at": unix_ts()}

    def get_raw_tx_hex(self, txid, height_hint=0):
        _ = height_hint
        with self._lock:
            rec = self.txs.get(clean_hex64(txid))
            return rec["raw_hex"] if rec is not None else ""

    def get_tx_status(self, txid, height_hint=0, vout_hint=None):
        _ = (height_hint, vout_hint)
        with self._lock:
            rec = self.txs.get(clean_hex64(txid))
            return tx_status_dict() if rec is None else tx_status_dict(True, **conf_fields(rec["block_height"], self.tip))

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        if not (tx_l := clean_hex64(txid)):
            return {"unspent": False}
        op = f"{tx_l}:{int(vout)}"
        with self._lock:
            if include_mempool:
                u = self.utxos.get(op)
            else:
                prev, sp_tx = self.genesis_prevouts.get(op), self.spends.get(op)
                u = (
                    prev
                    if (prev is not None and self._tx_bh(prev["txid"]) > 0 and not (sp_tx and self._tx_bh(sp_tx) > 0))
                    else None
                )
            if u is None:
                return {"unspent": False}
            return {
                "unspent": True, "sats_value": int(u["sats_value"]),
                "spk_hex": u["spk_hex"], "address": u["address"], **conf_fields(self._tx_bh(u["txid"]), self.tip),
            }

    def get_outpoint_spend(self, txid, vout, height_hint=0):
        _ = height_hint
        if not (tx_l := clean_hex64(txid)):
            return {"spent": False, "parent_seen": False}
        op = f"{tx_l}:{int(vout)}"
        with self._lock:
            if (sp_tx := self.spends.get(op)) is not None:
                sp_bh = self._tx_bh(sp_tx)
                return {
                    "spent": True, "parent_seen": True, "spending_txid": sp_tx,
                    "confirmed": bool(sp_bh > 0), "block_height": sp_bh,
                }
            return {"spent": False, "parent_seen": (tx_l in self.txs)}

    def lookup_nah_outpoint_raw(self, txid, vout):
        if not (tx_l := clean_hex64(txid)):
            return None
        op = f"{tx_l}:{int(vout)}"
        with self._lock:
            prev = self.genesis_prevouts.get(op)
            if prev is None or (prev_bh := self._tx_bh(prev["txid"])) <= 0:
                return None
            sp_tx = self.spends.get(op)
            sp_bh = self._tx_bh(sp_tx) if sp_tx else 0
            return {
                "outpoint": op, "address": prev["address"], "nah_amount": int(prev["nah_amount"]),
                "block_height": prev_bh, "spent_height": (sp_bh if sp_bh > 0 else None),
            }

    def list_address_utxos_raw(self, address, sat_hints=(), allow_chainstate_scan=True):
        _ = (sat_hints, allow_chainstate_scan)
        clean_a = str(address or "").strip().lower()
        with self._lock:
            return [
                outpoint_dict(
                    u["txid"], u["vout"], sats_value=int(u["sats_value"]), spk_hex=u["spk_hex"],
                    nah_amount=int(u["nah_amount"]), nah_known=(bh > 0), **conf_fields(bh, self.tip),
                )
                for u in self.utxos.values()
                if u["address"] == clean_a
                for bh in (self._tx_bh(u["txid"]),)
            ]

    def broadcast_raw_tx(self, raw_tx_hex):
        clean_h = str(raw_tx_hex or "").strip().lower()
        parsed = parse_raw_segwit_tx(clean_h)
        txid = parsed["txid"]

        with self._lock:
            if txid in self.txs:
                return make_broadcast_result(txid, accepted=True, already_known=True)
            input_ops = [f"{str(it).lower()}:{int(iv)}" for it, iv, _ in parsed["inputs"]]
            conflict_txids, prev_recs = set(), []
            for in_op in input_ops:
                if (prev := self.genesis_prevouts.get(in_op)) is None:
                    return make_broadcast_result(txid, conflict=True, error="missingorspent")
                if (sp_tx := self.spends.get(in_op)) is not None:
                    if self._tx_bh(sp_tx) > 0:
                        return make_broadcast_result(txid, conflict=True, error="txn-mempool-conflict")
                    conflict_txids.add(sp_tx)
                elif in_op not in self.utxos:
                    return make_broadcast_result(txid, conflict=True, error="missingorspent")
                prev_recs.append(prev)

            new_fee = sum(int(p["sats_value"]) for p in prev_recs) - sum(int(v) for v, _ in parsed["outputs"])
            if new_fee < 0:
                return make_broadcast_result(txid, error="bad-txns-in-belowout")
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
                self.spends[in_op] = txid
            self.txs[txid] = {
                "raw_hex": clean_h, "parsed": parsed, "block_height": 0,
                "fee_sats": new_fee, "input_ops": input_ops,
            }
            for vo_idx, (val_sats, spk_b) in enumerate(parsed["outputs"]):
                if not (raw_spk := bytes(spk_b)).startswith(b"\x6a"):
                    self._record_utxo(txid, vo_idx, val_sats, raw_spk, alloc.get(vo_idx, 0))
            return make_broadcast_result(txid, accepted=True)


class NahBackVerificationSuite(unittest.TestCase):
    def test_stage1_cryptography_runestones_qr_uris_and_config(self):
        for tunnel_ip in ("64:ff9b::a9fe:a9fe", "2001:0000:4136:e378:8000:63bf:3fff:fdd2", "2002:0a00:0001::1"):
            self.assertTrue(is_restricted_ip_address(tunnel_ip, allow_private=False))
        self.assertFalse(is_restricted_ip_address("2606:4700:4700::1111", allow_private=False))
        self.assertEqual(StationConfig(station_db_path=":memory:", station_key_path="", station_host="[::1]").station_host, "::1")
        for bad_int in ("²", "-0", "-00"):
            with self.assertRaises(ValueError):
                parse_strict_int(bad_int, "Numeric input")
        with self.assertRaises(ValueError):
            normalize_station_url(f"{HTTPS_SCHEME}station.example.com.")
        for bad_url in ("javascript:alert(1)", f"{HTTP_SCHEME}169.254.169.254"):
            with self.assertRaises(ValueError):
                StationConfig(station_db_path=":memory:", station_key_path="", cold_wallet_url=bad_url)
            with self.assertRaises(ValueError):
                StationConfig(station_db_path=":memory:", station_key_path="", pay_app_url=bad_url)

        with tempfile.TemporaryDirectory() as tmp:
            kp, env_p = os.path.join(tmp, "nah_station.key"), os.path.join(tmp, "nah_station.env")
            raw_m = bytearray(secrets.token_bytes(32))
            seed_copy = bytes(raw_m)
            write_raw_master_key32(kp, raw_m)
            loop_url, app_url = f"{_HTTP_LOOP}:18090", f"{HTTPS_SCHEME}pay.customshop.example"
            with open(env_p, "w", encoding="utf-8") as f:
                f.write(render_station_env_text(StationConfig(
                    station_db_path=":memory:", station_key_path=kp,
                    allow_loopback_http=True, public_url=loop_url, pay_app_url=f"{app_url}/",
                )))
            if os.name == "posix":
                os.chmod(kp, 0o644)
                os.chmod(env_p, 0o644)
            loaded_m = read_raw_master_key32(kp)
            loaded_cfg = load_station_config(env_p)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(kp).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(env_p).st_mode), 0o600)
            self.assertEqual(
                (loaded_cfg.station_key_path, loaded_cfg.allow_loopback_http, loaded_cfg.public_url, loaded_cfg.pay_app_url),
                (os.path.abspath(kp), True, loop_url, app_url),
            )
            self.assertEqual((bytes(loaded_m), read_station_identity(kp)), (seed_copy, read_station_identity(master32=seed_copy)))
            zero_wipe_bytes(raw_m, loaded_m)
            self.assertEqual(raw_m, bytearray(32))

            sym_p = os.path.join(tmp, "evil_link.key")
            os.symlink(kp, sym_p)
            with self.assertRaises(ValueError):
                assert_not_symlink(sym_p)

        a_priv, a_pk, a_addr, a_spk = _det_wallet("stage1_alice")
        _, b_pk, b_addr, _ = _det_wallet("stage1_bob")
        _, _, _, v_spk = _det_wallet("stage1_vault")

        self.assertEqual((decode_p2tr_address(a_addr), spk_bytes_to_p2tr_address(a_spk)), (a_pk, a_addr))
        msg32 = sha256(b"satoshi_audit_v80")
        sig1, sig2 = schnorr_sign(msg32, a_priv), schnorr_sign(msg32, a_priv)
        self.assertNotEqual(sig1, sig2)
        self.assertTrue(schnorr_verify(msg32, a_pk, sig1) and schnorr_verify(msg32, a_pk, sig2))
        self.assertFalse(schnorr_verify(msg32, b_pk, sig1))

        rcpt = sign_ephemeral_receipt("ab" * 16, a_addr, b_addr, 500_000, 0, 330, "POCKET_WITHDRAW", unix_ts(), a_priv)
        self.assertTrue(verify_payment_receipt(rcpt, a_pk))
        self.assertFalse(verify_payment_receipt({**rcpt, "station_fee_sats": 0}, a_pk))

        sample_txid, sample_raw = _sign_single_p2tr_spend_tx("11" * 32, 0, 5_000, a_priv, [(4_500, a_spk)])
        self.assertEqual(parse_raw_segwit_tx(sample_raw)["txid"], sample_txid)
        with self.assertRaises(ValueError):
            parse_raw_segwit_tx(sample_raw[:8] + "  " + sample_raw[8:])

        amts7 = split_even_with_lead_remainder(MAX_CIRCULATING_NAHS, MAX_SPLIT_PACKETS)
        rs7 = build_nah_runestone_spk([(amt, idx + 1) for idx, amt in enumerate(amts7)], 8)
        self.assertLessEqual(len(rs7), MAX_OP_RETURN_RELAY_BYTES)
        outs7 = [(0, rs7)] + [(INTERNAL_CARRIER_SATS, v_spk) for _ in range(7)]
        self.assertTrue(verify_nah_conservation_gate(outs7, MAX_CIRCULATING_NAHS, internal_spk=v_spk))
        two_rs_outs = [(0, build_nah_runestone_spk([(1_000, 1)], 3)), (EXTERNAL_CARRIER_SATS, a_spk), (0, b"\x6a\x5d\x02\x02\x08")]
        self.assertNotEqual(nah_core.parse_runestone(nah_core.extract_runestone([s for _, s in two_rs_outs]), 3, 1)[0], "CENOTAPH")
        self.assertEqual(allocate_runestone_nah_outputs(two_rs_outs, input_nah=1_000)["alloc"], {1: 1_000})
        with self.assertRaises(ValueError):
            verify_nah_conservation_gate([(0, build_nah_runestone_spk([(1_000, 1)], 2)), (EXTERNAL_CARRIER_SATS, DEFAULT_COLD_SPK)], 1_000)

        edict_tail = build_nah_runestone_spk([(1_000, 1)], 2)[3:]
        odd_payload = b"\x01\x05\x63\x07" + edict_tail
        odd_spk = b"\x6a\x5d" + bytes([len(odd_payload)]) + odd_payload
        self.assertNotEqual(nah_core.parse_runestone(odd_payload, 2, 1)[0], "CENOTAPH")
        self.assertEqual(allocate_runestone_nah_outputs([(0, odd_spk), (EXTERNAL_CARRIER_SATS, a_spk)], input_nah=1_000)["alloc"], {1: 1_000})

        cenotaph_spks = (
            b"\x6a\x5d\x02\x02\x08",
            b"\x6a\x5d\x02\x02\x02",
            b"\x6a\x5d\x02\x06\x01",
            b"\x6a\x5d\x02\x04\x01",
            b"\x6a\x5d\x04\x02\x01\x08\x01",
            b"\x6a\x5d\x04\x02\x01\x0c\x01",
            b"\x6a\x5d" + bytes([2 + len(edict_tail)]) + b"\x06\x01" + edict_tail,
        )
        for bad_rs in cenotaph_spks:
            self.assertEqual(nah_core.parse_runestone(nah_core.extract_runestone([bad_rs]), 2, 1)[0], "CENOTAPH")
            self.assertEqual(allocate_runestone_nah_outputs([(0, bad_rs), (EXTERNAL_CARRIER_SATS, a_spk)], input_nah=1_000)["status"], "CENOTAPH")
            with self.assertRaises(ValueError):
                verify_nah_conservation_gate([(0, bad_rs), (EXTERNAL_CARRIER_SATS, a_spk)], 1_000)

        tok_url = f"{HTTPS_SCHEME}pay.tokyoshop.example"
        parsed_uri = decode_nah_payment_uri(
            f"nah:{b_addr}?amount=2500000&station={urllib.parse.quote(tok_url, safe='')}&memo=Matcha",
            local_station_url=_HTTPS_SHOP,
        )
        self.assertEqual((parsed_uri["recipient_address"], parsed_uri["amount_nah"], parsed_uri["is_local_station"]), (b_addr, 2_500_000, False))
        with self.assertRaises(ValueError):
            decode_nah_payment_uri(f"nah:{b_addr}?ph={'aa' * 32}")

    def test_stage2_mvcc_por_tree_wal_sqlite_and_treasury_planners(self):
        st_priv, st_pk, _, _ = _det_wallet("stage2_station")
        v_priv, _, v_addr, _ = _det_wallet("stage2_vault")
        _, cold_pk, cold_addr, _ = _det_wallet("stage2_cold")
        u1_addr, u2_addr, u3_addr = (_det_wallet(f"stage2_u{i}")[2] for i in (1, 2, 3))
        blind_seed, now_ts = sha256(b"stage2_por_seed"), unix_ts()

        with contextlib.closing(IncrementalPorMerkleTree(
            blind_seed, st_priv, v_addr, initial_map={}, root_ts=now_ts,
            initial_seq=1, vault_priv32=v_priv, public_url=_HTTPS_SHOP,
        )) as tree:
            empty_meta = tree.get_root(root_ts=now_ts)
            self.assertTrue(verify_vault_bind_proof(
                _HTTPS_SHOP, st_pk, v_addr, empty_meta["por_root_hex"], empty_meta["por_root_ts"], empty_meta["vault_bind_sig_hex"]
            ))
            self.assertEqual(verify_por_root_envelope(empty_meta, st_pk, v_addr, require_vault_bind=True, public_url=_HTTPS_SHOP, now_ts=now_ts)[1], 0)
            forged_sig = schnorr_sign(compute_por_root_digest(v_addr, empty_meta["por_root_hex"], 50, 0, now_ts), st_priv).hex()
            with self.assertRaises(ValueError):
                verify_por_root_envelope({**empty_meta, "por_total_liabilities_nah": 50, "por_sig_hex": forged_sig}, st_pk, v_addr, now_ts=now_ts)

            tree.commit_staged(tree.stage_updates({u1_addr: 12_500_000, u2_addr: 37_500_000}, next_seq=2))
            p_u1 = tree.extract_proof(u1_addr, root_ts=now_ts)
            self.assertTrue(verify_por_merkle_sum_proof(p_u1, u1_addr, st_pk, v_addr, expected_liability_nah=12_500_000, require_vault_bind=True, public_url=_HTTPS_SHOP, now_ts=now_ts))
            self.assertTrue(verify_por_merkle_sum_proof(tree.extract_proof(u3_addr, root_ts=now_ts), u3_addr, st_pk, v_addr, expected_liability_nah=0, require_vault_bind=True, public_url=_HTTPS_SHOP, now_ts=now_ts))
            self.assertFalse(verify_por_merkle_sum_proof(dict(p_u1, liability_nah=12_500_001), u1_addr, st_pk, v_addr, now_ts=now_ts))

            tree.commit_staged(tree.stage_updates({u1_addr: 0, u2_addr: 40_000_000}, next_seq=3))
            self.assertEqual(
                (tree.extract_proof(u1_addr, root_ts=now_ts, seq=2)["liability_nah"], tree.get_root(root_ts=now_ts, seq=3)["por_total_liabilities_nah"]),
                (12_500_000, 40_000_000),
            )

        fuzz_addrs = [_det_wallet(f"stage2_fuzz_{i}")[2] for i in range(25)]
        rng = random.Random(946855118)
        ref_map = {}
        with contextlib.closing(IncrementalPorMerkleTree(
            blind_seed, st_priv, v_addr, initial_map={}, root_ts=now_ts,
            initial_seq=1, vault_priv32=v_priv, public_url=_HTTPS_SHOP,
        )) as f_tree:
            w_a, w_b = fuzz_addrs[0], fuzz_addrs[1]
            for step_updates in (
                {w_a: 99_898_999_798, w_b: 100_000_000},
                {w_b: 101_000_000},
                {w_a: 99_897_999_798},
            ):
                for k_addr, v_amt in step_updates.items():
                    ref_map[k_addr] = v_amt
                f_tree.commit_staged(f_tree.stage_updates(step_updates))
                for chk_addr in (w_a, w_b, fuzz_addrs[2]):
                    self.assertTrue(verify_por_merkle_sum_proof(
                        f_tree.extract_proof(chk_addr, root_ts=now_ts), chk_addr, st_pk, v_addr,
                        expected_liability_nah=ref_map.get(chk_addr, 0),
                        require_vault_bind=True, public_url=_HTTPS_SHOP, now_ts=now_ts,
                    ))

            for step in range(1, 251):
                batch = {}
                for w_pick in rng.sample(fuzz_addrs, rng.randint(1, 4)):
                    roll = rng.random()
                    if w_pick in ref_map and roll < 0.32:
                        batch[w_pick] = 0
                        ref_map.pop(w_pick, None)
                    elif w_pick not in ref_map and roll < 0.15:
                        batch[w_pick] = 0
                    else:
                        amt = rng.randint(1, 500_000_000_000)
                        batch[w_pick] = amt
                        ref_map[w_pick] = amt
                f_tree.commit_staged(f_tree.stage_updates(batch))

                root_meta = f_tree.get_root(root_ts=now_ts)
                self.assertEqual(
                    (root_meta["por_leaf_count"], root_meta["por_total_liabilities_nah"]),
                    (len(ref_map), sum(ref_map.values())),
                )
                for chk_w in fuzz_addrs:
                    self.assertEqual(f_tree.extract_proof(chk_w, root_ts=now_ts)["liability_nah"], ref_map.get(chk_w, 0))

                verify_targets = set(batch.keys())
                if ref_map:
                    verify_targets.add(rng.choice(tuple(ref_map.keys())))
                if step % 50 == 0:
                    verify_targets.update(fuzz_addrs)
                for v_w in verify_targets:
                    self.assertTrue(verify_por_merkle_sum_proof(
                        f_tree.extract_proof(v_w), v_w, st_pk, v_addr,
                        expected_liability_nah=ref_map.get(v_w, 0),
                        require_vault_bind=True, public_url=_HTTPS_SHOP,
                    ))

                if step % 25 == 0:
                    with contextlib.closing(IncrementalPorMerkleTree(
                        blind_seed, st_priv, v_addr, initial_map=ref_map, root_ts=now_ts,
                        initial_seq=root_meta["por_seq"], vault_priv32=v_priv, public_url=_HTTPS_SHOP,
                    )) as fresh_tree:
                        fresh_meta = fresh_tree.get_root(root_ts=now_ts)
                        self.assertEqual(
                            (root_meta["por_root_hex"], root_meta["por_total_liabilities_nah"], root_meta["por_leaf_count"]),
                            (fresh_meta["por_root_hex"], fresh_meta["por_total_liabilities_nah"], fresh_meta["por_leaf_count"]),
                        )

        with tempfile.TemporaryDirectory() as tmp:
            db_p = os.path.join(tmp, "stage2_wal.sqlite")
            cfg = StationConfig(
                station_db_path=db_p, station_key_path="", cold_address=cold_addr,
                target_vault_packets=4, target_sat_utxos=3, auto_split_max_feerate=8.0,
                vault_keep_nahs=100_000_000, cold_sweep_min_nahs=50_000_000,
                vault_keep_sats=60_000, cold_sweep_min_sats=25_000,
            )
            with contextlib.closing(StationDB(db_p, cfg=cfg)) as sdb:
                sdb.init_por_tree(blind_seed, st_priv, v_addr, vault_priv32=v_priv)
                if os.name == "posix":
                    with self.assertRaises(ValueError):
                        StationDB(db_p, cfg=cfg)
                with sdb.write_tx() as cur:
                    sdb.credit_pocket_balance_db(cur, u1_addr, 5_000_000, cfg, now_ts, enforce_floor=True)
                    sdb.credit_pocket_balance_db(cur, u2_addr, 3_000_000, cfg, now_ts, enforce_floor=True)
                    sdb.debit_pocket_balance_db(cur, u1_addr, 5_000_000, cfg, now_ts, bump_nonce=True)
                    sdb.upsert_vault_nah_utxo_db(
                        cur, "10" * 32, 1, 15_000_000, INTERNAL_CARRIER_SATS,
                        mempool_depth=MAX_VAULT_MEMPOOL_DEPTH - 1, trusted_internal=1, confirmed_l1=0, origin_id="d3", now_ts=now_ts,
                    )
                    cur.execute(
                        "INSERT INTO vault_txs (vtx_id, tx_kind, txid, status, created_at, updated_at) "
                        "VALUES ('d3', 'SPLIT', ?, 'BROADCASTING', ?, ?)",
                        ("10" * 32, now_ts, now_ts),
                    )
                if os.name == "posix":
                    for sfx in ("", "-wal", ".lock"):
                        if os.path.exists(db_p + sfx):
                            self.assertEqual(stat.S_IMODE(os.stat(db_p + sfx).st_mode), 0o600)
                with sdb.read_cursor() as rcur:
                    self.assertEqual((sdb.nonzero_pockets_count(rcur), sdb.total_pocket_liabilities(rcur)), (1, 3_000_000))
                    self.assertEqual(sdb.query_unlocked_vault_nah_ro(rcur, now_ts), [])
                with sdb.write_tx() as cur:
                    self.assertTrue(sdb.promote_vault_tx_mempool_db(cur, "d3", now_ts))
                with sdb.read_cursor() as rcur:
                    self.assertEqual(len(sdb.query_unlocked_vault_nah_ro(rcur, now_ts)), 1)

                parent_d3 = pack_treasury_meta_json([
                    outpoint_dict("09" * 32, 1, nah_amount=15_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1)
                ])
                co_metas = compact_json([
                    outpoint_dict("10" * 32, 1, nah_amount=15_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=0, origin_id="d3"),
                    outpoint_dict("12" * 32, 1, nah_amount=10_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1),
                ])
                with sdb.write_tx() as cur:
                    cur.execute("UPDATE vault_txs SET parent_meta_json = ? WHERE vtx_id = 'd3'", (parent_d3,))
                    sdb.spend_and_recycle_vault_coins_db(
                        cur, "13" * 32, now_ts, vault_ops=(f"{'10' * 32}:1", f"{'12' * 32}:1"),
                        nah_changes=[{"vout": 2, "nah_amount": 7_000_000, "sats_value": INTERNAL_CARRIER_SATS}],
                        next_depth=MAX_VAULT_MEMPOOL_DEPTH, trusted_internal=1, confirmed_l1=0, origin_id="wco",
                    )
                    cur.execute(
                        "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, fee_sats, "
                        "vault_inputs_meta_json, txid, raw_tx_hex, status, created_at) "
                        "VALUES ('wco', ?, 18000000, 300, ?, ?, 'dead', 'COMPLETED', ?)",
                        (u2_addr, co_metas, "13" * 32, now_ts),
                    )
                    sdb.revert_vault_tx_db(cur, sdb.get_vault_tx_ro(cur, "d3"), now_ts, unspent_ops_set={f"{'09' * 32}:1"})
                with sdb.read_cursor() as rcur:
                    self.assertEqual(sdb.vault_backing_and_trusted_ro(rcur)[0], 15_000_000)
                    self.assertEqual(sdb.get_pending_withdrawal_ro(rcur, "wco")["raw_tx_hex"], "")

                sdb.prune_and_reconcile_l1(now_ts + 31 * 86_400, (), ())
                with sdb.read_cursor() as rcur:
                    self.assertIsNone(sdb.get_pocket_ro(rcur, u1_addr))
                    self.assertIsNotNone(sdb.get_pocket_ro(rcur, u2_addr))
                    seq_before_restart = sdb._por_seq_ro(rcur)

            with contextlib.closing(StationDB(db_p, read_only=True, cfg=cfg)) as ro_sdb:
                with ro_sdb.read_cursor() as rcur:
                    self.assertEqual(ro_sdb._por_seq_ro(rcur), seq_before_restart)
            with contextlib.closing(StationDB(db_p, cfg=cfg)) as sdb_restarted:
                sdb_restarted.init_por_tree(blind_seed, st_priv, v_addr, vault_priv32=v_priv)
                with sdb_restarted.read_cursor() as rcur:
                    self.assertEqual(sdb_restarted._por_seq_ro(rcur), seq_before_restart + 1)
                    restarted_prf = sdb_restarted.get_por_snapshot_for_cursor(
                        rcur, blind_seed, st_priv, v_addr, now_ts=now_ts, vault_priv32=v_priv, address=u2_addr
                    )
                self.assertTrue(verify_por_merkle_sum_proof(
                    restarted_prf, u2_addr, st_pk, v_addr, expected_liability_nah=3_000_000,
                    require_vault_bind=True, now_ts=now_ts,
                ))
            with contextlib.closing(open_readonly_sqlite_conn(db_p)) as ro_c:
                self.assertEqual(ro_c.execute("PRAGMA user_version").fetchone()[0], SQLITE_SCHEMA_VERSION)

            lump_v = [outpoint_dict("21" * 32, 1, nah_amount=600_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1)]
            big_s = [outpoint_dict("22" * 32, 0, sats_value=150_000, confirmed_l1=1)]
            split_v = [outpoint_dict(f"{30 + i:02d}" * 32, 1, nah_amount=150_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1) for i in range(4)]
            frag_330_v = [outpoint_dict(f"{40 + i:02d}" * 32, 1, nah_amount=25_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1) for i in range(6)]
            fan_s = [outpoint_dict(f"{50 + i:02d}" * 32, 0, sats_value=50_000, confirmed_l1=1) for i in range(3)]

            self.assertEqual(plan_next_treasury_upkeep(lump_v, big_s, 8_000_000, 2.0, cfg, v_priv)[0], "SPLIT")
            self.assertEqual(plan_next_treasury_upkeep(split_v, big_s, 8_000_000, 2.0, cfg, v_priv)[0], "SAT_FANOUT")
            cons_kind, cons_plan, _ = plan_next_treasury_upkeep(frag_330_v, fan_s, 8_000_000, 6.0, cfg, v_priv)
            self.assertEqual((cons_kind, cons_plan["merged_nah_packet"]["nah_amount"], len(cons_plan["spent_outpoints"])), ("CONSOLIDATE", 75_000_000, 4))
            self.assertEqual(plan_next_treasury_upkeep(split_v, fan_s, 8_000_000, 2.0, cfg, v_priv)[1]["swept_nah"], 492_000_000)
            evac_plan, _ = plan_evacuation_sweep_batch(split_v, fan_s, 8_000_000, 0, 2.0, v_priv, cold_pk)
            self.assertEqual((evac_plan["swept_nah"], evac_plan["nah_change_output"]["nah_amount"]), (592_000_000, 8_000_000))

    def test_stage3_sovereign_node_cloud_explorer_failover_and_deposit_verifiers(self):
        _, v_pk, v_addr, v_spk = _det_wallet("stage3_vault")
        u_priv, u_pk, u_addr, u_spk = _det_wallet("stage3_user")
        sp_priv, _, _, sp_spk = _det_wallet("stage3_fee_sponsor")
        bhash_tip, bhash_conf = sha256d(b"stage3_tip_950050").hex(), sha256d(b"stage3_blk_950040").hex()
        exp_auth = "Basic " + base64.b64encode(b"__cookie__:stage3_secret").decode("ascii")

        nah_txid, nah_raw = serialize_tx(2, [("aa" * 32, 0, 1_000, u_spk, 0xFFFFFFFD)], _dep_outputs(50_000_000, u_spk), [[b"\x11" * 64]], 0)
        sat_txid, sat_raw = serialize_tx(2, [("bb" * 32, 0, 25_000, u_spk, 0xFFFFFFFD)], [(20_000, u_spk)], [[b"\x22" * 64]], 0)
        pre_sat_txid, old_u_nah_tx, old_u_fee_tx = "77" * 32, "78" * 32, "79" * 32
        unres_undo_tx, mem_undo_tx, batch25_txid = "7a" * 32, "7b" * 32, "7c" * 32
        mined_dep_tx, mined_dep_raw = _sign_p2tr_inputs_tx(
            [(old_u_nah_tx, 1, INTERNAL_CARRIER_SATS, u_priv), (old_u_fee_tx, 0, 10_000, sp_priv)],
            _dep_outputs(25_000_000, v_spk),
        )
        mp_spend_txid, mp_spend_raw = _sign_single_p2tr_spend_tx(sat_txid, 0, 20_000, u_priv, [(19_000, v_spk)])
        mp_spend_active = [False]

        def _dispatch_rpc(req):
            m, p = req["method"], (req.get("params") or [])
            res = err = None
            if m == "getblockchaininfo":
                res = {"blocks": 950050, "headers": 950050, "initialblockdownload": False}
            elif m == "getblockhash":
                res = bhash_tip if int(p[0]) == 950050 else bhash_conf
            elif m == "getblockheader":
                bh_q = str(p[0]).lower()
                if bh_q in (bhash_tip, bhash_conf):
                    res = {"height": (950050 if bh_q == bhash_tip else 950040)}
                else:
                    err = {"code": -5, "message": "Block not found"}
            elif m == "gettxspendingprevout":
                q = (p[0] or [{}])[0]
                hit = mp_spend_txid if (mp_spend_active[0] and f"{str(q.get('txid') or '').lower()}:{int(q.get('vout', -1))}" == f"{sat_txid}:0") else ""
                res = [{"txid": q.get("txid", ""), "vout": int(q.get("vout", 0)), **({"spendingtxid": hit} if hit else {})}]
            elif m == "gettxout":
                op, inc_mp = f"{str(p[0]).lower()}:{int(p[1])}", (bool(p[2]) if len(p) > 2 else True)
                if op == f"{nah_txid}:1":
                    res = {"value": "0.00000330", "confirmations": 11, "bestblock": bhash_tip, "scriptPubKey": {"hex": u_spk.hex(), "address": u_addr}}
                elif op == f"{sat_txid}:0" and not (mp_spend_active[0] and inc_mp):
                    res = {"value": "0.00020000", "confirmations": 11, "bestblock": bhash_tip, "scriptPubKey": {"hex": u_spk.hex(), "address": u_addr}}
                elif op == f"{pre_sat_txid}:12":
                    res = {"value": "0.00018000", "confirmations": 100051, "bestblock": bhash_tip, "scriptPubKey": {"hex": u_spk.hex(), "address": u_addr}}
                elif op == f"{batch25_txid}:25":
                    res = {"value": "0.00015000", "confirmations": 11, "bestblock": bhash_tip, "scriptPubKey": {"hex": u_spk.hex(), "address": u_addr}}
                elif op == f"{mined_dep_tx}:1":
                    res = {"value": "0.00000330", "confirmations": 11, "bestblock": bhash_tip, "scriptPubKey": {"hex": v_spk.hex(), "address": v_addr}}
            elif m == "scantxoutset":
                res = {"success": True, "bestblock": bhash_tip, "unspents": [
                    {"txid": nah_txid, "vout": 1, "amount": "0.00000330", "height": 950040},
                    {"txid": sat_txid, "vout": 0, "amount": "0.00020000", "height": 950040},
                    {"txid": pre_sat_txid, "vout": 12, "amount": "0.00018000", "height": 850000},
                ]}
            elif m == "getrawtransaction":
                tx_q, verb = str(p[0]).lower(), (p[1] if len(p) > 1 else False)
                is_v2, blk_arg = (not isinstance(verb, bool) and verb == 2), (str(p[2]).lower() if len(p) > 2 else "")
                fee_vin = {"txid": old_u_fee_tx, "vout": 0, "prevout": {"height": 947200, "value": "0.00010000", "scriptPubKey": {"hex": sp_spk.hex()}}}
                if tx_q in (nah_txid, sat_txid) and not is_v2:
                    raw_h = nah_raw if tx_q == nah_txid else sat_raw
                    res = {"txid": tx_q, "hex": raw_h, "confirmations": 11, "blockhash": bhash_conf} if verb else raw_h
                elif tx_q == mined_dep_tx and blk_arg == bhash_conf:
                    res = (
                        {"txid": tx_q, "hex": mined_dep_raw, "confirmations": 11, "blockhash": bhash_conf, "vin": [
                            {"txid": old_u_nah_tx, "vout": 1, "prevout": {"height": 947200, "value": "0.00000330", "scriptPubKey": {"hex": u_spk.hex()}}},
                            fee_vin,
                        ]}
                        if is_v2 else mined_dep_raw
                    )
                elif tx_q in (unres_undo_tx, mem_undo_tx) and is_v2 and not blk_arg:
                    res = (
                        {"txid": tx_q, "confirmations": 200, "blockhash": "ee" * 32, "vin": [fee_vin]}
                        if tx_q == unres_undo_tx
                        else {"txid": tx_q, "vin": [fee_vin]}
                    )
                else:
                    err = {"code": -5, "message": "No such mempool transaction"}
            return {"result": res, "error": err, "id": req.get("id")}

        class _RpcHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                if self.headers.get("Authorization") != exp_auth:
                    return _write_http_reply(self, 401, "")
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8"))
                _write_http_reply(self, 200, "application/json", compact_json(_dispatch_rpc(req)).encode("utf-8"))

        _j = lambda obj: ("application/json", compact_json(obj).encode("utf-8"))
        tx_pre_rune, tx_post_nah, tx_post_btc_v0, tx_post_nah_v0 = "ab" * 32, "cd" * 32, "ef" * 32, "de" * 32
        exp_routes = {
            "/blocks/tip/height": ("text/plain", b"950050"),
            "/nah/status": _j({"synced_height": 950050}),
            f"/nah/utxos/{u_addr}": _j([
                {"txid": tx_post_nah, "vout": 1, "nah_amount": 12500000, "block_height": 950040},
                {"txid": tx_post_nah_v0, "vout": 0, "nah_amount": 5000000, "block_height": 950040},
            ]),
            f"/tx/{tx_pre_rune}": _j({"txid": tx_pre_rune, "status": {"confirmed": True, "block_height": 850000}, "vout": [{"value": 16000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}]}),
            f"/tx/{tx_pre_rune}/outspend/0": _j({"spent": False}),
            f"/tx/{tx_post_btc_v0}": _j({"txid": tx_post_btc_v0, "status": {"confirmed": True, "block_height": 950040}, "vout": [{"value": 14000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}]}),
            f"/tx/{tx_post_btc_v0}/outspend/0": _j({"spent": False}),
            f"/tx/{tx_post_nah_v0}": _j({"txid": tx_post_nah_v0, "status": {"confirmed": True, "block_height": 950040}, "vout": [{"value": 15000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}]}),
            f"/tx/{tx_post_nah_v0}/outspend/0": _j({"spent": False}),
            f"/nah/outpoint/{tx_post_nah}:1": _j({"nah_amount": 12500000, "block_height": 950040, "address": u_addr}),
        }
        fb_routes = {**exp_routes}

        def _exp_handler(routes):
            class _H(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    return

                def do_GET(self):
                    hit = routes.get(self.path.split("?", 1)[0])
                    code, (ct, body) = (200, hit) if hit is not None else (404, _j({"error": "not found"}))
                    _write_http_reply(self, code, ct, body)

                def do_POST(self):
                    raw_b = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                    _write_http_reply(self, 200, "text/plain", parse_raw_segwit_tx(raw_b.decode("ascii"))["txid"].encode("ascii"))
            return _H

        rpc_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RpcHandler)
        exp1 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _exp_handler(exp_routes))
        exp2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _exp_handler(fb_routes))
        for srv in (rpc_srv, exp1, exp2):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            rpc_url = f"{_HTTP_LOOP}:{rpc_srv.server_port}"
            exp1_url, exp2_url = f"{_HTTP_LOOP}:{exp1.server_port}", f"{_HTTP_LOOP}:{exp2.server_port}"

            with tempfile.TemporaryDirectory() as tmp:
                nah_db, ck_p = os.path.join(tmp, "nah_core_v22.sqlite"), os.path.join(tmp, ".cookie")
                with contextlib.closing(sqlite3.connect(nah_db)) as nc:
                    nc.executescript(f"""
                        CREATE TABLE nah_meta (id INTEGER PRIMARY KEY CHECK (id = 1), etch_txid TEXT, rune_name TEXT, premine INTEGER, divisibility INTEGER, symbol TEXT, mintable INTEGER);
                        INSERT INTO nah_meta VALUES (1, '{"00" * 32}', '{NAH_RUNE_SPACED_NAME}', 148300000000000, 0, 'NAH', 0);
                        CREATE TABLE nah_utxos (outpoint TEXT PRIMARY KEY, address TEXT, amount INTEGER, created_height INTEGER, spent_height INTEGER DEFAULT NULL);
                        INSERT INTO nah_utxos VALUES ('{nah_txid}:1', '{u_addr}', 50000000, 950040, NULL);
                        INSERT INTO nah_utxos VALUES ('{old_u_nah_tx}:1', '{u_addr}', 25000000, 947200, 950040);
                        INSERT INTO nah_utxos VALUES ('{mined_dep_tx}:1', '{v_addr}', 25000000, 950040, NULL);
                        CREATE TABLE indexed_blocks (height INTEGER PRIMARY KEY, block_hash TEXT);
                        INSERT INTO indexed_blocks VALUES (950040, '{bhash_conf}');
                        INSERT INTO indexed_blocks VALUES (950050, '{bhash_tip}');
                    """)
                    nc.commit()
                with open(ck_p, "w", encoding="utf-8") as f:
                    f.write("__cookie__:stage3_secret\n")

                mk_cfg = lambda rpc=rpc_url: StationConfig(
                    station_db_path=":memory:", station_key_path="", nah_core_db=nah_db,
                    btc_rpc_url=rpc, btc_rpc_cookie=ck_p, explorer_api="none", fallback_mempool_api="none",
                )
                with self.assertRaises(SyncBackendError):
                    StationNodeClient(mk_cfg(rpc=f"{HTTPS_SCHEME}169.254.169.254:8332"))

                with contextlib.closing(StationNodeClient(mk_cfg())) as s_node:
                    self.assertEqual((s_node.get_sync_state()["synced"], s_node.sync_mode), (True, "SOVEREIGN_NODE"))
                    self.assertEqual(s_node.list_verified_wallet_coins(u_addr, allow_uncached_scan=False)["btc_fee_coins"], [])
                    self.assertTrue(s_node.get_tx_status(batch25_txid, vout_hint=25)["confirmed"])
                    self.assertEqual(
                        s_node.resolve_confirmed_outpoint_nah(
                            "88" * 32, 0, block_height=950051, known_unspent_confirmed=True, parse_raw_fallback=False,
                            sync_state={"synced": True, "btc_tip": 950053, "nah_tip": 950053, "effective_tip": 950053},
                        ),
                        (0, False),
                    )
                    unres_sp_h = s_node._local_rpc.get_tx_undo_prevouts(unres_undo_tx, tip_height=950050)[f"{old_u_fee_tx}:0"]["spent_in_height"]
                    mem_sp_h = s_node._local_rpc.get_tx_undo_prevouts(mem_undo_tx, tip_height=950050)[f"{old_u_fee_tx}:0"]["spent_in_height"]
                    self.assertEqual((unres_sp_h, mem_sp_h), (None, 0))
                    self.assertEqual(
                        s_node.resolve_confirmed_outpoint_nah(old_u_fee_tx, 0, block_height=947200, spent_in_height=unres_sp_h, parse_raw_fallback=False),
                        (0, False),
                    )
                    self.assertEqual(
                        s_node.resolve_confirmed_outpoint_nah(old_u_fee_tx, 0, block_height=947200, spent_in_height=mem_sp_h, parse_raw_fallback=False),
                        (0, True),
                    )
                    coins = s_node.list_verified_wallet_coins(u_addr)
                    self.assertEqual((coins["nah_coins"][0]["nah_amount"], [c["sats_value"] for c in coins["btc_fee_coins"]]), (50_000_000, [20_000, 18_000]))
                    with self.assertRaises(ValueError):
                        s_node.verify_user_pure_btc_inputs(u_addr, [f"{nah_txid}:1"])
                    self.assertEqual(s_node.verify_l1_deposit_tx(mined_dep_raw, 1, 25_000_000, u_pk, v_pk)["txid"], mined_dep_tx)

                    mp_spend_active[0] = True
                    self.assertEqual(s_node.get_outpoint_spend(sat_txid, 0)["spending_txid"], mp_spend_txid)
                    mp_spend_active[0] = False

                    with contextlib.closing(sqlite3.connect(nah_db)) as nc:
                        nc.execute("UPDATE indexed_blocks SET block_hash = ? WHERE height = 950050", ("ff" * 32,))
                        nc.commit()
                    self.assertFalse(s_node.get_sync_state(force_refresh=True)["synced"])

            with contextlib.closing(StationNodeClient(StationConfig(
                station_db_path=":memory:", station_key_path="",
                explorer_api=exp1_url, fallback_mempool_api=exp2_url, allow_loopback_http=True,
            ))) as c_node:
                self.assertEqual(c_node.lookup_nah_outpoint_raw(tx_post_nah, 1)["nah_amount"], 12_500_000)
                verified_c_fees = c_node.verify_user_pure_btc_inputs(u_addr, [f"{tx_pre_rune}:0", f"{tx_post_btc_v0}:0"])
                self.assertEqual([c["sats_value"] for c in verified_c_fees], [16_000, 14_000])
                with self.assertRaises(ValueError):
                    c_node.verify_user_pure_btc_inputs(u_addr, [f"{tx_post_nah_v0}:0"])
                self.assertTrue(c_node.broadcast_raw_tx(mp_spend_raw)["accepted"])
                fb_routes["/blocks/tip/height"] = ("text/plain", b"950060")
                self.assertFalse(c_node.get_sync_state(force_refresh=True)["synced"])
                with unittest.mock.patch(
                    "socket.getaddrinfo",
                    return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
                ):
                    with self.assertRaises(SyncBackendError):
                        c_node.probe_public_station_info(f"{HTTPS_SCHEME}rebind.example")

            with contextlib.closing(StationNodeClient(StationConfig(
                station_db_path=":memory:", station_key_path="",
                explorer_api=f"{HTTPS_SCHEME}explorer.example", fallback_mempool_api="none",
            ))) as r_node:
                seen_targets = []

                def _mock_redir(_sch, _h, _pt, req_target, **_kw):
                    seen_targets.append(req_target)
                    return (302, "/blocks/tip/height/", b"", 1.0) if len(seen_targets) == 1 else (200, "", b"950050", 1.0)

                with unittest.mock.patch("nah_back_node._pinned_http_exchange", side_effect=_mock_redir):
                    self.assertEqual(r_node._explorer.fetch_btc_tip(), 950_050)
                self.assertEqual(seen_targets, ["/blocks/tip/height", "/blocks/tip/height/"])
        finally:
            for srv in (rpc_srv, exp1, exp2):
                srv.shutdown()
                srv.server_close()

        chain = _MockBitcoinChain()
        conf_tx, conf_vo, _ = chain.mint_utxo(u_addr, 5_000, nah_amount=10_000_000, confirmed=True)
        extra_tx, extra_vo, _ = chain.mint_utxo(u_addr, 5_000, nah_amount=5_000_000, confirmed=True)
        open_outs = [(INTERNAL_CARRIER_SATS, v_spk), (8_000, u_spk)]
        open_ins = [(conf_tx, conf_vo, 5_000, u_spk, 0xFFFFFFFD), (extra_tx, extra_vo, 5_000, u_spk, 0xFFFFFFFD)]
        sig0 = schnorr_sign(compute_taproot_keypath_sighash(2, open_ins, open_outs, 0), u_priv)
        _, ambig_raw = serialize_tx(2, open_ins, open_outs, [[sig0], [b"\x33" * 64 + b"\x82"]], 0)
        with self.assertRaises(ValueError):
            chain.verify_l1_deposit_tx(ambig_raw, 0, 10_000_000, u_pk, v_pk)

        cur_tx, cur_vo, _ = chain.mint_utxo(u_addr, 9_000, nah_amount=5_000_000, confirmed=True)
        cur_sats = 9_000
        for _ in range(4):
            cur_sats -= 500
            cur_tx, raw_hop = _sign_single_p2tr_spend_tx(
                cur_tx, cur_vo, cur_sats + 500, u_priv, _dep_outputs(5_000_000, u_spk, carrier_sats=cur_sats)
            )
            self.assertTrue(chain.broadcast_raw_tx(raw_hop)["accepted"])
            cur_vo = 1
        _, open_dep_raw = _sign_p2tr_inputs_tx(
            [(conf_tx, conf_vo, 5_000, u_priv), (cur_tx, cur_vo, cur_sats, u_priv)],
            [(INTERNAL_CARRIER_SATS, v_spk), (4_000, u_spk)],
        )
        with self.assertRaises(ValueError):
            chain.verify_l1_deposit_tx(open_dep_raw, 0, 10_000_000, u_pk, v_pk)
        self.assertTrue(chain.broadcast_raw_tx(open_dep_raw)["accepted"])
        chain.mine_blocks(MIN_L1_CONFIRMATIONS)
        self.assertEqual(chain.verify_l1_deposit_tx(open_dep_raw, 0, 15_000_000, u_pk, v_pk)["amount_nah"], 15_000_000)

    def test_stage4_merchant_pockets_pruned_finalization_doctor_and_http(self):
        chain = _MockBitcoinChain()
        url_miami, url_tokyo = f"{_HTTP_LOOP}:18901", f"{HTTPS_SCHEME}pay.tokyoshop.example"
        a_priv, _, a_addr, a_spk = _det_wallet("stage4_alice")
        c_priv, _, c_addr, c_spk = _det_wallet("stage4_carol")
        d_priv, _, d_addr, d_spk = _det_wallet("stage4_dave")
        e_priv, _, e_addr, _ = _det_wallet("stage4_eve")
        _, _, bob_tokyo_addr, _ = _det_wallet("stage4_bob_tokyo")
        cold_m = _det_wallet("stage4_cold_m")[2]

        mk_cfg = lambda **ov: StationConfig(**{
            "station_db_path": ":memory:", "station_key_path": "", "cold_address": cold_m,
            "public_url": url_miami, "allow_loopback_http": True,
            "sponsored_nah_per_ksat": 10_000, "sponsored_max_feerate": 25.0, **ov,
        })
        init_cfg = mk_cfg()
        bank_miami = StationBank(
            init_cfg, db=StationDB(":memory:", cfg=init_cfg), node=chain,
            master32=b"\x61" * 32, start_daemons=False, quiet=True,
        )
        bank_miami._owns_db = True

        with contextlib.closing(bank_miami):
            for _ in range(4):
                chain.mint_utxo(bank_miami.vault_address, INTERNAL_CARRIER_SATS, nah_amount=300_000_000, confirmed=True)
            for _ in range(4):
                chain.mint_utxo(bank_miami.vault_address, 13_000, nah_amount=0, confirmed=True)
            bank_miami.worker.sync_vault_and_prune(now_ts=unix_ts())
            st_pk, v_spk = bank_miami.station_pubkey32, p2tr_spk(bank_miami.vault_pubkey32)

            with self.assertRaises(ValueError):
                bank_miami.get_wallet_state(bank_miami.vault_address)
            with self.assertRaises(ValueError):
                bank_miami.get_wallet_coins(cold_m)
            self.assertTrue(bank_miami.get_wallet_state(cold_m)["is_cold_register"])

            def _row_status(table, pk_col, pk_val):
                return bank_miami.db.fetch_rows_ro(f"SELECT status FROM {table} WHERE {pk_col} = ?", (pk_val,))[0]["status"]

            def _clear_pocket_cds(addr):
                with bank_miami.db.write_tx() as cur:
                    cur.execute("UPDATE pockets SET cooldown_until = 0, withdraw_cooldown_until = 0 WHERE address = ?", (addr,))

            def _settle_upkeep():
                for _ in range(4):
                    chain.mine_blocks(MIN_L1_CONFIRMATIONS)
                    if not bank_miami.worker.run_treasury_cycle()["upkeep_action"]:
                        break

            spent_tx, spent_vo, _ = chain.mint_utxo(a_addr, 8_000, nah_amount=15_000_000, confirmed=True)
            _, pre_raw = _sign_single_p2tr_spend_tx(spent_tx, spent_vo, 8_000, a_priv, _dep_outputs(15_000_000, a_spk, carrier_sats=7_000))
            self.assertTrue(chain.broadcast_raw_tx(pre_raw)["accepted"])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            stale_tx, stale_raw = _sign_single_p2tr_spend_tx(spent_tx, spent_vo, 8_000, a_priv, _dep_outputs(15_000_000, v_spk, (6_500, a_spk)))
            with self.assertRaises(ValueError):
                _reg_dep(bank_miami, a_priv, a_addr, 15_000_000, 1, stale_raw, stale_tx)
            self.assertEqual(bank_miami.db.fetch_rows_ro("SELECT * FROM l1_deposits WHERE txid = ?", (stale_tx,)), [])

            psbt_a_tx, psbt_a_vo, _ = chain.mint_utxo(a_addr, INTERNAL_CARRIER_SATS, nah_amount=30_000_000, confirmed=True)
            psbt_c_tx, psbt_c_vo, _ = chain.mint_utxo(c_addr, 6_000, nah_amount=0, confirmed=True)
            psbt_txid, psbt_raw = _sign_p2tr_inputs_tx(
                [(psbt_a_tx, psbt_a_vo, INTERNAL_CARRIER_SATS, a_priv), (psbt_c_tx, psbt_c_vo, 6_000, c_priv)],
                _dep_outputs(30_000_000, v_spk, (4_500, c_spk)),
            )
            with self.assertRaises(ValueError):
                _reg_dep(bank_miami, c_priv, c_addr, 30_000_000, 1, psbt_raw, psbt_txid)
            self.assertEqual(_reg_dep(bank_miami, a_priv, a_addr, 30_000_000, 1, psbt_raw, psbt_txid)["deposit"]["status"], "CONFIRMING_L1")

            d_in_tx, d_in_vo, _ = chain.mint_utxo(d_addr, 12_000, nah_amount=10_000_000, confirmed=True)
            d1_tx, d1_raw = _sign_single_p2tr_spend_tx(d_in_tx, d_in_vo, 12_000, d_priv, _dep_outputs(10_000_000, v_spk, (10_670, d_spk)))
            d2_tx, d2_raw = _sign_single_p2tr_spend_tx(d_in_tx, d_in_vo, 12_000, d_priv, _dep_outputs(10_000_000, v_spk, (9_670, d_spk)))
            d1_row = _reg_dep(bank_miami, d_priv, d_addr, 10_000_000, 1, d1_raw, d1_tx)["deposit"]
            d2_row = _reg_dep(bank_miami, d_priv, d_addr, 10_000_000, 1, d2_raw, d2_tx)["deposit"]
            self.assertEqual((_row_status("l1_deposits", "deposit_id", d1_row["deposit_id"]), d2_row["status"]), ("FAILED", "CONFIRMING_L1"))

            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_miami.worker.run_treasury_cycle()
            self.assertEqual(_row_status("l1_deposits", "deposit_id", d2_row["deposit_id"]), "CREDITED")

            st_alice = bank_miami.get_wallet_state(a_addr)
            self.assertTrue(verify_por_merkle_sum_proof(
                st_alice["por_proof"], a_addr, st_pk, bank_miami.vault_address,
                expected_liability_nah=30_000_000, require_vault_bind=True,
                public_url=url_miami, allow_loopback_http=True,
            ))

            tokyo_uri = f"nah:{bob_tokyo_addr}?amount=3000000&station={urllib.parse.quote(url_tokyo, safe='')}"
            q_remote = bank_miami.quote_operation({"uri": tokyo_uri, "sender_address": a_addr})
            self.assertEqual(q_remote["recommended_rail"], "SPONSORED_WITHDRAW")
            max_sp_fee = int(q_remote["sponsored_withdraw"]["sponsored_fee_nah"]) + 10_000

            def _run_spons(u_pr, u_ad, amt_n, step_n, fee_cap=max_sp_fee):
                return bank_miami.execute_sponsored_withdrawal({
                    "user_address": u_ad, "recipient_address": bob_tokyo_addr,
                    "amount_nah": amt_n, "max_sponsored_fee_nah": int(fee_cap), "auth_nonce": step_n,
                    **_sign_auth(u_pr, st_pk, "withdraw_spons", u_ad, bob_tokyo_addr, amt_n, int(fee_cap), step_n),
                })

            sp1 = _run_spons(a_priv, a_addr, 3_000_000, 1)
            self.assertEqual((sp1["status"], chain.get_live_outpoint(sp1["txid"], 1)["address"]), ("COMPLETED", bob_tokyo_addr))
            _clear_pocket_cds(a_addr)
            with self.assertRaises(ValueError):
                _run_spons(a_priv, a_addr, 1_000_000, 2)
            chain.mint_utxo(bank_miami.vault_address, 80_000, nah_amount=0, confirmed=True)
            _settle_upkeep()

            fee_nah = bank_miami.quote_operation({"sender_address": a_addr, "recipient_address": c_addr, "amount_nah": 1_000_002})["operator_fee_nah"]
            send_req = _signed_send_req(a_priv, a_addr, c_addr, 1_000_002, fee_nah, 2, st_pk)
            self.assertTrue(verify_payment_receipt(bank_miami.send_pocket_payment(send_req)["receipt"], st_pk))
            with self.assertRaises(ValueError):
                bank_miami.send_pocket_payment(send_req)

            c_bounds = bank_miami.get_wallet_state(c_addr)["pocket_bounds"]
            sweep_res = bank_miami.send_pocket_payment(_signed_send_req(
                c_priv, c_addr, e_addr, c_bounds["full_sweep_send_nah"], c_bounds["full_sweep_fee_nah"], 1, st_pk
            ))
            self.assertEqual((sweep_res["sender_balance_nah"], sweep_res["recipient_balance_nah"]), (0, 1_000_000))

            with self.assertRaises(ValueError):
                bank_miami.update_config(mk_cfg(cold_address=a_addr))
            pos_uri = f"nah:{cold_m}?amount=100&station={urllib.parse.quote(url_miami, safe='')}&memo=Espresso"
            q_pos = bank_miami.quote_operation({"uri": pos_uri, "sender_address": a_addr})
            self.assertTrue(q_pos["direct_to_cold_register"] and q_pos["recipient_eligible"])
            free_pre = bank_miami.get_station_info()["free_unallocated_nahs"]
            a_nonce_pos = bank_miami.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
            pos_pay = bank_miami.send_pocket_payment(_signed_send_req(a_priv, a_addr, cold_m, 100, q_pos["operator_fee_nah"], a_nonce_pos, st_pk))
            self.assertEqual((pos_pay["recipient_balance_nah"], bank_miami.get_station_info()["free_unallocated_nahs"]), (0, free_pre + 101))
            st_pos = bank_miami.get_wallet_state(cold_m)
            self.assertEqual((st_pos["pocket_sync"]["pocket_nahs"], st_pos["recent_transfers"][0]["transfer_id"]), (0, pos_pay["receipt"]["transfer_id"]))

            fee_tx, fee_vo, fee_op = chain.mint_utxo(d_addr, 18_000, nah_amount=0, confirmed=True, block_height=850_000)
            rec_wd_fee = bank_miami.quote_operation({"rail": "POCKET_WITHDRAW", "amount_nah": 2_000_000})["standard_withdraw"]["recommended_fee_sats"]
            prep_wd = bank_miami.prepare_pocket_withdrawal(
                _signed_prep_req(d_priv, d_addr, 2_000_000, rec_wd_fee, [fee_op], 1, st_pk, recip_addr=bob_tokyo_addr)
            )
            conf_req_wd = _signed_conf_req(prep_wd, d_priv, st_pk)
            prep_snap = bank_miami.db.fetch_rows_ro("SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (prep_wd["withdrawal_id"],))[0]
            with self.assertRaises(ValueError):
                verify_and_assemble_signed_withdrawal(
                    {**prep_snap, "sighashes_vault_json": compact_json(["00" * 32])},
                    conf_req_wd, bank_miami._vault_priv32, bank_miami.vault_pubkey32,
                )
            with bank_miami.db.write_tx() as cur:
                cur.execute("UPDATE pending_withdrawals SET created_at = ? WHERE withdrawal_id = ?", (unix_ts() - 95, prep_wd["withdrawal_id"]))
            conf_wd = bank_miami.confirm_pocket_withdrawal(conf_req_wd)
            refreshed_ts = bank_miami.db.fetch_rows_ro("SELECT created_at FROM pending_withdrawals WHERE withdrawal_id = ?", (prep_wd["withdrawal_id"],))[0]["created_at"]
            self.assertGreaterEqual(int(refreshed_ts), unix_ts() - 5)

            self.assertTrue(chain.evict_mempool_tx(conf_wd["txid"]))
            _, conflict_raw = _sign_single_p2tr_spend_tx(fee_tx, fee_vo, 18_000, d_priv, [(17_000, d_spk)])
            self.assertTrue(chain.broadcast_raw_tx(conflict_raw)["accepted"])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_miami.worker.run_treasury_cycle()
            st_dave_rev = bank_miami.get_wallet_state(d_addr)
            self.assertEqual(st_dave_rev["pocket_sync"]["pocket_nahs"], 10_000_000)
            self.assertGreater(st_dave_rev["cooldown_remaining_sec"], 0)

            _clear_pocket_cds(d_addr)
            _, _, fee2_op = chain.mint_utxo(d_addr, 18_000, nah_amount=0, confirmed=True)
            prep_ok = bank_miami.prepare_pocket_withdrawal(
                _signed_prep_req(d_priv, d_addr, 2_000_000, rec_wd_fee, [fee2_op], st_dave_rev["pocket_sync"]["next_auth_nonce"], st_pk)
            )
            conf_ok = bank_miami.confirm_pocket_withdrawal(_signed_conf_req(prep_ok, d_priv, st_pk))
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            self.assertEqual(verify_pruned_3conf_finalization(bank_miami.db, chain, "ee" * 32, [], external_vouts=[1]), "UNKNOWN")
            with bank_miami.db.write_tx() as cur:
                cur.execute(
                    "UPDATE pending_withdrawals SET raw_tx_hex = '', vault_nah_changes_json = '[]', "
                    "vault_sat_recycle_json = '', created_at = ? WHERE withdrawal_id = ?",
                    (unix_ts() - 3_600, conf_ok["withdrawal_id"]),
                )
            orig_tx_st, orig_outspend = chain.get_tx_status, chain.get_outpoint_spend
            with unittest.mock.patch.object(
                chain, "get_tx_status",
                side_effect=lambda tx, height_hint=0, vout_hint=None: (
                    tx_status_dict() if tx == conf_ok["txid"] else orig_tx_st(tx, height_hint, vout_hint)
                ),
            ), unittest.mock.patch.object(
                chain, "get_outpoint_spend",
                side_effect=lambda tx, vo, height_hint=0: {**orig_outspend(tx, vo, height_hint), "spending_txid": ""},
            ):
                bank_miami.worker.run_treasury_cycle()
            self.assertEqual(_row_status("pending_withdrawals", "withdrawal_id", conf_ok["withdrawal_id"]), "CONFIRMED_L1")
            with self.assertRaisesRegex(ValueError, "already been sent to Bitcoin"):
                bank_miami.cancel_pocket_withdrawal({
                    "withdrawal_id": conf_ok["withdrawal_id"],
                    **_sign_auth(d_priv, st_pk, "withdraw_cancel", conf_ok["withdrawal_id"]),
                })

            _settle_upkeep()
            _clear_pocket_cds(d_addr)
            _, _, fee3_op = chain.mint_utxo(d_addr, 18_000, nah_amount=0, confirmed=True)
            nonce_d2 = bank_miami.get_wallet_state(d_addr)["pocket_sync"]["next_auth_nonce"]
            prep_ext = bank_miami.prepare_pocket_withdrawal(_signed_prep_req(d_priv, d_addr, 2_000_000, rec_wd_fee, [fee3_op], nonce_d2, st_pk))
            conf_ext = bank_miami.confirm_pocket_withdrawal(_signed_conf_req(prep_ext, d_priv, st_pk))
            ext_v_in = json.loads(bank_miami.db.fetch_rows_ro(
                "SELECT vault_inputs_meta_json FROM pending_withdrawals WHERE withdrawal_id = ?", (conf_ext["withdrawal_id"],)
            )[0]["vault_inputs_meta_json"])[0]
            self.assertTrue(chain.evict_mempool_tx(conf_ext["txid"]))
            _, ext_v_raw = _sign_single_p2tr_spend_tx(
                ext_v_in["txid"], ext_v_in["vout"], ext_v_in["sats_value"],
                bank_miami._vault_priv32, _dep_outputs(ext_v_in["nah_amount"], v_spk),
            )
            _, ext_u_raw = _sign_single_p2tr_spend_tx(fee3_op.split(":")[0], int(fee3_op.split(":")[1]), 18_000, d_priv, [(17_000, d_spk)])
            self.assertTrue(chain.broadcast_raw_tx(ext_v_raw)["accepted"] and chain.broadcast_raw_tx(ext_u_raw)["accepted"])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            with bank_miami.db.write_tx() as cur:
                cur.execute(
                    "UPDATE pending_withdrawals SET raw_tx_hex = '', created_at = ? WHERE withdrawal_id = ?",
                    (unix_ts() - 3_600, conf_ext["withdrawal_id"]),
                )
            with unittest.mock.patch.object(
                chain, "get_outpoint_spend",
                side_effect=lambda tx, vo, height_hint=0: {**orig_outspend(tx, vo, height_hint), "spending_txid": ""},
            ):
                bank_miami.worker.run_treasury_cycle()
            self.assertEqual(_row_status("pending_withdrawals", "withdrawal_id", conf_ext["withdrawal_id"]), "EVICTED_REVERTED")
            self.assertEqual(bank_miami.get_wallet_state(d_addr)["pocket_sync"]["pocket_nahs"], 8_000_000)
            _settle_upkeep()

            c_in_tx, c_in_vo, _ = chain.mint_utxo(c_addr, 8_000, nah_amount=12_000_000, confirmed=True)
            c_dep_tx, c_dep_raw = _sign_single_p2tr_spend_tx(c_in_tx, c_in_vo, 8_000, c_priv, _dep_outputs(12_000_000, v_spk, (6_500, c_spk)))
            c_dep = _reg_dep(bank_miami, c_priv, c_addr, 12_000_000, 1, c_dep_raw, c_dep_tx)["deposit"]
            with bank_miami.db.write_tx() as cur:
                cur.execute("UPDATE l1_deposits SET status = 'FAILED', created_at = ? WHERE deposit_id = ?", (unix_ts() - 15 * 86_400, c_dep["deposit_id"]))
            _reg_dep(bank_miami, c_priv, c_addr, 12_000_000, 1, c_dep_raw, c_dep_tx)
            bank_miami.worker.run_treasury_cycle()
            self.assertEqual(_row_status("l1_deposits", "deposit_id", c_dep["deposit_id"]), "CONFIRMING_L1")
            _settle_upkeep()
            self.assertEqual(_row_status("l1_deposits", "deposit_id", c_dep["deposit_id"]), "CREDITED")

            _, _, c_fee_op = chain.mint_utxo(c_addr, 18_000, nah_amount=0, confirmed=True)
            c_nonce = bank_miami.get_wallet_state(c_addr)["pocket_sync"]["next_auth_nonce"]
            prep_z = bank_miami.prepare_pocket_withdrawal(_signed_prep_req(c_priv, c_addr, 2_000_000, rec_wd_fee, [c_fee_op], c_nonce, st_pk))
            with unittest.mock.patch.object(
                chain, "broadcast_raw_tx", return_value=make_broadcast_result(prep_z["txid"], fee_too_low=True, error="mempool min fee not met")
            ), unittest.mock.patch.object(chain, "get_live_outpoint", return_value=None):
                with self.assertRaises(ValueError):
                    bank_miami.confirm_pocket_withdrawal(_signed_conf_req(prep_z, c_priv, st_pk))
            z_row = bank_miami.db.fetch_rows_ro("SELECT status, raw_tx_hex FROM pending_withdrawals WHERE withdrawal_id = ?", (prep_z["withdrawal_id"],))[0]
            self.assertEqual((z_row["status"], z_row["raw_tx_hex"], prep_z["txid"] in chain.txs), ("BROADCASTING", "", False))
            bank_miami.worker.run_treasury_cycle()
            st_c_z = bank_miami.get_wallet_state(c_addr)
            self.assertEqual((_row_status("pending_withdrawals", "withdrawal_id", prep_z["withdrawal_id"]), st_c_z["pocket_sync"]["pocket_nahs"], st_c_z["cooldown_remaining_sec"]), ("EVICTED_REVERTED", 12_000_000, 0))

            _, _, e_fee_op = chain.mint_utxo(e_addr, 18_000, nah_amount=0, confirmed=True)
            prep_e = bank_miami.prepare_pocket_withdrawal(_signed_prep_req(e_priv, e_addr, 1_000_000, rec_wd_fee, [e_fee_op], 1, st_pk))
            q_dust = bank_miami.quote_operation({"sender_address": c_addr, "recipient_address": e_addr, "amount_nah": 100})
            self.assertFalse(q_dust["recipient_eligible"])
            with self.assertRaises(ValueError):
                bank_miami.send_pocket_payment(_signed_send_req(c_priv, c_addr, e_addr, 100, q_dust["operator_fee_nah"], st_c_z["pocket_sync"]["next_auth_nonce"], st_pk))
            q_ok_e = bank_miami.quote_operation({"sender_address": c_addr, "recipient_address": e_addr, "amount_nah": 300_000})
            self.assertTrue(q_ok_e["recipient_eligible"])
            bank_miami.send_pocket_payment(_signed_send_req(c_priv, c_addr, e_addr, 300_000, q_ok_e["operator_fee_nah"], st_c_z["pocket_sync"]["next_auth_nonce"], st_pk))
            conf_e = bank_miami.confirm_pocket_withdrawal(_signed_conf_req(prep_e, e_priv, st_pk))
            self.assertEqual((conf_e["status"], bank_miami.get_wallet_state(e_addr)["pocket_sync"]["pocket_nahs"]), ("COMPLETED", 300_000))
            _settle_upkeep()
            _clear_pocket_cds(e_addr)

            _, _, cap_v_op = chain.mint_utxo(bank_miami.vault_address, INTERNAL_CARRIER_SATS, nah_amount=250_000, confirmed=True)
            bank_miami.worker.sync_vault_and_prune(now_ts=unix_ts())
            with bank_miami.db.write_tx() as cur:
                cur.execute("UPDATE station_metrics SET sponsored_surge_bps = 10000, sponsored_surge_updated_at = ? WHERE id = 1", (unix_ts(),))
                cur.execute("UPDATE vault_utxos SET locked_until = ? WHERE outpoint != ?", (unix_ts() + 600, cap_v_op))
            q_part = bank_miami.quote_operation({"rail": "SPONSORED_WITHDRAW", "sender_address": e_addr})["sponsored_withdraw"]
            self.assertEqual(q_part["max_withdraw_nah"] + q_part["max_withdraw_fee_nah"], 200_000)
            self.assertLess(q_part["max_withdraw_fee_nah"], 30_000)
            e_nonce_sp = bank_miami.get_wallet_state(e_addr)["pocket_sync"]["next_auth_nonce"]
            with self.assertRaisesRegex(ValueError, "Remaining Pocket balance"):
                _run_spons(e_priv, e_addr, q_part["max_withdraw_nah"] + 1_500, e_nonce_sp, fee_cap=120_000)
            with bank_miami.db.write_tx() as cur:
                cur.execute("UPDATE vault_utxos SET locked_until = 0")
                cur.execute("UPDATE station_metrics SET sponsored_surge_bps = 30000, sponsored_surge_updated_at = ? WHERE id = 1", (unix_ts(),))

            q_sp_e = bank_miami.quote_operation({"rail": "SPONSORED_WITHDRAW", "sender_address": e_addr})["sponsored_withdraw"]
            max_wd_e, max_fee_e = int(q_sp_e["max_withdraw_nah"]), int(q_sp_e["max_withdraw_fee_nah"])
            self.assertEqual(max_wd_e + max_fee_e, 300_000)
            with bank_miami.db.write_tx() as cur:
                cur.execute("UPDATE station_metrics SET sponsored_surge_bps = 10000, sponsored_surge_updated_at = ? WHERE id = 1", (unix_ts(),))
            sp_e = _run_spons(e_priv, e_addr, max_wd_e, e_nonce_sp, fee_cap=max_fee_e)
            self.assertEqual((sp_e["status"], sp_e["pocket_sync"]["pocket_nahs"], sp_e["sponsored_fee_nah"]), ("COMPLETED", 0, max_fee_e))
            _settle_upkeep()

            v_ops = [r["outpoint"] for r in bank_miami.db.fetch_rows_ro("SELECT outpoint FROM vault_utxos WHERE confirmed_l1 = 1 ORDER BY nah_amount DESC")]
            with bank_miami.db.write_tx() as cur:
                for op_lk in v_ops[1:]:
                    cur.execute("UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?", (unix_ts() + 600, op_lk))
            c_nonce_mh = bank_miami.get_wallet_state(c_addr)["pocket_sync"]["next_auth_nonce"]
            sp_p = _run_spons(c_priv, c_addr, 1_000_000, c_nonce_mh, fee_cap=max_sp_fee * 3)
            a_nonce_mh = bank_miami.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
            sp_ch = _run_spons(a_priv, a_addr, 1_000_000, a_nonce_mh, fee_cap=max_sp_fee * 3)
            with bank_miami.db.write_tx() as cur:
                cur.execute("UPDATE vault_utxos SET locked_until = 0")
            sp_p_sat = json.loads(bank_miami.db.fetch_rows_ro("SELECT vault_sat_inputs_meta_json FROM pending_withdrawals WHERE withdrawal_id = ?", (sp_p["withdrawal_id"],))[0]["vault_sat_inputs_meta_json"])[0]
            self.assertTrue(chain.evict_mempool_tx(sp_p["txid"]))
            _, sp_p_conf_raw = _sign_single_p2tr_spend_tx(sp_p_sat["txid"], sp_p_sat["vout"], sp_p_sat["sats_value"], bank_miami._vault_priv32, [(sp_p_sat["sats_value"] - 300, v_spk)])
            self.assertTrue(chain.broadcast_raw_tx(sp_p_conf_raw)["accepted"])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_miami.worker.run_treasury_cycle()
            self.assertEqual((_row_status("pending_withdrawals", "withdrawal_id", sp_p["withdrawal_id"]), _row_status("pending_withdrawals", "withdrawal_id", sp_ch["withdrawal_id"])), ("EVICTED_REVERTED", "EVICTED_REVERTED"))
            self.assertEqual((bank_miami.get_wallet_state(c_addr)["cooldown_remaining_sec"], bank_miami.get_wallet_state(a_addr)["cooldown_remaining_sec"]), (0, 0))
            _clear_pocket_cds(c_addr)
            _clear_pocket_cds(a_addr)
            _settle_upkeep()

            proxy_cfg = mk_cfg(trust_proxy_headers=True, trusted_proxy_ips=("127.0.0.1", "10.0.0.0/8"))
            self.assertEqual(
                resolve_client_ip("127.0.0.1", {"X-Forwarded-For": "198.51.100.99, 203.0.113.9, 10.1.2.3"}, proxy_cfg),
                "203.0.113.9",
            )
            self.assertEqual(
                resolve_client_ip("127.0.0.1", {"CF-Connecting-IP": "198.51.100.42", "X-Forwarded-For": "198.51.100.42, 172.68.10.5"}, proxy_cfg),
                "198.51.100.42",
            )
            self.assertEqual(resolve_client_ip("198.51.100.7", {"CF-Connecting-IP": "203.0.113.9"}, proxy_cfg), "198.51.100.7")

            httpd = StationHTTPServer(("127.0.0.1", 0), bank_miami, max_workers=8, quiet=True)
            threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            live_url = f"{_HTTP_LOOP}:{httpd.server_port}"
            bank_miami.update_config(mk_cfg(public_url=live_url, trust_proxy_headers=True))
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)
            try:
                conn.request("OPTIONS", "/station/v1/info")
                opt_resp = conn.getresponse()
                opt_resp.read()
                first_sock = conn.sock
                self.assertEqual((opt_resp.status, opt_resp.getheader("Access-Control-Allow-Private-Network")), (204, "true"))

                conn.request("HEAD", "/healthz")
                head_resp = conn.getresponse()
                self.assertEqual((head_resp.status, head_resp.read(), int(head_resp.getheader("Content-Length") or 0) > 0), (200, b"", True))

                st_hz, hz_body, sock_hz = _http_req(conn, "GET", "/healthz")
                self.assertEqual((st_hz, hz_body["ok"]), (200, True))
                self.assertIs(sock_hz, first_sock)

                nonce_http = bank_miami.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
                fee_http = bank_miami.quote_operation({"sender_address": a_addr, "recipient_address": c_addr, "amount_nah": 200_000})["operator_fee_nah"]
                st_send, send_body, sock_send = _http_req(
                    conn, "POST", "/station/v1/pocket/send",
                    _signed_send_req(a_priv, a_addr, c_addr, 200_000, fee_http, nonce_http, st_pk),
                )
                tid_http = send_body["receipt"]["transfer_id"]
                st_rcpt, rcpt_body, sock_rcpt = _http_req(conn, "GET", f"/station/v1/receipt/{tid_http}")
                self.assertEqual((st_send, st_rcpt, rcpt_body["transfer_id"]), (200, 200, tid_http))
                self.assertTrue(sock_send is first_sock and sock_rcpt is first_sock)
                self.assertEqual(_http_req(conn, "GET", f"/station/v1/coins/{_det_wallet('unfunded_probe')[2]}")[0], 200)
                self.assertEqual(_http_req(conn, "GET", f"/station/v1/receipt/{'ff' * 16}")[0], 404)
                self.assertEqual(_http_req(conn, "GET", "/station/v1/peers")[0], 404)

                # Proxy-aware per-IP active request slot cap (429 for saturated IP, 200 for distinct IP)
                with httpd._inflight_lock:
                    httpd._ip_conns["198.51.100.55"] = httpd._per_ip_conn_cap
                try:
                    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)) as c_flood:
                        self.assertEqual(_http_req(c_flood, "GET", "/healthz", extra_headers={"CF-Connecting-IP": "198.51.100.55"})[0], 429)
                    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)) as c_clean:
                        self.assertEqual(_http_req(c_clean, "GET", "/healthz", extra_headers={"CF-Connecting-IP": "203.0.113.55"})[0], 200)
                finally:
                    with httpd._inflight_lock:
                        httpd._ip_conns.pop("198.51.100.55", None)

                head_404 = _raw_http_exchange(
                    httpd.server_port,
                    f"HEAD /station/v1/receipt/{'ff' * 16} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("ascii"),
                )
                self.assertTrue(head_404.startswith("HTTP/1.1 404 ") and head_404.split("\r\n\r\n", 1)[1] == "")
                head_414 = _raw_http_exchange(
                    httpd.server_port,
                    b"HEAD /" + (b"a" * 8_300) + b" HTTP/1.1\r\n",
                )
                self.assertTrue(head_414.startswith("HTTP/1.1 414 ") and head_414.split("\r\n\r\n", 1)[1] == "")

                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)) as c_hdr:
                    c_hdr.request("GET", "/healthz", headers={f"X-Pad-{i}": "1" for i in range(52)})
                    self.assertEqual(c_hdr.getresponse().status, 431)

                for bad_req, exp_msg in (
                    (b"GET /healthz HTTP/1.1\r\n\r\n", "single Host header"),
                    (b"POST /station/v1/quote HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding:\r\nContent-Length: 2\r\n\r\n{}", "Transfer-Encoding"),
                    (b"POST /station/v1/quote HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: -0\r\n\r\n", "Invalid Content-Length"),
                    (b"POST /station/v1/quote HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}", "Duplicate Content-Length"),
                    (b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 27\r\n\r\nGET /info HTTP/1.1\r\nHost: x", "only allowed on POST"),
                ):
                    raw_rep = _raw_http_exchange(httpd.server_port, bad_req)
                    self.assertIn("400 ", raw_rep.splitlines()[0])
                    self.assertIn(exp_msg, raw_rep)

                exp_reply = _raw_http_exchange(
                    httpd.server_port,
                    b"POST /station/v1/quote HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Expect: 100-continue\r\nContent-Type: application/json\r\nContent-Length: 999999\r\n\r\n",
                )
                self.assertNotIn("100 Continue", exp_reply)
                self.assertIn("413 ", exp_reply.splitlines()[0])

                with tempfile.TemporaryDirectory() as tmp:
                    doc_key, doc_env = os.path.join(tmp, "doc.key"), os.path.join(tmp, "doc.env")
                    write_raw_master_key32(doc_key, b"\x61" * 32)
                    doc_cfg = StationConfig(
                        station_db_path=os.path.join(tmp, "doc.sqlite"), station_key_path=doc_key,
                        cold_address=cold_m, public_url=live_url, allow_loopback_http=True,
                    )
                    with open(doc_env, "w", encoding="utf-8") as f:
                        f.write(render_station_env_text(doc_cfg))
                    os.chmod(doc_env, 0o600)
                    with unittest.mock.patch.object(
                        StationNodeClient, "get_sync_state",
                        return_value={"synced": True, "btc_tip": 950120, "nah_tip": 950120, "effective_tip": 950120, "sync_mode": "SOVEREIGN_NODE"},
                    ), unittest.mock.patch.object(
                        StationNodeClient, "scan_vault_l1_state",
                        return_value={
                            "confirmed_nah": [(f"{'99' * 32}:1", "99" * 32, 1, 500_000_000, INTERNAL_CARRIER_SATS)],
                            "confirmed_sats": [(f"{'98' * 32}:0", "98" * 32, 0, 80_000)],
                            "spent_nah_ops": [], "spent_sat_ops": [], "revived_vault_ops": [],
                        },
                    ):
                        doc_rep = run_station_doctor(doc_env, as_json=True, out_stream=io.StringIO())
                    self.assertTrue(doc_rep["ok"] and doc_rep["ready_for_payments"], doc_rep)

                    hr_env = os.path.join(tmp, "hot.env")
                    base_cfg = mk_cfg(env_path=hr_env, public_url=live_url, send_fee_ppm=1)
                    bank_miami.update_config(base_cfg)
                    bank_miami.worker._env_path = hr_env
                    updated_txt = render_station_env_text(base_cfg).replace("SEND_FEE_PPM=1", "SEND_FEE_PPM=25")
                    with open(hr_env, "w", encoding="utf-8") as f:
                        f.write(updated_txt)
                    self.assertTrue(bank_miami.worker.check_hot_reload(force=True)["reloaded"])
                    self.assertEqual(bank_miami.cfg.send_fee_ppm, 25)
                    with open(hr_env, "w", encoding="utf-8") as f:
                        f.write(updated_txt.replace("SEND_FEE_PPM=25", "SEND_FEE_PPM=bad"))
                    self.assertFalse(bank_miami.worker.check_hot_reload(force=True)["reloaded"])
                    self.assertEqual(bank_miami.cfg.send_fee_ppm, 25)
                    bank_miami.worker._env_path = ""
            finally:
                close_quietly(conn)
                httpd.shutdown()
                httpd.server_close()

            evac_res = bank_miami.worker.evacuate_surplus_to_cold(decode_p2tr_address(cold_m), keep_sats=0)
            self.assertGreater(evac_res["swept_nah"], 0)
            info_after = bank_miami.get_station_info()
            self.assertEqual(info_after["vault_nahs"], info_after["pocket_liabilities_nahs"])
            self.assertTrue(info_after["proof_of_reserves_solvent"])

    def test_stage5_free_speech_forum_faucet_threads_and_limits(self):
        cold_f = _det_wallet("stage5_cold")[2]
        a_priv, _, a_addr, _ = _det_wallet("stage5_author")
        n_priv, _, n_addr, _ = _det_wallet("stage5_newcomer")
        s_priv, _, s_addr, _ = _det_wallet("stage5_sybil")

        # 1. Zero-downtime SQLite schema migration from pre-forum v800 tables
        with tempfile.TemporaryDirectory() as tmp:
            mig_db_p = os.path.join(tmp, "legacy_v800.sqlite")
            with contextlib.closing(sqlite3.connect(mig_db_p)) as lc:
                lc.executescript(f"""
                    PRAGMA user_version = {SQLITE_SCHEMA_VERSION};
                    CREATE TABLE station_metrics (id INTEGER PRIMARY KEY CHECK (id = 1), por_seq INTEGER NOT NULL DEFAULT 1, nonzero_pockets_count INTEGER NOT NULL DEFAULT 0, total_pocket_nah_balance INTEGER NOT NULL DEFAULT 0, sponsored_surge_bps INTEGER NOT NULL DEFAULT 10000, sponsored_surge_updated_at INTEGER NOT NULL DEFAULT 0, lifetime_transfers_count INTEGER NOT NULL DEFAULT 0, lifetime_volume_nah INTEGER NOT NULL DEFAULT 0, lifetime_earned_fee_nah INTEGER NOT NULL DEFAULT 0, lifetime_earned_fee_sats INTEGER NOT NULL DEFAULT 0, lifetime_vault_miner_fees_sats INTEGER NOT NULL DEFAULT 0, total_cold_swept_nahs INTEGER NOT NULL DEFAULT 0, total_cold_swept_sats INTEGER NOT NULL DEFAULT 0);
                    INSERT INTO station_metrics (id) VALUES (1);
                    CREATE TABLE signal_posts (post_id TEXT PRIMARY KEY, episode_num INTEGER, title TEXT NOT NULL, summary TEXT NOT NULL, body_md TEXT NOT NULL DEFAULT '', ext_url TEXT NOT NULL DEFAULT '', author_address TEXT NOT NULL, author_tag TEXT NOT NULL DEFAULT '@anon', is_seeded INTEGER NOT NULL DEFAULT 0, total_zapped_nah INTEGER NOT NULL DEFAULT 0, zap_count INTEGER NOT NULL DEFAULT 0, last_zap_transfer_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, last_zapped_at INTEGER NOT NULL DEFAULT 0);
                    INSERT INTO signal_posts VALUES ('post-legacy1', NULL, 'Legacy Post Title', 'Legacy post summary', 'Legacy body text', '', '{a_addr}', '@og', 0, 100000, 1, '{'11' * 16}', 1766800000, 1766800050);
                    CREATE TABLE signal_zaps (transfer_id TEXT PRIMARY KEY, post_id TEXT NOT NULL, sender_address TEXT NOT NULL, recipient_address TEXT NOT NULL, amount_nah INTEGER NOT NULL, created_at INTEGER NOT NULL);
                """)
                lc.commit()

            mig_cfg = StationConfig(station_db_path=mig_db_p, station_key_path="", cold_address=cold_f)
            with contextlib.closing(StationDB(mig_db_p, cfg=mig_cfg)) as migrated_db:
                migrated_db.ensure_seeded_signal_posts_db(cold_f)
                with migrated_db.read_cursor() as rcur:
                    th = migrated_db.get_signal_thread_ro(rcur, "post-legacy1")
                    self.assertIsNotNone(th)
                    self.assertEqual((th["post"]["comment_count"], th["post"]["last_activity_at"], th["comments"]), (0, 1_766_800_050, []))
                    idx_names = {str(r[1]) for r in rcur.execute("PRAGMA index_list(signal_posts)").fetchall()}
                    self.assertIn("idx_signal_posts_author", idx_names)

        # 2. Live HTTP Forum: PoW Faucet + Earned-Zap Topic Unlock + Atomic 1-Step Post/Comment + OpenGraph /p/<post_id>
        chain = _MockBitcoinChain()
        custom_pub_url = f"{HTTPS_SCHEME}station.customshop.example"
        cfg = StationConfig(
            station_db_path=":memory:", station_key_path="", cold_address=cold_f,
            public_url=custom_pub_url, pay_app_url=f"{HTTPS_SCHEME}pay.nahkahmotors.com",
            allow_loopback_http=True, trust_proxy_headers=True, send_fee_ppm=1,
        )
        bank = StationBank(
            cfg, db=StationDB(":memory:", cfg=cfg), node=chain,
            master32=b"\x65" * 32, start_daemons=False, quiet=True,
        )
        bank._owns_db = True

        with contextlib.closing(bank):
            chain.mint_utxo(bank.vault_address, INTERNAL_CARRIER_SATS, nah_amount=300_000_000, confirmed=True)
            chain.mint_utxo(bank.vault_address, 80_000, nah_amount=0, confirmed=True)
            bank.worker.sync_vault_and_prune(now_ts=unix_ts())
            st_pk, v_spk = bank.station_pubkey32, p2tr_spk(bank.vault_pubkey32)

            in_tx, in_vo, _ = chain.mint_utxo(a_addr, 9_000, nah_amount=5_000_000, confirmed=True)
            dep_tx, dep_raw = _sign_single_p2tr_spend_tx(in_tx, in_vo, 9_000, a_priv, _dep_outputs(5_000_000, v_spk))
            _reg_dep(bank, a_priv, a_addr, 5_000_000, 1, dep_raw, dep_tx)
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank.worker.run_treasury_cycle()

            httpd = StationHTTPServer(("127.0.0.1", 0), bank, max_workers=6, quiet=True)
            threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)
            try:
                def _claim_faucet_http(w_priv, w_addr, ip_hdr):
                    hdrs = {"CF-Connecting-IP": ip_hdr}
                    st_ch, ch_body, _ = _http_req(conn, "GET", f"/station/v1/faucet/challenge/{w_addr}", extra_headers=hdrs)
                    self.assertEqual(st_ch, 200)
                    chal_tok, diff = ch_body["challenge"], int(ch_body["pow_difficulty_bits"])
                    pow_nonce = next(
                        nonce for nonce in range(100_000)
                        if (int.from_bytes(sha256(f"nah_faucet_pow_v80|{chal_tok}|{w_addr}|{nonce}".encode("ascii")), "big") >> (256 - diff)) == 0
                    )
                    st_cl, cl_body, _ = _http_req(conn, "POST", "/station/v1/faucet/claim", {
                        "address": w_addr, "challenge": chal_tok, "pow_nonce": pow_nonce,
                        **_sign_auth(w_priv, st_pk, "faucet_claim", w_addr, chal_tok, str(pow_nonce)),
                    }, extra_headers=hdrs)
                    self.assertEqual((st_cl, cl_body["pocket_balance_nah"]), (200, 150_000))
                    return cl_body

                with unittest.mock.patch("nah_back_pocket.FAUCET_POW_DIFFICULTY_BITS", 4):
                    _claim_faucet_http(n_priv, n_addr, "198.51.100.10")
                    _claim_faucet_http(s_priv, s_addr, "203.0.113.20")

                # Sybil wash test: Faucet-to-Faucet send gives n_addr 299,999 nahs, yet earned_l1_zaps_nah stays 0
                st_wash_in, _, _ = _http_req(
                    conn, "POST", "/station/v1/pocket/send",
                    _signed_send_req(s_priv, s_addr, n_addr, 149_999, 1, 1, st_pk),
                )
                self.assertEqual(st_wash_in, 200)
                st_n0 = bank.get_wallet_state(n_addr)
                self.assertEqual(
                    (st_n0["pocket_sync"]["pocket_nahs"], st_n0["faucet"]["earned_l1_zaps_nah"], st_n0["faucet"]["can_publish_board_post"]),
                    (299_999, 0, False),
                )

                # Unfunded / non-earned 1-step board_post_pay rolls back cleanly with 0 nahs lost
                st_np, np_body, _ = _http_req(
                    conn, "POST", "/station/v1/board/post",
                    _signed_board_post_pay_req(
                        n_priv, n_addr, SIGNAL_POST_MIN_ZAP_NAH, 1, 1, st_pk,
                        title="Newcomer Unfunded Topic", body_md="Testing Sybil-proof topic unlock.",
                    ),
                )
                self.assertEqual(st_np, 400)
                self.assertIn("earned zaps", np_body["error"])
                conn.close()
                st_n_after_reject = bank.get_wallet_state(n_addr)
                self.assertEqual((st_n_after_reject["pocket_sync"]["pocket_nahs"], st_n_after_reject["pocket_sync"]["next_auth_nonce"]), (299_999, 1))

                # L1-backed author rejects 50,001 chars (0 nahs lost), publishes 50,000-char essay in 1 atomic step,
                # and rolls back duplicate title inside write_tx() with 0 nahs lost
                st_over_p, _, _ = _http_req(
                    conn, "POST", "/station/v1/board/post",
                    _signed_board_post_pay_req(
                        a_priv, a_addr, SIGNAL_POST_MIN_ZAP_NAH, 1, 1, st_pk,
                        title="50k Cap Check Topic", body_md="A" * (SIGNAL_POST_MAX_BODY_CHARS + 1),
                    ),
                )
                self.assertEqual(st_over_p, 400)
                conn.close()
                self.assertEqual(bank.get_wallet_state(a_addr)["pocket_sync"], {"pocket_nahs": 5_000_000, "next_auth_nonce": 1})

                lead_kw = "SovereignForumKeyword https://nahkahmotors.com\n\n"
                essay_50k = lead_kw + ("B" * (SIGNAL_POST_MAX_BODY_CHARS - len(lead_kw)))
                self.assertEqual(len(essay_50k), SIGNAL_POST_MAX_BODY_CHARS)
                st_pub, pub_body, _ = _http_req(
                    conn, "POST", "/station/v1/board/post",
                    _signed_board_post_pay_req(
                        a_priv, a_addr, SIGNAL_POST_MIN_ZAP_NAH, 1, 1, st_pk,
                        title="Scaling Bitcoin Free Speech Without Censorship",
                        body_md=essay_50k, author_tag="@satoshi_og",
                    ),
                )
                self.assertEqual((st_pub, pub_body["sender_balance_nah"], pub_body["pocket_sync"]["next_auth_nonce"]), (200, 4_899_999, 2))
                self.assertTrue(verify_payment_receipt(pub_body["receipt"], st_pk))
                pid = pub_body["post"]["post_id"]

                with bank.db.write_tx() as cur:
                    cur.execute("UPDATE signal_posts SET created_at = created_at - 700 WHERE post_id = ?", (pid,))
                st_dup, dup_body, _ = _http_req(
                    conn, "POST", "/station/v1/board/post",
                    _signed_board_post_pay_req(
                        a_priv, a_addr, SIGNAL_POST_MIN_ZAP_NAH, 1, 2, st_pk,
                        title="Scaling Bitcoin Free Speech Without Censorship",
                        body_md="Duplicate title atomic rollback check.",
                    ),
                )
                self.assertEqual(st_dup, 400)
                self.assertIn("already exists", dup_body["error"])
                conn.close()
                self.assertEqual(bank.get_wallet_state(a_addr)["pocket_sync"], {"pocket_nahs": 4_899_999, "next_auth_nonce": 2})

                # Newcomer atomic 1-step board_comment_pay: bad parent rolls back with 0 nahs lost, then 17k comment succeeds
                st_bad_par, _, _ = _http_req(
                    conn, "POST", "/station/v1/board/comment",
                    _signed_board_comment_pay_req(
                        n_priv, n_addr, pid, "cmt-missing", SIGNAL_COMMENT_MIN_ZAP_NAH, 1, 1, st_pk,
                        body_md="Testing parent rollback.",
                    ),
                )
                self.assertEqual(st_bad_par, 400)
                conn.close()
                self.assertEqual(bank.get_wallet_state(n_addr)["pocket_sync"], {"pocket_nahs": 299_999, "next_auth_nonce": 1})

                cmt_17k = "First day newcomer reply! " + ("D" * (SIGNAL_COMMENT_MAX_BODY_CHARS - 26))
                self.assertEqual(len(cmt_17k), SIGNAL_COMMENT_MAX_BODY_CHARS)
                st_c1, c1_body, _ = _http_req(
                    conn, "POST", "/station/v1/board/comment",
                    _signed_board_comment_pay_req(
                        n_priv, n_addr, pid, "", SIGNAL_COMMENT_MIN_ZAP_NAH, 1, 1, st_pk,
                        body_md=cmt_17k, author_tag="@pleb_new",
                    ),
                )
                self.assertEqual(
                    (st_c1, c1_body["comment"]["depth"], c1_body["post"]["comment_count"], c1_body["sender_balance_nah"]),
                    (200, 0, 1, 298_998),
                )
                cid1 = c1_body["comment"]["comment_id"]

                # Legacy 2-step transfer_id path still works for nested reply (depth=1)
                _, cs2_body, _ = _http_req(
                    conn, "POST", "/station/v1/pocket/send",
                    _signed_send_req(a_priv, a_addr, cold_f, SIGNAL_COMMENT_MIN_ZAP_NAH, 1, 2, st_pk),
                )
                tid_cmt2 = cs2_body["receipt"]["transfer_id"]
                st_c2, c2_body, _ = _http_req(conn, "POST", "/station/v1/board/comment", {
                    "author_address": a_addr, "post_id": pid, "parent_id": cid1, "transfer_id": tid_cmt2,
                    "body_md": "Welcome aboard — earning your topic unlock!", "author_tag": "@satoshi_og",
                    **_sign_auth(a_priv, st_pk, "board_comment", a_addr, pid, cid1, tid_cmt2),
                })
                self.assertEqual((st_c2, c2_body["comment"]["depth"], c2_body["post"]["comment_count"]), (200, 1, 2))

                # L1-backed author zaps newcomer's comment 100,000 nahs -> unlocks newcomer topic creation!
                st_cz, cz_body, _ = _http_req(
                    conn, "POST", "/station/v1/pocket/send",
                    _signed_send_req(a_priv, a_addr, n_addr, SIGNAL_POST_MIN_ZAP_NAH, 1, 3, st_pk, board_comment_id=cid1),
                )
                self.assertEqual((st_cz, cz_body["board_comment"]["total_zapped_nah"]), (200, SIGNAL_POST_MIN_ZAP_NAH))
                cz_tid = cz_body["receipt"]["transfer_id"]
                st_n_unlocked = bank.get_wallet_state(n_addr)
                self.assertEqual(
                    (st_n_unlocked["faucet"]["earned_l1_zaps_nah"], st_n_unlocked["faucet"]["can_publish_board_post"]),
                    (SIGNAL_POST_MIN_ZAP_NAH, True),
                )
                self.assertEqual(st_n_unlocked["forum_refs"][cz_tid]["comment_id"], cid1)

                # Wash-back outflow revokes topic unlock immediately
                st_wash_out, wash_out_body, _ = _http_req(
                    conn, "POST", "/station/v1/pocket/send",
                    _signed_send_req(n_priv, n_addr, s_addr, SIGNAL_POST_MIN_ZAP_NAH, 1, 2, st_pk),
                )
                self.assertEqual(st_wash_out, 200)
                st_n_revoked = bank.get_wallet_state(n_addr)
                self.assertEqual((st_n_revoked["faucet"]["earned_l1_zaps_nah"], st_n_revoked["faucet"]["can_publish_board_post"]), (0, False))

                # Second genuine 100,000-nah L1 zap re-unlocks newcomer, who publishes a top-level topic in 1 atomic step
                st_cz2, _, _ = _http_req(
                    conn, "POST", "/station/v1/pocket/send",
                    _signed_send_req(a_priv, a_addr, n_addr, SIGNAL_POST_MIN_ZAP_NAH, 1, 4, st_pk, board_comment_id=cid1),
                )
                self.assertEqual(st_cz2, 200)
                st_pub2, pub2_body, _ = _http_req(
                    conn, "POST", "/station/v1/board/post",
                    _signed_board_post_pay_req(
                        n_priv, n_addr, SIGNAL_POST_MIN_ZAP_NAH, 1, 3, st_pk,
                        title="Earned Community Zaps Unlock Topics Without Borrowing",
                        body_md="Published directly from earned L1-backed comment zaps!",
                        author_tag="@pleb_new",
                    ),
                )
                self.assertEqual(st_pub2, 200)
                pid2 = pub2_body["post"]["post_id"]
                st_n_post_pub = bank.get_wallet_state(n_addr)
                self.assertEqual(
                    (st_n_post_pub["faucet"]["earned_l1_zaps_nah"], st_n_post_pub["faucet"]["can_publish_board_post"]),
                    (SIGNAL_POST_MIN_ZAP_NAH, True),
                )

                # Micro-zaps: 500-nah forum post zap vs. 500-nah non-forum transfer under 7-day retention pruning
                st_pz, pz_body, _ = _http_req(
                    conn, "POST", "/station/v1/pocket/send",
                    _signed_send_req(n_priv, n_addr, a_addr, 500, 1, 4, st_pk, board_post_id=pid),
                )
                self.assertEqual((st_pz, pz_body["board_post"]["total_zapped_nah"]), (200, SIGNAL_POST_MIN_ZAP_NAH + 500))
                forum_micro_tid = pz_body["receipt"]["transfer_id"]

                st_plain_micro, plain_micro_body, _ = _http_req(
                    conn, "POST", "/station/v1/pocket/send",
                    _signed_send_req(n_priv, n_addr, s_addr, 500, 1, 5, st_pk),
                )
                self.assertEqual(st_plain_micro, 200)
                plain_micro_tid = plain_micro_body["receipt"]["transfer_id"]

                with bank.db.write_tx() as cur:
                    old_ts = unix_ts() - 8 * 86_400
                    cur.execute(
                        "UPDATE transfers SET created_at = ? WHERE transfer_id IN (?, ?)",
                        (old_ts, forum_micro_tid, plain_micro_tid),
                    )
                bank.db.prune_and_reconcile_l1(unix_ts(), (), (), micro_tx_threshold_nah=10_000)
                self.assertEqual(_http_req(conn, "GET", f"/station/v1/receipt/{forum_micro_tid}")[0], 200)
                self.assertEqual(_http_req(conn, "GET", f"/station/v1/receipt/{plain_micro_tid}")[0], 404)
                conn.close()

                # Verify OpenGraph / iMessage share cards (/p/<post_id>, ?c=<cid>, HEAD & 404)
                st_og, og_html, og_hdrs = _http_text_req(conn, "GET", f"/p/{pid}")
                self.assertEqual(st_og, 200)
                self.assertIn("text/html", og_hdrs.get("content-type", ""))
                self.assertIn("Scaling Bitcoin Free Speech Without Censorship — @satoshi_og", og_html)
                self.assertIn(f'property="og:url" content="{custom_pub_url}/p/{pid}"', og_html)
                self.assertIn(urllib.parse.quote(custom_pub_url, safe=""), og_html)
                self.assertNotIn("http-equiv", og_html.lower())

                st_og_c, og_c_html, _ = _http_text_req(conn, "GET", f"/station/v1/p/{pid}?c={cid1}")
                self.assertEqual(st_og_c, 200)
                self.assertIn("@pleb_new", og_c_html)
                self.assertIn(f"?c={cid1}", og_c_html)
                self.assertIn(f"post:{pid}:{cid1}@", og_c_html)

                st_og_head, og_head_body, og_head_hdrs = _http_text_req(conn, "HEAD", f"/p/{pid}")
                self.assertEqual((st_og_head, og_head_body, int(og_head_hdrs.get("content-length") or 0) > 0), (200, "", True))
                st_og_404, _, _ = _http_text_req(conn, "GET", "/p/post-missing404")
                self.assertEqual(st_og_404, 404)
                conn.close()

                # Verify SUBSTR feed projection (body_char_len == 50000), author filter, search & comment offset pagination
                st_hot, hot_body, _ = _http_req(conn, "GET", "/station/v1/board?sort=hot")
                self.assertEqual((st_hot, len(hot_body["pinned_posts"]), len(hot_body["posts"])), (200, 4, 2))
                hot_essay = next(p for p in hot_body["posts"] if p["post_id"] == pid)
                self.assertTrue(hot_essay["body_truncated"])
                self.assertEqual((hot_essay["body_char_len"], hot_essay["comment_count"]), (SIGNAL_POST_MAX_BODY_CHARS, 2))

                st_mine, mine_body, _ = _http_req(conn, "GET", f"/station/v1/board?sort=new&author={n_addr}")
                self.assertEqual((st_mine, mine_body["total_posts"], mine_body["posts"][0]["post_id"]), (200, 1, pid2))

                st_q, q_body, _ = _http_req(conn, "GET", "/station/v1/board?sort=new&q=SovereignForumKeyword&limit=10&offset=0")
                self.assertEqual((st_q, q_body["total_posts"], q_body["posts"][0]["post_id"]), (200, 1, pid))

                st_th1, th1_body, _ = _http_req(conn, "GET", f"/station/v1/board/post/{pid}?limit=1&comment_offset=0")
                self.assertEqual(
                    (st_th1, th1_body["post"]["body_md"], len(th1_body["comments"]), th1_body["total_comments"], th1_body["has_more_comments"]),
                    (200, essay_50k, 1, 2, True),
                )
                st_th2, th2_body, _ = _http_req(conn, "GET", f"/station/v1/board/post/{pid}?limit=1&comment_offset=1")
                self.assertEqual(
                    (st_th2, th2_body["comments"][0]["parent_id"], th2_body["comments"][0]["depth"], th2_body["has_more_comments"]),
                    (200, cid1, 1, False),
                )

                st_miss, _, _ = _http_req(conn, "GET", "/station/v1/board/post/post-missing404")
                self.assertEqual(st_miss, 404)
            finally:
                close_quietly(conn)
                httpd.shutdown()
                httpd.server_close()


def run_all_tests(verbosity=2):
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NahBackVerificationSuite)
    return unittest.TextTestRunner(verbosity=verbosity).run(suite).wasSuccessful()


if __name__ == "__main__":
    raise SystemExit(0 if run_all_tests() else 1)
