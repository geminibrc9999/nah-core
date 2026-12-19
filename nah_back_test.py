#!/usr/bin/env python3
"""nah_back_test.py (v8.0 — 4-Stage Offline Merchant Micro-Bank Station Verification Suite)

LLM Architectural Contract:
- DAG Layer: 6 (offline test suite importing nah_core + nah_back_keys/bank/node/station/pocket).
- Coverage:
  Stage 1: Secp256k1, hedged BIP-340 Schnorr, 0600 file guards, 7-way 85.3T L1/L2 Runestones, QR URIs & StationConfig.
  Stage 2: 512-snapshot MVCC Sparse Merkle-Sum PoR tree, WAL/RO StationDB & single-floor L1 Vault planners.
  Stage 3: Sovereign pruned RPC (bestblock height, gettxspendingprevout, 4-hop deposit guards) & Cloud Explorer failover.
  Stage 4: Instant Pockets, 1-hop remote L1 exits, pruned >144-block chainstate disambiguation, --doctor & HTTP/1.1 hardening.
"""

import base64
import contextlib
import http.client
import http.server
import io
import json
import os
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
    BIP125_MIN_RBF_DELTA, CONFIRMING_DEPOSIT_TTL_SECONDS,
    DEFAULT_COLD_SPK, EXTERNAL_CARRIER_SATS, HTTPS_SCHEME, HTTP_SCHEME,
    INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS, MAX_OP_RETURN_RELAY_BYTES,
    MAX_OUTPOINT_HINTS, MAX_SPLIT_PACKETS, MAX_VAULT_MEMPOOL_DEPTH,
    MIN_L1_CONFIRMATIONS, NAH_RUNE_SPACED_NAME, PROTOCOL_TAG_V, RUNE_BLOCK,
    RUNE_TX, SQLITE_SCHEMA_VERSION, STATION_VERSION, StationConfig,
    TapSighashMidstate, addr_to_p2tr_spk, allocate_runestone_nah_outputs,
    assert_not_symlink, build_nah_runestone_spk, clean_hex64, close_quietly,
    compact_json, compute_por_root_digest, compute_station_auth_digest,
    compute_taproot_keypath_sighash, conf_fields, confirmed_depth,
    decode_p2tr_address, encode_bech32m_p2tr, format_station_auth_msg,
    is_even_hex_str, is_restricted_ip_address, load_station_config,
    normalize_outpoint_hints, normalize_station_url,
    open_readonly_sqlite_conn, outpoint_dict, p2tr_spk, parse_hex_str,
    parse_raw_segwit_tx, parse_strict_int, read_raw_master_key32,
    read_station_identity, reload_station_config, render_station_env_text,
    resolve_client_ip, safe_nonneg_int, schnorr_sign, schnorr_verify,
    serialize_tx, sha256, sha256d, spk_bytes_to_p2tr_address, unix_ts,
    verify_nah_conservation_gate, verify_payment_receipt,
    verify_por_root_envelope, verify_vault_bind_proof,
    write_raw_master_key32, xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_bank import (
    IncrementalPorMerkleTree, decode_nah_payment_uri,
    plan_evacuation_sweep_batch, plan_next_treasury_upkeep,
    split_even_with_lead_remainder, unpack_treasury_meta_json,
    verify_por_merkle_sum_proof,
)
from nah_back_node import (
    StationNodeClient, SyncBackendError, make_broadcast_result,
    normalize_fee_rates_dict, tx_status_dict,
)
from nah_back_station import StationDB
from nah_back_pocket import (
    StationBank, StationHTTPServer, print_station_status, run_setup_wizard,
    run_station_doctor,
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


def _signed_send_req(s_priv, s_addr, r_addr, amount_nah, fee_nah, nonce, st_pk):
    amt, fee, step = int(amount_nah), int(fee_nah), int(nonce)
    return {
        "sender_address": s_addr, "recipient_address": r_addr,
        "amount_nah": amt, "signed_fee_nah": fee, "auth_nonce": step,
        **_sign_auth(s_priv, st_pk, "pocket_send", s_addr, r_addr, amt, fee, step),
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


def _http_req(conn, method, path, body_obj=None):
    body = compact_json(body_obj).encode("utf-8") if body_obj is not None else None
    hdrs = {"Content-Type": "application/json", "Content-Length": str(len(body))} if body is not None else {}
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    return resp.status, (json.loads(raw.decode("utf-8")) if raw else None), conn.sock


class _MockBitcoinChain(StationNodeClient):
    def __init__(self, start_tip=950_100):
        super().__init__()
        self._lock = threading.RLock()
        self.tip = int(start_tip)
        self.synced = True
        self.l1_outage = self.reject_next_bcast = False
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
            outs = _dep_outputs(nah_i, spk_b, carrier_sats=sats_i) if nah_i > 0 else [(sats_i, spk_b)]
            target_vo = 1 if nah_i > 0 else 0
            txid, raw_hex = serialize_tx(2, [(fake_in_tx, 0, sats_i + 1_000, spk_b, 0xFFFFFFFD)], outs, [[b"\x22" * 64]], 0)
            bh = (int(block_height) if block_height is not None else (self.tip - 10)) if confirmed else 0
            self.txs[txid] = {
                "raw_hex": raw_hex,
                "parsed": parse_raw_segwit_tx(raw_hex, consensus_permissive=False),
                "block_height": bh,
                "fee_sats": 1_000,
                "input_ops": [],
            }
            return txid, target_vo, self._record_utxo(txid, target_vo, sats_i, spk_b, nah_i)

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
            if (rec := self.txs.get(clean_hex64(txid))) is None:
                return tx_status_dict()
            return tx_status_dict(True, **conf_fields(rec["block_height"], self.tip))

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        if not (tx_l := clean_hex64(txid)):
            return {"unspent": False}
        op = f"{tx_l}:{int(vout)}"
        with self._lock:
            if self.l1_outage:
                return None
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
            if self.l1_outage:
                return None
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
            if self.l1_outage:
                return None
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
            if self.l1_outage:
                return None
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
        parsed = parse_raw_segwit_tx(clean_h, consensus_permissive=False)
        txid = parsed["txid"]

        with self._lock:
            if self.reject_next_bcast:
                self.reject_next_bcast = False
                return make_broadcast_result(txid, fee_too_low=True, error="mempool min fee not met")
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
                self.spends[in_op] = txid
            self.txs[txid] = {
                "raw_hex": clean_h, "parsed": parsed, "block_height": 0,
                "fee_sats": new_fee, "input_ops": input_ops,
            }
            for vo_idx, (val_sats, spk_b) in enumerate(parsed["outputs"]):
                if not (raw_spk := bytes(spk_b)).startswith(b"\x6a"):
                    self._record_utxo(txid, vo_idx, val_sats, raw_spk, alloc.get(vo_idx, 0))
            return make_broadcast_result(txid, accepted=True)


def _make_memory_bank(chain, *, cold_addr="", public_url="", master_seed=b"\x77" * 32, **cfg_kw):
    cfg = StationConfig(
        station_db_path=":memory:", station_key_path="",
        cold_address=(cold_addr or _det_wallet("default_cold_target")[2]),
        public_url=public_url, allow_loopback_http=True, **cfg_kw,
    )
    bank = StationBank(
        cfg, db=StationDB(":memory:", cfg=cfg), node=chain,
        master32=master_seed, start_daemons=False, quiet=True,
    )
    bank._owns_db = True
    return bank


def _fund_bank_vault(bank, chain, *, nah_packets=(400_000_000, 400_000_000), sat_coins=(120_000, 120_000)):
    for amt in nah_packets:
        chain.mint_utxo(bank.vault_address, INTERNAL_CARRIER_SATS, nah_amount=int(amt), confirmed=True)
    for sats in sat_coins:
        chain.mint_utxo(bank.vault_address, int(sats), nah_amount=0, confirmed=True)
    bank.worker.sync_vault_and_prune(now_ts=unix_ts())


class NahBackVerificationSuite(unittest.TestCase):
    def test_stage1_cryptography_runestones_qr_uris_and_config(self):
        self.assertEqual(
            (STATION_VERSION, PROTOCOL_TAG_V, SQLITE_SCHEMA_VERSION, MAX_OUTPOINT_HINTS, CONFIRMING_DEPOSIT_TTL_SECONDS),
            ("8.0", "v80", 800, 32, 14 * 86_400),
        )
        self.assertEqual((RUNE_BLOCK, RUNE_TX, NAH_RUNE_SPACED_NAME), (nah_core.NAH_BLOCK, nah_core.NAH_TX, nah_core.NAH_RUNE_NAME))
        self.assertEqual((confirmed_depth(850_000, 950_100), confirmed_depth(850_000, RUNE_BLOCK - 1)), (100_101, 0))
        self.assertTrue(is_even_hex_str("00ff") and not is_even_hex_str("0ff"))
        self.assertEqual(parse_hex_str("  AA11  ", 2), "aa11")
        self.assertEqual(normalize_outpoint_hints([f"{'AA' * 32}:1", f"{'aa' * 32}:1", "bad"]), [f"{'aa' * 32}:1"])
        self.assertIsNone(safe_nonneg_int("²"))
        for tunnel_ip in ("64:ff9b::a9fe:a9fe", "2001:0000:4136:e378:8000:63bf:3fff:fdd2", "2002:0a00:0001::1"):
            self.assertTrue(is_restricted_ip_address(tunnel_ip, allow_private=False))
        self.assertFalse(is_restricted_ip_address("2606:4700:4700::1111", allow_private=False))
        with self.assertRaises(ValueError):
            parse_strict_int("²", "Numeric input")
        with self.assertRaises(ValueError):
            normalize_station_url(f"{HTTPS_SCHEME}station.example.com.")
        for bad_cold_url in ("javascript:alert(1)", f"{HTTP_SCHEME}169.254.169.254"):
            with self.assertRaises(ValueError):
                StationConfig(station_db_path=":memory:", station_key_path="", cold_wallet_url=bad_cold_url)
        legacy_cfg = StationConfig(
            station_db_path=":memory:", station_key_path="",
            allow_loopback_peers=True, public_url=f"{_HTTP_LOOP}:18090",
        )
        self.assertTrue(legacy_cfg.allow_loopback_http)

        with tempfile.TemporaryDirectory() as tmp:
            kp = os.path.join(tmp, "nah_station.key")
            raw_m = bytearray(secrets.token_bytes(32))
            seed_copy = bytes(raw_m)
            write_raw_master_key32(kp, raw_m)
            if os.name == "posix":
                os.chmod(kp, 0o644)
            loaded_m = read_raw_master_key32(kp)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(kp).st_mode), 0o600)
            self.assertEqual((bytes(loaded_m), read_station_identity(kp)), (seed_copy, read_station_identity(master32=seed_copy)))
            zero_wipe_bytes(raw_m, loaded_m)
            self.assertEqual(raw_m, bytearray(32))

            env_p = os.path.join(tmp, "nah_station.env")
            with open(env_p, "w", encoding="utf-8") as f:
                f.write(render_station_env_text(StationConfig(station_db_path=":memory:", station_key_path=kp)))
            if os.name == "posix":
                os.chmod(env_p, 0o644)
            loaded_cfg = load_station_config(env_p)
            self.assertEqual(loaded_cfg.station_key_path, os.path.abspath(kp))
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(env_p).st_mode), 0o600)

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

        sample_txid, sample_raw = _sign_single_p2tr_spend_tx("11" * 32, 0, 5_000, a_priv, [(4_500, a_spk)])
        self.assertEqual(parse_raw_segwit_tx(sample_raw)["txid"], sample_txid)
        with self.assertRaises(ValueError):
            parse_raw_segwit_tx(sample_raw[:8] + "  " + sample_raw[8:])

        amts7 = split_even_with_lead_remainder(MAX_CIRCULATING_NAHS, MAX_SPLIT_PACKETS)
        rs7 = build_nah_runestone_spk([(amt, idx + 1) for idx, amt in enumerate(amts7)], 8)
        self.assertLessEqual(len(rs7), MAX_OP_RETURN_RELAY_BYTES)
        outs7 = [(0, rs7)] + [(INTERNAL_CARRIER_SATS, v_spk) for _ in range(7)]
        l1_edicts, _, l1_etch = nah_core.parse_runestone(nah_core.extract_runestone([spk for _, spk in outs7]), 8, 1)
        self.assertIsNone(l1_etch)
        self.assertEqual(l1_edicts, [(RUNE_BLOCK, RUNE_TX, amt, idx + 1) for idx, amt in enumerate(amts7)])
        self.assertTrue(verify_nah_conservation_gate(outs7, MAX_CIRCULATING_NAHS, internal_spk=v_spk))
        with self.assertRaises(ValueError):
            verify_nah_conservation_gate([(0, build_nah_runestone_spk([(1_000, 1)], 2)), (EXTERNAL_CARRIER_SATS, DEFAULT_COLD_SPK)], 1_000)
        for bad_rs in (b"\x6a\x5d\x02\x02\x08", b"\x6a\x5d\x02\x02\x02"):
            self.assertEqual(nah_core.parse_runestone(bad_rs[3:], 2, 1)[0], "CENOTAPH")
            with self.assertRaises(ValueError):
                verify_nah_conservation_gate([(0, bad_rs), (EXTERNAL_CARRIER_SATS, a_spk)], 1_000)

        tok_url = f"{HTTPS_SCHEME}pay.tokyoshop.example"
        parsed_uri = decode_nah_payment_uri(
            f"nah:{b_addr}?amount=2500000&station={urllib.parse.quote(tok_url, safe='')}&memo=Matcha+Latte",
            local_station_url=_HTTPS_SHOP,
        )
        self.assertEqual(
            (parsed_uri["recipient_address"], parsed_uri["amount_nah"], parsed_uri["station_url"], parsed_uri["is_local_station"]),
            (b_addr, 2_500_000, tok_url, False),
        )
        local_uri = decode_nah_payment_uri(
            f"nah:{b_addr}?amount=500000&station={urllib.parse.quote(_HTTPS_SHOP, safe='')}",
            local_station_url=_HTTPS_SHOP,
        )
        self.assertTrue(local_uri["is_local_station"])
        with self.assertRaises(ValueError):
            decode_nah_payment_uri(f"nah:{b_addr}?ph={'aa' * 32}")

    def test_stage2_mvcc_por_tree_wal_sqlite_and_treasury_planners(self):
        st_priv, st_pk, _, _ = _det_wallet("stage2_station")
        v_priv, _, v_addr, _ = _det_wallet("stage2_vault")
        _, cold_pk, cold_addr, _ = _det_wallet("stage2_cold")
        u1_addr, u2_addr, u3_addr = (_det_wallet(f"stage2_u{i}")[2] for i in (1, 2, 3))
        blind_seed, now_ts = sha256(b"stage2_por_seed"), unix_ts()

        tree = IncrementalPorMerkleTree(
            blind_seed, st_priv, v_addr, initial_map={}, root_ts=now_ts,
            initial_seq=1, vault_priv32=v_priv, public_url=_HTTPS_SHOP,
        )
        try:
            self.assertEqual(tree.get_root(root_ts=now_ts - 10)["por_root_ts"], now_ts - 10)
            empty_meta = tree.get_root(root_ts=now_ts)
            self.assertTrue(verify_vault_bind_proof(
                _HTTPS_SHOP, st_pk, v_addr, empty_meta["por_root_hex"], empty_meta["por_root_ts"], empty_meta["vault_bind_sig_hex"]
            ))
            self.assertEqual(verify_por_root_envelope(empty_meta, st_pk, v_addr, require_vault_bind=True, public_url=_HTTPS_SHOP, now_ts=now_ts)[1], 0)
            self.assertTrue(verify_por_merkle_sum_proof(tree.extract_proof(u1_addr, root_ts=now_ts), u1_addr, st_pk, v_addr, expected_liability_nah=0, require_vault_bind=True, public_url=_HTTPS_SHOP, now_ts=now_ts))

            forged_sig = schnorr_sign(compute_por_root_digest(v_addr, empty_meta["por_root_hex"], 50, 0, now_ts), st_priv).hex()
            with self.assertRaises(ValueError):
                verify_por_root_envelope({**empty_meta, "por_total_liabilities_nah": 50, "por_sig_hex": forged_sig}, st_pk, v_addr, now_ts=now_ts)

            tree.stage_updates({u1_addr: 12_500_000, u2_addr: 37_500_000}, next_seq=2)
            tree.commit_staged(2)
            p_u1 = tree.extract_proof(u1_addr, root_ts=now_ts)
            self.assertTrue(verify_por_merkle_sum_proof(p_u1, u1_addr, st_pk, v_addr, expected_liability_nah=12_500_000, require_vault_bind=True, public_url=_HTTPS_SHOP, now_ts=now_ts))
            self.assertTrue(verify_por_merkle_sum_proof(tree.extract_proof(u3_addr, root_ts=now_ts), u3_addr, st_pk, v_addr, expected_liability_nah=0, require_vault_bind=True, public_url=_HTTPS_SHOP, now_ts=now_ts))
            self.assertFalse(verify_por_merkle_sum_proof(dict(p_u1, liability_nah=12_500_001), u1_addr, st_pk, v_addr, now_ts=now_ts))

            tree.stage_updates({u1_addr: 0, u2_addr: 40_000_000}, next_seq=3)
            tree.commit_staged(3)
            self.assertEqual(
                (tree.extract_proof(u1_addr, root_ts=now_ts, seq=2)["liability_nah"], tree.get_root(root_ts=now_ts, seq=3)["por_total_liabilities_nah"]),
                (12_500_000, 40_000_000),
            )
        finally:
            tree.close()

        with tempfile.TemporaryDirectory() as tmp:
            db_p = os.path.join(tmp, "stage2_wal.sqlite")
            cfg = StationConfig(
                station_db_path=db_p, station_key_path="", cold_address=cold_addr,
                target_vault_packets=4, target_sat_utxos=3, auto_split_max_feerate=8.0,
                vault_keep_nahs=100_000_000, cold_sweep_min_nahs=50_000_000,
                vault_keep_sats=60_000, cold_sweep_min_sats=25_000,
            )
            with contextlib.closing(StationDB(db_p, cfg=cfg)) as sdb:
                self.assertTrue(sdb.quick_check_ro())
                sdb.init_por_tree(blind_seed, st_priv, v_addr, vault_priv32=v_priv)
                if os.name == "posix":
                    with self.assertRaises(ValueError):
                        StationDB(db_p, cfg=cfg)
                with sdb.write_tx() as cur:
                    sdb.credit_pocket_balance_db(cur, u1_addr, 5_000_000, cfg, now_ts, enforce_floor=True)
                    sdb.credit_pocket_balance_db(cur, u2_addr, 3_000_000, cfg, now_ts, enforce_floor=True)
                with sdb.write_tx() as cur:
                    sdb.debit_pocket_balance_db(cur, u1_addr, 5_000_000, cfg, now_ts, bump_nonce=True)
                    for idx in range(18):
                        sdb.upsert_vault_nah_utxo_db(
                            cur, f"{idx + 60:02d}" * 32, 1, 50_000_000, INTERNAL_CARRIER_SATS,
                            confirmed_l1=1, now_ts=now_ts,
                        )
                    sdb.upsert_vault_nah_utxo_db(
                        cur, "10" * 32, 1, 15_000_000, INTERNAL_CARRIER_SATS,
                        mempool_depth=MAX_VAULT_MEMPOOL_DEPTH - 1, trusted_internal=1, confirmed_l1=0, origin_id="d3", now_ts=now_ts,
                    )
                    cur.execute(
                        "INSERT INTO vault_txs (vtx_id, tx_kind, txid, status, created_at, updated_at) "
                        "VALUES ('d3', 'SPLIT', ?, 'BROADCASTING', ?, ?)",
                        ("10" * 32, now_ts, now_ts),
                    )
                    sdb.upsert_vault_nah_utxo_db(
                        cur, "11" * 32, 1, 20_000_000, INTERNAL_CARRIER_SATS,
                        mempool_depth=MAX_VAULT_MEMPOOL_DEPTH, trusted_internal=1, confirmed_l1=0, origin_id="d4", now_ts=now_ts,
                    )
                with sdb.read_cursor() as rcur:
                    self.assertEqual((sdb.nonzero_pockets_count(rcur), sdb.total_pocket_liabilities(rcur)), (1, 3_000_000))
                    unlocked_ops = [r["outpoint"] for r in sdb.query_unlocked_vault_nah_ro(rcur, now_ts)]
                    self.assertTrue(f"{'10' * 32}:1" not in unlocked_ops and f"{'11' * 32}:1" not in unlocked_ops)
                    snap = sdb.get_por_snapshot_for_cursor(rcur, blind_seed, st_priv, v_addr, now_ts=now_ts)
                    self.assertEqual(snap["por_total_liabilities_nah"], 3_000_000)

                with sdb.write_tx() as cur:
                    self.assertTrue(sdb.promote_vault_tx_mempool_db(cur, "d3", now_ts))
                with sdb.read_cursor() as rcur:
                    self.assertIn(f"{'10' * 32}:1", [r["outpoint"] for r in sdb.query_unlocked_vault_nah_ro(rcur, now_ts)])

                sdb.prune_and_reconcile_l1(now_ts + 31 * 86_400, (), ())
                with sdb.read_cursor() as rcur:
                    self.assertIsNone(sdb.get_pocket_ro(rcur, u1_addr))
                    self.assertIsNotNone(sdb.get_pocket_ro(rcur, u2_addr))
            with contextlib.closing(open_readonly_sqlite_conn(db_p)) as ro_c:
                self.assertEqual(ro_c.execute("PRAGMA user_version").fetchone()[0], SQLITE_SCHEMA_VERSION)

            lump_v = [outpoint_dict("21" * 32, 1, nah_amount=600_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1)]
            small_s = outpoint_dict("23" * 32, 0, sats_value=1_800, confirmed_l1=1)
            big_s = [outpoint_dict("22" * 32, 0, sats_value=150_000, confirmed_l1=1)]
            sp_kind, sp_plan, _ = plan_next_treasury_upkeep(lump_v, [small_s, *big_s], 8_000_000, 2.0, cfg, v_priv)
            self.assertEqual((sp_kind, small_s["outpoint"] in sp_plan["spent_outpoints"], sp_plan["sat_change_output"]), ("SPLIT", True, None))

            split_v = [outpoint_dict(f"{30 + i:02d}" * 32, 1, nah_amount=150_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1) for i in range(4)]
            dust_s = [outpoint_dict(f"{80 + i:02d}" * 32, 0, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1) for i in range(6)]
            self.assertEqual(plan_next_treasury_upkeep(split_v, dust_s, 8_000_000, 6.0, cfg, v_priv)[0], "")
            self.assertEqual(plan_next_treasury_upkeep(split_v, big_s, 8_000_000, 2.0, cfg, v_priv)[0], "SAT_FANOUT")

            frag_v = [outpoint_dict(f"{40 + i:02d}" * 32, 1, nah_amount=25_000_000, sats_value=2_000, confirmed_l1=1) for i in range(6)]
            fan_s = [outpoint_dict(f"{50 + i:02d}" * 32, 0, sats_value=50_000, confirmed_l1=1) for i in range(3)]
            self.assertEqual(plan_next_treasury_upkeep(frag_v, fan_s, 8_000_000, 2.0, cfg, v_priv)[0], "CONSOLIDATE")
            self.assertEqual(plan_next_treasury_upkeep(split_v, fan_s, 8_000_000, 2.0, cfg, v_priv)[1]["swept_nah"], 492_000_000)

            zero_keep_cfg = StationConfig(
                station_db_path=":memory:", station_key_path="", cold_address=cold_addr,
                public_url=_HTTPS_SHOP, target_vault_packets=4, target_sat_utxos=3,
                vault_keep_nahs=0, cold_sweep_min_nahs=50_000_000,
                vault_keep_sats=60_000, cold_sweep_min_sats=25_000,
            )
            self.assertEqual(
                plan_next_treasury_upkeep(split_v, fan_s, 8_000_000, 2.0, zero_keep_cfg, v_priv)[1]["swept_nah"],
                592_000_000,
            )
            evac_plan, _ = plan_evacuation_sweep_batch(split_v, fan_s, 8_000_000, 0, 2.0, v_priv, cold_pk)
            self.assertEqual((evac_plan["swept_nah"], evac_plan["nah_change_output"]["nah_amount"]), (592_000_000, 8_000_000))

    def test_stage3_sovereign_node_cloud_explorer_failover_and_deposit_verifiers(self):
        _, v_pk, v_addr, v_spk = _det_wallet("stage3_vault")
        u_priv, u_pk, u_addr, u_spk = _det_wallet("stage3_user")
        sp_priv, _, _, sp_spk = _det_wallet("stage3_fee_sponsor")
        bhash_tip, bhash_conf = sha256d(b"stage3_tip_950050").hex(), sha256d(b"stage3_blk_950040").hex()
        exp_auth = "Basic " + base64.b64encode(b"__cookie__:stage3_secret").decode("ascii")

        nah_txid, nah_raw = serialize_tx(
            2, [("aa" * 32, 0, 1_000, u_spk, 0xFFFFFFFD)],
            _dep_outputs(50_000_000, u_spk), [[b"\x11" * 64]], 0,
        )
        sat_txid, sat_raw = serialize_tx(2, [("bb" * 32, 0, 25_000, u_spk, 0xFFFFFFFD)], [(20_000, u_spk)], [[b"\x22" * 64]], 0)
        pre_sat_txid, old_u_nah_tx, old_u_fee_tx = "77" * 32, "78" * 32, "79" * 32

        mined_dep_tx, mined_dep_raw = _sign_p2tr_inputs_tx(
            [(old_u_nah_tx, 1, INTERNAL_CARRIER_SATS, u_priv), (old_u_fee_tx, 0, 10_000, sp_priv)],
            _dep_outputs(25_000_000, v_spk),
        )
        mp_spend_txid, mp_spend_raw = _sign_single_p2tr_spend_tx(sat_txid, 0, 20_000, u_priv, [(19_000, v_spk)])
        mp_spend_active, rpc_down, ibd_active, prevout_rpc_on = [False], [False], [False], [True]
        getrawmempool_calls = [0]

        def _dispatch_rpc_one(req):
            m, p = req["method"], (req.get("params") or [])
            res = err = None
            if m == "getblockchaininfo":
                res = {"blocks": 950050, "headers": (960000 if ibd_active[0] else 950050), "initialblockdownload": bool(ibd_active[0])}
            elif m == "getblockhash":
                res = bhash_tip if int(p[0]) == 950050 else bhash_conf
            elif m == "getblockheader":
                res = {"height": (950050 if str(p[0]).lower() == bhash_tip else 950040)}
            elif m == "getmempoolinfo":
                res = {"mempoolminfee": "0.00001000", "minrelaytxfee": "0.00000100"}
            elif m == "estimatesmartfee":
                res = {"feerate": "0.00002500"}
            elif m == "gettxspendingprevout":
                if not prevout_rpc_on[0]:
                    err = {"code": -32601, "message": "Method not found"}
                else:
                    q = (p[0] or [{}])[0]
                    q_op = f"{str(q.get('txid') or '').lower()}:{int(q.get('vout', -1))}"
                    if mp_spend_active[0] and q_op == f"{sat_txid}:0":
                        res = [{"txid": sat_txid, "vout": 0, "spendingtxid": mp_spend_txid}]
                    else:
                        res = [{"txid": q.get("txid", ""), "vout": int(q.get("vout", 0))}]
            elif m == "getmempoolentry":
                err = {"code": -5, "message": "Transaction not in mempool"}
            elif m == "getrawmempool":
                getrawmempool_calls[0] += 1
                res = [mp_spend_txid] if mp_spend_active[0] else []
            elif m == "gettxout":
                op = f"{str(p[0]).lower()}:{int(p[1])}"
                inc_mp = bool(p[2]) if len(p) > 2 else True
                if op == f"{nah_txid}:1":
                    res = {"value": "0.00000330", "confirmations": 11, "bestblock": bhash_tip, "scriptPubKey": {"hex": u_spk.hex(), "address": u_addr}}
                elif op == f"{sat_txid}:0" and not (mp_spend_active[0] and inc_mp):
                    res = {"value": "0.00020000", "confirmations": 11, "bestblock": bhash_tip, "scriptPubKey": {"hex": u_spk.hex(), "address": u_addr}}
                elif op == f"{pre_sat_txid}:12":
                    res = {"value": "0.00018000", "confirmations": 100051, "bestblock": bhash_tip, "scriptPubKey": {"hex": u_spk.hex(), "address": u_addr}}
                elif op == f"{mined_dep_tx}:1":
                    res = {"value": "0.00000330", "confirmations": 11, "bestblock": bhash_tip, "scriptPubKey": {"hex": v_spk.hex(), "address": v_addr}}
            elif m == "scantxoutset":
                res = {
                    "success": True, "bestblock": bhash_tip,
                    "unspents": [
                        {"txid": nah_txid, "vout": 1, "amount": "0.00000330", "height": 950040},
                        {"txid": sat_txid, "vout": 0, "amount": "0.00020000", "height": 950040},
                        {"txid": pre_sat_txid, "vout": 12, "amount": "0.00018000", "height": 850000},
                    ],
                }
            elif m == "getrawtransaction":
                tx_q = str(p[0]).lower()
                verb = p[1] if len(p) > 1 else False
                is_v2 = not isinstance(verb, bool) and verb == 2
                blk_arg = str(p[2]).lower() if len(p) > 2 else ""
                if tx_q in (nah_txid, sat_txid) and not is_v2:
                    raw_h = nah_raw if tx_q == nah_txid else sat_raw
                    res = {"txid": tx_q, "hex": raw_h, "confirmations": 11, "blockhash": bhash_conf} if verb else raw_h
                elif tx_q == mined_dep_tx and blk_arg == bhash_conf:
                    res = (
                        {
                            "txid": tx_q, "hex": mined_dep_raw, "confirmations": 11, "blockhash": bhash_conf,
                            "vin": [
                                {"txid": old_u_nah_tx, "vout": 1, "prevout": {"height": 947200, "value": "0.00000330", "scriptPubKey": {"hex": u_spk.hex()}}},
                                {"txid": old_u_fee_tx, "vout": 0, "prevout": {"height": 947200, "value": "0.00010000", "scriptPubKey": {"hex": sp_spk.hex()}}},
                            ],
                        }
                        if is_v2 else ({"txid": tx_q, "hex": mined_dep_raw, "confirmations": 11, "blockhash": bhash_conf} if verb else mined_dep_raw)
                    )
                elif tx_q == mp_spend_txid and mp_spend_active[0] and not is_v2:
                    res = {"txid": tx_q, "hex": mp_spend_raw} if verb else mp_spend_raw
                else:
                    err = {"code": -5, "message": "No such mempool transaction"}
            return {"result": res, "error": err, "id": req.get("id")}

        class _SovereignRpcHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                if rpc_down[0]:
                    return _write_http_reply(self, 503, "text/plain", b"unavailable")
                if self.headers.get("Authorization") != exp_auth:
                    return _write_http_reply(self, 401, "")
                req_json = json.loads(self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8"))
                _write_http_reply(self, 200, "application/json", compact_json(_dispatch_rpc_one(req_json)).encode("utf-8"))

        _json_route = lambda obj: ("application/json", compact_json(obj).encode("utf-8"))
        tx_mempool, tx_broken, tx_spender, tx_pre_rune, tx_post_plain, tx_post_nah = (
            "cc" * 32, "dd" * 32, "ee" * 32, "ab" * 32, "bc" * 32, "cd" * 32
        )
        common_routes = {
            "/blocks/tip/height": ("text/plain", b"950050"),
            "/nah/status": _json_route({"synced_height": 950050}),
            f"/tx/{tx_broken}": _json_route({"txid": tx_broken, "status": {"confirmed": True, "block_height": 950040}, "vout": [{"value": 15000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}]}),
            f"/tx/{tx_pre_rune}": _json_route({"txid": tx_pre_rune, "status": {"confirmed": True, "block_height": 850000}, "vout": [{"value": 16000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}]}),
            f"/tx/{tx_pre_rune}/outspend/0": _json_route({"spent": False}),
            f"/tx/{tx_post_plain}": _json_route({"txid": tx_post_plain, "status": {"confirmed": True, "block_height": 950040}, "vout": [{"value": 14000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}]}),
            f"/tx/{tx_post_nah}": _json_route({"txid": tx_post_nah, "status": {"confirmed": True, "block_height": 950040}, "vout": [{"value": 330, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}]}),
            f"/nah/outpoint/{tx_post_nah}:1": _json_route({"nah_amount": 12500000, "block_height": 950040, "address": u_addr}),
        }
        fallback_routes = {
            **common_routes,
            f"/tx/{tx_mempool}": _json_route({"txid": tx_mempool, "status": {"confirmed": False}, "vout": [{"value": 9000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}, {"value": 4000, "scriptpubkey": v_spk.hex(), "scriptpubkey_address": v_addr}]}),
            f"/tx/{tx_mempool}/outspend/0": _json_route({"spent": False}),
            f"/tx/{tx_mempool}/outspend/1": _json_route({"spent": True, "txid": tx_spender, "status": {"confirmed": False}}),
        }

        def _make_exp_handler(routes, post_status=200):
            class _ExpHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    return

                def do_GET(self):
                    hit = routes.get(self.path.split("?", 1)[0])
                    code, (ctype, body) = (200, hit) if hit is not None else (404, ("application/json", b'{"error":"not found"}'))
                    _write_http_reply(self, code, ctype, body)

                def do_POST(self):
                    raw_b = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                    if post_status != 200:
                        return _write_http_reply(self, post_status, "text/plain", b"rate limit or min fee")
                    tx_h = parse_raw_segwit_tx(raw_b.decode("ascii"), consensus_permissive=False)["txid"]
                    _write_http_reply(self, 200, "text/plain", tx_h.encode("ascii"))
            return _ExpHandler

        rpc_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SovereignRpcHandler)
        exp1 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_exp_handler(common_routes, post_status=429))
        exp2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_exp_handler(fallback_routes, post_status=200))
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

                mk_cfg = lambda exp="none", fb="none", rpc=rpc_url: StationConfig(
                    station_db_path=":memory:", station_key_path="", nah_core_db=nah_db,
                    btc_rpc_url=rpc, btc_rpc_cookie=ck_p, explorer_api=exp, fallback_mempool_api=fb,
                )
                with self.assertRaises(SyncBackendError):
                    StationNodeClient(mk_cfg(rpc=f"{HTTPS_SCHEME}169.254.169.254:8332"))

                with contextlib.closing(StationNodeClient(mk_cfg())) as s_node:
                    self.assertEqual((s_node.is_indexer_synced(), s_node.sync_mode), (True, "SOVEREIGN_NODE"))
                    live_sat = s_node.get_live_outpoint(sat_txid, 0)
                    self.assertEqual((live_sat["block_height"], live_sat["confirmations"]), (950040, 11))
                    coins = s_node.list_verified_wallet_coins(u_addr)
                    self.assertEqual((coins["nah_coins"][0]["nah_amount"], [c["sats_value"] for c in coins["btc_fee_coins"]]), (50_000_000, [20_000, 18_000]))
                    with self.assertRaises(ValueError):
                        s_node.verify_user_pure_btc_inputs(u_addr, [f"{nah_txid}:1"])
                    self.assertEqual([c["sats_value"] for c in s_node.verify_user_pure_btc_inputs(u_addr, [f"{sat_txid}:0", f"{pre_sat_txid}:12"])], [20_000, 18_000])

                    ver_dep = s_node.verify_l1_deposit_tx(mined_dep_raw, 1, 25_000_000, u_pk, v_pk)
                    self.assertEqual((ver_dep["txid"], ver_dep["amount_nah"]), (mined_dep_tx, 25_000_000))

                    rpc_down[0] = True
                    try:
                        self.assertIsNone(s_node.list_address_utxos_raw(u_addr, allow_chainstate_scan=False))
                    finally:
                        rpc_down[0] = False

                    mp_spend_active[0] = True
                    sp_fast = s_node.get_outpoint_spend(sat_txid, 0)
                    self.assertEqual((sp_fast["spent"], sp_fast["confirmed"], sp_fast["spending_txid"], getrawmempool_calls[0]), (True, False, mp_spend_txid, 0))

                    prevout_rpc_on[0] = False
                    sp_fb = s_node.get_outpoint_spend(sat_txid, 0)
                    self.assertEqual((sp_fb["spent"], sp_fb["spending_txid"], getrawmempool_calls[0] > 0), (True, mp_spend_txid, True))
                    mp_spend_active[0] = False
                    prevout_rpc_on[0] = True
                    s_node._local_rpc._txspendingprevout_supported = True
                    self.assertFalse(s_node.get_outpoint_spend(sat_txid, 0)["spent"])

                ibd_active[0] = True
                try:
                    with contextlib.closing(StationNodeClient(mk_cfg(fb=exp2_url))) as ibd_sov:
                        self.assertFalse(ibd_sov.get_sync_state(force_refresh=True)["synced"])
                    with contextlib.closing(StationNodeClient(mk_cfg(exp=exp2_url))) as ibd_hyb:
                        self.assertTrue(ibd_hyb.get_sync_state(force_refresh=True)["synced"])
                        self.assertEqual(ibd_hyb.get_live_outpoint(tx_mempool, 0)["sats_value"], 9_000)
                finally:
                    ibd_active[0] = False

                with contextlib.closing(StationNodeClient(mk_cfg(exp=exp1_url))) as fb_hyb:
                    self.assertEqual([c["sats_value"] for c in fb_hyb.list_verified_wallet_coins(u_addr)["btc_fee_coins"]], [20_000, 18_000])

                with contextlib.closing(StationNodeClient(mk_cfg())) as s_fork:
                    with contextlib.closing(sqlite3.connect(nah_db)) as nc:
                        nc.execute("UPDATE indexed_blocks SET block_hash = ? WHERE height = 950050", ("ff" * 32,))
                        nc.commit()
                    self.assertFalse(s_fork.get_sync_state(force_refresh=True)["synced"])

            with contextlib.closing(StationNodeClient(StationConfig(
                station_db_path=":memory:", station_key_path="",
                explorer_api=exp1_url, fallback_mempool_api=exp2_url, allow_loopback_http=True,
            ))) as c_node:
                self.assertIsNone(c_node.lookup_nah_outpoint_raw(tx_post_plain, 0))
                nah_hit = c_node.lookup_nah_outpoint_raw(tx_post_nah, 1)
                self.assertIsNotNone(nah_hit)
                self.assertEqual(nah_hit["nah_amount"], 12_500_000)

                self.assertEqual(c_node.get_live_outpoint(tx_mempool, 0)["sats_value"], 9_000)
                self.assertEqual(c_node.get_outpoint_spend(tx_mempool, 1)["spending_txid"], tx_spender)
                self.assertEqual(c_node.verify_user_pure_btc_inputs(u_addr, [f"{tx_pre_rune}:0"])[0]["sats_value"], 16_000)
                self.assertTrue(c_node.broadcast_raw_tx(mp_spend_raw)["accepted"])
                self.assertIsNone(c_node.get_live_outpoint(tx_broken, 0))

                fallback_routes["/blocks/tip/height"] = ("text/plain", b"950060")
                try:
                    self.assertFalse(c_node.get_sync_state(force_refresh=True)["synced"])
                finally:
                    fallback_routes["/blocks/tip/height"] = ("text/plain", b"950050")
                self.assertTrue(c_node.get_sync_state(force_refresh=True)["synced"])

                with unittest.mock.patch(
                    "socket.getaddrinfo",
                    return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
                ):
                    with self.assertRaises(SyncBackendError):
                        c_node.probe_public_station_info(f"{HTTPS_SCHEME}rebind.example")
        finally:
            for srv in (rpc_srv, exp1, exp2):
                srv.shutdown()
                srv.server_close()

        chain = _MockBitcoinChain()
        conf_tx, conf_vo, _ = chain.mint_utxo(u_addr, 5_000, nah_amount=10_000_000, confirmed=True)
        cur_tx, cur_vo, _ = chain.mint_utxo(u_addr, 9_000, nah_amount=5_000_000, confirmed=True)
        cur_sats = 9_000
        for _ in range(4):
            cur_sats -= 500
            cur_tx, raw_hop = _sign_single_p2tr_spend_tx(
                cur_tx, cur_vo, cur_sats + 500, u_priv,
                _dep_outputs(5_000_000, u_spk, carrier_sats=cur_sats),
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
        a_priv, _, a_addr, a_spk = _det_wallet("stage4_alice_miami")
        c_priv, _, c_addr, c_spk = _det_wallet("stage4_carol_miami")
        d_priv, _, d_addr, d_spk = _det_wallet("stage4_dave_miami")
        e_priv, _, e_addr, _ = _det_wallet("stage4_eve_miami")
        _, _, bob_tokyo_addr, _ = _det_wallet("stage4_bob_tokyo")
        z_priv, _, z_addr, z_spk = _det_wallet("stage4_subfloor")
        cold_m = _det_wallet("stage4_cold_m")[2]

        def _miami_cfg(**ov):
            base = {
                "station_db_path": ":memory:", "station_key_path": "", "cold_address": cold_m,
                "public_url": url_miami, "allow_loopback_http": True,
                "sponsored_nah_per_ksat": 10_000, "sponsored_max_feerate": 25.0,
            }
            base.update(ov)
            return StationConfig(**base)

        with contextlib.closing(
            _make_memory_bank(
                chain, cold_addr=cold_m, public_url=url_miami, master_seed=b"\x61" * 32,
                sponsored_nah_per_ksat=10_000, sponsored_max_feerate=25.0,
            )
        ) as bank_miami:
            _fund_bank_vault(bank_miami, chain, sat_coins=(18_500, 18_500, 18_500))
            st_pk, v_spk = bank_miami.station_pubkey32, p2tr_spk(bank_miami.vault_pubkey32)

            def _row_status(table, pk_col, pk_val):
                return bank_miami.db.fetch_rows_ro(f"SELECT status FROM {table} WHERE {pk_col} = ?", (pk_val,))[0]["status"]

            def _clear_pocket_cds(addr):
                with bank_miami.db.write_tx() as cur:
                    cur.execute(
                        "UPDATE pockets SET cooldown_until = 0, withdraw_cooldown_until = 0 WHERE address = ?",
                        (addr,),
                    )

            def _settle_upkeep():
                for _ in range(6):
                    chain.mine_blocks(MIN_L1_CONFIRMATIONS)
                    if not bank_miami.worker.run_treasury_cycle()["upkeep_action"]:
                        break

            z_btc_tx, z_btc_vo, _ = chain.mint_utxo(z_addr, 15_000, nah_amount=0, confirmed=True)
            sp0_tx, sp0_raw = _sign_single_p2tr_spend_tx(z_btc_tx, z_btc_vo, 15_000, z_priv, _dep_outputs(20_000_000, z_spk, carrier_sats=14_000))
            self.assertTrue(chain.broadcast_raw_tx(sp0_raw)["accepted"])
            sp1_tx, sp1_raw = _sign_single_p2tr_spend_tx(sp0_tx, 1, 14_000, z_priv, _dep_outputs(20_000_000, v_spk))
            with self.assertRaises(ValueError):
                _reg_dep(bank_miami, z_priv, z_addr, 20_000_000, 1, sp1_raw, sp1_tx)
            chain.evict_mempool_tx(sp0_tx)

            z_in_tx, z_in_vo, _ = chain.mint_utxo(z_addr, 12_000, nah_amount=50_000, confirmed=True)
            z_tx, z_raw = _sign_single_p2tr_spend_tx(z_in_tx, z_in_vo, 12_000, z_priv, _dep_outputs(50_000, v_spk))
            with self.assertRaises(ValueError):
                _reg_dep(bank_miami, z_priv, z_addr, 50_000, 1, z_raw, z_tx)

            spent_a_tx, spent_a_vo, _ = chain.mint_utxo(a_addr, 8_000, nah_amount=15_000_000, confirmed=True)
            _, pre_spend_raw = _sign_single_p2tr_spend_tx(spent_a_tx, spent_a_vo, 8_000, a_priv, _dep_outputs(15_000_000, a_spk, carrier_sats=7_000))
            self.assertTrue(chain.broadcast_raw_tx(pre_spend_raw)["accepted"])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            stale_dep_tx, stale_dep_raw = _sign_single_p2tr_spend_tx(spent_a_tx, spent_a_vo, 8_000, a_priv, _dep_outputs(15_000_000, v_spk, (6_500, a_spk)))
            with self.assertRaises(ValueError):
                _reg_dep(bank_miami, a_priv, a_addr, 15_000_000, 1, stale_dep_raw, stale_dep_tx)
            self.assertEqual(bank_miami.db.fetch_rows_ro("SELECT * FROM l1_deposits WHERE txid = ?", (stale_dep_tx,)), [])

            hj_a_tx, hj_a_vo, _ = chain.mint_utxo(a_addr, INTERNAL_CARRIER_SATS, nah_amount=30_000_000, confirmed=True)
            hj_c_tx, hj_c_vo, _ = chain.mint_utxo(c_addr, 6_000, nah_amount=30_000_000, confirmed=True)
            hj_txid, hj_raw = _sign_p2tr_inputs_tx(
                [(hj_a_tx, hj_a_vo, INTERNAL_CARRIER_SATS, a_priv), (hj_c_tx, hj_c_vo, 6_000, c_priv)],
                [(0, build_nah_runestone_spk([(30_000_000, 1), (30_000_000, 2)], 3)), (INTERNAL_CARRIER_SATS, v_spk), (EXTERNAL_CARRIER_SATS, c_spk)],
            )
            with self.assertRaises(ValueError):
                _reg_dep(bank_miami, c_priv, c_addr, 30_000_000, 1, hj_raw, hj_txid)

            psbt_a_tx, psbt_a_vo, _ = chain.mint_utxo(a_addr, INTERNAL_CARRIER_SATS, nah_amount=30_000_000, confirmed=True)
            psbt_c_tx, psbt_c_vo, _ = chain.mint_utxo(c_addr, 6_000, nah_amount=0, confirmed=True)
            psbt_txid, psbt_raw = _sign_p2tr_inputs_tx(
                [(psbt_a_tx, psbt_a_vo, INTERNAL_CARRIER_SATS, a_priv), (psbt_c_tx, psbt_c_vo, 6_000, c_priv)],
                _dep_outputs(30_000_000, v_spk, (4_500, c_spk)),
            )
            dep_res = _reg_dep(bank_miami, a_priv, a_addr, 30_000_000, 1, psbt_raw, psbt_txid)
            self.assertEqual(dep_res["deposit"]["status"], "CONFIRMING_L1")

            d_in_tx, d_in_vo, _ = chain.mint_utxo(d_addr, 12_000, nah_amount=10_000_000, confirmed=True)
            mk_dave_dep = lambda chg_sats: _sign_single_p2tr_spend_tx(
                d_in_tx, d_in_vo, 12_000, d_priv, _dep_outputs(10_000_000, v_spk, (chg_sats, d_spk))
            )
            d1_tx, d1_raw = mk_dave_dep(10_670)
            d_low_tx, d_low_raw = mk_dave_dep(10_620)
            d2_tx, d2_raw = mk_dave_dep(9_670)

            d1_row = _reg_dep(bank_miami, d_priv, d_addr, 10_000_000, 1, d1_raw, d1_tx)["deposit"]
            with self.assertRaises(ValueError):
                _reg_dep(bank_miami, d_priv, d_addr, 10_000_000, 1, d_low_raw, d_low_tx)
            self.assertEqual(_row_status("l1_deposits", "deposit_id", d1_row["deposit_id"]), "CONFIRMING_L1")
            d2_row = _reg_dep(bank_miami, d_priv, d_addr, 10_000_000, 1, d2_raw, d2_tx)["deposit"]
            self.assertEqual(
                (_row_status("l1_deposits", "deposit_id", d1_row["deposit_id"]), d2_row["status"]),
                ("FAILED", "CONFIRMING_L1"),
            )

            bank_miami.worker.run_treasury_cycle(now_ts=unix_ts() + 2 * 86_400)
            self.assertEqual(_row_status("l1_deposits", "deposit_id", d2_row["deposit_id"]), "CONFIRMING_L1")

            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_miami.worker.run_treasury_cycle()
            self.assertEqual(_row_status("l1_deposits", "deposit_id", d2_row["deposit_id"]), "CREDITED")

            st_alice = bank_miami.get_wallet_state(a_addr)
            self.assertEqual(st_alice["pocket_sync"]["pocket_nahs"], 30_000_000)
            self.assertTrue(verify_por_merkle_sum_proof(
                st_alice["por_proof"], a_addr, st_pk, bank_miami.vault_address,
                expected_liability_nah=30_000_000, require_vault_bind=True,
                public_url=url_miami, allow_loopback_http=True,
            ))

            fee_nah = bank_miami.quote_operation({"sender_address": a_addr, "recipient_address": c_addr, "amount_nah": 1_000_002})["operator_fee_nah"]
            send_req = _signed_send_req(a_priv, a_addr, c_addr, 1_000_002, fee_nah, 1, st_pk)
            self.assertTrue(verify_payment_receipt(bank_miami.send_pocket_payment(send_req)["receipt"], st_pk))
            with self.assertRaises(ValueError):
                bank_miami.send_pocket_payment(send_req)

            orig_miami_cfg = bank_miami.cfg
            try:
                bank_miami.update_config(_miami_cfg(max_active_pockets=3))
                with self.assertRaises(ValueError):
                    bank_miami.send_pocket_payment(_signed_send_req(a_priv, a_addr, e_addr, 200_000, 1, 2, st_pk))

                c_bounds = bank_miami.get_wallet_state(c_addr)["pocket_bounds"]
                sweep_res = bank_miami.send_pocket_payment(_signed_send_req(
                    c_priv, c_addr, e_addr, c_bounds["full_sweep_send_nah"], c_bounds["full_sweep_fee_nah"], 1, st_pk
                ))
                self.assertEqual((sweep_res["sender_balance_nah"], sweep_res["recipient_balance_nah"]), (0, 1_000_000))

                bank_miami.update_config(_miami_cfg(min_l1_withdraw_nah=5_000_000))
                _, _, e_fee_op = chain.mint_utxo(e_addr, 18_000, nah_amount=0, confirmed=True)
                q_eve = bank_miami.quote_operation({"rail": "POCKET_WITHDRAW", "sender_address": e_addr})
                self.assertEqual((q_eve["amount_nah"], q_eve["sponsored_withdraw"]["available"]), (1_000_000, False))
                e_wd_fee = int(q_eve["standard_withdraw"]["recommended_fee_sats"])
                prep_eve = bank_miami.prepare_pocket_withdrawal(
                    _signed_prep_req(e_priv, e_addr, 1_000_000, e_wd_fee, [e_fee_op], 1, st_pk)
                )
                conf_req_eve = _signed_conf_req(prep_eve, e_priv, st_pk)
                conf_eve = bank_miami.confirm_pocket_withdrawal(conf_req_eve)
                conf_eve_idem = bank_miami.confirm_pocket_withdrawal(conf_req_eve)
                self.assertEqual((conf_eve["status"], conf_eve_idem["already_confirmed"], conf_eve["pocket_sync"]["pocket_nahs"]), ("COMPLETED", True, 0))
            finally:
                bank_miami.update_config(orig_miami_cfg)
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_miami.worker.run_treasury_cycle()

            tokyo_uri = f"nah:{bob_tokyo_addr}?amount=3000000&station={urllib.parse.quote(url_tokyo, safe='')}&memo=Tokyo+Invoice"
            q_remote = bank_miami.quote_operation({"uri": tokyo_uri, "sender_address": a_addr})
            self.assertEqual(q_remote["recommended_rail"], "SPONSORED_WITHDRAW")
            nonce_a = bank_miami.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
            max_sp_fee = int(q_remote["sponsored_withdraw"]["sponsored_fee_nah"]) + 10_000

            def _run_spons(amt_n, step_n):
                return bank_miami.execute_sponsored_withdrawal({
                    "user_address": a_addr, "recipient_address": bob_tokyo_addr,
                    "amount_nah": amt_n, "max_sponsored_fee_nah": max_sp_fee, "auth_nonce": step_n,
                    **_sign_auth(a_priv, st_pk, "withdraw_spons", a_addr, bob_tokyo_addr, amt_n, max_sp_fee, step_n),
                })

            sp1 = _run_spons(3_000_000, nonce_a)
            self.assertEqual((sp1["status"], chain.get_live_outpoint(sp1["txid"], 1)["address"]), ("COMPLETED", bob_tokyo_addr))
            _clear_pocket_cds(a_addr)
            self.assertEqual(_run_spons(1_000_000, nonce_a + 1)["status"], "COMPLETED")
            _clear_pocket_cds(a_addr)
            with self.assertRaises(ValueError):
                _run_spons(1_000_000, nonce_a + 2)
            chain.mint_utxo(bank_miami.vault_address, 80_000, nah_amount=0, confirmed=True)
            _settle_upkeep()

            fee_tx, fee_vo, fee_op = chain.mint_utxo(d_addr, 18_000, nah_amount=0, confirmed=True, block_height=850_000)
            rec_wd_fee = bank_miami.quote_operation({"rail": "POCKET_WITHDRAW", "amount_nah": 2_000_000})["standard_withdraw"]["recommended_fee_sats"]

            prep_req_1 = _signed_prep_req(d_priv, d_addr, 2_000_000, rec_wd_fee, [fee_op], 1, st_pk, recip_addr=bob_tokyo_addr)
            prep_1 = bank_miami.prepare_pocket_withdrawal(prep_req_1)
            cancel_res = bank_miami.cancel_pocket_withdrawal({
                "withdrawal_id": prep_1["withdrawal_id"],
                **_sign_auth(d_priv, st_pk, "withdraw_cancel", prep_1["withdrawal_id"]),
            })
            self.assertEqual(cancel_res["pocket_sync"]["next_auth_nonce"], 2)
            _clear_pocket_cds(d_addr)
            with self.assertRaises(ValueError):
                bank_miami.prepare_pocket_withdrawal(prep_req_1)

            prep_wd = bank_miami.prepare_pocket_withdrawal(
                _signed_prep_req(d_priv, d_addr, 2_000_000, rec_wd_fee, [fee_op], 2, st_pk, recip_addr=bob_tokyo_addr)
            )
            conf_wd = bank_miami.confirm_pocket_withdrawal(_signed_conf_req(prep_wd, d_priv, st_pk))
            self.assertEqual(conf_wd["status"], "COMPLETED")

            _, _, fee2_op = chain.mint_utxo(d_addr, 18_000, nah_amount=0, confirmed=True)
            _clear_pocket_cds(d_addr)
            with self.assertRaises(ValueError):
                bank_miami.prepare_pocket_withdrawal(
                    _signed_prep_req(d_priv, d_addr, 1_000_000, rec_wd_fee, [fee2_op], 3, st_pk)
                )

            self.assertTrue(chain.evict_mempool_tx(conf_wd["txid"]))
            _, conflict_raw = _sign_single_p2tr_spend_tx(fee_tx, fee_vo, 18_000, d_priv, [(17_000, d_spk)])
            self.assertTrue(chain.broadcast_raw_tx(conflict_raw)["accepted"])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_miami.worker.run_treasury_cycle()
            st_dave_rev = bank_miami.get_wallet_state(d_addr)
            self.assertEqual(st_dave_rev["pocket_sync"]["pocket_nahs"], 10_000_000)
            self.assertGreater(st_dave_rev["cooldown_remaining_sec"], 0)

            _clear_pocket_cds(d_addr)
            nonce_d = st_dave_rev["pocket_sync"]["next_auth_nonce"]
            prep_ok = bank_miami.prepare_pocket_withdrawal(
                _signed_prep_req(d_priv, d_addr, 2_000_000, rec_wd_fee, [fee2_op], nonce_d, st_pk)
            )
            conf_ok = bank_miami.confirm_pocket_withdrawal(_signed_conf_req(prep_ok, d_priv, st_pk))
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            with bank_miami.db.write_tx() as cur:
                cur.execute(
                    "UPDATE pending_withdrawals SET raw_tx_hex = '', vault_nah_changes_json = '[]', "
                    "vault_sat_recycle_json = '', created_at = ? WHERE withdrawal_id = ?",
                    (unix_ts() - 3_600, conf_ok["withdrawal_id"]),
                )
            orig_tx_st = chain.get_tx_status
            orig_outspend = chain.get_outpoint_spend
            with unittest.mock.patch.object(
                chain, "get_tx_status",
                side_effect=lambda tx, height_hint=0: (tx_status_dict() if tx == conf_ok["txid"] else orig_tx_st(tx, height_hint)),
            ), unittest.mock.patch.object(
                chain, "get_outpoint_spend",
                side_effect=lambda tx, vo, height_hint=0: {**orig_outspend(tx, vo, height_hint), "spending_txid": ""},
            ):
                bank_miami.worker.run_treasury_cycle()
            self.assertEqual(_row_status("pending_withdrawals", "withdrawal_id", conf_ok["withdrawal_id"]), "CONFIRMED_L1")
            self.assertEqual(bank_miami.get_wallet_state(d_addr)["pocket_sync"]["pocket_nahs"], 8_000_000)

            _settle_upkeep()
            _clear_pocket_cds(d_addr)
            _, _, fee3_op = chain.mint_utxo(d_addr, 18_000, nah_amount=0, confirmed=True)
            nonce_d2 = bank_miami.get_wallet_state(d_addr)["pocket_sync"]["next_auth_nonce"]
            prep_ext = bank_miami.prepare_pocket_withdrawal(
                _signed_prep_req(d_priv, d_addr, 2_000_000, rec_wd_fee, [fee3_op], nonce_d2, st_pk)
            )
            conf_ext = bank_miami.confirm_pocket_withdrawal(_signed_conf_req(prep_ext, d_priv, st_pk))
            ext_w_row = bank_miami.db.fetch_rows_ro(
                "SELECT * FROM pending_withdrawals WHERE withdrawal_id = ?", (conf_ext["withdrawal_id"],)
            )[0]
            ext_v_in = json.loads(ext_w_row["vault_inputs_meta_json"])[0]
            self.assertTrue(chain.evict_mempool_tx(conf_ext["txid"]))
            _, ext_v_raw = _sign_single_p2tr_spend_tx(
                ext_v_in["txid"], ext_v_in["vout"], ext_v_in["sats_value"],
                bank_miami._vault_priv32, _dep_outputs(ext_v_in["nah_amount"], v_spk),
            )
            _, ext_u_raw = _sign_single_p2tr_spend_tx(
                fee3_op.split(":")[0], int(fee3_op.split(":")[1]), 18_000, d_priv, [(17_000, d_spk)]
            )
            self.assertTrue(chain.broadcast_raw_tx(ext_v_raw)["accepted"])
            self.assertTrue(chain.broadcast_raw_tx(ext_u_raw)["accepted"])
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
            for _ in range(6):
                chain.mint_utxo(bank_miami.vault_address, 4_000, nah_amount=0, confirmed=True)
            bank_miami.worker.sync_vault_and_prune(now_ts=unix_ts())
            self.assertEqual(bank_miami.worker.run_treasury_cycle()["upkeep_action"], "CONSOLIDATE")
            vtx_row = bank_miami.db.fetch_rows_ro("SELECT * FROM vault_txs WHERE status = 'MEMPOOL'")[0]
            _, sat_metas = unpack_treasury_meta_json(vtx_row["parent_meta_json"])
            s_spent = sat_metas[0]
            self.assertTrue(chain.evict_mempool_tx(vtx_row["txid"]))
            chain.reject_next_bcast = True
            bank_miami.worker.run_treasury_cycle()
            self.assertEqual(_row_status("vault_txs", "vtx_id", vtx_row["vtx_id"]), "MEMPOOL")
            _, c_vraw = _sign_single_p2tr_spend_tx(
                s_spent["txid"], s_spent["vout"], s_spent["sats_value"],
                bank_miami._vault_priv32, [(s_spent["sats_value"] - 500, v_spk)],
            )
            self.assertTrue(chain.broadcast_raw_tx(c_vraw)["accepted"])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            with unittest.mock.patch.object(
                chain, "get_outpoint_spend",
                side_effect=lambda tx, vo, height_hint=0: {**orig_outspend(tx, vo, height_hint), "spending_txid": ""},
            ):
                pruned_cls = chain.classify_missing_tx_inputs([s_spent], target_txid=vtx_row["txid"], check_all_3conf=True)
                self.assertEqual((pruned_cls["all_3conf_spent"], pruned_cls["has_3conf_spend"]), (False, True))
                bank_miami.worker.run_treasury_cycle()
            self.assertEqual(_row_status("vault_txs", "vtx_id", vtx_row["vtx_id"]), "REVERTED")
            _settle_upkeep()
            self.assertEqual(bank_miami.get_station_info()["status"], "HEALTHY")

            proxy_cfg = StationConfig(
                station_db_path=":memory:", station_key_path="", cold_address=cold_m,
                trust_proxy_headers=True, trusted_proxy_ips=("127.0.0.1", "10.0.0.0/8"),
            )
            self.assertEqual(resolve_client_ip("127.0.0.1", {"CF-Connecting-IP": "203.0.113.9"}, proxy_cfg), "203.0.113.9")
            self.assertEqual(
                resolve_client_ip("127.0.0.1", {"CF-Connecting-IP": "198.51.100.99", "X-Forwarded-For": "198.51.100.99, 203.0.113.9, 10.1.2.3"}, proxy_cfg),
                "203.0.113.9",
            )
            self.assertEqual(
                resolve_client_ip("127.0.0.1", {"CF-Connecting-IP": "198.51.100.99", "X-Forwarded-For": "malformed_hop, 127.0.0.1"}, proxy_cfg),
                "127.0.0.1",
            )
            self.assertEqual(resolve_client_ip("198.51.100.7", {"CF-Connecting-IP": "203.0.113.9"}, proxy_cfg), "198.51.100.7")

            httpd = StationHTTPServer(("127.0.0.1", 0), bank_miami, max_workers=8, quiet=True)
            threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            live_url = f"{_HTTP_LOOP}:{httpd.server_port}"
            bank_miami.update_config(_miami_cfg(public_url=live_url))
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)
            try:
                st_opt, _, first_sock = _http_req(conn, "OPTIONS", "/station/v1/info")
                st_hz, hz_body, sock_hz = _http_req(conn, "GET", "/healthz")
                self.assertEqual((st_opt, st_hz, hz_body["ok"]), (204, 200, True))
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
                self.assertEqual(_http_req(conn, "GET", f"/station/v1/receipt/{'ff' * 16}")[0], 404)
                self.assertEqual(_http_req(conn, "GET", "/station/v1/peers")[0], 404)

                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)) as c_hdr:
                    c_hdr.request("GET", "/healthz", headers={f"X-Pad-{i}": "1" for i in range(52)})
                    r_hdr = c_hdr.getresponse()
                    r_hdr.read()
                    self.assertEqual(r_hdr.status, 431)

                with socket.create_connection(("127.0.0.1", httpd.server_port), timeout=5.0) as raw_dup:
                    raw_dup.sendall(
                        b"POST /station/v1/quote HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Content-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"
                    )
                    dup_reply = raw_dup.recv(4096).decode("utf-8", errors="replace")
                    self.assertIn("400 ", dup_reply.splitlines()[0])
                    self.assertIn("Duplicate Content-Length", dup_reply)

                with socket.create_connection(("127.0.0.1", httpd.server_port), timeout=5.0) as raw_exp:
                    raw_exp.sendall(
                        b"POST /station/v1/quote HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Expect: 100-continue\r\nContent-Type: application/json\r\nContent-Length: 999999\r\n\r\n"
                    )
                    exp_reply = raw_exp.recv(4096).decode("utf-8", errors="replace")
                    self.assertNotIn("100 Continue", exp_reply)
                    self.assertIn("413 ", exp_reply.splitlines()[0])

                for bad_path, exp_code in (("/station/v1/peers/announce", 404), ("/station/v1/quote", 413)):
                    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)) as c_err:
                        c_err.putrequest("POST", bad_path)
                        c_err.putheader("Content-Type", "application/json")
                        c_err.putheader("Content-Length", "999999")
                        c_err.endheaders()
                        r_err = c_err.getresponse()
                        r_err.read()
                        self.assertEqual(r_err.status, exp_code)

                with tempfile.TemporaryDirectory() as tmp:
                    wiz_env = os.path.join(tmp, "wiz.env")
                    wiz_res = run_setup_wizard(
                        wiz_env, cold_address=cold_m, non_interactive=True, probe_rpc_port=False, out_stream=io.StringIO()
                    )
                    self.assertTrue(os.path.exists(wiz_res["key_path"]))
                    rep = print_station_status(
                        StationConfig(station_db_path=":memory:", station_key_path=wiz_res["key_path"], cold_address=cold_m),
                        as_json=True, out_stream=io.StringIO(),
                    )
                    self.assertEqual(rep["vault_address"], wiz_res["vault_address"])

                    doc_key = os.path.join(tmp, "doc.key")
                    write_raw_master_key32(doc_key, b"\x61" * 32)
                    doc_env = os.path.join(tmp, "doc.env")
                    doc_cfg = StationConfig(
                        station_db_path=os.path.join(tmp, "doc.sqlite"),
                        station_key_path=doc_key, cold_address=cold_m,
                        public_url=live_url, allow_loopback_http=True,
                    )
                    with open(doc_env, "w", encoding="utf-8") as f:
                        f.write(render_station_env_text(doc_cfg) + "\nALLOW_LOOPBACK_HTTP=true\n")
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
                    self.assertTrue(doc_rep["ok"] and doc_rep["ready_for_payments"])
                    self.assertEqual(doc_rep["fail_count"], 0)

                    hr_env = os.path.join(tmp, "hot.env")
                    base_cfg = _miami_cfg(env_path=hr_env, public_url=live_url, send_fee_ppm=1)
                    bank_miami.update_config(base_cfg)
                    bank_miami.worker._env_path = hr_env
                    bank_miami.worker._config_loader = reload_station_config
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


def run_all_tests(verbosity=2):
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NahBackVerificationSuite)
    return unittest.TextTestRunner(verbosity=verbosity).run(suite).wasSuccessful()


if __name__ == "__main__":
    raise SystemExit(0 if run_all_tests() else 1)
