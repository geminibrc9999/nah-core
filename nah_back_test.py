#!/usr/bin/env python3
"""nah_back_test.py (v8.0 — 4-Stage Offline Micro-Bank Station Verification Suite)"""

import base64
import contextlib
import http.client
import http.server
import json
import os
import secrets
import socket
import sqlite3
import tempfile
import threading
import unittest
import unittest.mock
import urllib.parse

import nah_core

from nah_back_keys import (
    BIP125_MIN_RBF_DELTA, EXTERNAL_CARRIER_SATS, HTTPS_SCHEME, HTTP_SCHEME,
    INTERNAL_CARRIER_SATS, MAX_CIRCULATING_NAHS, MAX_OP_RETURN_RELAY_BYTES,
    MAX_SPLIT_PACKETS, MAX_VAULT_MEMPOOL_DEPTH, MIN_L1_CONFIRMATIONS,
    NAH_RUNE_SPACED_NAME, PROTOCOL_TAG_V, RUNE_BLOCK, RUNE_TX,
    SQLITE_SCHEMA_VERSION, STATION_VERSION, StationConfig, TapSighashMidstate,
    addr_to_p2tr_spk, allocate_runestone_nah_outputs, assert_not_symlink,
    build_nah_runestone_spk, clean_hex64, close_quietly, compact_json,
    compute_por_root_digest, compute_station_auth_digest,
    compute_taproot_keypath_sighash, confirmed_depth, decode_nah_payment_uri,
    decode_p2tr_address, encode_bech32m_p2tr, format_station_auth_msg,
    outpoint_dict, p2tr_spk, parse_http_query_dict, parse_raw_segwit_tx,
    parse_strict_int, read_raw_master_key32, read_station_identity,
    reload_station_config, render_station_env_text, resolve_client_ip,
    safe_nonneg_int, schnorr_sign, schnorr_verify, score_station_candidate,
    serialize_tx, sha256, sha256d, sign_peer_announcement,
    spk_bytes_to_p2tr_address, unix_ts, verify_nah_conservation_gate,
    verify_payment_receipt, verify_por_root_envelope, verify_vault_bind_proof,
    write_raw_master_key32, xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_bank import (
    IncrementalPorMerkleTree, StationDB, open_readonly_sqlite_conn,
    plan_evacuation_sweep_batch, plan_next_treasury_upkeep,
    split_even_with_lead_remainder, unpack_treasury_meta_json,
    verify_por_merkle_sum_proof,
)
from nah_back_node import (
    PeerHttpError, StationNodeClient, SyncBackendError,
    make_broadcast_result, normalize_fee_rates_dict, tx_status_dict,
)
from nah_back_pocket import StationBank, StationHTTPServer

__all__ = ("NahBackVerificationSuite", "run_all_tests")

_HTTP_LOOP = f"{HTTP_SCHEME}127.0.0.1"
_HTTPS_EX = f"{HTTPS_SCHEME}station.example.com"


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


def _build_signed_deposit_tx(bank, chain, u_priv, u_addr, amount_nah):
    amt = int(amount_nah)
    m_tx, m_vo, _ = chain.mint_utxo(u_addr, 12_000, nah_amount=amt, confirmed=True)
    return _sign_single_p2tr_spend_tx(
        m_tx, m_vo, 12_000, u_priv,
        [(0, build_nah_runestone_spk([(amt, 1)], 2)), (INTERNAL_CARRIER_SATS, p2tr_spk(bank.vault_pubkey32))],
    )


def _register_pocket_deposit(bank, chain, u_priv, u_addr, amount_nah):
    amt = int(amount_nah)
    d_tx, d_raw = _build_signed_deposit_tx(bank, chain, u_priv, u_addr, amt)
    return bank.register_pocket_deposit({
        "depositor_address": u_addr, "vout": 1, "amount_nah": amt, "raw_tx_hex": d_raw,
        **_sign_auth(u_priv, bank.station_pubkey32, "pocket_deposit", u_addr, f"{d_tx}:1", amt),
    })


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
        self.peer_banks, self.peer_latencies = {}, {}
        self._mint_seq = 0

    @property
    def sync_mode(self):
        return "SOVEREIGN_NODE"

    def _tx_bh(self, txid):
        rec = self.txs.get(txid)
        return int(rec["block_height"]) if rec is not None else 0

    def register_peer_bank(self, url, bank):
        with self._lock:
            self.peer_banks[str(url).strip().rstrip("/")] = bank

    def set_peer_latency(self, url, latency_ms):
        with self._lock:
            self.peer_latencies[str(url).strip().rstrip("/")] = float(latency_ms)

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
            outs = [(0, build_nah_runestone_spk([(nah_i, 1)], 2)), (sats_i, spk_b)] if nah_i > 0 else [(sats_i, spk_b)]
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
            bh = int(rec["block_height"])
            return tx_status_dict(True, bh > 0, bh, (confirmed_depth(bh, self.tip) if bh > 0 else 0))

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
            bh = self._tx_bh(u["txid"])
            return {
                "unspent": True, "sats_value": int(u["sats_value"]),
                "spk_hex": u["spk_hex"], "address": u["address"],
                "confirmed": bool(bh > 0), "block_height": bh,
                "confirmations": (confirmed_depth(bh, self.tip) if bh > 0 else 0),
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
                    nah_amount=int(u["nah_amount"]), nah_known=(bh > 0), confirmed=(bh > 0),
                    block_height=bh, confirmations=(confirmed_depth(bh, self.tip) if bh > 0 else 0),
                )
                for u in self.utxos.values()
                if u["address"] == clean_a
                for bh in (self._tx_bh(u["txid"]),)
            ]

    def fetch_address_txs_raw(self, address):
        target_spk = addr_to_p2tr_spk(str(address or "").strip().lower())
        with self._lock:
            if self.l1_outage:
                return None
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

    def _resolve_mock_peer(self, station_url):
        base = str(station_url or "").strip().rstrip("/")
        with self._lock:
            peer, lat = self.peer_banks.get(base), float(self.peer_latencies.get(base, 1.25))
        if peer is None:
            raise PeerHttpError(f"Mock peer {base} unreachable")
        return peer, lat

    def fetch_peer_json(self, station_url, path, timeout=6.0):
        _ = timeout
        peer, lat = self._resolve_mock_peer(station_url)
        parts = urllib.parse.urlsplit(path)
        clean_p = parts.path.rstrip("/")
        if clean_p in ("/station/v1/info", "/info"):
            return json.loads(compact_json(peer.get_station_info())), lat
        if clean_p == "/station/v1/peers":
            return json.loads(compact_json(peer.list_peers(parse_http_query_dict(parts.query)))), lat
        raise PeerHttpError(f"Unsupported mock peer GET {clean_p}")

    def post_peer_json(self, station_url, path, payload_dict, timeout=6.0):
        _ = timeout
        peer, lat = self._resolve_mock_peer(station_url)
        if urllib.parse.urlsplit(path).path.rstrip("/") == "/station/v1/peers/announce":
            return json.loads(compact_json(peer.announce_peer(payload_dict, client_ip="198.51.100.25"))), lat
        raise PeerHttpError(f"Unsupported mock peer POST {path}")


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


class NahBackVerificationSuite(unittest.TestCase):
    def test_stage1_cryptography_runestones_qr_uris_and_peer_scoring(self):
        self.assertEqual((STATION_VERSION, PROTOCOL_TAG_V, SQLITE_SCHEMA_VERSION), ("8.0", "v80", 800))
        self.assertEqual((RUNE_BLOCK, RUNE_TX, NAH_RUNE_SPACED_NAME), (nah_core.NAH_BLOCK, nah_core.NAH_TX, nah_core.NAH_RUNE_NAME))
        self.assertEqual(
            (confirmed_depth(850_000, 950_100), confirmed_depth(850_000, RUNE_BLOCK - 1), confirmed_depth(0, 950_100)),
            (100_101, 0, 0),
        )
        self.assertIsNone(safe_nonneg_int("²"))
        with self.assertRaises(ValueError):
            parse_strict_int("²", "Numeric input")
        for bad_cold_url in ("javascript:alert(1)", f"{HTTP_SCHEME}169.254.169.254"):
            with self.assertRaises(ValueError):
                StationConfig(station_db_path=":memory:", station_key_path="", cold_wallet_url=bad_cold_url)

        with tempfile.TemporaryDirectory() as tmp:
            kp = os.path.join(tmp, "nah_station.key")
            raw_m = bytearray(secrets.token_bytes(32))
            seed_copy = bytes(raw_m)
            write_raw_master_key32(kp, raw_m)
            loaded_m = read_raw_master_key32(kp)
            self.assertEqual(bytes(loaded_m), seed_copy)
            self.assertEqual(read_station_identity(kp), read_station_identity(master32=seed_copy))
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
        sig64 = schnorr_sign(msg32, a_priv)
        self.assertTrue(schnorr_verify(msg32, a_pk, sig64) and not schnorr_verify(msg32, b_pk, sig64))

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
        for bad_rs in (b"\x6a\x5d\x02\x02\x08", b"\x6a\x5d\x02\x02\x02"):
            self.assertEqual(nah_core.parse_runestone(bad_rs[3:], 2, 1)[0], "CENOTAPH")
            with self.assertRaises(ValueError):
                verify_nah_conservation_gate([(0, bad_rs), (EXTERNAL_CARRIER_SATS, a_spk)], 1_000)

        tok_url = f"{HTTPS_SCHEME}tokyo.station.example"
        parsed_uri = decode_nah_payment_uri(
            f"nah:{b_addr}?amount=2500000&station={urllib.parse.quote(tok_url, safe='')}&memo=Matcha+Latte",
            local_station_url=_HTTPS_EX,
        )
        self.assertEqual(
            (parsed_uri["recipient_address"], parsed_uri["amount_nah"], parsed_uri["station_url"], parsed_uri["is_local_station"]),
            (b_addr, 2_500_000, tok_url, False),
        )
        with self.assertRaises(ValueError):
            decode_nah_payment_uri(f"nah:{b_addr}?ph={'aa' * 32}")

        now_ts = unix_ts()
        local_cand = {
            "send_fee_ppm": 1, "l1_exit_fee_sats": 330, "sponsored_nah_per_ksat": 10_000,
            "free_unallocated_nahs": 500_000_000, "confirmed_bond_nahs": 100_000_000,
            "confirmed_bond_sats": 75_000, "latency_ms": 4.0, "fail_count": 0, "verified_at": now_ts,
        }
        whale_cand = {
            "send_fee_ppm": 5, "l1_exit_fee_sats": 1_000, "sponsored_nah_per_ksat": 0,
            "free_unallocated_nahs": 50_000_000_000, "confirmed_bond_nahs": 50_000_000_000,
            "confirmed_bond_sats": 500_000, "latency_ms": 180.0, "fail_count": 0, "verified_at": now_ts,
        }
        sc_loc = score_station_candidate(local_cand, 100_000_000, 50_000, now_ts=now_ts)
        sc_whl = score_station_candidate(whale_cand, 100_000_000, 50_000, now_ts=now_ts)
        self.assertTrue(sc_loc["eligible"] and sc_whl["eligible"] and sc_loc["score"] > sc_whl["score"])
        self.assertFalse(score_station_candidate(whale_cand, 100_000_000, 50_000, now_ts=now_ts, require_sponsored=True)["eligible"])

    def test_stage2_mvcc_por_tree_wal_sqlite_and_treasury_planners(self):
        st_priv, st_pk, _, _ = _det_wallet("stage2_station")
        v_priv, _, v_addr, _ = _det_wallet("stage2_vault")
        _, cold_pk, cold_addr, _ = _det_wallet("stage2_cold")
        u1_addr, u2_addr, u3_addr = (_det_wallet(f"stage2_u{i}")[2] for i in (1, 2, 3))
        blind_seed, now_ts = sha256(b"stage2_por_seed"), unix_ts()

        tree = IncrementalPorMerkleTree(
            blind_seed, st_priv, v_addr, initial_map={}, root_ts=now_ts,
            initial_seq=1, vault_priv32=v_priv, public_url=_HTTPS_EX,
        )
        try:
            empty_meta = tree.get_root(root_ts=now_ts)
            self.assertEqual(tree.get_root(root_ts=now_ts - 10)["por_root_ts"], now_ts - 10)
            empty_meta = tree.get_root(root_ts=now_ts)
            self.assertTrue(verify_vault_bind_proof(
                _HTTPS_EX, st_pk, v_addr, empty_meta["por_root_hex"], empty_meta["por_root_ts"], empty_meta["vault_bind_sig_hex"]
            ))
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
            self.assertEqual((tree.find_matching_seq(12_500_000, address=u1_addr), tree.find_matching_seq(40_000_000)), (2, 3))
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
                sdb.init_por_tree(blind_seed, st_priv, v_addr, vault_priv32=v_priv)
                if os.name == "posix":
                    with self.assertRaises(ValueError):
                        StationDB(db_p, cfg=cfg)
                with sdb.write_tx() as cur:
                    sdb.credit_pocket_balance_db(cur, u1_addr, 5_000_000, cfg, now_ts, enforce_floor=True)
                    sdb.credit_pocket_balance_db(cur, u2_addr, 3_000_000, cfg, now_ts, enforce_floor=True)
                with sdb.read_cursor() as rcur:
                    self.assertEqual((sdb.nonzero_pockets_count(rcur), sdb.total_pocket_liabilities(rcur)), (2, 8_000_000))
                with sdb.write_tx() as cur:
                    sdb.debit_pocket_balance_db(cur, u1_addr, 5_000_000, cfg, now_ts, bump_nonce=True)
                    sdb.upsert_vault_nah_utxo_db(
                        cur, "10" * 32, 1, 15_000_000, INTERNAL_CARRIER_SATS,
                        mempool_depth=MAX_VAULT_MEMPOOL_DEPTH - 1, trusted_internal=1, confirmed_l1=0, origin_id="d3", now_ts=now_ts,
                    )
                    sdb.upsert_vault_nah_utxo_db(
                        cur, "11" * 32, 1, 20_000_000, INTERNAL_CARRIER_SATS,
                        mempool_depth=MAX_VAULT_MEMPOOL_DEPTH, trusted_internal=1, confirmed_l1=0, origin_id="d4", now_ts=now_ts,
                    )
                with sdb.read_cursor() as rcur:
                    self.assertEqual((sdb.nonzero_pockets_count(rcur), sdb.total_pocket_liabilities(rcur)), (1, 3_000_000))
                    self.assertEqual(sdb.vault_backing_and_trusted_ro(rcur)[0], 35_000_000)
                    self.assertEqual([r["outpoint"] for r in sdb.query_unlocked_vault_nah_ro(rcur, now_ts)], [f"{'10' * 32}:1"])
            with contextlib.closing(open_readonly_sqlite_conn(db_p)) as ro_c:
                self.assertEqual(ro_c.execute("PRAGMA user_version").fetchone()[0], SQLITE_SCHEMA_VERSION)

            lump_v = [outpoint_dict("21" * 32, 1, nah_amount=600_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1)]
            small_s = outpoint_dict("23" * 32, 0, sats_value=1_800, confirmed_l1=1)
            big_s = [outpoint_dict("22" * 0 + "22" * 32, 0, sats_value=150_000, confirmed_l1=1)]
            sp_kind, sp_plan, _ = plan_next_treasury_upkeep(lump_v, [small_s, *big_s], 8_000_000, 2.0, cfg, v_priv)
            self.assertEqual((sp_kind, small_s["outpoint"] in sp_plan["spent_outpoints"], sp_plan["sat_change_output"]), ("SPLIT", True, None))

            split_v = [outpoint_dict(f"{30 + i:02d}" * 32, 1, nah_amount=150_000_000, sats_value=INTERNAL_CARRIER_SATS, confirmed_l1=1) for i in range(4)]
            self.assertEqual(plan_next_treasury_upkeep(split_v, big_s, 8_000_000, 2.0, cfg, v_priv)[0], "SAT_FANOUT")

            frag_v = [outpoint_dict(f"{40 + i:02d}" * 32, 1, nah_amount=25_000_000, sats_value=2_000, confirmed_l1=1) for i in range(6)]
            fan_s = [outpoint_dict(f"{50 + i:02d}" * 32, 0, sats_value=50_000, confirmed_l1=1) for i in range(3)]
            self.assertEqual(plan_next_treasury_upkeep(frag_v, fan_s, 8_000_000, 2.0, cfg, v_priv)[0], "CONSOLIDATE")

            kind4, plan4, _ = plan_next_treasury_upkeep(split_v, fan_s, 8_000_000, 2.0, cfg, v_priv)
            self.assertEqual((kind4, plan4["swept_nah"]), ("COLD_SWEEP", 492_000_000))
            evac_plan, _ = plan_evacuation_sweep_batch(split_v, fan_s, 8_000_000, 0, 2.0, v_priv, cold_pk)
            self.assertEqual((evac_plan["swept_nah"], evac_plan["nah_change_output"]["nah_amount"]), (592_000_000, 8_000_000))

    def test_stage3_sovereign_node_cloud_explorer_failover_and_peer_bonds(self):
        v_priv, _, v_addr, v_spk = _det_wallet("stage3_vault")
        u_priv, _, u_addr, u_spk = _det_wallet("stage3_user")
        bhash_tip, bhash_conf = sha256d(b"stage3_tip_950050").hex(), sha256d(b"stage3_blk_950040").hex()
        exp_auth = "Basic " + base64.b64encode(b"__cookie__:stage3_secret").decode("ascii")

        nah_txid, nah_raw = serialize_tx(
            2, [("aa" * 32, 0, 1_000, u_spk, 0xFFFFFFFD)],
            [(0, build_nah_runestone_spk([(50_000_000, 1)], 2)), (INTERNAL_CARRIER_SATS, u_spk)], [[b"\x11" * 64]], 0,
        )
        sat_txid, sat_raw = serialize_tx(2, [("bb" * 32, 0, 25_000, u_spk, 0xFFFFFFFD)], [(20_000, u_spk)], [[b"\x22" * 64]], 0)
        pre_sat_txid = "77" * 32
        mp_spend_txid, mp_spend_raw = _sign_single_p2tr_spend_tx(sat_txid, 0, 20_000, u_priv, [(19_000, v_spk)])
        mp_dummy_raws = {
            txid: raw_h
            for idx in range(1, 260)
            for txid, raw_h in (serialize_tx(2, [(f"{idx:064x}", 0, 1_000, u_spk, 0xFFFFFFFD)], [(1_000, u_spk)], [[b"\x33" * 64]], 0),)
        }
        mp_spend_active, rpc_down, ibd_active = [False], [False], [False]

        def _dispatch_rpc_one(req):
            m, p = req["method"], (req.get("params") or [])
            res = err = None
            if m == "getblockchaininfo":
                res = {
                    "blocks": 950050,
                    "headers": (960000 if ibd_active[0] else 950050),
                    "initialblockdownload": bool(ibd_active[0]),
                }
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
                elif op == f"{pre_sat_txid}:12":
                    res = {"value": "0.00018000", "confirmations": 100051, "bestblock": bhash_tip, "scriptPubKey": {"hex": u_spk.hex(), "address": u_addr}}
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
                out_obj = [_dispatch_rpc_one(r) for r in req_json] if isinstance(req_json, list) else _dispatch_rpc_one(req_json)
                _write_http_reply(self, 200, "application/json", compact_json(out_obj).encode("utf-8"))

        tx_mempool, tx_broken, tx_spender, tx_pre_rune = "cc" * 32, "dd" * 32, "ee" * 32, "ab" * 32
        common_routes = {
            "/blocks/tip/height": ("text/plain", b"950050"),
            "/nah/status": ("application/json", b'{"synced_height":950050}'),
            f"/tx/{tx_broken}": ("application/json", compact_json({"txid": tx_broken, "status": {"confirmed": True, "block_height": 950040}, "vout": [{"value": 15000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}]}).encode("utf-8")),
            f"/tx/{tx_pre_rune}": ("application/json", compact_json({"txid": tx_pre_rune, "status": {"confirmed": True, "block_height": 850000}, "vout": [{"value": 16000, "scriptpubkey": u_spk.hex(), "scriptpubkey_address": u_addr}]}).encode("utf-8")),
            f"/tx/{tx_pre_rune}/outspend/0": ("application/json", b'{"spent":false}'),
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
                    _write_http_reply(self, code, ctype, body)
            return _ExpHandler

        rpc_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SovereignRpcHandler)
        exp1 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_exp_handler(common_routes))
        exp2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_exp_handler(fallback_routes))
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
                        CREATE TABLE indexed_blocks (height INTEGER PRIMARY KEY, block_hash TEXT);
                        INSERT INTO indexed_blocks VALUES (950040, '{bhash_conf}');
                        INSERT INTO indexed_blocks VALUES (950050, '{bhash_tip}');
                    """)
                    nc.commit()
                with open(ck_p, "w", encoding="utf-8") as f:
                    f.write("__cookie__:stage3_secret\n")

                with self.assertRaises(SyncBackendError):
                    StationNodeClient(StationConfig(
                        station_db_path=":memory:", station_key_path="", nah_core_db=nah_db,
                        btc_rpc_url=f"{HTTPS_SCHEME}169.254.169.254:8332", explorer_api="none",
                    ))

                sov_cfg = StationConfig(
                    station_db_path=":memory:", station_key_path="", nah_core_db=nah_db,
                    btc_rpc_url=rpc_url, btc_rpc_cookie=ck_p,
                    explorer_api="none", fallback_mempool_api="none",
                )
                with contextlib.closing(StationNodeClient(sov_cfg)) as s_node:
                    self.assertEqual((s_node.is_indexer_synced(), s_node.sync_mode), (True, "SOVEREIGN_NODE"))
                    coins = s_node.list_verified_wallet_coins(u_addr)
                    self.assertEqual(
                        (coins["nah_coins"][0]["nah_amount"], [c["sats_value"] for c in coins["btc_fee_coins"]], coins["confirming_coins"]),
                        (50_000_000, [20_000, 18_000], []),
                    )
                    with self.assertRaises(ValueError):
                        s_node.verify_user_pure_btc_inputs(u_addr, [f"{nah_txid}:1"])
                    pure_ins = s_node.verify_user_pure_btc_inputs(u_addr, [f"{sat_txid}:0", f"{pre_sat_txid}:12"])
                    self.assertEqual([c["sats_value"] for c in pure_ins], [20_000, 18_000])
                    self.assertEqual(s_node._lookup_input_height_and_nah_rec(pre_sat_txid, 12)[0], 850_000)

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

                ibd_active[0] = True
                try:
                    with contextlib.closing(StationNodeClient(StationConfig(
                        station_db_path=":memory:", station_key_path="", nah_core_db=nah_db,
                        btc_rpc_url=rpc_url, btc_rpc_cookie=ck_p,
                        explorer_api="none", fallback_mempool_api=exp2_url,
                    ))) as ibd_sov:
                        self.assertFalse(ibd_sov.get_sync_state(force_refresh=True)["synced"])

                    with contextlib.closing(StationNodeClient(StationConfig(
                        station_db_path=":memory:", station_key_path="", nah_core_db=nah_db,
                        btc_rpc_url=rpc_url, btc_rpc_cookie=ck_p,
                        explorer_api=exp2_url, fallback_mempool_api="none",
                    ))) as ibd_hyb:
                        hyb_st = ibd_hyb.get_sync_state(force_refresh=True)
                        self.assertEqual((hyb_st["sync_mode"], hyb_st["synced"]), ("HYBRID_NODE", True))
                        self.assertEqual(ibd_hyb.get_live_outpoint(tx_mempool, 0)["sats_value"], 9_000)
                finally:
                    ibd_active[0] = False

                with contextlib.closing(StationNodeClient(StationConfig(
                    station_db_path=":memory:", station_key_path="", nah_core_db=nah_db,
                    btc_rpc_url=rpc_url, btc_rpc_cookie=ck_p,
                    explorer_api=exp1_url, fallback_mempool_api="none",
                ))) as fb_hyb:
                    hyb_coins = fb_hyb.list_verified_wallet_coins(u_addr)
                    self.assertEqual([c["sats_value"] for c in hyb_coins["btc_fee_coins"]], [20_000, 18_000])

                with contextlib.closing(StationNodeClient(sov_cfg)) as s_fork:
                    with contextlib.closing(sqlite3.connect(nah_db)) as nc:
                        nc.execute("UPDATE indexed_blocks SET block_hash = ? WHERE height = 950050", ("ff" * 32,))
                        nc.commit()
                    self.assertFalse(s_fork.get_sync_state(force_refresh=True)["synced"])

            cloud_cfg = StationConfig(
                station_db_path=":memory:", station_key_path="",
                explorer_api=exp1_url, fallback_mempool_api=exp2_url,
                allow_loopback_peers=True,
            )
            with contextlib.closing(StationNodeClient(cloud_cfg)) as c_node:
                self.assertEqual(c_node.get_live_outpoint(tx_mempool, 0)["sats_value"], 9_000)
                self.assertEqual(c_node.get_outpoint_spend(tx_mempool, 1)["spending_txid"], tx_spender)
                pre_exp = c_node.verify_user_pure_btc_inputs(u_addr, [f"{tx_pre_rune}:0"])[0]
                self.assertEqual((pre_exp["sats_value"], pre_exp["nah_amount"], pre_exp["confirmations"]), (16_000, 0, 100_051))
                self.assertIsNone(c_node.get_live_outpoint(tx_broken, 0))
                self.assertIsNone(c_node.get_outpoint_spend(tx_broken, 0))
                with unittest.mock.patch(
                    "socket.getaddrinfo",
                    return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
                ):
                    with self.assertRaises(PeerHttpError):
                        c_node.fetch_peer_json(f"{HTTPS_SCHEME}rebind.example", "/station/v1/info")
        finally:
            for srv in (rpc_srv, exp1, exp2):
                srv.shutdown()
                srv.server_close()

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
        pre_v_tx, pre_v_vo, _ = chain.mint_utxo(v_addr, 25_000, nah_amount=0, confirmed=True, block_height=850_000)
        pre_fan_tx, pre_fan_raw = _sign_single_p2tr_spend_tx(pre_v_tx, pre_v_vo, 25_000, v_priv, [(24_500, v_spk)])
        self.assertTrue(chain.broadcast_raw_tx(pre_fan_raw)["accepted"])
        ext_tx, ext_vo, _ = chain.mint_utxo(u_addr, 10_000, nah_amount=999_000_000, confirmed=False)
        _, raw_ext = _sign_single_p2tr_spend_tx(
            ext_tx, ext_vo, 10_000, u_priv, [(0, build_nah_runestone_spk([(999_000_000, 1)], 2)), (8_000, v_spk)]
        )
        self.assertTrue(chain.broadcast_raw_tx(raw_ext)["accepted"])

        rbf_root_tx, rbf_root_vo, _ = chain.mint_utxo(v_addr, 100_000, nah_amount=0, confirmed=True)
        hop1_tx, hop1_raw = _sign_single_p2tr_spend_tx(
            rbf_root_tx, rbf_root_vo, 100_000, v_priv, [(99_000, u_spk), (INTERNAL_CARRIER_SATS, v_spk)]
        )
        self.assertTrue(chain.broadcast_raw_tx(hop1_raw)["accepted"])
        ext_s_tx, ext_s_vo, _ = chain.mint_utxo(u_addr, 80_500, nah_amount=0, confirmed=False)
        hop2_tx, hop2_raw = _sign_p2tr_inputs_tx(
            [(hop1_tx, 1, INTERNAL_CARRIER_SATS, v_priv), (ext_s_tx, ext_s_vo, 80_500, u_priv)],
            [(80_000, v_spk)],
        )
        self.assertTrue(chain.broadcast_raw_tx(hop2_raw)["accepted"])

        bond_res = chain.verify_peer_vault_bond(
            v_addr, bond_utxo_hints=[f"{cur_tx}:{cur_vo}", f"{pre_fan_tx}:0", f"{hop2_tx}:0"]
        )
        self.assertEqual(
            (bond_res["confirmed_bond_nahs"], bond_res["confirmed_bond_sats"]),
            (300_000_000, cur_sats + 24_500 + INTERNAL_CARRIER_SATS),
        )

    def test_stage4_pockets_remote_l1_withdrawals_mesh_cli_and_http(self):
        chain = _MockBitcoinChain()
        url_miami, url_tokyo, url_whale = f"{_HTTP_LOOP}:18901", f"{_HTTP_LOOP}:18902", f"{_HTTP_LOOP}:18903"
        a_priv, _, a_addr, _ = _det_wallet("stage4_alice_miami")
        c_priv, _, c_addr, c_spk = _det_wallet("stage4_carol_miami")
        d_priv, _, d_addr, d_spk = _det_wallet("stage4_dave_miami")
        e_priv, _, e_addr, _ = _det_wallet("stage4_eve_miami")
        _, _, bob_tokyo_addr, _ = _det_wallet("stage4_bob_tokyo")
        z_priv, _, z_addr, _ = _det_wallet("stage4_subfloor")
        cold_m, cold_t, cold_w = (_det_wallet(f"stage4_cold_{x}")[2] for x in ("m", "t", "w"))

        with contextlib.closing(
            _make_memory_bank(
                chain, cold_addr=cold_m, public_url=url_miami, master_seed=b"\x61" * 32,
                sponsored_nah_per_ksat=10_000, sponsored_max_feerate=25.0,
            )
        ) as bank_miami, contextlib.closing(
            _make_memory_bank(chain, cold_addr=cold_t, public_url=url_tokyo, master_seed=b"\x62" * 32)
        ) as bank_tokyo:
            _fund_bank_vault(bank_miami, chain)
            _fund_bank_vault(bank_tokyo, chain)
            st_pk, v_spk = bank_miami.station_pubkey32, p2tr_spk(bank_miami.vault_pubkey32)

            tx_cnt_before = len(chain.txs)
            with self.assertRaises(ValueError):
                _register_pocket_deposit(bank_miami, chain, z_priv, z_addr, 50_000)
            self.assertEqual(len(chain.txs), tx_cnt_before + 1)

            hj_a_tx, hj_a_vo, _ = chain.mint_utxo(a_addr, INTERNAL_CARRIER_SATS, nah_amount=30_000_000, confirmed=True)
            hj_c_tx, hj_c_vo, _ = chain.mint_utxo(c_addr, 6_000, nah_amount=30_000_000, confirmed=True)
            hj_txid, hj_raw = _sign_p2tr_inputs_tx(
                [(hj_a_tx, hj_a_vo, INTERNAL_CARRIER_SATS, a_priv), (hj_c_tx, hj_c_vo, 6_000, c_priv)],
                [
                    (0, build_nah_runestone_spk([(30_000_000, 1), (30_000_000, 2)], 3)),
                    (INTERNAL_CARRIER_SATS, v_spk),
                    (EXTERNAL_CARRIER_SATS, c_spk),
                ],
            )
            with self.assertRaises(ValueError):
                bank_miami.register_pocket_deposit({
                    "depositor_address": c_addr, "vout": 1, "amount_nah": 30_000_000, "raw_tx_hex": hj_raw,
                    **_sign_auth(c_priv, st_pk, "pocket_deposit", c_addr, f"{hj_txid}:1", 30_000_000),
                })

            psbt_a_tx, psbt_a_vo, _ = chain.mint_utxo(a_addr, INTERNAL_CARRIER_SATS, nah_amount=30_000_000, confirmed=True)
            psbt_c_tx, psbt_c_vo, _ = chain.mint_utxo(c_addr, 6_000, nah_amount=0, confirmed=True)
            psbt_txid, psbt_raw = _sign_p2tr_inputs_tx(
                [(psbt_a_tx, psbt_a_vo, INTERNAL_CARRIER_SATS, a_priv), (psbt_c_tx, psbt_c_vo, 6_000, c_priv)],
                [(0, build_nah_runestone_spk([(30_000_000, 1)], 3)), (INTERNAL_CARRIER_SATS, v_spk), (4_500, c_spk)],
            )
            with self.assertRaises(ValueError):
                bank_miami.register_pocket_deposit({
                    "depositor_address": c_addr, "vout": 1, "amount_nah": 30_000_000, "raw_tx_hex": psbt_raw,
                    **_sign_auth(c_priv, st_pk, "pocket_deposit", c_addr, f"{psbt_txid}:1", 30_000_000),
                })
            dep_res = bank_miami.register_pocket_deposit({
                "depositor_address": a_addr, "vout": 1, "amount_nah": 30_000_000, "raw_tx_hex": psbt_raw,
                **_sign_auth(a_priv, st_pk, "pocket_deposit", a_addr, f"{psbt_txid}:1", 30_000_000),
            })
            self.assertEqual((dep_res["deposit"]["status"], dep_res["pocket_sync"]["pocket_nahs"]), ("CONFIRMING_L1", 0))

            d_dep_tx, d_dep_raw = _build_signed_deposit_tx(bank_miami, chain, d_priv, d_addr, 10_000_000)
            chain.reject_next_bcast = True
            with self.assertRaises(ValueError):
                bank_miami.register_pocket_deposit({
                    "depositor_address": d_addr, "vout": 1, "amount_nah": 10_000_000, "raw_tx_hex": d_dep_raw,
                    **_sign_auth(d_priv, st_pk, "pocket_deposit", d_addr, f"{d_dep_tx}:1", 10_000_000),
                })
            self.assertEqual(
                bank_miami.db.fetch_rows_ro("SELECT status FROM l1_deposits WHERE outpoint = ?", (f"{d_dep_tx}:1",))[0]["status"],
                "FAILED",
            )
            self.assertTrue(chain.broadcast_raw_tx(d_dep_raw)["accepted"])
            re_dep = bank_miami.register_pocket_deposit({
                "depositor_address": d_addr, "vout": 1, "amount_nah": 10_000_000, "raw_tx_hex": d_dep_raw,
                **_sign_auth(d_priv, st_pk, "pocket_deposit", d_addr, f"{d_dep_tx}:1", 10_000_000),
            })
            self.assertEqual(re_dep["deposit"]["status"], "CONFIRMING_L1")

            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            self.assertEqual(bank_miami.worker.run_treasury_cycle()["upkeep_action"], "BEACON_ANNOUNCE")
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            self.assertIn(url_miami, chain.scan_l1_directory_beacons()["urls"])

            st_alice = bank_miami.get_wallet_state(a_addr)
            self.assertEqual(st_alice["pocket_sync"]["pocket_nahs"], 30_000_000)
            self.assertTrue(verify_por_merkle_sum_proof(
                st_alice["por_proof"], a_addr, st_pk, bank_miami.vault_address,
                expected_liability_nah=30_000_000, require_vault_bind=True,
                public_url=url_miami, allow_loopback_http=True,
            ))

            fee_nah = bank_miami.quote_operation({"sender_address": a_addr, "recipient_address": c_addr, "amount_nah": 1_000_002})["operator_fee_nah"]
            send_req = {
                "sender_address": a_addr, "recipient_address": c_addr, "amount_nah": 1_000_002,
                "signed_fee_nah": fee_nah, "auth_nonce": 1,
                **_sign_auth(a_priv, st_pk, "pocket_send", a_addr, c_addr, 1_000_002, fee_nah, 1),
            }
            self.assertTrue(verify_payment_receipt(bank_miami.send_pocket_payment(send_req)["receipt"], st_pk))
            with self.assertRaises(ValueError):
                bank_miami.send_pocket_payment(send_req)

            orig_miami_cfg = bank_miami.cfg
            try:
                bank_miami.update_config(StationConfig(
                    station_db_path=":memory:", station_key_path="", cold_address=cold_m,
                    public_url=url_miami, allow_loopback_peers=True,
                    sponsored_nah_per_ksat=10_000, sponsored_max_feerate=25.0, max_active_pockets=3,
                ))
                with self.assertRaises(ValueError):
                    bank_miami.send_pocket_payment({
                        "sender_address": a_addr, "recipient_address": e_addr, "amount_nah": 200_000,
                        "signed_fee_nah": 1, "auth_nonce": 2,
                        **_sign_auth(a_priv, st_pk, "pocket_send", a_addr, e_addr, 200_000, 1, 2),
                    })

                c_bounds = bank_miami.get_wallet_state(c_addr)["pocket_bounds"]
                self.assertEqual((c_bounds["full_sweep_send_nah"], c_bounds["full_sweep_fee_nah"]), (1_000_000, 2))
                sweep_res = bank_miami.send_pocket_payment({
                    "sender_address": c_addr, "recipient_address": e_addr,
                    "amount_nah": c_bounds["full_sweep_send_nah"], "signed_fee_nah": c_bounds["full_sweep_fee_nah"], "auth_nonce": 1,
                    **_sign_auth(c_priv, st_pk, "pocket_send", c_addr, e_addr, c_bounds["full_sweep_send_nah"], c_bounds["full_sweep_fee_nah"], 1),
                })
                self.assertEqual((sweep_res["sender_balance_nah"], sweep_res["recipient_balance_nah"]), (0, 1_000_000))
                self.assertTrue(verify_por_merkle_sum_proof(
                    bank_miami.get_por_proof(c_addr), c_addr, st_pk, bank_miami.vault_address,
                    expected_liability_nah=0, require_vault_bind=True, public_url=url_miami, allow_loopback_http=True,
                ))

                bank_miami.update_config(StationConfig(
                    station_db_path=":memory:", station_key_path="", cold_address=cold_m,
                    public_url=url_miami, allow_loopback_peers=True,
                    sponsored_nah_per_ksat=10_000, sponsored_max_feerate=25.0, min_l1_withdraw_nah=5_000_000,
                ))
                _, _, e_fee_op = chain.mint_utxo(e_addr, 18_000, nah_amount=0, confirmed=True)
                with self.assertRaises(ValueError):
                    bank_miami.quote_operation({"rail": "POCKET_WITHDRAW", "sender_address": e_addr, "amount_nah": 500_000})
                q_eve = bank_miami.quote_operation({"rail": "POCKET_WITHDRAW", "sender_address": e_addr})
                self.assertEqual((q_eve["amount_nah"], q_eve["sponsored_withdraw"]["available"]), (1_000_000, False))
                e_wd_fee = int(q_eve["standard_withdraw"]["recommended_fee_sats"])
                with self.assertRaises(ValueError):
                    bank_miami.prepare_pocket_withdrawal({
                        "user_address": e_addr, "amount_nah": 500_000, "fee_sats": e_wd_fee,
                        "user_sat_outpoints": [e_fee_op], "auth_nonce": 1,
                        **_sign_auth(e_priv, st_pk, "withdraw_prep", e_addr, e_addr, 500_000, e_wd_fee, e_fee_op, 1),
                    })
                prep_eve = bank_miami.prepare_pocket_withdrawal({
                    "user_address": e_addr, "amount_nah": 1_000_000, "fee_sats": e_wd_fee,
                    "user_sat_outpoints": [e_fee_op], "auth_nonce": 1,
                    **_sign_auth(e_priv, st_pk, "withdraw_prep", e_addr, e_addr, 1_000_000, e_wd_fee, e_fee_op, 1),
                })
                conf_eve = bank_miami.confirm_pocket_withdrawal({
                    "withdrawal_id": prep_eve["withdrawal_id"],
                    "user_sat_sigs_hex": [schnorr_sign(bytes.fromhex(sh_h), e_priv).hex() for sh_h in prep_eve["sighashes_user"]],
                    **_sign_auth(e_priv, st_pk, "withdraw_conf", prep_eve["withdrawal_id"], prep_eve["txid"]),
                })
                self.assertEqual((conf_eve["status"], conf_eve["pocket_sync"]["pocket_nahs"]), ("COMPLETED", 0))
            finally:
                bank_miami.update_config(orig_miami_cfg)
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_miami.worker.run_treasury_cycle()

            tokyo_uri = f"nah:{bob_tokyo_addr}?amount=4000000&station={urllib.parse.quote(url_tokyo, safe='')}&memo=Tokyo+Invoice"
            q_remote = bank_miami.quote_operation({"uri": tokyo_uri, "sender_address": a_addr})
            self.assertEqual(
                (q_remote["recommended_rail"], q_remote["recipient_address"], q_remote["decoded_uri"]["is_local_station"]),
                ("SPONSORED_WITHDRAW", bob_tokyo_addr, False),
            )
            with self.assertRaises(ValueError):
                bank_miami.quote_operation({"rail": "POCKET_TO_POCKET", "uri": tokyo_uri, "sender_address": a_addr})

            nonce_a = bank_miami.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
            max_sp_fee = int(q_remote["sponsored_withdraw"]["sponsored_fee_nah"]) + 500
            sp_res = bank_miami.execute_sponsored_withdrawal({
                "user_address": a_addr, "recipient_address": bob_tokyo_addr,
                "amount_nah": 4_000_000, "max_sponsored_fee_nah": max_sp_fee, "auth_nonce": nonce_a,
                **_sign_auth(a_priv, st_pk, "withdraw_spons", a_addr, bob_tokyo_addr, 4_000_000, max_sp_fee, nonce_a),
            })
            self.assertEqual((sp_res["status"], sp_res["receipt"]["recipient_address"]), ("COMPLETED", bob_tokyo_addr))
            sp_utxo = chain.utxos[f"{sp_res['txid']}:1"]
            self.assertEqual((sp_utxo["address"], sp_utxo["sats_value"], sp_utxo["nah_amount"]), (bob_tokyo_addr, EXTERNAL_CARRIER_SATS, 4_000_000))
            self.assertGreater(bank_miami.get_station_info()["fee_schedule"]["sponsored_surge_bps"], 10_000)

            with self.assertRaises(ValueError):
                bank_miami.register_pocket_deposit({
                    "depositor_address": a_addr, "vout": 2, "amount_nah": 1_000_000,
                    "raw_tx_hex": chain.get_raw_tx_hex(sp_res["txid"]),
                    **_sign_auth(a_priv, st_pk, "pocket_deposit", a_addr, f"{sp_res['txid']}:2", 1_000_000),
                })

            fee_tx, fee_vo, fee_op = chain.mint_utxo(d_addr, 18_000, nah_amount=0, confirmed=True, block_height=850_000)
            self.assertIn(fee_op, [c["outpoint"] for c in bank_miami.get_wallet_coins(d_addr)["btc_fee_coins"]])
            rec_wd_fee = bank_miami.quote_operation({"rail": "POCKET_WITHDRAW", "amount_nah": 2_000_000})["standard_withdraw"]["recommended_fee_sats"]

            prep_req_1 = {
                "user_address": d_addr, "recipient_address": bob_tokyo_addr,
                "amount_nah": 2_000_000, "fee_sats": rec_wd_fee,
                "user_sat_outpoints": [fee_op], "auth_nonce": 1,
                **_sign_auth(d_priv, st_pk, "withdraw_prep", d_addr, bob_tokyo_addr, 2_000_000, rec_wd_fee, fee_op, 1),
            }
            prep_1 = bank_miami.prepare_pocket_withdrawal(prep_req_1)
            bank_miami.cancel_pocket_withdrawal({
                "withdrawal_id": prep_1["withdrawal_id"],
                **_sign_auth(d_priv, st_pk, "withdraw_cancel", prep_1["withdrawal_id"]),
            })
            self.assertEqual(bank_miami.get_wallet_state(d_addr)["pocket_sync"]["next_auth_nonce"], 2)
            with bank_miami.db.write_tx() as cur:
                cur.execute("UPDATE pockets SET withdraw_cooldown_until = 0 WHERE address = ?", (d_addr,))
            with self.assertRaises(ValueError):
                bank_miami.prepare_pocket_withdrawal(prep_req_1)

            prep_wd = bank_miami.prepare_pocket_withdrawal({
                "user_address": d_addr, "recipient_address": bob_tokyo_addr,
                "amount_nah": 2_000_000, "fee_sats": rec_wd_fee,
                "user_sat_outpoints": [fee_op], "auth_nonce": 2,
                **_sign_auth(d_priv, st_pk, "withdraw_prep", d_addr, bob_tokyo_addr, 2_000_000, rec_wd_fee, fee_op, 2),
            })
            conf_wd = bank_miami.confirm_pocket_withdrawal({
                "withdrawal_id": prep_wd["withdrawal_id"],
                "user_sat_sigs_hex": [schnorr_sign(bytes.fromhex(sh_h), d_priv).hex() for sh_h in prep_wd["sighashes_user"]],
                **_sign_auth(d_priv, st_pk, "withdraw_conf", prep_wd["withdrawal_id"], prep_wd["txid"]),
            })
            self.assertEqual((conf_wd["status"], conf_wd["recipient_address"]), ("COMPLETED", bob_tokyo_addr))
            self.assertEqual(chain.utxos[f"{conf_wd['txid']}:1"]["address"], bob_tokyo_addr)
            self.assertTrue(any(u["txid"] == conf_wd["txid"] and u["address"] == d_addr and u["nah_amount"] == 0 for u in chain.utxos.values()))

            self.assertTrue(chain.evict_mempool_tx(conf_wd["txid"]))
            self.assertFalse(bank_miami.inspect_and_revert_withdrawal(conf_wd["withdrawal_id"], b_conflict=True))
            _, conflict_raw = _sign_single_p2tr_spend_tx(fee_tx, fee_vo, 18_000, d_priv, [(17_000, d_spk)])
            self.assertTrue(chain.broadcast_raw_tx(conflict_raw)["accepted"])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS - 1)
            self.assertFalse(bank_miami.inspect_and_revert_withdrawal(conf_wd["withdrawal_id"], b_conflict=True))
            self.assertEqual(bank_miami.get_wallet_state(d_addr)["pocket_sync"]["pocket_nahs"], 8_000_000)

            chain.mine_blocks(1)
            bank_miami.worker.run_treasury_cycle()
            self.assertEqual(bank_miami.get_wallet_state(d_addr)["pocket_sync"]["pocket_nahs"], 10_000_000)
            self.assertGreater(bank_miami.get_wallet_state(d_addr)["cooldown_remaining_sec"], 0)
            self.assertEqual(
                bank_miami.db.fetch_rows_ro("SELECT outpoint FROM user_outpoint_locks WHERE withdrawal_id = ?", (conf_wd["withdrawal_id"],)),
                [],
            )

            for _ in range(6):
                chain.mine_blocks(MIN_L1_CONFIRMATIONS)
                if not bank_miami.worker.run_treasury_cycle()["upkeep_action"]:
                    break
            self.assertEqual(bank_miami.get_station_info()["status"], "HEALTHY")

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
            self.assertEqual(
                bank_miami.db.fetch_rows_ro("SELECT status FROM vault_txs WHERE vtx_id = ?", (vtx_row["vtx_id"],))[0]["status"],
                "MEMPOOL",
            )

            _, c_vraw = _sign_single_p2tr_spend_tx(
                s_spent["txid"], s_spent["vout"], s_spent["sats_value"],
                bank_miami._vault_priv32, [(s_spent["sats_value"] - 500, v_spk)],
            )
            self.assertTrue(chain.broadcast_raw_tx(c_vraw)["accepted"])
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            heal_vtx = bank_miami.worker.run_treasury_cycle()
            self.assertGreaterEqual(heal_vtx["healed"], 1)
            self.assertEqual(
                bank_miami.db.fetch_rows_ro("SELECT status FROM vault_txs WHERE vtx_id = ?", (vtx_row["vtx_id"],))[0]["status"],
                "REVERTED",
            )
            self.assertEqual(
                bank_miami.db.fetch_rows_ro("SELECT outpoint FROM sat_utxos WHERE outpoint = ?", (s_spent["outpoint"],)),
                [],
            )
            self.assertNotEqual(heal_vtx["upkeep_action"], "")
            chain.mine_blocks(MIN_L1_CONFIRMATIONS)
            bank_miami.worker.sync_vault_and_prune(now_ts=unix_ts())
            for _ in range(6):
                chain.mine_blocks(MIN_L1_CONFIRMATIONS)
                if not bank_miami.worker.run_treasury_cycle()["upkeep_action"]:
                    break
            self.assertEqual(bank_miami.get_station_info()["status"], "HEALTHY")

            ub_st_priv, _, _, _ = _det_wallet("stage4_unbonded_st")
            ub_v_priv, _, _, _ = _det_wallet("stage4_unbonded_v")
            unbonded_ann = sign_peer_announcement(
                f"{_HTTP_LOOP}:19999", ub_st_priv, ub_v_priv, 1, 330,
                100_000_000, usable_sats=60_000, allow_loopback_http=True,
            )
            with unittest.mock.patch.object(
                chain, "fetch_peer_json", side_effect=AssertionError("Outbound probe fired for unbonded peer")
            ):
                with self.assertRaises(ValueError):
                    bank_miami.announce_peer(unbonded_ann, client_ip="198.51.100.77")

            self.assertTrue(bank_miami.announce_peer(bank_tokyo.build_signed_self_announcement(), client_ip="198.51.100.11")["verified"])
            self.assertTrue(bank_tokyo.announce_peer(bank_miami.build_signed_self_announcement(), client_ip="198.51.100.12")["verified"])
            self.assertGreaterEqual(bank_tokyo.worker.run_gossip_cycle()["verified"], 1)

            with unittest.mock.patch.object(chain, "fetch_peer_json", return_value=({"proof_of_reserves_solvent": False}, 5.0)):
                self.assertFalse(bank_miami.probe_and_verify_peer_url(url_tokyo, raise_on_error=False)["verified"])
            tok_row = bank_miami.db.fetch_rows_ro(
                "SELECT por_solvent, fail_count FROM peer_stations WHERE station_url = ?", (url_tokyo,)
            )[0]
            self.assertEqual((tok_row["por_solvent"], tok_row["fail_count"]), (1, 1))
            self.assertTrue(bank_miami.probe_and_verify_peer_url(url_tokyo, raise_on_error=False)["verified"])

            chain.mine_blocks(1)
            chain.l1_outage = True
            try:
                b_outage = chain.scan_l1_directory_beacons()
                self.assertEqual((b_outage["complete"], b_outage["urls"]), (False, []))
                outage_probe = bank_miami.probe_and_verify_peer_url(url_tokyo, raise_on_error=False)
                self.assertTrue((not outage_probe["verified"]) and outage_probe.get("transient_local"))
                bank_miami.worker.run_gossip_cycle()
                self.assertNotIn(url_tokyo, bank_miami.worker._failed_discovery_until)
            finally:
                chain.l1_outage = False
            self.assertIn(url_miami, chain.scan_l1_directory_beacons()["urls"])

            chain.set_peer_latency(url_whale, 185.0)
            with contextlib.closing(_make_memory_bank(chain, cold_addr=cold_w, public_url=url_whale, master_seed=b"\x63" * 32)) as bank_whale:
                _fund_bank_vault(bank_whale, chain, nah_packets=(50_000_000_000, 50_000_000_000), sat_coins=(120_000, 120_000))
                self.assertTrue(bank_miami.announce_peer(bank_whale.build_signed_self_announcement(), client_ip="198.51.100.13")["verified"])
                self.assertEqual([p["station_url"] for p in bank_miami.list_peers()["peers"]], [url_miami, url_tokyo, url_whale])
                self.assertEqual([p["station_url"] for p in bank_miami.list_peers({"require_sponsored": "true"})["peers"]], [url_miami])

            with tempfile.TemporaryDirectory() as tmp:
                hr_env = os.path.join(tmp, "hot.env")
                base_cfg = StationConfig(
                    env_path=hr_env, station_db_path=":memory:", station_key_path="",
                    cold_address=cold_m, public_url=url_miami, allow_loopback_peers=True,
                    send_fee_ppm=1, sponsored_nah_per_ksat=10_000,
                )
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

            proxy_cfg = StationConfig(
                station_db_path=":memory:", station_key_path="", cold_address=cold_m,
                trust_proxy_headers=True, trusted_proxy_ips=("127.0.0.1", "10.0.0.0/8"),
            )
            self.assertEqual(resolve_client_ip("127.0.0.1", {"CF-Connecting-IP": "203.0.113.9"}, proxy_cfg), "203.0.113.9")
            self.assertEqual(
                resolve_client_ip(
                    "127.0.0.1",
                    {"CF-Connecting-IP": "198.51.100.99", "X-Forwarded-For": "198.51.100.99, 203.0.113.9"},
                    proxy_cfg,
                ),
                "203.0.113.9",
            )
            self.assertEqual(
                resolve_client_ip("127.0.0.1", {"X-Forwarded-For": "198.51.100.88, 203.0.113.9, 10.1.2.3"}, proxy_cfg),
                "203.0.113.9",
            )
            self.assertEqual(resolve_client_ip("198.51.100.7", {"CF-Connecting-IP": "203.0.113.9"}, proxy_cfg), "198.51.100.7")

            httpd = StationHTTPServer(("127.0.0.1", 0), bank_miami, max_workers=8, quiet=True)
            threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)
            try:
                st_opt, _, first_sock = _http_req(conn, "OPTIONS", "/station/v1/info")
                st_hz, hz_body, sock_hz = _http_req(conn, "GET", "/healthz")
                self.assertEqual((st_opt, st_hz, hz_body["ok"]), (204, 200, True))
                self.assertIs(sock_hz, first_sock)

                nonce_http = bank_miami.get_wallet_state(a_addr)["pocket_sync"]["next_auth_nonce"]
                fee_http = bank_miami.quote_operation({"sender_address": a_addr, "recipient_address": c_addr, "amount_nah": 200_000})["operator_fee_nah"]
                st_send, send_body, sock_send = _http_req(conn, "POST", "/station/v1/pocket/send", {
                    "sender_address": a_addr, "recipient_address": c_addr, "amount_nah": 200_000,
                    "signed_fee_nah": fee_http, "auth_nonce": nonce_http,
                    **_sign_auth(a_priv, st_pk, "pocket_send", a_addr, c_addr, 200_000, fee_http, nonce_http),
                })
                tid_http = send_body["receipt"]["transfer_id"]
                st_rcpt, rcpt_body, sock_rcpt = _http_req(conn, "GET", f"/station/v1/receipt/{tid_http}")
                self.assertEqual((st_send, st_rcpt, rcpt_body["transfer_id"]), (200, 200, tid_http))
                self.assertTrue(sock_send is first_sock and sock_rcpt is first_sock)

                self.assertEqual(_http_req(conn, "GET", f"/station/v1/receipt/{'ff' * 16}")[0], 404)

                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)) as conn2:
                    self.assertEqual(_http_req(conn2, "POST", "/station/v1/channel/open/prepare", {})[0], 404)

                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5.0)) as conn3:
                    conn3.putrequest("POST", "/station/v1/quote")
                    conn3.putheader("Content-Type", "application/json")
                    conn3.putheader("Content-Length", "999999")
                    conn3.endheaders()
                    r_413 = conn3.getresponse()
                    r_413.read()
                    self.assertEqual(r_413.status, 413)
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
