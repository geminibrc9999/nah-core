#!/usr/bin/env python3
"""nah_back_test.py (v8.0 — 6-Stage Deterministic Offline Verification Suite)
Zero-dependency offline end-to-end & adversarial test suite across all 8 nah_back v8.0 modules."""

import argparse
import base64
import contextlib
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
    AUTH_MAX_FUTURE_SKEW_SEC, BEACON_SPK, BRIDGE_PICKUP_TTL_SECONDS,
    BRIDGE_SAFE_FORWARD_SECONDS, CSV_EXIT_BLOCKS, EXTERNAL_CARRIER_SATS,
    HTLC_HOLDER_CSV_BLOCKS, HTLC_STATION_BROADCAST_LEAD_BLOCKS,
    HTLC_URGENT_BOOST_LEAD_BLOCKS, INTERNAL_CARRIER_SATS,
    MAX_CIRCULATING_NAHS, NAH_RUNE_SPACED_NAME, OFFCHAIN_SETTLE_CLTV_BUFFER,
    PROTOCOL_TAG_V, RUNE_BLOCK, RUNE_TX, SQLITE_SCHEMA_VERSION,
    STATION_VERSION, TRUC_TX_VERSION, addr_to_p2tr_spk,
    allocate_runestone_nah_outputs, append_nah_output, build_delayed_taproot,
    build_l1_beacon_opret_spk, build_mirrored_commitments,
    build_nah_runestone_spk, compute_station_auth_digest,
    compute_taproot_keypath_sighash, compute_tapscript_sighash,
    confirmed_depth, decode_p2tr_address, derive_2of2_funding_output,
    derive_station_rev_pair, derive_taproot_breach_privkey,
    encode_bech32m_p2tr, export_station_revocation_history,
    extract_l1_beacon_station_url, extract_preimage_from_htlc_spend_tx,
    format_htlc_auth_target, init_optional_nah_outputs, musig2_key_agg,
    musig2_nonce_agg, musig2_nonce_gen_buf, musig2_partial_sig_agg,
    musig2_partial_sign_buf, musig2_partial_verify, outpoint_dict, p2tr_spk,
    parse_raw_segwit_tx, read_raw_master_key32, read_station_identity,
    recover_shachain_revocation_secret, scalar_hex32, schnorr_sign,
    schnorr_verify, serialize_tx, sha256, sha256d, sign_htlc_invoice,
    sign_htlc_lock_ack, station_auth_msg_fn, tagged_hash, unix_ts,
    verify_nah_conservation_gate, verify_payment_receipt,
    write_raw_master_key32, xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    EXPIRED_PREP_COOLDOWN_SECONDS, MAX_SPENT_DEPOSIT_REGISTER_CONFS,
    StationConfig, compute_full_sweep_send_terms, compute_http_ip_rate_limit,
    decode_nah_payment_uri, load_station_config, normalize_peer_station_url,
    reload_station_config, render_station_env_text, score_station_candidate,
    sign_bridge_quote,
)
from nah_back_vault import (
    IncrementalPorMerkleTree, MVCC_MAX_SNAPSHOTS, plan_evacuation_sweep_batch,
    split_even_with_lead_remainder, verify_por_merkle_sum_proof,
)
from nah_back_data import StationDB, open_readonly_sqlite_conn, sql_int_ro
from nah_back_node import (
    PeerHttpError, StationNodeClient, is_3conf_spend, make_broadcast_result,
    make_package_result, normalize_fee_rates_dict, spk_bytes_to_p2tr_address,
    tx_status_dict,
)
from nah_back_pocket import StationPocketMixin
from nah_back_bank import (
    StationBank, StationHTTPServer, collect_station_status_report,
    main as station_cli_main, render_systemd_unit, run_setup_wizard,
    run_withdraw_all_evacuation,
)


# ==============================================================================
# DETERMINISTIC OFFLINE WALLET & TIMECHAIN HARNESS
# ==============================================================================
def _det_bytes32(label):
    return tagged_hash("nah/test_suite/v80", str(label).encode("utf-8"))


@contextlib.contextmanager
def _temp_dir_ctx():
    tmp_d = os.path.realpath(tempfile.mkdtemp(prefix="nah_v80_test_"))
    try:
        yield tmp_d
    finally:
        shutil.rmtree(tmp_d, ignore_errors=True)


def _write_text(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def _close_all(*objs):
    for obj in objs:
        if obj is not None:
            obj.close()


def _shutdown_server(srv):
    if srv is not None:
        srv.shutdown()
        srv.server_close()


def _assert_raises_value_error(fn, expected_substr=""):
    try:
        fn()
    except ValueError as exc:
        if expected_substr and expected_substr not in str(exc):
            raise AssertionError(f"Expected '{expected_substr}' in ValueError, got: {exc}") from exc
        return
    raise AssertionError("Expected ValueError was not raised")


def _mine_and_settle(chain, bank, blocks=3, *, guard=False, worker=True, now_ts=None):
    chain.mine_blocks(blocks)
    if guard:
        bank.guard.run_cycle(now_ts=now_ts)
    return bank.worker.run_treasury_cycle(now_ts=now_ts) if worker else None


def _norm_op(txid, vout=0):
    tx_l = str(txid or "").strip().lower()
    return tx_l, f"{tx_l}:{int(vout)}"


def _pocket_sync(bank, wallet_or_addr):
    addr = wallet_or_addr.address if hasattr(wallet_or_addr, "address") else str(wallet_or_addr)
    return bank.get_wallet_state(addr)["pocket_sync"]


def _pocket_nahs(bank, wallet_or_addr):
    return int(_pocket_sync(bank, wallet_or_addr)["pocket_nahs"])


def _next_nonce(bank, wallet_or_addr):
    return int(_pocket_sync(bank, wallet_or_addr)["next_auth_nonce"])


def _channel_row_ro(bank, cid):
    with bank.db.read_cursor() as rcur:
        return dict(bank.db.get_channel_ro(rcur, cid))


def _has_verified_peer_ro(bank, url):
    with bank.db.read_cursor() as rcur:
        return bank.db.get_verified_peer_ro(rcur, url, bank.cfg, unix_ts()) is not None


def _assert_o1_pocket_metrics_parity(db):
    with db.read_cursor() as rcur:
        m_cnt, m_sum = rcur.execute(
            "SELECT nonzero_pockets_count, total_pocket_nah_balance FROM station_metrics WHERE id = 1"
        ).fetchone()
        t_cnt, t_sum = rcur.execute(
            "SELECT COUNT(*), COALESCE(SUM(nah_balance), 0) FROM pockets WHERE nah_balance > 0"
        ).fetchone()
        assert int(m_cnt) == int(t_cnt) and int(m_sum) == int(t_sum)
        map_sum = sum(db.build_full_por_liability_map_ro(rcur).values())
        assert db.total_pocket_liabilities(rcur) == map_sum


def _sign_single_input_tx(coin, spk_in, priv32, outputs):
    inputs = [(coin["txid"], int(coin["vout"]), int(coin["sats_value"]), spk_in, 0xFFFFFFFD)]
    sh32 = compute_taproot_keypath_sighash(2, inputs, outputs, 0, 0)
    return serialize_tx(2, inputs, outputs, [[schnorr_sign(sh32, priv32)]], 0)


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
        eff_ts = unix_ts(ts)
        digest = compute_station_auth_digest(bank.channel_pubkey32, msg_builder(eff_ts))
        return eff_ts, schnorr_sign(digest, self.priv32).hex()

    def auth_payload(self, bank, msg_builder, extra=None, ts=None):
        eff_ts, sig_hex = self.sign_auth(bank, msg_builder, ts=ts)
        return {**dict(extra or {}), "timestamp": eff_ts, "auth_sig_hex": sig_hex}

    def auth_action(self, bank, action, *parts, extra=None, ts=None):
        return self.auth_payload(bank, station_auth_msg_fn(action, *parts), extra=extra, ts=ts)

    def pocket_send_req(self, bank, recipient_addr, amount_nah, signed_fee_nah, auth_nonce=None):
        amt, fee = int(amount_nah), int(signed_fee_nah)
        nonce = _next_nonce(bank, self) if auth_nonce is None else int(auth_nonce)
        return self.auth_action(
            bank, "pocket_send", self.address, recipient_addr, amt, fee, nonce,
            extra={
                "sender_address": self.address,
                "recipient_address": recipient_addr,
                "amount_nah": amt,
                "signed_fee_nah": fee,
                "auth_nonce": nonce,
            },
        )

    def pocket_htlc_offer_req(
        self, bank, recipient_addr, amount_nah, signed_fee_nah,
        ph_hex, cltv_expiry, auth_nonce=None, *, dest_station_url="",
    ):
        amt, fee, cltv = int(amount_nah), int(signed_fee_nah), int(cltv_expiry)
        nonce = _next_nonce(bank, self) if auth_nonce is None else int(auth_nonce)
        tgt = format_htlc_auth_target("", recipient_addr, dest_station_url)
        extra = {
            "sender_address": self.address,
            "recipient_address": recipient_addr,
            "amount_nah": amt,
            "signed_fee_nah": fee,
            "payment_hash_hex": ph_hex,
            "cltv_expiry": cltv,
            "auth_nonce": nonce,
        }
        if dest_station_url:
            extra["dest_station_url"] = dest_station_url
        return self.auth_action(
            bank, "pocket_htlc_offer", self.address, tgt, amt, fee, ph_hex, cltv, nonce,
            extra=extra,
        )

    def pocket_htlc_claim_req(self, bank, ph_hex, preimage):
        pre_hex = preimage.hex() if isinstance(preimage, (bytes, bytearray)) else str(preimage)
        return self.auth_action(
            bank, "pocket_htlc_claim", self.address, ph_hex, pre_hex,
            extra={
                "recipient_address": self.address,
                "payment_hash_hex": ph_hex,
                "preimage_hex": pre_hex,
            },
        )

    def withdraw_prep_req(self, bank, amount_nah, fee_sats, outpoints, auth_nonce=None):
        amt, fee = int(amount_nah), int(fee_sats)
        ops = list(outpoints)
        ops_csv = ",".join(ops)
        nonce = _next_nonce(bank, self) if auth_nonce is None else int(auth_nonce)
        return self.auth_action(
            bank, "withdraw_prep", self.address, amt, fee, ops_csv, nonce,
            extra={
                "user_address": self.address,
                "amount_nah": amt,
                "fee_sats": fee,
                "user_sat_outpoints": ops,
                "auth_nonce": nonce,
            },
        )

    def build_l1_payment_tx(self, coin, dest_spk, dest_sats, dest_nah=0, fee_sats=250):
        in_sats = int(coin["sats_value"])
        in_nah = int(coin.get("nah_amount", 0))
        d_sats, d_nah = int(dest_sats), int(dest_nah)
        chg_nah = in_nah - d_nah
        if chg_nah < 0:
            raise ValueError("Test coin does not hold enough nah")

        has_rs = (in_nah > 0)
        outputs, edicts = init_optional_nah_outputs(has_rs)
        vo_dest = append_nah_output(outputs, edicts, d_sats, bytes(dest_spk), d_nah)

        rem_sats = in_sats - d_sats - int(fee_sats)
        if chg_nah > 0 or rem_sats >= EXTERNAL_CARRIER_SATS:
            if rem_sats < EXTERNAL_CARRIER_SATS:
                raise ValueError("Test coin lacks sats for change output")
            append_nah_output(outputs, edicts, rem_sats, self.spk, chg_nah)

        if has_rs:
            outputs[0] = (0, build_nah_runestone_spk(edicts, len(outputs)))

        txid, raw_hex = _sign_single_input_tx(coin, self.spk, self.priv32, outputs)
        return txid, vo_dest, raw_hex

    def gen_dual_nonces(self, other_pk32, msg_u=b"", msg_s=b""):
        sec_u, pub_u = musig2_nonce_gen_buf(self.priv32, msg_u, other_pk32)
        sec_s, pub_s = musig2_nonce_gen_buf(self.priv32, msg_s, other_pk32)
        return sec_u, pub_u, sec_s, pub_s

    def partial_sign_pair(self, other_pk32, sh_u, sec_u, agg_u, sh_s, sec_s, agg_s):
        agg_pk, _, s_u_txu = musig2_partial_sign_buf(
            sh_u, self.priv32, sec_u, agg_u, self.pubkey32, other_pk32
        )
        _, _, s_u_txs = musig2_partial_sign_buf(
            sh_s, self.priv32, sec_s, agg_s, self.pubkey32, other_pk32
        )
        return agg_pk, s_u_txu, s_u_txs

    def cosign_state0_open(self, bank, prep_resp, sec_u, sec_s):
        st0 = prep_resp["state0"]
        sh_u = bytes.fromhex(st0["tx_user"]["sighash_hex"])
        sh_s = bytes.fromhex(st0["tx_station"]["sighash_hex"])
        agg_u = bytes.fromhex(st0["tx_user"]["aggnonce66_hex"])
        agg_s = bytes.fromhex(st0["tx_station"]["aggnonce66_hex"])
        s_st_u = int.from_bytes(bytes.fromhex(st0["tx_user"]["station_partial_sig_hex"]), "big")

        agg_pk, s_u_txu, s_u_txs = self.partial_sign_pair(
            bank.channel_pubkey32, sh_u, sec_u, agg_u, sh_s, sec_s, agg_s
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

        sec_u, pub_u, sec_s, pub_s = self.gen_dual_nonces(bank.channel_pubkey32, sh_u, sh_s)
        sess = bank.create_channel_session(self.auth_action(
            bank, "session", "STATE_STEP", cid, next_st, sh_u, sh_s, pub_u, pub_s,
            extra={
                "purpose": "STATE_STEP",
                "channel_id": cid,
                "next_state_num": next_st,
                "sighash_tx_user_hex": sh_u.hex(),
                "sighash_tx_station_hex": sh_s.hex(),
                "user_pubnonce_tx_user_hex": pub_u.hex(),
                "user_pubnonce_tx_station_hex": pub_s.hex(),
            },
        ))
        agg_u = bytes.fromhex(sess["tx_user"]["aggnonce66_hex"])
        agg_s = bytes.fromhex(sess["tx_station"]["aggnonce66_hex"])
        _, s_u_txu, s_u_txs = self.partial_sign_pair(
            bank.channel_pubkey32, sh_u, sec_u, agg_u, sh_s, sec_s, agg_s
        )
        return {
            "session_id": sess["session_id"],
            "channel_id": cid,
            "user_partial_sig_tx_user_hex": scalar_hex32(s_u_txu),
            "user_partial_sig_tx_station_hex": scalar_hex32(s_u_txs),
            "prev_user_revocation_secret_hex": prev_rev_sec.hex(),
            "next_user_revocation_pubkey_hex": next_rev_pub.hex(),
        }

    def cosign_single_sig_session(self, bank, purpose, target_id, sighash_hex, extra_fields=None):
        purp = str(purpose).strip().upper()
        sh32 = bytes.fromhex(sighash_hex)
        sec_n, pub_n = musig2_nonce_gen_buf(self.priv32, sh32, bank.channel_pubkey32)
        sess = bank.create_channel_session(self.auth_action(
            bank, "session", purp, target_id, sh32, pub_n,
            extra={
                **dict(extra_fields or {}),
                "purpose": purp,
                "target_sighash_hex": sh32.hex(),
                "user_pubnonce66_hex": pub_n.hex(),
            },
        ))
        _, _, s_u = musig2_partial_sign_buf(
            sh32, self.priv32, sec_n, bytes.fromhex(sess["aggnonce66_hex"]),
            self.pubkey32, bank.channel_pubkey32,
        )
        return sess["session_id"], scalar_hex32(s_u)


class FakeTimechain:
    """In-memory Bitcoin + NAH•SOVEREIGN•DIAMOND L1 ledger & peer Station router."""

    def __init__(self, initial_tip=950_000):
        self._lock = threading.RLock()
        self.tip = int(initial_tip)
        self.synced = True
        self.feerate_sat_vb = 2.0
        self._mint_seq = 0
        self._faucet_spk = p2tr_spk(xonly_pubkey_from_priv(_det_bytes32("faucet")))
        self.txs = {}
        self.utxos = {}
        self.spends = {}
        self.nah_index = {}
        self.stations = {}
        self.custom_peer_handlers = {}
        self.peer_http_hits = {}
        self.reject_truc_child_for_parents = set()
        self.pruned_blind_outpoints = set()

    def _store_nah_index_unlocked(self, op, addr, nah_amount, block_height):
        if int(nah_amount) > 0 and int(block_height) > 0:
            self.nah_index[op] = {
                "outpoint": op,
                "address": addr,
                "nah_amount": int(nah_amount),
                "block_height": int(block_height),
                "spent_height": None,
            }

    def _store_utxo_unlocked(self, txid, vout, sats_value, spk_b, nah_amount, block_height):
        raw_spk = bytes(spk_b)
        addr = spk_bytes_to_p2tr_address(raw_spk)
        rec = outpoint_dict(
            txid, vout,
            sats_value=int(sats_value),
            spk_hex=raw_spk.hex(),
            address=addr,
            nah_amount=int(nah_amount),
            block_height=int(block_height),
        )
        op = rec["outpoint"]
        self.utxos[op] = rec
        self._store_nah_index_unlocked(op, addr, nah_amount, block_height)
        return rec

    def register_station(self, url, bank):
        norm = normalize_peer_station_url(url, allow_loopback_http=True)
        with self._lock:
            self.stations[norm] = bank

    def fund_address(self, address_or_spk, sats_value, nah_amount=0, confirm_blocks=3):
        with self._lock:
            self._mint_seq += 1
            fake_prev = _det_bytes32(f"genesis_in|{self._mint_seq}").hex()
            spk_b = (
                bytes(address_or_spk)
                if isinstance(address_or_spk, (bytes, bytearray))
                else addr_to_p2tr_spk(address_or_spk)
            )

            sats_i, nah_i = int(sats_value), int(nah_amount)
            inputs = [(fake_prev, 0, sats_i + 500, self._faucet_spk, 0xFFFFFFFD)]
            if nah_i > 0:
                outputs = [(0, build_nah_runestone_spk([(nah_i, 1)], 2)), (sats_i, spk_b)]
                target_vo = 1
            else:
                outputs = [(sats_i, spk_b)]
                target_vo = 0

            txid, raw_hex = serialize_tx(2, inputs, outputs, [[b"\x22" * 64]], 0)
            parsed = parse_raw_segwit_tx(raw_hex, consensus_permissive=True)
            bh = self.tip if int(confirm_blocks) > 0 else 0

            self.txs[txid] = {
                "raw_hex": raw_hex,
                "parsed": parsed,
                "block_height": bh,
                "out_nah": ({target_vo: nah_i} if nah_i > 0 else {}),
            }
            utx = self._store_utxo_unlocked(txid, target_vo, sats_i, spk_b, nah_i, bh)
            if int(confirm_blocks) > 1:
                self.tip += int(confirm_blocks) - 1
            return dict(utx)

    def accept_tx(self, raw_tx_hex):
        clean_h = str(raw_tx_hex or "").strip().lower()
        parsed = parse_raw_segwit_tx(clean_h, consensus_permissive=False)
        txid = parsed["txid"]
        with self._lock:
            if txid in self.txs:
                return make_broadcast_result(txid, accepted=True, already_known=True)
            if int(parsed["version"]) == TRUC_TX_VERSION:
                for in_tx, _, _ in parsed["inputs"]:
                    if str(in_tx).lower() in self.reject_truc_child_for_parents:
                        return make_broadcast_result(
                            txid, conflict=True, error="TRUC-sibling-conflict"
                        )

            in_nah_total, in_ops = 0, []
            for in_tx, in_vo, _ in parsed["inputs"]:
                _, op = _norm_op(in_tx, in_vo)
                if op in self.spends or op not in self.utxos:
                    return make_broadcast_result(
                        txid, conflict=True, error=f"txn-mempool-conflict on {op}"
                    )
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
                if not bytes(spk_b).startswith(b"\x6a"):
                    self._store_utxo_unlocked(
                        txid, vo_idx, sats_v, spk_b, int(alloc.get(vo_idx, 0)), 0
                    )
            return make_broadcast_result(txid, accepted=True)

    def mine_blocks(self, count=1):
        cnt = max(1, int(count))
        with self._lock:
            first_h = self.tip + 1
            for txid, rec in self.txs.items():
                if int(rec["block_height"]) == 0:
                    rec["block_height"] = first_h
                    for vo_idx, (_, spk_b) in enumerate(rec["parsed"]["outputs"]):
                        if bytes(spk_b).startswith(b"\x6a"):
                            continue
                        op_out = f"{txid}:{vo_idx}"
                        if op_out in self.utxos:
                            self.utxos[op_out]["block_height"] = first_h
                        self._store_nah_index_unlocked(
                            op_out, spk_bytes_to_p2tr_address(spk_b),
                            int(rec["out_nah"].get(vo_idx, 0)), first_h,
                        )
            for op_in, sp in self.spends.items():
                if int(sp["block_height"]) == 0:
                    sp["block_height"] = first_h
                    if op_in in self.nah_index:
                        self.nah_index[op_in]["spent_height"] = first_h
            self.tip += cnt
            return self.tip

    def evict_mempool_tx(self, txid):
        tx_l, _ = _norm_op(txid)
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
        tx_l, _ = _norm_op(txid)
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

    def get_synced_tip(self):
        with self.chain._lock:
            return int(self.chain.tip)

    def get_unspent_address_nah(self, address):
        clean_a = str(address or "").strip().lower()
        out = []
        with self.chain._lock:
            for op, rec in self.chain.nah_index.items():
                if rec["address"] == clean_a and rec["spent_height"] is None:
                    tl, vi = op.split(":")
                    out.append(outpoint_dict(
                        tl, vi,
                        nah_amount=int(rec["nah_amount"]),
                        block_height=int(rec["block_height"]),
                    ))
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
            t, ok = int(self.chain.tip), bool(self.chain.synced)
        return {
            "synced": ok, "btc_tip": t, "nah_tip": t,
            "effective_tip": t, "sync_mode": self._mock_mode,
        }

    def get_fee_estimates(self, force_refresh=False):
        _ = force_refresh
        r = float(self.chain.feerate_sat_vb)
        return {
            **normalize_fee_rates_dict(0.1, max(0.5, r * 0.75), r, r, r * 1.5),
            "updated_at": unix_ts(),
        }

    def get_raw_tx_hex(self, txid, height_hint=0):
        _ = height_hint
        tx_l, _ = _norm_op(txid)
        with self.chain._lock:
            rec = self.chain.txs.get(tx_l)
            return str(rec["raw_hex"]) if rec is not None else ""

    def get_tx_status(self, txid, height_hint=0):
        _ = height_hint
        tx_l, _ = _norm_op(txid)
        with self.chain._lock:
            rec = self.chain.txs.get(tx_l)
            if rec is None:
                return tx_status_dict()
            bh = int(rec["block_height"])
            return tx_status_dict(True, bh > 0, bh, confirmed_depth(bh, self.chain.tip))

    def get_live_outpoint(self, txid, vout, include_mempool=True):
        _, op = _norm_op(txid, vout)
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
            return {
                "unspent": True,
                "sats_value": int(u["sats_value"]),
                "spk_hex": u["spk_hex"],
                "address": u["address"],
                "confirmed": bool(bh > 0),
                "block_height": bh,
                "confirmations": confirmed_depth(bh, self.chain.tip),
            }

    def get_outpoint_spend(self, txid, vout, height_hint=0):
        _ = height_hint
        tx_l, op = _norm_op(txid, vout)
        with self.chain._lock:
            if op in self.chain.pruned_blind_outpoints:
                return {"spent": False, "parent_seen": False}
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
        tx_l, op = _norm_op(txid, vout)
        with self.chain._lock:
            rec = self.chain.nah_index.get(op)
            if rec is not None:
                return dict(rec)
            tx_rec = self.chain.txs.get(tx_l)
            if tx_rec is not None and int(tx_rec["block_height"]) >= RUNE_BLOCK:
                u = self.chain.utxos.get(op)
                return {
                    "outpoint": op,
                    "address": (str(u["address"]) if u is not None else ""),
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
                out.append(outpoint_dict(
                    u["txid"], u["vout"],
                    sats_value=int(u["sats_value"]),
                    spk_hex=u["spk_hex"],
                    nah_amount=int(u["nah_amount"]),
                    nah_known=bool(bh > 0),
                    confirmed=bool(bh > 0),
                    block_height=bh,
                    confirmations=confirmed_depth(bh, self.chain.tip),
                ))
        return out

    def fetch_address_txs_raw(self, address):
        clean_a = str(address or "").strip().lower()
        out = []
        with self.chain._lock:
            for txid, rec in reversed(list(self.chain.txs.items())):
                if any(spk_bytes_to_p2tr_address(spk_b) == clean_a for _, spk_b in rec["parsed"]["outputs"]):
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
            return make_package_result(False, error=r1["error"])
        r2 = self.chain.accept_tx(child_hex)
        return make_package_result(r2["accepted"], error=r2["error"])

    def _resolve_peer_target(self, station_url):
        norm_u = normalize_peer_station_url(
            station_url, allow_loopback_http=self._allow_loopback_peers()
        )
        with self.chain._lock:
            self.chain.peer_http_hits[norm_u] = self.chain.peer_http_hits.get(norm_u, 0) + 1
            custom = self.chain.custom_peer_handlers.get(norm_u)
            peer_bank = self.chain.stations.get(norm_u)
        if custom is None and peer_bank is None:
            raise PeerHttpError(f"Mock peer unreachable ({norm_u})")
        return custom, peer_bank

    def fetch_peer_json(self, station_url, path, timeout=6.0):
        _ = timeout
        custom, peer_bank = self._resolve_peer_target(station_url)
        if custom is not None:
            return custom("GET", path, None), 1.5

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
        custom, peer_bank = self._resolve_peer_target(station_url)
        if custom is not None:
            return custom("POST", path, payload_dict), 1.5
        if path.rstrip("/") == "/station/v1/peers/announce":
            return peer_bank.announce_peer(payload_dict, client_ip=self._caller_ip), 1.5
        raise PeerHttpError(f"Unsupported mock peer POST {path}")


def _make_test_bank(
    chain, label, *, public_url="", cold_addr="", sync_mode="SOVEREIGN_NODE",
    caller_ip="203.0.113.10", **cfg_overrides,
):
    cold_w = TestWallet(f"cold_{label}")
    cfg = StationConfig(
        station_db_path=":memory:",
        cold_address=(cold_addr or cold_w.address),
        public_url=public_url,
        seed_peers="none",
        sponsored_nah_per_ksat=100_000,
        **cfg_overrides,
    )
    db = StationDB(":memory:", cfg=cfg)
    node = MockNodeClient(chain, cfg=cfg, sync_mode=sync_mode, caller_ip=caller_ip)
    master = bytearray(_det_bytes32(f"station_master|{label}"))
    bank = StationBank(cfg, db=db, node=node, master32=master, start_daemons=False, quiet=True)
    zero_wipe_bytes(master)
    if public_url:
        chain.register_station(public_url, bank)
    return bank, cold_w


def _seed_station_vault(chain, bank, nah_amount=100_000_000_000, sat_amount=96_000, split_ready=True):
    if split_ready:
        for amt_i in split_even_with_lead_remainder(nah_amount, 6):
            chain.fund_address(bank.vault_address, INTERNAL_CARRIER_SATS, nah_amount=amt_i, confirm_blocks=3)
        for s_i in split_even_with_lead_remainder(sat_amount, 4):
            chain.fund_address(bank.vault_address, s_i, nah_amount=0, confirm_blocks=3)
    else:
        chain.fund_address(bank.vault_address, int(sat_amount), nah_amount=0, confirm_blocks=3)
        chain.fund_address(bank.vault_address, INTERNAL_CARRIER_SATS, nah_amount=int(nah_amount), confirm_blocks=3)
    assert bank.worker.sync_vault_and_prune(now_ts=unix_ts())


def _deposit_to_pocket_helper(chain, bank, wallet, amount_nah, *, confirm_blocks=3, broadcast=True):
    amt = int(amount_nah)
    coin = chain.fund_address(wallet.address, 2_000, nah_amount=amt, confirm_blocks=3)
    dep_txid, dep_vo, dep_hex = wallet.build_l1_payment_tx(
        coin, p2tr_spk(bank.vault_pubkey32), INTERNAL_CARRIER_SATS,
        dest_nah=amt, fee_sats=300,
    )
    if broadcast:
        assert chain.accept_tx(dep_hex)["accepted"]
        if int(confirm_blocks) > 0:
            chain.mine_blocks(confirm_blocks)
    dep_req = wallet.auth_action(
        bank, "pocket_deposit", wallet.address, f"{dep_txid}:{dep_vo}", amt,
        extra={"depositor_address": wallet.address, "vout": dep_vo, "amount_nah": amt, "raw_tx_hex": dep_hex},
    )
    return bank.register_pocket_deposit(dep_req), dep_req


# ==============================================================================
# STAGE 1: CRYPTOGRAPHY, ORD RUNESTONES & MVCC SPARSE MERKLE-SUM PROOFS
# ==============================================================================
def run_stage_1_cryptography_runestones_and_por():
    assert (STATION_VERSION, PROTOCOL_TAG_V, SQLITE_SCHEMA_VERSION) == ("8.0", "v80", 800)
    assert (RUNE_BLOCK, RUNE_TX, MAX_CIRCULATING_NAHS) == (946_855, 118, 85_300_000_000_000)
    assert (HTLC_HOLDER_CSV_BLOCKS, MVCC_MAX_SNAPSHOTS) == (36, 512)
    assert (HTLC_STATION_BROADCAST_LEAD_BLOCKS, HTLC_URGENT_BOOST_LEAD_BLOCKS, OFFCHAIN_SETTLE_CLTV_BUFFER) == (72, 90, 108)
    assert issubclass(StationBank, StationPocketMixin)

    # 1. Zero wiping, Bech32m, Schnorr & 0600 master key persistence
    buf = bytearray(b"secret_material_32_bytes________")
    zero_wipe_bytes(buf)
    assert buf == bytearray(32)

    ka, kb = _det_bytes32("alice_s1"), _det_bytes32("bob_s1")
    pka, pkb = xonly_pubkey_from_priv(ka), xonly_pubkey_from_priv(kb)
    addr_a = encode_bech32m_p2tr(pka)
    assert decode_p2tr_address(addr_a) == pka
    assert decode_p2tr_address(addr_a.upper()) == pka
    bad_ch = "p" if addr_a[-1] != "p" else "q"
    assert decode_p2tr_address(addr_a[:-1] + bad_ch) is None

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
    _assert_raises_value_error(lambda: musig2_partial_sign_buf(msg32, ka, sec_a, agg_n, pka, pkb))
    assert musig2_partial_verify(s_a, pub_a, pka, pkb, agg_n, msg32)
    _, _, s_b = musig2_partial_sign_buf(msg32, kb, sec_b, agg_n, pkb, pka)
    assert musig2_partial_verify(s_b, pub_b, pkb, pka, agg_n, msg32)
    assert schnorr_verify(msg32, qx, musig2_partial_sig_agg(s_a, s_b, agg_n, qx, msg32))

    # 3. 48-bit Shachain, 0-wait breach key & asymmetric 36-block holder HTLC CSV commitments
    rev_seed = _det_bytes32("rev_seed_s1")
    hist = export_station_revocation_history(rev_seed, "aa" * 16, 13)
    assert len(hist) <= 48
    for idx in range(13):
        exp_sec, _ = derive_station_rev_pair(rev_seed, "aa" * 16, idx)
        assert recover_shachain_revocation_secret(hist, idx) == exp_sec
    _assert_raises_value_error(lambda: recover_shachain_revocation_secret(hist, 13))

    rev_sec0, rev_pub0 = derive_station_rev_pair(rev_seed, "aa" * 16, 0)
    d_spk, _, _, d_mr = build_delayed_taproot(pka, pkb, rev_pub0, CSV_EXIT_BLOCKS)
    b_priv = derive_taproot_breach_privkey(kb, rev_sec0, d_mr)
    assert p2tr_spk(xonly_pubkey_from_priv(b_priv)) == d_spk
    zero_wipe_bytes(b_priv)

    v_priv = _det_bytes32("vault_s1")
    v_pk32 = xonly_pubkey_from_priv(v_priv)
    pair_u2s = build_mirrored_commitments(
        "11" * 32, 0, 10_000, pka, pkb, v_pk32, pka, rev_pub0, 50_000, 50_000,
        htlc_spec={"direction": "USER_TO_STATION", "amount_nah": 10_000, "payment_hash32": msg32, "cltv_expiry": 955_000},
    )
    assert pair_u2s["tx_user"]["htlc_meta"]["claim_csv_blocks"] == 1
    assert pair_u2s["tx_user"]["htlc_meta"]["timeout_csv_blocks"] == HTLC_HOLDER_CSV_BLOCKS
    assert pair_u2s["tx_station"]["htlc_meta"]["claim_csv_blocks"] == HTLC_HOLDER_CSV_BLOCKS
    assert pair_u2s["tx_station"]["htlc_meta"]["timeout_csv_blocks"] == 1

    pair_s2u = build_mirrored_commitments(
        "11" * 32, 0, 10_000, pka, pkb, v_pk32, pka, rev_pub0, 50_000, 50_000,
        htlc_spec={"direction": "STATION_TO_USER", "amount_nah": 10_000, "payment_hash32": msg32, "cltv_expiry": 955_000},
    )
    assert pair_s2u["tx_user"]["htlc_meta"]["claim_csv_blocks"] == HTLC_HOLDER_CSV_BLOCKS
    assert pair_s2u["tx_user"]["htlc_meta"]["timeout_csv_blocks"] == 1
    assert pair_s2u["tx_station"]["htlc_meta"]["claim_csv_blocks"] == 1
    assert pair_s2u["tx_station"]["htlc_meta"]["timeout_csv_blocks"] == HTLC_HOLDER_CSV_BLOCKS

    # 4. Ord Runestone codec, broadcast-split, Flag::Terms cenotaph & beacon OP_RETURN
    spk_dest = p2tr_spk(pka)
    rs_spk = build_nah_runestone_spk([(300_000, 1), (200_000, 2)], 3)
    assert len(rs_spk) <= 83
    outs = [(0, rs_spk), (INTERNAL_CARRIER_SATS, spk_dest), (EXTERNAL_CARRIER_SATS, p2tr_spk(pkb))]
    alloc = allocate_runestone_nah_outputs(outs, input_nah=600_000)
    assert alloc["status"] == "OK" and alloc["alloc"] == {1: 400_000, 2: 200_000}
    assert verify_nah_conservation_gate(outs, 600_000, internal_spk=spk_dest)

    ceno = allocate_runestone_nah_outputs([(0, b"\x6a\x5d\x02\x02\x02"), (546, spk_dest)], input_nah=100)
    assert ceno["status"] == "CENOTAPH" and ceno["alloc"] == {}

    b_opret = build_l1_beacon_opret_spk("https://station.nahkahmotors.com")
    assert extract_l1_beacon_station_url(b_opret) == "https://station.nahkahmotors.com"

    # 5. Lazy MVCC 256-bit Sparse Merkle-Sum proofs, Vault-bind sigs & capital scoring
    v_addr = encode_bech32m_p2tr(v_pk32)
    addr_b = encode_bech32m_p2tr(pkb)
    now_ts = unix_ts()

    tree = IncrementalPorMerkleTree(
        rev_seed, ka, vault_address=v_addr, vault_priv32=v_priv,
        public_url="https://station-s1.example", initial_seq=1,
    )
    try:
        assert tree._snapshots[1].cached_meta is None
        pr_empty = tree.extract_proof(addr_a, root_ts=now_ts)
        assert verify_por_merkle_sum_proof(
            pr_empty, addr_a, pka, v_addr, expected_liability_nah=0,
            require_vault_bind=True, public_url="https://station-s1.example", now_ts=now_ts,
        )
        st2 = tree.stage_updates({addr_a: 1_500_000, addr_b: 2_500_000}, next_seq=2)
        assert tree.commit_staged(st2["seq"])
        assert tree._snapshots[2].cached_meta is None
        st3 = tree.stage_updates({addr_a: 900_000}, next_seq=3)
        assert tree.commit_staged(st3["seq"])
        assert tree._snapshots[3].cached_meta is None

        pr_seq2 = tree.extract_proof_for_seq(2, addr_a, root_ts=now_ts)
        assert tree._snapshots[2].cached_meta is not None
        assert tree.get_root_for_seq(2, root_ts=now_ts + 30)["por_sig_hex"] == pr_seq2["por_sig_hex"]
        assert verify_por_merkle_sum_proof(
            pr_seq2, addr_a, pka, v_addr, expected_liability_nah=1_500_000,
            require_vault_bind=True, public_url="https://station-s1.example", now_ts=now_ts,
        )
        pr_seq3 = tree.extract_proof(addr_a, root_ts=now_ts)
        assert verify_por_merkle_sum_proof(
            pr_seq3, addr_a, pka, v_addr, expected_liability_nah=900_000,
            require_vault_bind=True, public_url="https://station-s1.example", now_ts=now_ts,
        )
        assert not verify_por_merkle_sum_proof(
            dict(pr_seq3, liability_nah=900_001), addr_a, pka, v_addr, now_ts=now_ts
        )

        tree.set_public_url("https://station-s1-new.example")
        assert tree._snapshots[3].cached_meta is None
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

    sw = compute_full_sweep_send_terms(1_000_002, 1, 0)
    assert sw["full_sweep_send_nah"] == 1_000_000 and sw["full_sweep_fee_nah"] == 2
    ph_hex = sha256(b"qr_preimage_____________________").hex()
    inv_exp = now_ts + 600
    inv_sig = sign_htlc_invoice("", 250_000, ph_hex, inv_exp, kb, station_url="https://station-s1.example")
    uri = f"nah:{addr_b}?amount=250000&station=https://station-s1.example&ph={ph_hex}&exp={inv_exp}&sig={inv_sig}"
    dec_uri = decode_nah_payment_uri(uri, verify_sig=True, now_ts=now_ts)
    assert dec_uri["invoice_verified"] and dec_uri["amount_nah"] == 250_000

    with _temp_dir_ctx() as tmp_d:
        kp = os.path.join(tmp_d, "master.key")
        m32 = bytearray(_det_bytes32("file_master_s1"))
        write_raw_master_key32(kp, m32, exclusive=True)
        r32 = read_raw_master_key32(kp)
        assert r32 == m32
        assert decode_p2tr_address(read_station_identity(kp)["vault_address"]) is not None
        zero_wipe_bytes(m32, r32)


# ==============================================================================
# STAGE 2: PRUNED RPC + EXPLORER BURN/SSRF GUARDS, WAL LOCKS & HOT-RELOAD
# ==============================================================================
def run_stage_2_pruned_sync_sqlite_and_hot_reload():
    with _temp_dir_ctx() as tmp_d:
        rpc_srv = exp_srv = node = node_exp = db_rw = db_ro = bank = None
        try:
            nah_db_p = os.path.join(tmp_d, "nah_core_pruned.sqlite")
            cookie_p = os.path.join(tmp_d, ".cookie")
            _write_text(cookie_p, "nahop:pruned_rpc_secret_v80\n")
            if os.name == "posix":
                os.chmod(cookie_p, 0o600)

            w_user = TestWallet("pruned_user")
            preimage32 = _det_bytes32("pruned_htlc_preimage")
            ph32 = sha256(preimage32)
            parent_txid = _det_bytes32("pruned_htlc_parent").hex()
            htlc_vout = 1

            leaf_dummy = b"\x51"
            spend_ins = [(parent_txid, htlc_vout, 800, w_user.spk, 1)]
            spend_outs = [(546, w_user.spk)]
            sh_tap = compute_tapscript_sighash(2, spend_ins, spend_outs, 0, leaf_dummy, 0)
            spend_sig = schnorr_sign(sh_tap, w_user.priv32)
            spend_txid, spend_raw_hex = serialize_tx(
                2, spend_ins, spend_outs, [[spend_sig, preimage32, leaf_dummy, b"\xc0" + w_user.pubkey32]], 0
            )
            hinted_txid, hinted_raw_hex = serialize_tx(
                2, [(_det_bytes32("hint_prev_s2").hex(), 0, 1_000, w_user.spk, 0xFFFFFFFD)],
                [(600, w_user.spk)], [[b"\x11" * 64]], 0,
            )
            old_spent_txid = _det_bytes32("old_pruned_spent_s2").hex()
            vout4_txid = _det_bytes32("vout4_only_s2").hex()
            bhash_949800 = sha256d(b"block_949800").hex()
            bhash_950005 = sha256d(b"block_950005").hex()
            bhash_950010 = sha256d(b"block_950010").hex()
            raw_block_950010 = ("00" * 80) + "01" + spend_raw_hex
            unspent_txid = _det_bytes32("pruned_unspent_nah").hex()

            with contextlib.closing(sqlite3.connect(nah_db_p)) as nconn:
                with contextlib.closing(nconn.cursor()) as ncur:
                    ncur.executescript(f"""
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

            exp_auth = "Basic " + base64.b64encode(b"nahop:pruned_rpc_secret_v80").decode("ascii")
            rpc_methods = []
            height_by_hash = {
                bhash_950010: 950010,
                bhash_950005: 950005,
                bhash_949800: 949800,
            }
            hash_by_height = {v: k for k, v in height_by_hash.items()}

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
                    m, p = req["method"], (req.get("params") or [])
                    rpc_methods.append(m)
                    res, err = None, None

                    if m == "getblockchaininfo":
                        res = {"blocks": 950010, "headers": 950010, "initialblockdownload": False}
                    elif m == "getmempoolinfo":
                        res = {"mempoolminfee": "0.00001000", "minrelaytxfee": "0.00000100"}
                    elif m == "estimatesmartfee":
                        res = {"feerate": "0.00002500"}
                    elif m == "getblockhash":
                        h = int(p[0])
                        res = hash_by_height.get(h, sha256d(str(h).encode()).hex())
                    elif m == "getblockheader":
                        res = {"height": height_by_hash.get(str(p[0]).lower(), 950005)}
                    elif m == "getblock":
                        if str(p[0]).lower() == bhash_950010:
                            res = raw_block_950010
                        else:
                            err = {"code": -1, "message": "Block pruned"}
                    elif m == "gettxout":
                        tx_q, vo_q = str(p[0]).lower(), int(p[1])
                        if tx_q == unspent_txid and vo_q == 1:
                            res = {
                                "value": "0.00000330", "confirmations": 6, "bestblock": bhash_950010,
                                "scriptPubKey": {"hex": w_user.spk.hex(), "address": w_user.address},
                            }
                        elif tx_q == old_spent_txid and vo_q == 2:
                            res = {
                                "value": "0.00002000", "confirmations": 211, "bestblock": bhash_950010,
                                "scriptPubKey": {"hex": w_user.spk.hex(), "address": w_user.address},
                            }
                        elif tx_q == vout4_txid and vo_q == 4:
                            res = {
                                "value": "0.00000240", "confirmations": 200, "bestblock": bhash_950010,
                                "scriptPubKey": {"hex": w_user.spk.hex(), "address": w_user.address},
                            }
                    elif m == "getrawtransaction":
                        tx_q = str(p[0]).lower()
                        verbose_q = bool(p[1]) if len(p) >= 2 else False
                        bh_q = str(p[2]).lower() if len(p) >= 3 else ""
                        if bh_q == bhash_950010 and tx_q == spend_txid:
                            res = (
                                {"txid": spend_txid, "confirmations": 1, "blockhash": bhash_950010}
                                if verbose_q else spend_raw_hex
                            )
                        elif bh_q == bhash_950005 and tx_q == hinted_txid:
                            res = (
                                {"txid": hinted_txid, "confirmations": 6, "blockhash": bhash_950005}
                                if verbose_q else hinted_raw_hex
                            )
                        else:
                            err = {"code": -5, "message": "No such mempool transaction. Use -txindex or provide a block hash."}
                    elif m == "getrawmempool":
                        res = []
                    elif m == "getmempoolentry":
                        err = {"code": -5, "message": "Transaction not in mempool"}
                    elif m == "scantxoutset":
                        res = {
                            "success": True,
                            "bestblock": bhash_950010,
                            "unspents": [{"txid": unspent_txid, "vout": 1, "amount": "0.00000330", "height": 950005}],
                        }

                    body = json.dumps({"result": res, "error": err, "id": req.get("id")}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            rpc_srv = http.server.HTTPServer(("127.0.0.1", 0), _PrunedRpcHandler)
            threading.Thread(target=rpc_srv.serve_forever, daemon=True).start()

            cfg_sov = StationConfig(
                station_db_path=os.path.join(tmp_d, "station_s2.sqlite"),
                station_key_path=os.path.join(tmp_d, "station_s2.key"),
                nah_core_db=nah_db_p,
                btc_rpc_url=f"http://127.0.0.1:{rpc_srv.server_port}",
                btc_rpc_cookie=cookie_p,
                explorer_api="none",
                fallback_mempool_api="none",
                cold_address=TestWallet("cold_s2").address,
            )
            node = StationNodeClient(cfg_sov)
            assert node.sync_mode == "SOVEREIGN_NODE"
            st_sync = node.get_sync_state()
            assert st_sync["synced"] and st_sync["effective_tip"] == 950010

            coins = node.list_verified_wallet_coins(w_user.address)
            assert len(coins["nah_coins"]) == 1 and coins["nah_coins"][0]["nah_amount"] == 500_000_000

            # Block-hash-keyed scantxoutset cache (0 repeat scans at same tip) + non-blocking SCAN_BUSY guard
            rpc_methods.clear()
            assert len(node.list_verified_wallet_coins(w_user.address)["nah_coins"]) == 1
            assert "scantxoutset" not in rpc_methods

            fresh_scan_w = TestWallet("scan_busy_s2")
            with node._local_rpc._scan_rpc_lock:
                assert len(node.list_verified_wallet_coins(w_user.address)["nah_coins"]) == 1
                _assert_raises_value_error(
                    lambda: node.list_verified_wallet_coins(fresh_scan_w.address),
                    "coin scan is currently busy",
                )

            # Sovereign cross-DB fork-hash lock: 1-block fork mismatch must fail closed (synced=False)
            with contextlib.closing(sqlite3.connect(nah_db_p)) as nconn:
                nconn.execute(
                    "UPDATE indexed_blocks SET block_hash = ? WHERE height = 950010",
                    (sha256d(b"stale_fork_950010").hex(),),
                )
                nconn.commit()
            assert not node.get_sync_state(force_refresh=True)["synced"]
            assert node.resolve_confirmed_outpoint_nah(old_spent_txid, 2, block_height=950008) == (0, False)
            with contextlib.closing(sqlite3.connect(nah_db_p)) as nconn:
                nconn.execute("UPDATE indexed_blocks SET block_hash = ? WHERE height = 950010", (bhash_950010,))
                nconn.commit()
            assert node.get_sync_state(force_refresh=True)["synced"]

            # vout 4 gettxout height probe (catches 4-output commitment P2A anchors > 48 blocks old)
            st_vo4 = node.get_tx_status(vout4_txid)
            assert st_vo4["seen"] and st_vo4["confirmed"] and st_vo4["confirmations"] == 200

            sp_info = node.get_outpoint_spend(parent_txid, htlc_vout)
            assert sp_info["spent"] and sp_info["confirmed"] and sp_info["spending_txid"] == spend_txid
            rec_raw = node.get_raw_tx_hex(spend_txid, height_hint=sp_info["block_height"])
            assert extract_preimage_from_htlc_spend_tx(rec_raw, parent_txid, htlc_vout, ph32) == preimage32

            rpc_methods.clear()
            assert node.get_raw_tx_hex(hinted_txid, height_hint=950005) == hinted_raw_hex
            assert "getblock" not in rpc_methods

            assert node.resolve_confirmed_outpoint_nah(old_spent_txid, 1, block_height=949800) == (0, False)
            assert node.verify_spent_deposit_confirmed(old_spent_txid, 1, 500_000, 950010) == "UNKNOWN_NAH"
            assert node.verify_spent_deposit_confirmed(
                old_spent_txid, 2, 0, 950010, max_confirmations=100
            ) == "TOO_OLD"
            assert node.resolve_confirmed_outpoint_nah(old_spent_txid, 2, block_height=949800) == (0, True)

            # 2. DNS-pinned Cloud Explorer burn-guard (paginated vs authoritative) & redirect-SSRF defense
            nah_exp_txid, nah_exp_hex = serialize_tx(
                2, [(_det_bytes32("exp_nah_prev").hex(), 0, 2_000, w_user.spk, 0xFFFFFFFD)],
                [(0, build_nah_runestone_spk([(750_000, 1)], 2)), (546, w_user.spk)], [[b"\x33" * 64]], 0,
            )
            exp_mode = {"paginated": True, "status_404": False, "redirect_ssrf": False}

            class _ExplorerTestHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    return

                def _reply(self, code, body_str, ctype="application/json", location=""):
                    self.close_connection = True
                    raw = body_str.encode("utf-8")
                    self.send_response(code)
                    if location:
                        self.send_header("Location", location)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)

                def do_GET(self):
                    p = self.path.split("?", 1)[0]
                    if p == "/blocks/tip/height":
                        if exp_mode["redirect_ssrf"]:
                            self._reply(302, "", "text/plain", location="https://169.254.169.254/latest/meta-data")
                        else:
                            self._reply(200, "950020", "text/plain")
                    elif p == "/nah/status":
                        if exp_mode["status_404"]:
                            self._reply(404, "{}")
                        else:
                            self._reply(200, json.dumps({"nah_tip": 950020}))
                    elif p == f"/address/{w_user.address}/utxo":
                        self._reply(200, json.dumps([
                            {"txid": hinted_txid, "vout": 0, "value": 5_000, "status": {"confirmed": True, "block_height": 950015}},
                            {"txid": nah_exp_txid, "vout": 1, "value": 546, "status": {"confirmed": True, "block_height": 950015}},
                        ]))
                    elif p == f"/nah/utxos/{w_user.address}":
                        if exp_mode["paginated"]:
                            self._reply(200, json.dumps({"utxos": [], "has_more": True}))
                        else:
                            self._reply(200, json.dumps({"utxos": [
                                {"txid": nah_exp_txid, "vout": 1, "nah_amount": 750_000, "block_height": 950015}
                            ]}))
                    elif p == f"/tx/{hinted_txid}/hex":
                        self._reply(200, hinted_raw_hex, "text/plain")
                    elif p == f"/tx/{nah_exp_txid}/hex":
                        self._reply(200, nah_exp_hex, "text/plain")
                    else:
                        self._reply(404, "{}")

            exp_srv = http.server.HTTPServer(("127.0.0.1", 0), _ExplorerTestHandler)
            threading.Thread(target=exp_srv.serve_forever, daemon=True).start()
            cfg_exp = StationConfig(
                station_db_path=":memory:",
                nah_core_db="none", btc_rpc_url="none",
                explorer_api=f"http://127.0.0.1:{exp_srv.server_port}",
                fallback_mempool_api="none",
                cold_address=TestWallet("cold_exp_s2").address,
            )
            node_exp = StationNodeClient(cfg_exp)
            assert node_exp.sync_mode == "CLOUD_EXPLORER"

            coins_pag = node_exp.list_verified_wallet_coins(w_user.address)
            assert coins_pag["btc_fee_coins"] == [] and coins_pag["nah_coins"] == []

            exp_mode["paginated"] = False
            coins_auth = node_exp.list_verified_wallet_coins(w_user.address)
            assert len(coins_auth["nah_coins"]) == 1 and coins_auth["nah_coins"][0]["nah_amount"] == 750_000
            assert len(coins_auth["btc_fee_coins"]) == 1 and coins_auth["btc_fee_coins"][0]["txid"] == hinted_txid

            exp_mode["status_404"] = True
            assert not node_exp.get_sync_state(force_refresh=True)["synced"]
            exp_mode["status_404"] = False
            exp_mode["redirect_ssrf"] = True
            assert not node_exp.get_sync_state(force_refresh=True)["synced"]

            # 3. StationDB WAL concurrency, O(1) total_pocket_nah_balance triggers & exclusive lock
            db_rw = StationDB(cfg_sov.station_db_path, cfg=cfg_sov)
            with db_rw.write_tx() as wcur:
                db_rw.credit_pocket_balance_db(wcur, w_user.address, 250_000, cfg_sov, unix_ts())
                db_rw.credit_pocket_balance_db(wcur, fresh_scan_w.address, 150_000, cfg_sov, unix_ts())
                db_rw.debit_pocket_balance_db(wcur, w_user.address, 250_000, cfg_sov, unix_ts())
            _assert_o1_pocket_metrics_parity(db_rw)
            db_ro = StationDB(cfg_sov.station_db_path, read_only=True, cfg=cfg_sov)
            with db_ro.read_cursor() as rcur:
                assert db_ro.pocket_balance_ro(rcur, fresh_scan_w.address) == 150_000
                assert db_ro.total_pocket_liabilities(rcur) == 150_000
            open_readonly_sqlite_conn(cfg_sov.station_db_path).close()
            if os.name == "posix":
                _assert_raises_value_error(lambda: StationDB(cfg_sov.station_db_path, cfg=cfg_sov))
            _close_all(db_ro, db_rw)
            db_ro = db_rw = None

            # 4. Zero-restart 20s nah_station.env hot-reload & invalid-edit resilience
            env_p = os.path.join(tmp_d, "nah_station.env")
            _write_text(env_p, render_station_env_text(cfg_sov))

            loaded_cfg = load_station_config(env_p)
            chain = FakeTimechain()
            bank = StationBank(
                loaded_cfg, db=StationDB(":memory:", cfg=loaded_cfg),
                node=MockNodeClient(chain, cfg=loaded_cfg, sync_mode="SOVEREIGN_NODE"),
                master32=_det_bytes32("hot_reload_master"), start_daemons=False,
                env_path=env_p, config_loader=reload_station_config, quiet=True,
            )
            assert bank.cfg.send_fee_ppm == 1

            updated_txt = render_station_env_text(loaded_cfg).replace("SEND_FEE_PPM=1", "SEND_FEE_PPM=25").replace(
                "STATION_PUBLIC_URL=", "STATION_PUBLIC_URL=https://hot-reload.example"
            )
            time.sleep(0.02)
            _write_text(env_p, updated_txt)
            hr_ok = bank.worker.check_hot_reload(force=False)
            assert hr_ok["reloaded"] and bank.cfg.send_fee_ppm == 25
            assert bank.cfg.public_url == "https://hot-reload.example"
            assert bank.db._por_tree.public_url == "https://hot-reload.example"

            time.sleep(0.02)
            _write_text(env_p, updated_txt.replace("SEND_FEE_PPM=25", "SEND_FEE_PPM=99999999"))
            assert not bank.worker.check_hot_reload(force=False)["reloaded"] and bank.cfg.send_fee_ppm == 25
        finally:
            _close_all(bank, db_ro, db_rw, node_exp, node)
            _shutdown_server(exp_srv)
            _shutdown_server(rpc_srv)


# ==============================================================================
# STAGE 3: POCKETS, DEPOSIT ANTI-REPLAY/CAPS, HTLCS & BITCOIN L1 WITHDRAWALS
# ==============================================================================
def run_stage_3_pockets_deposits_htlcs_and_withdrawals():
    chain = FakeTimechain(initial_tip=950_100)
    bank, _ = _make_test_bank(chain, "s3", public_url="https://station-s3.example")
    try:
        _seed_station_vault(chain, bank, nah_amount=100_000_000_000, sat_amount=96_000)
        alice, bob = TestWallet("alice_s3"), TestWallet("bob_s3")

        # 1. 0-second confirmed deposit + idempotent replay + MAX_POCKET_NAHS deposit cap enforcement
        dep_res, dep_req = _deposit_to_pocket_helper(chain, bank, alice, 10_000_000)
        assert dep_res["deposit"]["status"] == "CREDITED" and dep_res["pocket_sync"]["pocket_nahs"] == 10_000_000
        dep_replay = bank.register_pocket_deposit(dep_req)
        assert dep_replay["already_registered"] and dep_replay["pocket_sync"]["pocket_nahs"] == 10_000_000

        over_cap_amt = int(bank.cfg.max_pocket_nahs)
        _assert_raises_value_error(
            lambda: _deposit_to_pocket_helper(chain, bank, alice, over_cap_amt),
            "cannot exceed",
        )

        # 2. 0-conf mempool deposit -> 3-conf worker healer promotion & O(1) PoR parity
        d0_res, _ = _deposit_to_pocket_helper(chain, bank, alice, 5_000_000, broadcast=False)
        assert d0_res["deposit"]["status"] == "CONFIRMING_L1" and d0_res["pocket_sync"]["pocket_nahs"] == 10_000_000
        _mine_and_settle(chain, bank, 3)
        st_alice = bank.get_wallet_state(alice.address)
        assert st_alice["pocket_sync"]["pocket_nahs"] == 15_000_000
        _assert_o1_pocket_metrics_parity(bank.db)
        assert verify_por_merkle_sum_proof(
            st_alice["por_proof"], alice.address, bank.channel_pubkey32,
            bank.vault_address, expected_liability_nah=15_000_000,
            require_vault_bind=True, public_url="https://station-s3.example",
        )

        # 3. Instant Pocket send + signed receipt + 2-nah full-sweep dust absorption
        send_res = bank.send_pocket_payment(alice.pocket_send_req(bank, bob.address, 1_000_002, 2, auth_nonce=1))
        assert verify_payment_receipt(send_res["receipt"], bank.channel_pubkey32)
        assert send_res["recipient_balance_nah"] == 1_000_002

        bob_bounds = bank.get_wallet_state(bob.address)["pocket_bounds"]
        assert bob_bounds["full_sweep_send_nah"] == 1_000_000 and bob_bounds["full_sweep_fee_nah"] == 2
        sw_res = bank.send_pocket_payment(bob.pocket_send_req(bank, alice.address, 1_000_000, 2, auth_nonce=1))
        assert sw_res["sender_balance_nah"] == 0
        _assert_o1_pocket_metrics_parity(bank.db)

        # 4. Self-HTLC rejection + Pocket HTLC offer & preimage claim
        pre32 = _det_bytes32("pocket_htlc_pre")
        ph_hex = sha256(pre32).hex()
        up_cltv = chain.tip + 1_440
        _assert_raises_value_error(
            lambda: bank.offer_pocket_htlc(
                alice.pocket_htlc_offer_req(bank, alice.address, 500_000, 1, ph_hex, up_cltv)
            ),
            "must be different",
        )
        h_off = bank.offer_pocket_htlc(alice.pocket_htlc_offer_req(bank, bob.address, 500_000, 1, ph_hex, up_cltv))
        assert h_off["route_status"] == "DOWNSTREAM_LOCKED" and "lock_ack" in h_off
        _assert_o1_pocket_metrics_parity(bank.db)

        h_clm = bank.claim_pocket_htlc(bob.pocket_htlc_claim_req(bank, ph_hex, pre32))
        assert h_clm["pocket_sync"]["pocket_nahs"] == 500_000
        _assert_o1_pocket_metrics_parity(bank.db)

        # 5. Runestone burn-guard + standard withdrawal 0-conf isolation + evicted rollback
        nah_tainted_coin = chain.fund_address(alice.address, 5_000, nah_amount=10_000, confirm_blocks=3)
        a_nonce = _next_nonce(bank, alice)
        _assert_raises_value_error(
            lambda: bank.prepare_pocket_withdrawal(
                alice.withdraw_prep_req(bank, 1_000_000, 500, [nah_tainted_coin["outpoint"]], auth_nonce=a_nonce)
            ),
            "carries",
        )

        pure_btc = chain.fund_address(alice.address, 5_000, nah_amount=0, confirm_blocks=3)
        w_prep = bank.prepare_pocket_withdrawal(
            alice.withdraw_prep_req(bank, 2_000_000, 600, [pure_btc["outpoint"]], auth_nonce=a_nonce)
        )
        u_sigs = [schnorr_sign(bytes.fromhex(sh), alice.priv32).hex() for sh in w_prep["sighashes_user"]]
        w_conf = bank.confirm_pocket_withdrawal(alice.auth_action(
            bank, "withdraw_conf", w_prep["withdrawal_id"], w_prep["txid"],
            extra={"withdrawal_id": w_prep["withdrawal_id"], "user_sat_sigs_hex": u_sigs},
        ))
        assert w_conf["status"] == "COMPLETED"
        bal_after_w = w_conf["pocket_sync"]["pocket_nahs"]

        with bank.db.read_cursor() as rcur:
            w_chg_rows = rcur.execute(
                "SELECT outpoint, confirmed_l1, trusted_internal FROM vault_utxos WHERE origin_id = ?",
                (w_prep["withdrawal_id"],),
            ).fetchall()
            assert w_chg_rows and all(int(r[1]) == 0 and int(r[2]) == 0 for r in w_chg_rows)
            spendable_ops = {r["outpoint"] for r in bank.db.query_unlocked_vault_nah_ro(rcur, unix_ts())}
            assert all(r[0] not in spendable_ops for r in w_chg_rows)
        assert bank.get_station_info()["proof_of_reserves_solvent"] is True

        assert chain.evict_mempool_tx(w_conf["txid"])
        _, _, conflict_hex = alice.build_l1_payment_tx(pure_btc, bob.spk, 4_000, dest_nah=0, fee_sats=300)
        assert chain.accept_tx(conflict_hex)["accepted"]
        _mine_and_settle(chain, bank, 3, now_ts=unix_ts() + 120)
        assert _pocket_nahs(bank, alice) == bal_after_w + 2_000_000

        # 6. Day-31 Pruned Vault-Change Deposit Replay Attack Defense + >1,008-Block Spent Deposit Cap
        pure_btc2 = chain.fund_address(alice.address, 5_000, nah_amount=0, confirm_blocks=3)
        w2_prep = bank.prepare_pocket_withdrawal(
            alice.withdraw_prep_req(bank, 1_000_000, 600, [pure_btc2["outpoint"]])
        )
        u_sigs2 = [schnorr_sign(bytes.fromhex(sh), alice.priv32).hex() for sh in w2_prep["sighashes_user"]]
        w2_conf = bank.confirm_pocket_withdrawal(alice.auth_action(
            bank, "withdraw_conf", w2_prep["withdrawal_id"], w2_prep["txid"],
            extra={"withdrawal_id": w2_prep["withdrawal_id"], "user_sat_sigs_hex": u_sigs2},
        ))
        _mine_and_settle(chain, bank, 3)

        # Simulate Day-31 ledger pruning of the confirmed withdrawal & spent_outpoints
        with bank.db.write_tx() as cur:
            cur.execute("DELETE FROM pending_withdrawals WHERE withdrawal_id = ?", (w2_prep["withdrawal_id"],))
            cur.execute("DELETE FROM transfers WHERE transfer_id = ?", (w2_prep["withdrawal_id"],))
            cur.execute("DELETE FROM spent_outpoints")
        v_chg_vo, v_chg_nah = next(
            (vo, amt) for vo, amt in chain.txs[w2_conf["txid"]]["out_nah"].items() if vo != 1 and amt > 0
        )
        replay_req = alice.auth_action(
            bank, "pocket_deposit", alice.address, f"{w2_conf['txid']}:{v_chg_vo}", v_chg_nah,
            extra={
                "depositor_address": alice.address, "vout": v_chg_vo,
                "amount_nah": v_chg_nah, "raw_tx_hex": w2_conf["raw_tx_hex"],
            },
        )
        _assert_raises_value_error(
            lambda: bank.register_pocket_deposit(replay_req),
            "belongs to the Station Vault",
        )

        old_dep_coin = chain.fund_address(alice.address, 2_000, nah_amount=200_000, confirm_blocks=3)
        old_txid, old_vo, old_hex = alice.build_l1_payment_tx(
            old_dep_coin, p2tr_spk(bank.vault_pubkey32), INTERNAL_CARRIER_SATS, dest_nah=200_000, fee_sats=300
        )
        assert chain.accept_tx(old_hex)["accepted"]
        chain.mine_blocks(3)
        _, consol_hex = _sign_single_input_tx(
            {"txid": old_txid, "vout": old_vo, "sats_value": INTERNAL_CARRIER_SATS},
            p2tr_spk(bank.vault_pubkey32), bank._vault_priv32,
            [(0, build_nah_runestone_spk([(200_000, 1)], 2)), (INTERNAL_CARRIER_SATS, p2tr_spk(bank.vault_pubkey32))],
        )
        assert chain.accept_tx(consol_hex)["accepted"]
        chain.mine_blocks(MAX_SPENT_DEPOSIT_REGISTER_CONFS + 5)
        old_dep_req = alice.auth_action(
            bank, "pocket_deposit", alice.address, f"{old_txid}:{old_vo}", 200_000,
            extra={"depositor_address": alice.address, "vout": old_vo, "amount_nah": 200_000, "raw_tx_hex": old_hex},
        )
        _assert_raises_value_error(
            lambda: bank.register_pocket_deposit(old_dep_req),
            "recovery window",
        )

        # 7. 1-round zero-BTC sponsored withdrawal + 300s anti-pinning expiry cooldown
        q_spons = bank.quote_operation({"rail": "SPONSORED_WITHDRAW", "amount_nah": 200_000})
        assert q_spons["sponsored_withdraw"]["available"]
        max_f = int(q_spons["sponsored_withdraw"]["sponsored_fee_nah"])
        b_nonce = _next_nonce(bank, bob)
        sp_res = bank.execute_sponsored_withdrawal(bob.auth_action(
            bank, "withdraw_spons", bob.address, 200_000, max_f, b_nonce,
            extra={"user_address": bob.address, "amount_nah": 200_000, "max_sponsored_fee_nah": max_f, "auth_nonce": b_nonce},
        ))
        assert sp_res["status"] == "COMPLETED"
        chain.mine_blocks(3)
        assert len(bank.get_wallet_coins(bob.address)["nah_coins"]) == 1

        assert EXPIRED_PREP_COOLDOWN_SECONDS == 300
        erin = TestWallet("erin_s3")
        _deposit_to_pocket_helper(chain, bank, erin, 1_000_000)
        e_btc = chain.fund_address(erin.address, 5_000, nah_amount=0, confirm_blocks=3)
        w_prep_e = bank.prepare_pocket_withdrawal(
            erin.withdraw_prep_req(bank, 500_000, 500, [e_btc["outpoint"]])
        )
        bank.db.sweep_expired_locks_committed(
            int(w_prep_e["expires_at"]) + 1,
            dual_lock_sec=bank.cfg.prep_lock_seconds, cfg=bank.cfg,
        )
        assert bank.get_wallet_state(erin.address)["withdraw_cooldown_remaining_sec"] >= 300
        _assert_raises_value_error(
            lambda: bank.prepare_pocket_withdrawal(
                erin.withdraw_prep_req(bank, 500_000, 500, [e_btc["outpoint"]])
            ),
            "Account cooldown active",
        )
    finally:
        bank.close()


# ==============================================================================
# STAGE 4: 2-OF-2 MUSIG2 ACCOUNTS & STATIONGUARD BREACH / 1P1C / CSV / REORGS
# ==============================================================================
def _build_dual_open_prep_req(bank, wallet, u_coin, user_nah, grant_nah, funding_sats=10_000, fee_sats=800):
    rev0_sec, rev0_pub = wallet.next_rev_pair()
    sec_u, pub_u, sec_s, pub_s = wallet.gen_dual_nonces(
        bank.channel_pubkey32, _det_bytes32("n1"), _det_bytes32("n2")
    )
    req = wallet.auth_action(
        bank, "open_prep", wallet.address, user_nah, grant_nah, funding_sats,
        f"{fee_sats}|{u_coin['outpoint']}", rev0_pub, pub_u, pub_s,
        extra={
            "user_address": wallet.address, "user_nah": user_nah, "inbound_grant_nah": grant_nah,
            "funding_sats": funding_sats, "fee_sats": fee_sats,
            "user_funding_outpoints": [u_coin["outpoint"]],
            "initial_user_revocation_pubkey_hex": rev0_pub.hex(),
            "user_pubnonce_tx_user_hex": pub_u.hex(),
            "user_pubnonce_tx_station_hex": pub_s.hex(),
        },
    )
    return req, rev0_sec, sec_u, sec_s


def _confirm_prepared_dual_open(bank, wallet, prep, sec_u, sec_s):
    sig_u64, s_u_txs = wallet.cosign_state0_open(bank, prep, sec_u, sec_s)
    u_sigs = [schnorr_sign(bytes.fromhex(sh), wallet.priv32).hex() for sh in prep["dual_funding_tx"]["sighashes_user"]]
    cid = prep["channel_id"]
    s_hex = scalar_hex32(s_u_txs)
    conf = bank.confirm_channel_open(wallet.auth_action(
        bank, "open_conf", cid, sig_u64, s_hex,
        extra={
            "channel_id": cid,
            "signed_tx_user_sig64_hex": sig_u64.hex(),
            "user_partial_sig_tx_station_hex": s_hex,
            "user_funding_sigs_hex": u_sigs,
        },
    ))
    assert conf["status"] == "CONFIRMING_L1"
    return cid, sig_u64, conf


def _open_dual_channel_helper(
    chain, bank, wallet, user_nah, grant_nah, funding_sats=10_000, fee_sats=800, *, confirm_l1=True
):
    u_coin = chain.fund_address(wallet.address, funding_sats + 5_000, nah_amount=user_nah, confirm_blocks=3)
    req, rev0_sec, sec_u, sec_s = _build_dual_open_prep_req(
        bank, wallet, u_coin, user_nah, grant_nah, funding_sats=funding_sats, fee_sats=fee_sats
    )
    prep = bank.prepare_channel_open(req)
    cid, sig_u64, _ = _confirm_prepared_dual_open(bank, wallet, prep, sec_u, sec_s)
    if confirm_l1:
        _mine_and_settle(chain, bank, 3)
    return cid, rev0_sec, prep["state0"]["tx_user"]["unsigned_hex"], sig_u64


def _assemble_signed_tx_user0(wallet, bank, txu0_unsigned, sig_u0, funding_sats=10_000):
    p0 = parse_raw_segwit_tx(txu0_unsigned, consensus_permissive=True)
    _, f_spk, _ = derive_2of2_funding_output(wallet.pubkey32, bank.channel_pubkey32)
    return serialize_tx(
        TRUC_TX_VERSION,
        [(p0["inputs"][0][0], p0["inputs"][0][1], int(funding_sats), f_spk, 0xFFFFFFFD)],
        p0["outputs"], [[sig_u0]], 0,
    )


def run_stage_4_channels_musig2_and_guard_sweeps():
    chain = FakeTimechain(initial_tip=950_200)
    bank, _ = _make_test_bank(chain, "s4")
    try:
        _seed_station_vault(chain, bank, nah_amount=100_000_000_000, sat_amount=96_000)
        alice, merchant = TestWallet("alice_s4"), TestWallet("merchant_s4")

        # 1. Dual-funded open -> off-chain pay (tx_station sig omitted!) -> Backup -> 0-conf Breach Isolation
        cid_a, rev0_sec_a, txu0_unsigned, sig_u0 = _open_dual_channel_helper(
            chain, bank, alice, user_nah=20_000_000, grant_nah=20_000_000
        )
        _, revoked_txu0_hex = _assemble_signed_tx_user0(alice, bank, txu0_unsigned, sig_u0)

        _, rev1_pub_a = alice.next_rev_pair()
        step1 = alice.cosign_channel_step(
            bank, cid_a, rev0_sec_a, rev1_pub_a,
            20_000_000 - 5_000_005, 20_000_000 + 5_000_005,
        )
        pay_res = bank.pay_from_channel_to_pocket(alice.auth_action(
            bank, "ch_pay", cid_a, merchant.address, 5_000_000, 5,
            extra={**step1, "recipient_address": merchant.address, "amount_nah": 5_000_000, "signed_fee_nah": 5},
        ))
        assert pay_res["state_num"] == 1 and _pocket_nahs(bank, merchant) == 5_000_000
        assert "station_partial_sig_hex" not in pay_res["tx_station"]

        bkp = bank.export_channel_backups(alice.auth_action(
            bank, "backups", alice.address, extra={"user_address": alice.address}
        ))
        assert bkp["channel_count"] == 1
        st_rev0_sec, _ = derive_station_rev_pair(bank._rev_seed32, cid_a, 0)
        assert recover_shachain_revocation_secret(
            bkp["channels"][0]["station_revocation_history"], 0
        ) == st_rev0_sec

        with bank.db.read_cursor() as rcur:
            eff_v_before = bank.db.effective_vault_nah(rcur, unix_ts(), bank.cfg.prep_lock_seconds)
        assert chain.accept_tx(revoked_txu0_hex)["accepted"]
        assert bank.guard.run_cycle()["actions"] == 1

        with bank.db.read_cursor() as rcur:
            b_rows = rcur.execute(
                "SELECT outpoint, confirmed_l1, trusted_internal FROM vault_utxos WHERE origin_id IN (?, ?)",
                (f"bdir_{cid_a}", f"pen_{cid_a}_0"),
            ).fetchall()
            assert len(b_rows) == 2 and all(int(r[1]) == 0 and int(r[2]) == 0 for r in b_rows)
            assert bank.db.effective_vault_nah(rcur, unix_ts(), bank.cfg.prep_lock_seconds) == eff_v_before

        _mine_and_settle(chain, bank, 3, guard=True)
        assert _channel_row_ro(bank, cid_a)["status"] == "BREACH_CONFIRMED"
        with bank.db.read_cursor() as rcur:
            assert bank.db.effective_vault_nah(rcur, unix_ts(), bank.cfg.prep_lock_seconds) == eff_v_before + 40_000_000

        # 2. 2-of-2 HTLC deadline -> proactive force-close + 1P1C + 36-block holder CSV + 1,008-block CSV sweep
        bob = TestWallet("bob_s4")
        cid_b, rev0_sec_b, _, _ = _open_dual_channel_helper(
            chain, bank, bob, user_nah=30_000_000, grant_nah=10_000_000
        )
        pre_g = _det_bytes32("guard_htlc_pre")
        ph_g = sha256(pre_g)
        up_cltv_g = chain.tip + 1_440
        _, rev1_pub_b = bob.next_rev_pair()
        step_h = bob.cosign_channel_step(
            bank, cid_b, rev0_sec_b, rev1_pub_b,
            30_000_000 - 4_000_004, 10_000_000,
            htlc={"direction": "USER_TO_STATION", "amount_nah": 4_000_004, "payment_hash_hex": ph_g.hex(), "cltv_expiry": up_cltv_g},
        )
        bank.offer_channel_htlc(bob.auth_action(
            bank, "ch_htlc_offer", cid_b, merchant.address, 4_000_000, 4, ph_g.hex(), up_cltv_g,
            extra={
                **step_h, "recipient_address": merchant.address, "amount_nah": 4_000_000,
                "signed_fee_nah": 4, "payment_hash_hex": ph_g.hex(), "cltv_expiry": up_cltv_g,
            },
        ))
        bank.claim_pocket_htlc(merchant.pocket_htlc_claim_req(bank, ph_g.hex(), pre_g))

        chain.tip = up_cltv_g - HTLC_STATION_BROADCAST_LEAD_BLOCKS
        assert bank.guard.run_cycle()["actions"] == 1
        _mine_and_settle(chain, bank, 1, guard=True, worker=False)
        assert _channel_row_ro(bank, cid_b)["htlc_swept_txid"] == ""
        _mine_and_settle(chain, bank, HTLC_HOLDER_CSV_BLOCKS - 1, guard=True, worker=False)
        assert _channel_row_ro(bank, cid_b)["htlc_swept_txid"] != ""
        _mine_and_settle(chain, bank, CSV_EXIT_BLOCKS - HTLC_HOLDER_CSV_BLOCKS, guard=True, worker=False)
        _mine_and_settle(chain, bank, 3, guard=True)
        ch_b_row = _channel_row_ro(bank, cid_b)
        assert ch_b_row["status"] == "FORCE_CLOSED" and int(ch_b_row["closing_sat_reconciled"]) == 1

        # 3. Mutual close + 2h reorg demotion + 0-fee deposit refund + unknown spender close safety
        carol = TestWallet("carol_s4")
        cid_c, _, _, _ = _open_dual_channel_helper(
            chain, bank, carol, user_nah=15_000_000, grant_nah=10_000_000
        )
        c_prep = bank.prepare_cooperative_close(carol.auth_action(
            bank, "close_prep", cid_c, 500, extra={"channel_id": cid_c, "fee_sats": 500}
        ))
        sid_c, s_c_hex = carol.cosign_single_sig_session(
            bank, "COOP_CLOSE", cid_c, c_prep["sighash_hex"], {"channel_id": cid_c}
        )
        c_conf = bank.confirm_cooperative_close(carol.auth_action(
            bank, "close_conf", cid_c, 500, s_c_hex,
            extra={"session_id": sid_c, "channel_id": cid_c, "fee_sats": 500, "user_partial_sig_hex": s_c_hex},
        ))
        assert c_conf["status"] == "COOP_CLOSING"
        _mine_and_settle(chain, bank, 3, guard=True, worker=False)
        assert _channel_row_ro(bank, cid_c)["status"] == "CLOSED"

        chain.reorg_unconfirm_tx(c_conf["closing_txid"])
        bank.guard.run_cycle()
        assert _channel_row_ro(bank, cid_c)["status"] == "COOP_CLOSING"
        _mine_and_settle(chain, bank, 3, guard=True, worker=False)

        dep_2of2 = bank.get_wallet_state(carol.address)["deposit_2of2_address"]
        ref_coin = chain.fund_address(dep_2of2, 10_000, nah_amount=1_000_000, confirm_blocks=3)
        assert len(bank.get_wallet_coins(carol.address, {"include_2of2_deposit": "true"})["refundable_2of2_coins"]) == 1
        ref_base = {"user_address": carol.address, "funding_address": dep_2of2, "funding_outpoint": ref_coin["outpoint"]}
        r_prep = bank.prepare_channel_refund(carol.auth_action(
            bank, "refund_prep", carol.address, dep_2of2, ref_coin["outpoint"], 400,
            extra={**ref_base, "fee_sats": 400},
        ))
        sid_r, s_r_hex = carol.cosign_single_sig_session(
            bank, "REFUND", r_prep["refund_id"], r_prep["sighash_hex"], ref_base
        )
        r_conf = bank.confirm_channel_refund(carol.auth_action(
            bank, "refund_conf", carol.address, dep_2of2, ref_coin["outpoint"], 400, s_r_hex,
            extra={**ref_base, "session_id": sid_r, "fee_sats": 400, "user_partial_sig_hex": s_r_hex},
        ))
        assert r_conf["broadcast_accepted"] and r_conf["refund_nah"] == 1_000_000
        assert _mine_and_settle(chain, bank, 3)["healed"] >= 1

        # 4. TRUC-Sibling-Rejected 0-Conf Breach Sweep Atomic Rollback (Zero Fee Ratchet / Zero Sat Leak)
        ida = TestWallet("ida_truc_s4")
        cid_i, rev0_sec_i, txu0_i_unsigned, sig_u0_i = _open_dual_channel_helper(
            chain, bank, ida, user_nah=20_000_000, grant_nah=10_000_000, funding_sats=3_000, fee_sats=600
        )
        txu0_i_txid, revoked_txu0_i_hex = _assemble_signed_tx_user0(
            ida, bank, txu0_i_unsigned, sig_u0_i, funding_sats=3_000
        )
        _, rev1_pub_i = ida.next_rev_pair()
        step_i1 = ida.cosign_channel_step(bank, cid_i, rev0_sec_i, rev1_pub_i, 14_999_995, 15_000_005)
        bank.pay_from_channel_to_pocket(ida.auth_action(
            bank, "ch_pay", cid_i, merchant.address, 5_000_000, 5,
            extra={**step_i1, "recipient_address": merchant.address, "amount_nah": 5_000_000, "signed_fee_nah": 5},
        ))

        usable_before_i = bank.get_station_info()["usable_sats"]
        chain.feerate_sat_vb = 12.0
        chain.reject_truc_child_for_parents.add(txu0_i_txid)
        try:
            assert chain.accept_tx(revoked_txu0_i_hex)["accepted"]
            bank.guard.run_cycle()
            bank.guard.run_cycle()
            with bank.db.read_cursor() as rcur:
                rev_i = dict(rcur.execute(
                    "SELECT * FROM revocations WHERE channel_id = ? AND state_num = 0", (cid_i,)
                ).fetchone())
            assert rev_i["swept_penalty_txid"] == "" and int(rev_i["last_fee_sats"]) == 0 and rev_i["extra_sat_outpoint"] == ""
            assert bank.get_station_info()["usable_sats"] == usable_before_i

            chain.mine_blocks(1)
            assert bank.guard.run_cycle()["actions"] == 1
        finally:
            chain.feerate_sat_vb = 2.0
            chain.reject_truc_child_for_parents.clear()
        _mine_and_settle(chain, bank, 3, guard=True)
        assert _channel_row_ro(bank, cid_i)["status"] == "BREACH_CONFIRMED"

        # 5. >200-Block Pruned Offline Breach Recovery & Unknown Funding Spender Safety
        heidi = TestWallet("heidi_pruned_s4")
        cid_h, rev0_sec_h, txu0_h_unsigned, sig_u0_h = _open_dual_channel_helper(
            chain, bank, heidi, user_nah=15_000_000, grant_nah=10_000_000
        )
        _, revoked_txu0_h_hex = _assemble_signed_tx_user0(heidi, bank, txu0_h_unsigned, sig_u0_h)
        _, rev1_pub_h = heidi.next_rev_pair()
        step_h1 = heidi.cosign_channel_step(bank, cid_h, rev0_sec_h, rev1_pub_h, 9_999_995, 15_000_005)
        bank.pay_from_channel_to_pocket(heidi.auth_action(
            bank, "ch_pay", cid_h, merchant.address, 5_000_000, 5,
            extra={**step_h1, "recipient_address": merchant.address, "amount_nah": 5_000_000, "signed_fee_nah": 5},
        ))
        ch_h_init = _channel_row_ro(bank, cid_h)
        h_f_op = f"{ch_h_init['funding_txid']}:{ch_h_init['funding_vout']}"
        assert chain.accept_tx(revoked_txu0_h_hex)["accepted"]
        chain.mine_blocks(200)
        chain.pruned_blind_outpoints.add(h_f_op)
        try:
            assert bank.guard.run_cycle()["actions"] == 1
            _mine_and_settle(chain, bank, 3, guard=True)
            assert _channel_row_ro(bank, cid_h)["status"] == "BREACH_CONFIRMED"
        finally:
            chain.pruned_blind_outpoints.discard(h_f_op)

        judy = TestWallet("judy_unk_s4")
        cid_j, _, _, _ = _open_dual_channel_helper(
            chain, bank, judy, user_nah=10_000_000, grant_nah=10_000_000
        )
        ch_j = _channel_row_ro(bank, cid_j)
        _, f_spk_j, _ = derive_2of2_funding_output(judy.pubkey32, bank.channel_pubkey32)
        unk_txid, unk_hex = serialize_tx(
            2, [(ch_j["funding_txid"], int(ch_j["funding_vout"]), int(ch_j["funding_sats"]), f_spk_j, 0xFFFFFFFD)],
            [
                (0, build_nah_runestone_spk([(10_000_000, 1), (10_000_000, 2)], 3)),
                (EXTERNAL_CARRIER_SATS, judy.spk),
                (INTERNAL_CARRIER_SATS, p2tr_spk(bank.vault_pubkey32)),
            ],
            [[b"\x44" * 64]], 0,
        )
        assert chain.accept_tx(unk_hex)["accepted"]
        _mine_and_settle(chain, bank, 3, guard=True)
        ch_j_end = _channel_row_ro(bank, cid_j)
        assert ch_j_end["status"] == "FORCE_CLOSED" and ch_j_end["closing_holder"] == "UNKNOWN"
        _assert_raises_value_error(lambda: bank.get_transfer_receipt(unk_txid[:32]), "not found")

        # 6. Multi-output breach partial-spend filtering & anti-pinning draft/packet/cooldown checks
        frank = TestWallet("frank_s4")
        cid_f, rev0_sec_f, _, _ = _open_dual_channel_helper(
            chain, bank, frank, user_nah=20_000_000, grant_nah=10_000_000
        )
        pre_f = _det_bytes32("frank_breach_htlc_pre")
        ph_f_hex = sha256(pre_f).hex()
        cltv_f = chain.tip + 1_440
        rev1_sec_f, rev1_pub_f = frank.next_rev_pair()
        step_f1 = frank.cosign_channel_step(
            bank, cid_f, rev0_sec_f, rev1_pub_f,
            17_999_998, 10_000_000,
            htlc={"direction": "USER_TO_STATION", "amount_nah": 2_000_002, "payment_hash_hex": ph_f_hex, "cltv_expiry": cltv_f},
        )
        off_f = bank.offer_channel_htlc(frank.auth_action(
            bank, "ch_htlc_offer", cid_f, merchant.address, 2_000_000, 2, ph_f_hex, cltv_f,
            extra={
                **step_f1, "recipient_address": merchant.address, "amount_nah": 2_000_000,
                "signed_fee_nah": 2, "payment_hash_hex": ph_f_hex, "cltv_expiry": cltv_f,
            },
        ))
        bank.claim_pocket_htlc(merchant.pocket_htlc_claim_req(bank, ph_f_hex, pre_f))
        _, rev2_pub_f = frank.next_rev_pair()
        step_f2 = frank.cosign_channel_step(bank, cid_f, rev1_sec_f, rev2_pub_f, 17_999_998, 12_000_002)
        bank.collapse_channel_htlc(frank.auth_action(
            bank, "ch_htlc_collapse", cid_f, "SETTLE", ph_f_hex, pre_f,
            extra={**step_f2, "resolution": "SETTLE", "preimage_hex": pre_f.hex()},
        ))

        h_kit_f = off_f["sovereign_exit_kit"]["htlc_output"]
        assert chain.accept_tx(off_f["tx_user"]["raw_tx_hex"])["accepted"]
        _, foreign_htlc_hex = _sign_single_input_tx(
            {"txid": off_f["tx_user"]["txid"], "vout": h_kit_f["vout"], "sats_value": h_kit_f["sats"]},
            bytes.fromhex(h_kit_f["spk_hex"]), frank.priv32,
            [(EXTERNAL_CARRIER_SATS, frank.spk)],
        )
        assert chain.accept_tx(foreign_htlc_hex)["accepted"]
        assert bank.guard.run_cycle()["actions"] == 1
        _mine_and_settle(chain, bank, 3, guard=True)
        assert _channel_row_ro(bank, cid_f)["status"] == "BREACH_CONFIRMED"

        dave = TestWallet("dave_s4")
        d_coin1 = chain.fund_address(dave.address, 15_000, nah_amount=10_000_000, confirm_blocks=3)
        d_coin2 = chain.fund_address(dave.address, 15_000, nah_amount=10_000_000, confirm_blocks=3)
        with bank.db.write_tx() as cur:
            unlocked_v = bank.db.query_unlocked_vault_nah_ro(cur, unix_ts())
            assert len(unlocked_v) >= 2
            for pv in unlocked_v[1:]:
                cur.execute("UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?", (unix_ts() + 60, pv["outpoint"]))
        _assert_raises_value_error(
            lambda: bank.prepare_channel_open(_build_dual_open_prep_req(bank, dave, d_coin1, 10_000_000, 10_000_000)[0]),
            "temporarily busy",
        )
        with bank.db.write_tx() as cur:
            cur.execute("UPDATE vault_utxos SET locked_until = 0")

        prep_d1 = bank.prepare_channel_open(_build_dual_open_prep_req(bank, dave, d_coin1, 10_000_000, 10_000_000)[0])
        assert prep_d1["status"] == "PRESIGNED_DUAL"
        _assert_raises_value_error(
            lambda: bank.prepare_channel_open(_build_dual_open_prep_req(bank, dave, d_coin2, 10_000_000, 10_000_000)[0]),
            "already pending",
        )
        bank.db.sweep_expired_locks_committed(
            int(prep_d1["expires_at"]) + 1,
            dual_lock_sec=bank.cfg.prep_lock_seconds, cfg=bank.cfg,
        )
        _assert_raises_value_error(
            lambda: bank.prepare_channel_open(_build_dual_open_prep_req(bank, dave, d_coin2, 10_000_000, 10_000_000)[0]),
            "Account cooldown active",
        )
    finally:
        bank.close()


# ==============================================================================
# STAGE 5: 75K-SAT TREASURY, AUTO-BEACON, >100-PEER MESH CRAWLER & BRIDGES
# ==============================================================================
def _upsert_test_peer_db(
    cur, db, cfg, p_url, p_pk, p_ch_a, p_v_a, bond_n, now_ts, *,
    fee_ppm=1, free_nah=200_000_000, latency_ms=10.0,
):
    db.upsert_verified_peer_db(
        cur,
        {
            "station_url": p_url,
            "channel_pubkey_hex": p_pk,
            "channel_station_address": p_ch_a,
            "vault_address": p_v_a,
            "send_fee_ppm": fee_ppm,
            "dual_open_fee_sats": 330,
            "l1_exit_fee_sats": 330,
            "free_unallocated_nahs": free_nah,
            "timestamp": now_ts,
        },
        bond_n, True, latency_ms, now_ts,
        confirmed_bond_sats=80_000, cfg=cfg,
    )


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
    bank_sybil = None
    try:
        # 1. Day-1 single-tx >=75,000-sat + working nah funding: BEACON_ANNOUNCE -> SPLIT -> SAT_FANOUT -> COLD_SWEEP
        _seed_station_vault(
            chain, bank_a, nah_amount=250_000_000_000, sat_amount=80_000, split_ready=False
        )
        assert bank_a.worker.run_treasury_cycle()["upkeep_action"] == "BEACON_ANNOUNCE"
        assert bank_a.get_healthz()["status"] == "WARMING_UP"

        assert _mine_and_settle(chain, bank_a, 3)["upkeep_action"] == "SPLIT"

        assert _mine_and_settle(chain, bank_a, 3)["upkeep_action"] == "SAT_FANOUT"
        assert bank_a.get_station_info()["confirmed_vault_packets"] == 6

        assert _mine_and_settle(chain, bank_a, 3)["upkeep_action"] == "COLD_SWEEP"
        assert bank_a.get_healthz()["status"] == "HEALTHY"

        _mine_and_settle(chain, bank_a, 3)
        info_a = bank_a.get_station_info()
        assert info_a["announced_beacon_url"] == "https://station-a.example"
        assert info_a["total_cold_swept_nahs"] == 150_000_000_000
        assert len(bank_a.get_wallet_coins(cold_a.address)["nah_coins"]) == 1

        _seed_station_vault(chain, bank_b, nah_amount=600_000_000, sat_amount=80_000)
        for b_peer in (bank_c, bank_d):
            _seed_station_vault(chain, b_peer, nah_amount=500_000_000, sat_amount=80_000)
        for b_beac in (bank_b, bank_c):
            assert b_beac.worker.run_treasury_cycle()["upkeep_action"] == "BEACON_ANNOUNCE"
        chain.mine_blocks(3)

        # 2. Flood BEACON_ADDRESS with 12 dead/unbonded L1 beacons
        spammer = TestWallet("beacon_spammer")
        for idx in range(12):
            sc = chain.fund_address(spammer.address, 2_000, nah_amount=0, confirm_blocks=3)
            dead_opret = build_l1_beacon_opret_spk(f"https://dead-{idx}.example")
            _, raw_s = _sign_single_input_tx(
                sc, spammer.spk, spammer.priv32, [(0, dead_opret), (EXTERNAL_CARRIER_SATS, BEACON_SPK)]
            )
            assert chain.accept_tx(raw_s)["accepted"]
        chain.mine_blocks(1)

        for _ in range(4):
            bank_a.worker.run_gossip_cycle()
        assert _has_verified_peer_ro(bank_a, "https://station-b.example")
        assert _has_verified_peer_ro(bank_a, "https://station-c.example")

        now_ts = unix_ts()
        synth_peers = [
            (
                f"https://hub-{idx:03d}.example",
                w_p.pubkey32.hex(), w_p.address, w_v.address,
                300_000_000 - idx * 1_000_000,
            )
            for idx in range(104)
            for w_p, w_v in ((TestWallet(f"synth_hub_pk_{idx}"), TestWallet(f"synth_hub_v_{idx}")),)
        ]

        for target_db, target_cfg in ((bank_a.db, bank_a.cfg), (bank_b.db, bank_b.cfg)):
            with target_db.write_tx() as cur:
                for p_url, p_pk, p_ch_a, p_v_a, bond_n in synth_peers:
                    _upsert_test_peer_db(
                        cur, target_db, target_cfg, p_url, p_pk, p_ch_a, p_v_a, bond_n, now_ts
                    )

        with bank_b.db.write_tx() as cur:
            _upsert_test_peer_db(
                cur, bank_b.db, bank_b.cfg, "https://station-d.example",
                bank_d.channel_pubkey32.hex(), bank_d.channel_station_address,
                bank_d.vault_address, 120_000_000, now_ts,
                fee_ppm=25, free_nah=120_000_000, latency_ms=20.0,
            )

        unbonded_w, tarpit_pk_w = TestWallet("unbonded_tarpit_vault"), TestWallet("unbonded_tarpit_pk")
        tarpit_url = "https://tarpit-lie.example"

        def _b_peer_handler(method, path, payload):
            if method == "POST" and path.rstrip("/") == "/station/v1/peers/announce":
                return bank_b.announce_peer(payload, client_ip="203.0.113.11")
            parts = urllib.parse.urlsplit(path)
            if parts.path.rstrip("/") == "/station/v1/info":
                return bank_b.get_station_info()
            q_d = dict(urllib.parse.parse_qsl(parts.query))
            real_page = bank_b.list_peers(q_d)
            if int(q_d.get("offset", "0")) == 0:
                fake_item = {
                    "station_url": tarpit_url,
                    "channel_pubkey_hex": tarpit_pk_w.pubkey32.hex(),
                    "channel_station_address": tarpit_pk_w.address,
                    "vault_address": unbonded_w.address,
                    "send_fee_ppm": 0, "dual_open_fee_sats": 0, "l1_exit_fee_sats": 0,
                    "free_unallocated_nahs": 999_000_000,
                    "confirmed_bond_nahs": 999_000_000,
                    "confirmed_bond_sats": 100_000,
                    "proof_of_reserves_solvent": True,
                }
                real_page = dict(real_page, peers=[fake_item] + list(real_page["peers"])[:99])
            return real_page

        chain.custom_peer_handlers["https://station-b.example"] = _b_peer_handler
        for _ in range(10):
            bank_a.worker._crawl_peer_cursor = 0
            bank_a.worker.run_gossip_cycle()
            if _has_verified_peer_ro(bank_a, "https://station-d.example"):
                break
        chain.custom_peer_handlers.pop("https://station-b.example", None)

        assert _has_verified_peer_ro(bank_a, "https://station-d.example")
        assert chain.peer_http_hits.get(tarpit_url, 0) == 0

        # 3. End-to-end cross-Station connector HTLC (300s/180s deadlines & pre-route lock_ack guard)
        assert BRIDGE_PICKUP_TTL_SECONDS == 300 and BRIDGE_SAFE_FORWARD_SECONDS == 180
        bank_b.probe_and_verify_peer_url("https://station-a.example", raise_on_error=True)
        alice, conn_w, carol = TestWallet("alice_bridge"), TestWallet("connector_ab"), TestWallet("carol_dest_b")

        for w, st_bank, amt in ((alice, bank_a, 20_000_000), (conn_w, bank_a, 5_000_000), (conn_w, bank_b, 20_000_000)):
            _deposit_to_pocket_helper(chain, st_bank, w, amt)

        bq_signed = sign_bridge_quote(
            conn_w.priv32, "https://station-a.example", "https://station-b.example",
            fee_ppm=500, min_amount_nah=100_000, max_amount_nah=10_000_000,
        )
        assert bank_a.register_bridge_quote(bq_signed)["available_nah"] >= 1_000_000
        assert bank_a.list_bridges({"dest_station_url": "https://station-b.example"})["count"] == 1

        q_br = bank_a.quote_operation({
            "sender_address": alice.address, "recipient_address": carol.address,
            "dest_station_url": "https://station-b.example", "amount_nah": 1_000_000,
        })
        up_cltv_a, tot_fee_a = int(q_br["recommended_cltv_expiry"]), int(q_br["total_fee_nah"])
        pre_br = _det_bytes32("bridge_preimage")
        ph_br = sha256(pre_br).hex()

        off_a = bank_a.offer_pocket_htlc(alice.pocket_htlc_offer_req(
            bank_a, carol.address, 1_000_000, tot_fee_a, ph_br, up_cltv_a,
            dest_station_url="https://station-b.example",
        ))
        assert off_a["route_status"] == "UPSTREAM_LOCKED"
        assert int(off_a["pickup_expires_at"]) - int(off_a["safe_forward_deadline"]) == 120

        esc0 = bank_a.get_wallet_state(alice.address)["outbound_htlc_escrows"][0]
        fenv0 = bank_a.get_wallet_state(conn_w.address)["inbound_htlcs"][0]["forward_envelope"]
        assert esc0["pickup_expires_at"] == off_a["pickup_expires_at"] == fenv0["pickup_expires_at"]
        assert esc0["safe_forward_deadline"] == off_a["safe_forward_deadline"] == fenv0["safe_forward_deadline"]

        stale_ack = sign_htlc_lock_ack(
            "https://station-b.example", ph_br, conn_w.address, carol.address,
            1_000_000, chain.tip + 1_440, bank_b._channel_priv32,
            timestamp=(int(esc0["created_at"]) - AUTH_MAX_FUTURE_SKEW_SEC - 10),
        )
        _assert_raises_value_error(
            lambda: bank_a.accept_bridge_htlc(conn_w.auth_action(
                bank_a, "bridge_accept", conn_w.address, ph_br, 0,
                extra={"bridge_address": conn_w.address, "payment_hash_hex": ph_br, "lock_ack": stale_ack},
            )),
            "predates",
        )

        off_b = bank_b.offer_pocket_htlc(
            conn_w.pocket_htlc_offer_req(bank_b, carol.address, 1_000_000, 1, ph_br, chain.tip + 1_440)
        )
        ack_res = bank_a.accept_bridge_htlc(conn_w.auth_action(
            bank_a, "bridge_accept", conn_w.address, ph_br, 0,
            extra={"bridge_address": conn_w.address, "payment_hash_hex": ph_br, "lock_ack": off_b["lock_ack"]},
        ))
        assert ack_res["route_status"] == "DOWNSTREAM_LOCKED"

        clm_b = bank_b.claim_pocket_htlc(carol.pocket_htlc_claim_req(bank_b, ph_br, pre_br))
        assert clm_b["pocket_sync"]["pocket_nahs"] == 1_000_000
        clm_a = bank_a.claim_pocket_htlc(conn_w.pocket_htlc_claim_req(bank_a, ph_br, pre_br))
        assert clm_a["pocket_sync"]["pocket_nahs"] == 5_000_000 + 1_000_000 + int(off_a["bridge_fee_nah"])

        # 4. 0-conf external-input Sybil bond spoofing rejection vs. 0-conf Vault-backed DUAL_OPEN change pass
        bank_sybil, _ = _make_test_bank(
            chain, "sybil_s5", public_url="https://sybil-0conf.example", caller_ip="203.0.113.99"
        )
        sybil_attacker = TestWallet("sybil_attacker_s5")
        att_nah = chain.fund_address(sybil_attacker.address, 2_000, nah_amount=500_000_000, confirm_blocks=3)
        att_btc = chain.fund_address(sybil_attacker.address, 90_000, nah_amount=0, confirm_blocks=3)
        sybil_v_spk = addr_to_p2tr_spk(bank_sybil.vault_address)
        sp_n_txid, sp_n_vo, sp_n_hex = sybil_attacker.build_l1_payment_tx(
            att_nah, sybil_v_spk, EXTERNAL_CARRIER_SATS, dest_nah=500_000_000, fee_sats=300
        )
        sp_s_txid, sp_s_vo, sp_s_hex = sybil_attacker.build_l1_payment_tx(
            att_btc, sybil_v_spk, 80_000, dest_nah=0, fee_sats=300
        )
        assert chain.accept_tx(sp_n_hex)["accepted"] and chain.accept_tx(sp_s_hex)["accepted"]
        spoof_hints = [f"{sp_n_txid}:{sp_n_vo}", f"{sp_s_txid}:{sp_s_vo}"]
        bond_sybil = bank_a.node.verify_peer_vault_bond(bank_sybil.vault_address, spoof_hints)
        assert bond_sybil["confirmed_bond_nahs"] == 0 and bond_sybil["confirmed_bond_sats"] == 0
        assert not bank_a.probe_and_verify_peer_url(
            "https://sybil-0conf.example", bond_utxo_hints=spoof_hints, raise_on_error=False
        )["verified"]

        merch_c = TestWallet("merch_dual_s5")
        _open_dual_channel_helper(
            chain, bank_c, merch_c, user_nah=50_000_000, grant_nah=20_000_000, confirm_l1=False
        )
        bond_c = bank_a.node.verify_peer_vault_bond(
            bank_c.vault_address, bank_c.get_station_info()["bond_utxo_hints"]
        )
        assert bond_c["confirmed_bond_nahs"] == 480_000_000
    finally:
        _close_all(bank_sybil, bank_d, bank_c, bank_b, bank_a)


# ==============================================================================
# STAGE 6: KEEP-ALIVE HTTP/1.1 SERVER, DYNAMIC RATE LIMITS & OPERATOR CLI
# ==============================================================================
def _raw_http_call(port, method, path, body_bytes=None, headers=None):
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", int(port), timeout=5.0)) as conn:
        hdrs = dict(headers or {})
        if body_bytes is not None and "Content-Length" not in hdrs and "Transfer-Encoding" not in hdrs:
            hdrs["Content-Length"] = str(len(body_bytes))
        conn.request(method, path, body=body_bytes, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw else {}
        return int(resp.status), dict(resp.getheaders()), data


def run_stage_6_http_server_dos_guards_and_cli():
    with _temp_dir_ctx() as tmp_d:
        httpd = bank = ka_conn = None
        try:
            # 1. --setup wizard (Cloud Explorer & Sovereign auto-detection) + --print-systemd
            cold_w = TestWallet("cold_cli_s6")
            env_cloud = os.path.join(tmp_d, "cloud", "nah_station.env")
            setup_c = run_setup_wizard(
                env_cloud, cold_address=cold_w.address,
                public_url="https://cli-cloud.example", non_interactive=True,
                probe_rpc_port=False, out_stream=io.StringIO(),
            )
            assert setup_c["mode"] == "CLOUD_EXPLORER"
            assert load_station_config(env_cloud).trust_proxy_headers is True
            unit_txt = render_systemd_unit(env_cloud)
            assert "[Service]" in unit_txt and "nah_back_bank.py" in unit_txt

            sov_dir = os.path.join(tmp_d, "sovereign")
            os.makedirs(sov_dir, mode=0o700, exist_ok=True)
            _write_text(os.path.join(sov_dir, "nah_core_pruned.sqlite"), "")
            os.environ["BTC_RPC_COOKIE"] = os.path.join(sov_dir, "fake.cookie")
            _write_text(os.environ["BTC_RPC_COOKIE"], "nahop:pw\n")
            try:
                setup_s = run_setup_wizard(
                    os.path.join(sov_dir, "nah_station.env"),
                    cold_address=cold_w.address, non_interactive=True,
                    probe_rpc_port=False, out_stream=io.StringIO(),
                )
                assert setup_s["mode"] == "SOVEREIGN_NODE"
            finally:
                os.environ.pop("BTC_RPC_COOKIE", None)

            with contextlib.redirect_stdout(io.StringIO()):
                assert station_cli_main(["--env", env_cloud, "--print-systemd"]) == 0

            # 2. Live StationHTTPServer: persistent HTTP/1.1 Keep-Alive reuse, DoS & dynamic IP scaling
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
            _seed_station_vault(chain, bank, nah_amount=50_000_000_000, sat_amount=88_000)

            rep = collect_station_status_report(cfg_http)
            assert rep["proof_of_reserves_solvent"] and rep["vault_nahs"] == 50_000_000_000

            alice, bob = TestWallet("alice_http"), TestWallet("bob_http")
            _deposit_to_pocket_helper(chain, bank, alice, 5_000_000)

            httpd = StationHTTPServer(("127.0.0.1", 0), bank, max_workers=8, quiet=True)
            port = httpd.server_port
            threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

            code_opt, hdr_opt, _ = _raw_http_call(port, "OPTIONS", "/station/v1/pocket/send")
            assert code_opt == 204 and "POST" in hdr_opt.get("Access-Control-Allow-Methods", "")

            # Persistent HTTP/1.1 Keep-Alive connection across GET -> POST -> GET on one TCP socket
            ka_conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            ka_conn.request("GET", "/healthz")
            r_hz = ka_conn.getresponse()
            hz_j = json.loads(r_hz.read().decode("utf-8"))
            assert r_hz.status == 200 and hz_j["ok"] is True
            assert "keep-alive" in (r_hz.getheader("Connection") or "").lower()
            assert ka_conn.sock is not None
            fd1 = ka_conn.sock.fileno()

            send_raw = json.dumps(
                alice.pocket_send_req(bank, bob.address, 500_000, 1, auth_nonce=1)
            ).encode("utf-8")
            ka_conn.request(
                "POST", "/station/v1/pocket/send", body=send_raw,
                headers={
                    "Content-Type": "application/json",
                    "Content-Length": str(len(send_raw)),
                    "CF-Connecting-IP": "198.51.100.25",
                },
            )
            r_pay = ka_conn.getresponse()
            pay_j = json.loads(r_pay.read().decode("utf-8"))
            assert r_pay.status == 200 and pay_j["recipient_balance_nah"] == 500_000
            assert ka_conn.sock is not None and ka_conn.sock.fileno() == fd1
            tid = pay_j["receipt"]["transfer_id"]

            ka_conn.request("GET", f"/station/v1/receipt/{tid}")
            r_rc = ka_conn.getresponse()
            rc_j = json.loads(r_rc.read().decode("utf-8"))
            assert r_rc.status == 200 and rc_j["transfer_id"] == tid
            assert ka_conn.sock is not None and ka_conn.sock.fileno() == fd1

            assert _raw_http_call(port, "GET", "/station/v1/receipt/" + ("ff" * 16))[0] == 404
            assert _raw_http_call(
                port, "POST", "/station/v1/quote", b"{}",
                {"Transfer-Encoding": "chunked", "CF-Connecting-IP": "198.51.100.30"},
            )[0] == 400
            assert _raw_http_call(
                port, "POST", "/station/v1/quote", b"{" + (b" " * 70_000) + b"}",
                {"Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.31"},
            )[0] == 413
            assert _raw_http_call(
                port, "POST", "/station/v1/quote", b'{"amount_nah": NaN}',
                {"Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.32"},
            )[0] == 400

            # Dynamic per-IP HTTP rate scaling with WALLET_TX_LIMIT_PER_MIN
            assert compute_http_ip_rate_limit(bank.cfg, is_post=True) == 180
            for _ in range(180):
                httpd.post_ip_buckets.check_and_record("2001:db8:abcd:1234::/64", 180)
            assert _raw_http_call(
                port, "POST", "/station/v1/quote", b'{"amount_nah": 1000}',
                {"Content-Type": "application/json", "CF-Connecting-IP": "2001:db8:abcd:1234::beef"},
            )[0] == 429

            cfg_scaled = StationConfig(
                station_db_path=db_p, station_key_path=key_p, cold_address=cold_w.address,
                public_url="https://http-s6.example", trust_proxy_headers=True,
                trusted_proxy_ips="127.0.0.1,::1", seed_peers="none",
                wallet_tx_limit_per_min=200,
            )
            bank.update_config(cfg_scaled)
            assert compute_http_ip_rate_limit(bank.cfg, is_post=True) == 600
            assert _raw_http_call(
                port, "POST", "/station/v1/quote", b'{"amount_nah": 1000}',
                {"Content-Type": "application/json", "CF-Connecting-IP": "2001:db8:abcd:1234::beef"},
            )[0] == 200

            # Instant shutdown even while ka_conn is sitting idle in Keep-Alive wait
            t_shut = time.monotonic()
            _shutdown_server(httpd)
            httpd = None
            assert (time.monotonic() - t_shut) < 1.5
            ka_conn.close()
            ka_conn = None

            # 3. Evacuation sweep preserving 100% of user Pocket liabilities (4,999,999 nah)
            now_e = unix_ts()
            with bank.db.read_cursor() as rcur:
                cv, cs, liab_e, _ = bank.db.query_confirmed_sweepable_utxos(rcur, now_e)
            assert liab_e == 4_999_999
            ev_plan, ev_meta = plan_evacuation_sweep_batch(
                cv, cs, liab_e, 0, 2.0, bank._vault_priv32, cold_w.pubkey32
            )
            assert ev_plan is not None
            assert ev_plan["swept_nah"] == (50_005_000_000 - liab_e)
            assert ev_plan["nah_change_output"]["nah_amount"] == liab_e
            with bank.db.write_tx() as cur:
                bank.db.commit_vault_tx_db(cur, "ee" * 16, "EVACUATION_SWEEP", ev_plan, ev_meta, now_e)
            assert bank.get_station_info()["proof_of_reserves_solvent"] is True
            assert callable(run_withdraw_all_evacuation)
        finally:
            _close_all(ka_conn)
            _shutdown_server(httpd)
            _close_all(bank)


# ==============================================================================
# RUNNER & UNITTEST INTEGRATION
# ==============================================================================
_STAGES = (
    (1, "Cryptography, ord Runestones & MVCC Sparse Merkle-Sum PoR", run_stage_1_cryptography_runestones_and_por),
    (2, "Pruned Bitcoin RPC, Explorer Burn/SSRF Guards, WAL & Hot-Reload", run_stage_2_pruned_sync_sqlite_and_hot_reload),
    (3, "Pockets, Deposit Anti-Replay/Caps, HTLCs & L1/Zero-BTC Exits", run_stage_3_pockets_deposits_htlcs_and_withdrawals),
    (4, "2-of-2 MuSig2 Accounts & StationGuard Breach/1P1C/CSV/Reorgs", run_stage_4_channels_musig2_and_guard_sweeps),
    (5, "75k-Sat Treasury, Auto-Beacon, >100-Peer Mesh Crawler & Bridges", run_stage_5_treasury_beacons_mesh_crawler_and_bridges),
    (6, "Keep-Alive HTTP/1.1 Server, Dynamic IP Limits & Operator CLI", run_stage_6_http_server_dos_guards_and_cli),
)


class NahBackVerificationSuite(unittest.TestCase):
    pass


for _, _, _stage_fn in _STAGES:
    setattr(
        NahBackVerificationSuite,
        f"test_{_stage_fn.__name__[4:]}",
        lambda self, fn=_stage_fn: fn(),
    )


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
        out.flush()
    return ran


def main(argv=None):
    parser = argparse.ArgumentParser(description=f"nah_back v{STATION_VERSION} offline verification suite")
    parser.add_argument("--stage", type=int, default=0, choices=(0, 1, 2, 3, 4, 5, 6), help="Run a single stage (1..6)")
    parser.add_argument("--quiet", action="store_true", help="Suppress stage progress output")
    args = parser.parse_args(argv)
    run_all_tests(stage_filter=args.stage, quiet=args.quiet)
    return 0


if __name__ == "__main__":
    sys.exit(main())
