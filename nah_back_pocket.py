#!/usr/bin/env python3
"""nah_back_pocket.py (v8.0 — Pocket & Peer Directory API Service, Operator CLI & HTTP/1.1 Server)"""

import argparse
import concurrent.futures
import contextlib
import getpass
import http.server
import json
import os
import secrets
import selectors
import signal
import socket
import sys
import threading
import time
import urllib.parse

from nah_back_keys import (
    BEACON_ADDRESS, BoundedLRUBuckets, CANCEL_WITHDRAW_COOLDOWN_SECONDS,
    ConfigHolderMixin, DEFAULT_COLD_ADDRESS, DEFAULT_COLD_WALLET_URL,
    DEFAULT_ENV_FILE, DEFAULT_MAX_HTTP_WORKERS, DEFAULT_PEERS_PAGE_LIMIT,
    DEFAULT_STATION_KEY_PATH, EXTERNAL_CARRIER_SATS, HTTPS_SCHEME,
    HTTP_SCHEME, MAX_BOND_UTXO_HINTS, MAX_CIRCULATING_NAHS,
    MAX_DEPOSIT_TX_HEX_BYTES, MAX_PEERS_PAGE_LIMIT, MAX_SAFE_FEE_SATS,
    MAX_SPENT_DEPOSIT_REGISTER_CONFS, MAX_USER_SAT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_INPUTS_PER_WITHDRAW, MIN_L1_CONFIRMATIONS,
    MIN_WITHDRAW_FEE_SATS, SPONSORED_WITHDRAW_COOLDOWN_SECONDS,
    STATION_VERSION, StationConfig, VAULT_EMERGENCY_SATS,
    atomic_write_0600, clamp_carrier_fee_sats, clean_endpoint,
    close_quietly, compact_json, compute_http_ip_rate_limit,
    decode_p2tr_address, format_station_auth_msg, format_transfer_record,
    is_loopback_peer, json_loads_or, load_station_config,
    load_station_subkeys_and_addresses, normalize_bond_utxo_hints,
    normalize_optional_peer_url, normalize_peer_station_url,
    normalize_rate_limit_ip, opt_query_int, p2tr_spk, parse_env_file,
    parse_epoch_int, parse_hex_str, parse_http_query_dict,
    parse_ip_literal, parse_opt_bool_flag, parse_opt_p2tr,
    parse_raw_segwit_tx, parse_strict_int, parse_strict_json,
    parse_user_outpoint_list, project_row, read_station_identity,
    reload_station_config, render_station_env_text,
    render_systemd_service_text, require_json_dict, resolve_client_ip,
    resolve_db_and_key_paths, resolve_safe_path, sanitize_log_str,
    sign_ephemeral_receipt, split_csv_or_seq, unix_ts,
    validate_distinct_user_p2tr, verify_schnorr_auth_payload,
    zero_wipe_bytes,
)
from nah_back_bank import (
    assert_ceremony_fee_meets_network, build_sponsored_withdraw_tx,
    build_vault_withdraw_tx, compute_fee_summary,
    compute_operator_fee_nah, compute_pocket_spendable_bounds,
    decode_nah_payment_uri, enforce_payment_nah_cap,
    format_reserve_deficit_note, meets_peer_directory_bond,
    pack_ceremony_io, pack_sat_input_meta, pack_vault_input_meta,
    price_sponsored_vault_exit, quote_peeled_ceremony,
    resolve_carrier_peel_threshold_sats, resolve_pocket_send_fee,
    select_vault_packets, sign_peer_announcement,
    validate_peer_info_payload, validate_stateless_pocket_fee_range,
    verify_and_assemble_signed_withdrawal, verify_peer_announcement,
    verify_peer_info_envelope,
)
from nah_back_node import (
    PeerHttpError, StationNodeClient, SyncBackendError,
    UNREACHABLE_NODE_ERR, detect_local_sovereign_node,
)
from nah_back_station import (
    StationDB, StationWorker, format_bcast_reject, origin_reverted_pred,
    resolve_vault_input_metas_ro, reverted_origins_for_metas_ro,
)

PEER_ANNOUNCE_RATE_LIMIT_PER_MIN = 12
_EMPTY_INPUT_CLASS = {
    "unspent": [], "spent_elsewhere": False,
    "has_3conf_spend": False, "has_explicit_conflict": False,
}

HTTP_SOCKET_TIMEOUT_SEC, HTTP_REQUEST_DEADLINE_SEC = 12.0, 15.0
HTTP_KEEPALIVE_IDLE_SEC, HTTP_MAX_KEEPALIVE_REQS = 4.0, 64
HTTP_MAX_HEADERS, HTTP_MAX_HEADER_LINE_BYTES = 48, 8_192
MAX_JSON_BODY_BYTES = 65_536
MAX_RAW_TX_JSON_BODY_BYTES = MAX_DEPOSIT_TX_HEX_BYTES + 32_768
_CLIENT_DISCONNECT_EXC = (BrokenPipeError, ConnectionResetError, TimeoutError)

_RAW_TX_POST_PATHS = frozenset(("/station/v1/pocket/deposit",))
_PUBLIC_INFO_KEYS = (
    "vault_nahs", "pocket_liabilities_nahs", "free_unallocated_nahs",
    "usable_sats", "trusted_mempool_sats", "accreted_carrier_sats", "confirmed_bond_sats",
    "confirmed_vault_packets", "confirmed_sat_utxos", "active_pockets",
    "effective_new_pocket_floor_nah", "verified_peer_stations",
    "earned_operator_fees_30d_nah", "earned_ceremony_sats_30d",
    "lifetime_earned_fee_nah", "lifetime_earned_fee_sats",
    "total_cold_swept_nahs", "total_cold_swept_sats",
    "announced_beacon_url", "bond_utxo_hints",
)
_URI_QUOTE_FIELD_MAP = (
    ("recipient_address", "recipient_address"),
    ("amount_nah", "amount_nah"),
    ("station_url", "dest_station_url"),
    ("preferred_rail", "rail"),
)
_GET_QUERY_ROUTES = {
    "/station/v1/peers": "list_peers",
    "/station/v1/quote": "quote_operation",
}
_GET_PREFIX_ROUTES = (
    ("/station/v1/state", "address", False, "get_wallet_state"),
    ("/station/v1/coins", "address", True, "get_wallet_coins"),
    ("/station/v1/por/proof", "address", False, "get_por_proof"),
    ("/station/v1/receipt", "transfer_id", False, "get_transfer_receipt"),
)
_POST_ROUTES = {
    "/station/v1/quote": "quote_operation",
    "/station/v1/pocket/send": "send_pocket_payment",
    "/station/v1/pocket/deposit": "register_pocket_deposit",
    "/station/v1/pocket/withdraw/prepare": "prepare_pocket_withdrawal",
    "/station/v1/pocket/withdraw/confirm": "confirm_pocket_withdrawal",
    "/station/v1/pocket/withdraw/cancel": "cancel_pocket_withdrawal",
    "/station/v1/pocket/withdraw/sponsored": "execute_sponsored_withdrawal",
}


# === 1. POCKET SERVICE MIXIN (WALLET VIEWS, DEPOSITS, TRANSFERS, L1 EXITS & QUOTES) ===
def _json_seq(items):
    return compact_json(list(items or ()))


def _parse_auth_nonce(body):
    return parse_epoch_int(body.get("auth_nonce"), "Pocket step number")


def _status_header(now_ts, eff_v, tot_l, synced, workers_ok, db_st="HEALTHY", db_note=""):
    ev, tl = int(eff_v), int(tot_l)
    solvent = ev >= tl
    if not solvent:
        st_code = "RESERVE_DEFICIT"
        st_note = str(db_note) if (db_st == "RESERVE_DEFICIT" and db_note) else format_reserve_deficit_note(tl - ev)
    elif not synced:
        st_code, st_note = "SYNCING_EXPLORER", "Station is catching up with the latest Bitcoin block."
    elif not workers_ok:
        st_code, st_note = "WORKER_REFRESHING", "Station background maintenance service is refreshing."
    else:
        st_code = str(db_st or "HEALTHY")
        st_note = str(db_note or "Station is healthy and harvesting hands-off.")
    return solvent, {
        "station_version": STATION_VERSION,
        "server_unix_time": int(now_ts),
        "status": st_code,
        "status_note": st_note,
        "proof_of_reserves_solvent": bool(solvent),
        "indexer_synced": bool(synced),
        "workers_healthy": bool(workers_ok),
    }


def _base_identity_status_fields(cfg, sync_st, fee_snap, vault_address, station_pubkey_hex):
    return {
        "sync_mode": sync_st["sync_mode"],
        "public_url": cfg.public_url,
        "station_pubkey_hex": str(station_pubkey_hex),
        "vault_address": str(vault_address),
        "cold_address": cfg.cold_address,
        "feerates_sat_vb": dict(fee_snap or {}),
    }


def _query_wallet_overview_ro(db, cur, clean_addr, now_ts):
    p_row = db.get_pocket_ro(cur, clean_addr)
    pocket = dict(p_row) if p_row is not None else None
    pend_deps = [
        project_row(r, ("deposit_id", "outpoint", "txid", "status"), ("vout", "amount_nah", "sats_value", "created_at"))
        for r in cur.execute(
            "SELECT * FROM l1_deposits WHERE depositor_address = ? AND status = 'CONFIRMING_L1' ORDER BY created_at DESC LIMIT 20",
            (clean_addr,),
        ).fetchall()
    ]
    pend_w = [
        project_row(
            r, ("withdrawal_id", "txid", "status"),
            ("amount_nah", "operator_fee_nah", "fee_sats", "station_fee_sats", "created_at"),
            recipient_address=str(r["recipient_address"] or r["user_address"]),
            is_sponsored=bool(int(r["is_sponsored"])),
            expires_at=(exp_at := int(r["expires_at"])),
            expires_in_seconds=(max(0, exp_at - now_ts) if exp_at > 0 else 0),
        )
        for r in cur.execute(
            "SELECT * FROM pending_withdrawals WHERE user_address = ? "
            "AND status IN ('PREPARED', 'BROADCASTING', 'COMPLETED') ORDER BY created_at DESC LIMIT 20",
            (clean_addr,),
        ).fetchall()
    ]
    txs = [
        format_transfer_record(r)
        for r in cur.execute(
            "SELECT * FROM ("
            "SELECT * FROM (SELECT * FROM transfers WHERE sender = ? ORDER BY seq DESC LIMIT 50) "
            "UNION ALL "
            "SELECT * FROM (SELECT * FROM transfers WHERE recipient = ? AND sender != ? ORDER BY seq DESC LIMIT 50)"
            ") ORDER BY seq DESC LIMIT 50",
            (clean_addr, clean_addr, clean_addr),
        ).fetchall()
    ]
    return pocket, pend_deps, pend_w, txs


def _resolve_or_sign_receipt_ro(db, cur, raw_transfer_id, station_pubkey32, station_priv32):
    tid = parse_hex_str(raw_transfer_id, 16, "Transfer receipt ID")
    st_pk_hex = bytes(station_pubkey32).hex()
    if (ex := db.get_transfer_ro(cur, tid, station_pubkey_hex=st_pk_hex)) is not None:
        return ex
    if (dep := db.get_l1_deposit_ro(cur, tid)) is not None and dep["status"] == "CREDITED":
        addr = dep["depositor_address"]
        return sign_ephemeral_receipt(
            tid, addr, addr, int(dep["amount_nah"]), 0, 0, "POCKET_DEPOSIT",
            int(dep["updated_at"] or dep["created_at"]), station_priv32, station_pubkey_hex=st_pk_hex,
        )
    if (wd := db.get_pending_withdrawal_ro(cur, tid)) is not None and wd["status"] in ("COMPLETED", "CONFIRMED_L1"):
        u_addr = wd["user_address"]
        r_addr = str(wd["recipient_address"] or u_addr)
        is_spons = bool(int(wd["is_sponsored"]))
        return sign_ephemeral_receipt(
            tid, u_addr, r_addr, int(wd["amount_nah"]), int(wd["operator_fee_nah"]),
            (0 if is_spons else int(wd["station_fee_sats"])),
            ("SPONSORED_WITHDRAW" if is_spons else "POCKET_WITHDRAW"),
            int(wd["created_at"]), station_priv32, station_pubkey_hex=st_pk_hex,
        )
    return None


def _insert_pending_withdrawal_db(
    cur, wid, user_addr, recipient_addr, amount_nah, fee_sats,
    vault_metas, vault_nah_changes, sat_recycle_obj,
    vault_next_depth, txid, *, status, now_ts, operator_fee_nah=0,
    station_fee_sats=0, is_sponsored=0, user_sat_ops=(),
    vault_sat_metas=(), inputs=(), outputs=(), sh_vault=(), sh_user=(),
    raw_tx_hex="", expires_at=0,
):
    cur.execute(
        "INSERT INTO pending_withdrawals (withdrawal_id, user_address, recipient_address, amount_nah, "
        "operator_fee_nah, fee_sats, station_fee_sats, is_sponsored, "
        "user_sat_outpoints_json, vault_sat_inputs_meta_json, vault_inputs_meta_json, "
        "vault_nah_changes_json, vault_sat_recycle_json, vault_next_depth, txid, "
        "inputs_json, outputs_json, sighashes_vault_json, sighashes_user_json, "
        "raw_tx_hex, status, expires_at, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            wid, user_addr, str(recipient_addr or user_addr), int(amount_nah), int(operator_fee_nah),
            int(fee_sats), int(station_fee_sats), (1 if is_sponsored else 0),
            _json_seq(user_sat_ops), _json_seq(vault_sat_metas), _json_seq(vault_metas),
            _json_seq(vault_nah_changes),
            (compact_json(sat_recycle_obj) if sat_recycle_obj is not None else ""),
            int(vault_next_depth), txid,
            _json_seq(inputs), _json_seq(outputs), _json_seq(sh_vault), _json_seq(sh_user),
            str(raw_tx_hex or ""), status, int(expires_at), int(now_ts),
        ),
    )


class StationPocketMixin:
    def _require_req_cfg(self, body):
        require_json_dict(body)
        return self.cfg

    @staticmethod
    def _parse_capped_payment_nah(raw_amount, cfg):
        amt = parse_strict_int(raw_amount, "Payment amount", int(cfg.min_transfer_nah), MAX_CIRCULATING_NAHS)
        enforce_payment_nah_cap(amt, cfg.max_payment_nahs, cfg.cold_wallet_url, label="Payment")
        return amt

    @staticmethod
    def _next_vault_mempool_depth(v_list):
        return max((int(v.get("mempool_depth", 0)) for v in (v_list or ())), default=0) + 1

    def _validate_user_addr(self, raw_addr, field_name="Wallet address"):
        return validate_distinct_user_p2tr(raw_addr, self.forbidden_user_addresses(), field_name=field_name)

    def _resolve_withdrawal_user_and_recipient(self, body):
        clean_u = self._validate_user_addr(body.get("user_address"))
        raw_r = body.get("recipient_address")
        if raw_r is None or (isinstance(raw_r, str) and not raw_r.strip()):
            return clean_u, clean_u
        return clean_u, self._validate_user_addr(raw_r, field_name="Recipient address")

    def _parse_quote_addrs(self, p, *, default_recip_to_sender=False):
        clean_s = parse_opt_p2tr(p.get("sender_address") or p.get("user_address"), "Sender address")
        raw_r = str(p.get("recipient_address") or "").strip()
        clean_r = self._validate_user_addr(raw_r, "Recipient address") if raw_r else (clean_s if default_recip_to_sender else "")
        return clean_s, clean_r

    def _auth_wallet_action(self, clean_addr, body, cfg, action, *parts, amount_nah=None):
        pk32 = decode_p2tr_address(clean_addr)
        now_ts = verify_schnorr_auth_payload(
            pk32, body, lambda ts: format_station_auth_msg(action, *parts, ts=ts), self.station_pubkey32
        )
        self._addr_buckets.enforce(clean_addr, cfg.wallet_tx_limit_per_min)
        if amount_nah is not None and int(amount_nah) < int(cfg.pocket_micro_tx_threshold_nah):
            self._micro_buckets.enforce(clean_addr, cfg.pocket_micro_tx_limit_per_min)
        return pk32, now_ts

    def _load_authed_pending_withdrawal(self, body, cfg, action, include_txid=False):
        wid = parse_hex_str(body.get("withdrawal_id"), 16, "Withdrawal ID")
        with self.db.read_cursor() as rcur:
            w_ro = self.db.get_pending_withdrawal_ro(rcur, wid)
        if w_ro is None:
            return wid, None, 0
        parts = (wid, w_ro["txid"]) if include_txid else (wid,)
        _, now_ts = self._auth_wallet_action(w_ro["user_address"], body, cfg, action, *parts)
        return wid, w_ro, now_ts

    def _assert_solvent_and_read_pocket_sync_db(
        self, cur, addr, err_msg="Station Vault 1-for-1 reserve check failed"
    ):
        self.db.assert_vault_por_solvent_ro(cur, err_msg)
        return self.db.read_pocket_sync_state(cur, addr)

    def _select_and_lock_vault_packets_db(
        self, cur, required_nah, now_ts, max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
        lock_until=0, raise_on_shortfall=True,
    ):
        ts = int(now_ts)
        rows = self.db.query_unlocked_vault_nah_ro(cur, ts, confirmed_only=False)
        picked = select_vault_packets(rows, required_nah, max_inputs=int(max_inputs), raise_on_shortfall=raise_on_shortfall)
        if int(lock_until) > ts:
            for p in picked:
                cur.execute("UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?", (int(lock_until), p["outpoint"]))
        return [pack_vault_input_meta(p) for p in picked]

    def _resolve_carrier_peel_min_ro(self, cur, now_ts, cfg):
        return resolve_carrier_peel_threshold_sats(
            usable_sats=self.db.usable_vault_sats(cur, now_ts),
            protected_sat_floor=VAULT_EMERGENCY_SATS,
            sat_utxo_count=self.db.count_confirmed_sat_utxos_ro(cur),
            target_sat_utxos=cfg.target_sat_utxos,
        )

    def _price_sponsored_exit_ro(
        self, cur, v_list, amt, half_rate, now_ts, cfg, *, recipient_pubkey32=None, strict_errors=False
    ):
        return price_sponsored_vault_exit(
            self.db.query_unlocked_confirmed_sats_ro(cur, now_ts),
            v_list, self.vault_pubkey32, amt, half_rate, cfg,
            surge_bps=self.db.get_decayed_surge_bps(cur, now_ts),
            total_vault_bond_sats=self.db.opt_public_bond_sats_ro(cur, cfg),
            trusted_mempool_sats=self.db.trusted_mempool_vault_sats_ro(cur),
            recipient_pubkey32=recipient_pubkey32,
            strict_errors=strict_errors,
        )

    def inspect_and_revert_withdrawal(
        self, w_or_wid, *, b_conflict=False, now_ts=None, cfg=None,
        allow_unbroadcast_revert=False, eff_tip=None,
    ):
        if isinstance(w_or_wid, str):
            with self.db.read_cursor() as rcur:
                w_row = self.db.get_pending_withdrawal_ro(rcur, w_or_wid)
            if w_row is None:
                return False
        else:
            w_row = w_or_wid

        v_metas = resolve_vault_input_metas_ro(self.db, json_loads_or(w_row["vault_inputs_meta_json"], ()))
        if not v_metas:
            return False
        vs_metas = resolve_vault_input_metas_ro(self.db, json_loads_or(w_row["vault_sat_inputs_meta_json"], ()))
        u_ops = list(json_loads_or(w_row["user_sat_outpoints_json"], ()) or ())
        tgt_tx = str(w_row["txid"]).lower()

        rev_origs = reverted_origins_for_metas_ro(self.db, (*v_metas, *vs_metas))
        is_orig_rev = origin_reverted_pred(rev_origs)

        groups, active_groups = [], []
        for items, is_user in ((v_metas, False), (vs_metas, False), (u_ops, True)):
            if not items:
                groups.append(_EMPTY_INPUT_CLASS)
                continue
            cls_res = self.node.classify_missing_tx_inputs(
                items, target_txid=tgt_tx, eff_tip=eff_tip,
                keep_raw_items=(not is_user), is_user_inputs=is_user,
                allow_unbroadcast_revert=allow_unbroadcast_revert,
                origin_reverted_fn=(None if is_user else is_orig_rev),
            )
            if cls_res is None:
                return False
            groups.append(cls_res)
            active_groups.append(cls_res)

        vn_cls, vs_cls, uo_cls = groups
        any_unspent = any(bool(g["unspent"]) for g in active_groups)
        any_explicit = any(g["has_explicit_conflict"] for g in active_groups)
        all_3conf_elsewhere = bool(active_groups) and all(
            g["has_3conf_spend"] and not g["unspent"] for g in active_groups
        )
        if all_3conf_elsewhere:
            tx_st = self.node.get_tx_status(tgt_tx)
            if tx_st is None or tx_st.get("seen"):
                return False
        perm_conflict = (
            any_explicit
            or all_3conf_elsewhere
            or (any_unspent and any(g["has_3conf_spend"] for g in active_groups))
        )
        if (not allow_unbroadcast_revert and not perm_conflict) or not (
            any_unspent or any_explicit or all_3conf_elsewhere
        ):
            return False

        eff_cfg, ts = (self.cfg if cfg is None else cfg), unix_ts(now_ts)
        with self.db.write_tx() as cur:
            if rev_origs and reverted_origins_for_metas_ro(self.db, (*v_metas, *vs_metas), cur=cur) != rev_origs:
                return False
            return bool(self.db.revert_evicted_withdrawal_db(
                cur, w_row, vn_cls["unspent"], bool(b_conflict or uo_cls["spent_elsewhere"]), ts,
                unspent_vault_sat_meta=vs_cls["unspent"], cfg=eff_cfg, unspent_user_sat_ops=uo_cls["unspent"],
            ))

    # --- A. Wallet Views, PoR Account Proofs, Coins & Transfer Receipts ---
    def _read_validated_user_por_ro(self, address, fn):
        clean_a, now_ts = self._validate_user_addr(address), unix_ts()
        with self.db.read_cursor() as rcur:
            bd = self.db.query_por_account_breakdown(rcur, clean_a)
            proof = self.db.get_por_snapshot_for_cursor(
                rcur, self._blind_seed32, self._station_priv32, self.vault_address,
                now_ts=now_ts, vault_priv32=self._vault_priv32, address=clean_a,
            )
            return fn(rcur, clean_a, now_ts, bd, proof)

    def get_por_proof(self, address):
        return self._read_validated_user_por_ro(
            address, lambda _rcur, _a, _ts, bd, proof: {**proof, "account_breakdown": bd}
        )

    def get_wallet_state(self, address):
        cfg = self.cfg

        def _build(rcur, clean_a, now_ts, bd, proof):
            pocket, pend_deps, pend_w, txs = _query_wallet_overview_ro(self.db, rcur, clean_a, now_ts)
            p_sync = self.db.read_pocket_sync_state(rcur, clean_a)
            bounds = compute_pocket_spendable_bounds(pocket, cfg)
            cd_until = int(pocket["cooldown_until"]) if pocket is not None else 0
            w_cd_until = int(pocket["withdraw_cooldown_until"]) if pocket is not None else 0
            return {
                "address": clean_a, "server_unix_time": now_ts,
                "station_pubkey_hex": self.station_pubkey32.hex(),
                "vault_address": self.vault_address,
                "pocket_sync": p_sync, "pocket_bounds": bounds,
                "cooldown_remaining_sec": max(0, cd_until - now_ts),
                "withdraw_cooldown_remaining_sec": max(0, max(cd_until, w_cd_until) - now_ts),
                "account_breakdown": bd, "por_proof": proof,
                "pending_deposits": pend_deps, "pending_withdrawals": pend_w, "recent_transfers": txs,
            }

        return self._read_validated_user_por_ro(address, _build)

    def get_wallet_coins(self, address, query_params=None):
        clean_a, now_ts = self._validate_user_addr(address), unix_ts()
        raw_hints = query_params.get("sat_hints", "") if isinstance(query_params, dict) else ""
        sat_hints = normalize_bond_utxo_hints(split_csv_or_seq(raw_hints)) if raw_hints else []
        raw_coins = self.node.list_verified_wallet_coins(clean_a, sat_hints=sat_hints)
        with self.db.read_cursor() as rcur:
            nah_avail = self.db.filter_available_user_utxos_ro(rcur, raw_coins["nah_coins"], now_ts, caller_addr=clean_a)
            btc_avail = self.db.filter_available_user_utxos_ro(rcur, raw_coins["btc_fee_coins"], now_ts, caller_addr=clean_a)
        return {
            "address": clean_a, "synced_tip": int(raw_coins["synced_tip"]),
            "nah_coins": nah_avail, "btc_fee_coins": btc_avail, "confirming_coins": raw_coins["confirming_coins"],
        }

    def get_transfer_receipt(self, transfer_id):
        with self.db.read_cursor() as rcur:
            rec = _resolve_or_sign_receipt_ro(self.db, rcur, transfer_id, self.station_pubkey32, self._station_priv32)
        if rec is None:
            raise ValueError("Transfer receipt was not found")
        return rec

    # --- B. 1-for-1 Pocket Deposits, Instant Local Transfers & Direct L1 Withdrawals ---
    def _resolve_deposit_overlaps(self, pre, clean_dep, raw_hex, *, needs_bcast):
        overlaps = pre["overlaps"]
        if pre["idempotent"] or not overlaps:
            return (), needs_bcast

        busy_err = "Deposit input coin is already used by an active pending deposit"
        if needs_bcast:
            for ov in overlaps:
                if (ov_st := self.node.get_tx_status(ov["txid"])) is None:
                    raise ValueError(UNREACHABLE_NODE_ERR)
                if ov_st.get("confirmed"):
                    raise ValueError("Previous deposit transaction is already confirmed on Bitcoin")
                if ov["depositor_address"] != clean_dep and ov_st.get("seen"):
                    raise ValueError(busy_err)
            b_res = self.node.broadcast_raw_tx(raw_hex)
            if not b_res["accepted"]:
                if b_res["transient"]:
                    raise ValueError(UNREACHABLE_NODE_ERR)
                raise ValueError(format_bcast_reject("Deposit transaction broadcast was rejected by the Bitcoin network", b_res))
            needs_bcast = False

        for ov in overlaps:
            if (ov_st := self.node.get_tx_status(ov["txid"])) is None:
                raise ValueError(UNREACHABLE_NODE_ERR)
            if ov_st.get("seen"):
                raise ValueError(busy_err)

        return tuple(ov["deposit_id"] for ov in overlaps), needs_bcast

    def register_pocket_deposit(self, body):
        cfg = self._require_req_cfg(body)
        eff_tip = self.node.require_synced_tip()
        dep_vout = parse_strict_int(body.get("vout", 1), "Deposit output number", 0, 63)
        amt = parse_strict_int(body.get("amount_nah"), "Deposit amount", 1, MAX_CIRCULATING_NAHS)
        raw_hex = str(body.get("raw_tx_hex") or "").strip().lower()
        if not raw_hex and body.get("txid"):
            raw_hex = self.node.get_raw_tx_hex(parse_hex_str(body.get("txid"), 32, "Deposit transaction ID")) or ""
        if not raw_hex:
            raise ValueError("Signed deposit raw_tx_hex is required to prove coin ownership")
        if len(raw_hex) > MAX_DEPOSIT_TX_HEX_BYTES:
            raise ValueError("Deposit transaction exceeds standard Bitcoin size limit")

        parsed_dep = parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
        clean_dep = self._validate_user_addr(body.get("depositor_address") or body.get("user_address"), "Depositor address")
        pk_dep32, now_ts = self._auth_wallet_action(
            clean_dep, body, cfg, "pocket_deposit", clean_dep, f"{parsed_dep['txid']}:{dep_vout}", amt
        )
        dep_info = self.node.verify_l1_deposit_tx(
            raw_hex, dep_vout, amt, pk_dep32, self.vault_pubkey32,
            self.station_pubkey32, eff_tip=eff_tip, now_ts=now_ts, parsed_tx=parsed_dep,
        )

        state = self.node.inspect_funding_outpoint(
            dep_info["txid"], dep_vout, p2tr_spk(self.vault_pubkey32), dep_info["sats_value"], amt
        )["state"]
        if state == "UNAVAILABLE":
            raise ValueError(UNREACHABLE_NODE_ERR)
        if state == "CONFIRMED_MISMATCH":
            raise ValueError("Confirmed on-chain deposit output amount does not match requested nah amount")

        confirmed_active, coin_unspent, needs_bcast = (state == "CONFIRMED_MATCH"), True, (state == "MISSING")
        with self.db.read_cursor() as rcur:
            pre = self.db.validate_l1_deposit_preconditions_ro(
                rcur, dep_info, clean_dep, raw_hex, cfg, now_ts,
                confirmed_active=(confirmed_active or state == "SPENT"), allow_overlaps=True,
            )

        if state == "SPENT":
            sp_ver = self.node.verify_spent_deposit_confirmed(
                dep_info["txid"], dep_vout, amt, eff_tip,
                expected_sats=dep_info["sats_value"],
                max_confirmations=(0 if pre["idempotent"] else MAX_SPENT_DEPOSIT_REGISTER_CONFS),
            )
            if sp_ver in ("UNAVAILABLE", "UNCONFIRMED"):
                raise ValueError("Deposit output is not yet finalized at 3 Bitcoin confirmations")
            if sp_ver == "TOO_OLD":
                raise ValueError(f"Spent deposit output exceeds the {MAX_SPENT_DEPOSIT_REGISTER_CONFS:,}-block recovery window")
            if sp_ver != "VERIFIED":
                raise ValueError("Confirmed on-chain deposit nah amount could not be verified")
            confirmed_active, coin_unspent = True, False

        superseded_ids, needs_bcast = self._resolve_deposit_overlaps(
            pre, clean_dep, raw_hex, needs_bcast=needs_bcast
        )

        with self.db.write_tx() as cur:
            dep_row, idempotent = self.db.register_l1_deposit_db(
                cur, secrets.token_hex(16), dep_info, clean_dep, raw_hex, cfg, now_ts,
                station_priv32=self._station_priv32, coin_unspent_on_l1=coin_unspent,
                confirmed_active=confirmed_active, superseded_deposit_ids=superseded_ids,
            )
            p_sync = self.db.read_pocket_sync_state(cur, clean_dep)

        if needs_bcast and dep_row["status"] != "CREDITED":
            b_res = self.node.broadcast_raw_tx(raw_hex)
            if not b_res["accepted"] and not b_res["transient"]:
                with self.db.write_tx() as cur:
                    self.db.fail_l1_deposit_db(cur, dep_row["deposit_id"], unix_ts())
                raise ValueError(format_bcast_reject("Deposit transaction broadcast was rejected by the Bitcoin network", b_res))

        return {
            "deposit": dep_row, "already_registered": bool(idempotent),
            "pocket_sync": p_sync, "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    def send_pocket_payment(self, body):
        cfg = self._require_req_cfg(body)
        amt = self._parse_capped_payment_nah(body.get("amount_nah"), cfg)
        recip_addr = self._validate_user_addr(body.get("recipient_address"), "Recipient address")
        auth_nonce = _parse_auth_nonce(body)
        sig_fee = (
            parse_strict_int(body["signed_fee_nah"], "Quoted fee", 0, MAX_CIRCULATING_NAHS)
            if body.get("signed_fee_nah") is not None
            else compute_operator_fee_nah(amt, cfg.send_fee_ppm)
        )
        validate_stateless_pocket_fee_range(amt, sig_fee, cfg.send_fee_ppm)

        clean_s = self._validate_user_addr(body.get("sender_address") or body.get("user_address"), "Sender address")
        _, now_ts = self._auth_wallet_action(
            clean_s, body, cfg, "pocket_send", clean_s, recip_addr, amt, sig_fee, auth_nonce, amount_nah=amt
        )
        if clean_s == recip_addr:
            raise ValueError("Sender and recipient Pocket addresses must be different")

        with self.db.write_tx() as cur:
            p_row = self.db.assert_pocket_ready_for_spend(cur, clean_s, amt + sig_fee, now_ts, auth_nonce=auth_nonce)
            eff_fee = resolve_pocket_send_fee(amt, sig_fee, int(p_row["nah_balance"]), cfg.send_fee_ppm)
            new_s_bal = self.db.debit_pocket_balance_db(cur, clean_s, amt + eff_fee, cfg, now_ts, bump_nonce=True)
            self.db.assert_recipient_pocket_can_receive_ro(cur, recip_addr, amt, cfg)
            new_r_bal = self.db.credit_pocket_balance_db(cur, recip_addr, amt, cfg, now_ts, enforce_floor=True, allow_over_cap=False)
            p_sync = self._assert_solvent_and_read_pocket_sync_db(
                cur, clean_s, "Station Vault 1-for-1 reserve check failed — transfer aborted"
            )
            rcpt = self.db.record_signed_transfer(
                cur, "", clean_s, recip_addr, amt, eff_fee, "POCKET_TO_POCKET", self._station_priv32, now_ts
            )

        return {"receipt": rcpt, "sender_balance_nah": new_s_bal, "recipient_balance_nah": new_r_bal, "pocket_sync": p_sync}

    def _begin_pocket_withdrawal_db(self, cur, clean_u, min_req_nah, auth_nonce, now_ts):
        self.db.sweep_expired_locks(cur, now_ts)
        return self.db.assert_pocket_ready_for_spend(
            cur, clean_u, min_req_nah, now_ts, auth_nonce=auth_nonce,
            check_withdraw_cooldown=True, check_inflight_withdrawal=True,
        )

    def _parse_withdraw_amount_and_nonce(self, body, min_nah):
        self.node.require_synced_tip()
        return (
            parse_strict_int(body.get("amount_nah"), "Withdrawal amount", int(min_nah), MAX_CIRCULATING_NAHS),
            _parse_auth_nonce(body),
        )

    def _record_withdrawal_settlement_db(
        self, cur, wid, user_addr, recipient_addr, amount_nah, operator_fee_nah, rail, now_ts, *, station_fee_sats=0
    ):
        rcpt = self.db.record_signed_transfer(
            cur, wid, user_addr, (recipient_addr or user_addr), amount_nah, operator_fee_nah,
            rail, self._station_priv32, now_ts, station_fee_sats=clamp_carrier_fee_sats(station_fee_sats),
        )
        return rcpt, self._assert_solvent_and_read_pocket_sync_db(cur, user_addr)

    def _broadcast_and_format_withdrawal(self, wid, txid, raw_tx_hex, recipient_addr, rcpt, p_sync, cfg, reject_msg, **extra):
        b_res = self.node.broadcast_raw_tx(raw_tx_hex)
        if b_res["accepted"]:
            with self.db.write_tx() as cur:
                self.db.promote_withdrawal_completed_db(cur, wid)
            final_st = "COMPLETED"
        elif not b_res["transient"]:
            self.inspect_and_revert_withdrawal(
                wid, b_conflict=bool(b_res.get("conflict")), cfg=cfg, allow_unbroadcast_revert=True
            )
            raise ValueError(format_bcast_reject(reject_msg, b_res))
        else:
            final_st = "BROADCASTING"
        return {
            "withdrawal_id": wid, "txid": txid, "raw_tx_hex": raw_tx_hex,
            "recipient_address": recipient_addr, "status": final_st,
            **extra, "receipt": rcpt, "pocket_sync": p_sync, "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    def prepare_pocket_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        amt, auth_nonce = self._parse_withdraw_amount_and_nonce(body, 1)
        fee_sats = parse_strict_int(body.get("fee_sats"), "Bitcoin network fee", MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS)
        ops_csv = ",".join(
            f"{t}:{v}" for t, v in parse_user_outpoint_list(
                body.get("user_sat_outpoints"), max_inputs=MAX_USER_SAT_INPUTS_PER_WITHDRAW, item_label="BTC fee coin"
            )
        )

        clean_u, clean_recip = self._resolve_withdrawal_user_and_recipient(body)
        pk_user32, now_ts = self._auth_wallet_action(
            clean_u, body, cfg, "withdraw_prep", clean_u, clean_recip, amt, fee_sats, ops_csv, auth_nonce
        )
        pk_recip32 = decode_p2tr_address(clean_recip)

        verified_u_sats = self.node.verify_user_pure_btc_inputs(clean_u, body.get("user_sat_outpoints"))
        fees = self.node.get_fee_estimates()
        wid, lock_exp, min_wd = secrets.token_hex(16), now_ts + int(cfg.prep_lock_seconds), int(cfg.min_l1_withdraw_nah)

        with self.db.write_tx() as cur:
            p_row = self._begin_pocket_withdrawal_db(cur, clean_u, amt, auth_nonce, now_ts)
            cur_bal = int(p_row["nah_balance"])
            if amt < min_wd and amt != cur_bal:
                raise ValueError(
                    f"Withdrawal amount must be at least {min_wd:,} nah (or your full Pocket balance of {cur_bal:,} nah)"
                )
            self.db.enforce_pocket_balance_rules(cur, cur_bal, cur_bal - amt, cfg, allow_over_cap=True, addr=clean_u)
            u_ops = []
            for c in verified_u_sats:
                self.db.assert_user_outpoint_available(cur, c["outpoint"], now_ts, caller_addr=clean_u)
                u_ops.append(c["outpoint"])

            v_list = self._select_and_lock_vault_packets_db(cur, amt, now_ts, lock_until=lock_exp)
            plan = build_vault_withdraw_tx(
                v_list, verified_u_sats, pk_user32, self.vault_pubkey32, amt, fee_sats,
                station_fee_sats=int(cfg.l1_exit_fee_sats), recipient_pubkey32=pk_recip32,
                min_relay_feerate=cfg.min_relay_feerate,
                peel_threshold_sats=self._resolve_carrier_peel_min_ro(cur, now_ts, cfg),
            )
            u_paid_fee, st_f_sats = int(plan["user_paid_fee_sats"]), int(plan["station_fee_sats"])
            assert_ceremony_fee_meets_network(
                u_paid_fee, plan["vsize"], fees["half_hour_sat_vb"],
                min_mempool_rate=fees["minimum_sat_vb"], min_relay_feerate=cfg.min_relay_feerate,
                floor_sats=MIN_WITHDRAW_FEE_SATS, action_label="Bitcoin withdrawal",
            )

            ins_raw, outs_raw = pack_ceremony_io(plan)
            self.db.lock_user_outpoints_db(cur, clean_u, u_ops, lock_exp, withdrawal_id=wid, verified_owner=1, now_ts=now_ts)
            _insert_pending_withdrawal_db(
                cur, wid, clean_u, clean_recip, amt, u_paid_fee, v_list, plan["vault_nah_change_outputs"],
                plan["vault_sat_recycle_output"], self._next_vault_mempool_depth(v_list), plan["txid"],
                status="PREPARED", now_ts=now_ts, station_fee_sats=st_f_sats, user_sat_ops=u_ops,
                inputs=ins_raw, outputs=outs_raw, sh_vault=plan["sighashes_vault"], sh_user=plan["sighashes_user"],
                expires_at=lock_exp,
            )

        return {
            "withdrawal_id": wid, "txid": plan["txid"], "unsigned_hex": plan["unsigned_hex"],
            "sighashes_user": plan["sighashes_user"], "recipient_address": clean_recip,
            "amount_nah": amt, "vsize": int(plan["vsize"]),
            "user_paid_fee_sats": u_paid_fee, "station_fee_sats": st_f_sats, "expires_at": lock_exp,
            "fee_summary": compute_fee_summary(amt, 0, u_paid_fee, st_f_sats, "POCKET_WITHDRAW"),
        }

    def confirm_pocket_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        self.node.require_synced_tip()
        wid, w_ro, now_ts = self._load_authed_pending_withdrawal(body, cfg, "withdraw_conf", include_txid=True)
        if w_ro is None:
            raise ValueError("Prepared withdrawal was not found or expired")
        if w_ro["status"] in ("BROADCASTING", "COMPLETED", "CONFIRMED_L1"):
            with self.db.read_cursor() as rcur:
                p_sync = self.db.read_pocket_sync_state(rcur, w_ro["user_address"])
            return {
                "withdrawal_id": wid, "txid": w_ro["txid"],
                "recipient_address": str(w_ro["recipient_address"] or w_ro["user_address"]),
                "status": w_ro["status"], "already_confirmed": True, "pocket_sync": p_sync,
            }

        exp_err = "Prepared withdrawal expired — prepare a fresh withdrawal"
        if w_ro["status"] != "PREPARED" or int(w_ro["expires_at"]) <= now_ts:
            self.db.sweep_expired_locks_committed(now_ts)
            raise ValueError(exp_err)

        txid, signed_hex = verify_and_assemble_signed_withdrawal(w_ro, body, self._vault_priv32, self.vault_pubkey32)
        with self.db.write_tx() as cur:
            live = self.db.get_pending_withdrawal_ro(cur, wid)
            if live is None or live["status"] != "PREPARED" or int(live["expires_at"]) <= now_ts:
                raise ValueError(exp_err)

            amt, u_addr = int(live["amount_nah"]), live["user_address"]
            r_addr = str(live["recipient_address"] or u_addr)
            self.db.assert_pocket_ready_for_spend(cur, u_addr, amt, now_ts, check_withdraw_cooldown=True, check_inflight_withdrawal=False)
            self.db.debit_pocket_balance_db(cur, u_addr, amt, cfg, now_ts, bump_nonce=True)
            self.db.spend_and_recycle_vault_coins_db(
                cur, txid, now_ts,
                vault_ops=json_loads_or(live["vault_inputs_meta_json"], ()),
                user_ops=json_loads_or(live["user_sat_outpoints_json"], ()),
                nah_changes=json_loads_or(live["vault_nah_changes_json"], ()),
                sat_changes=json_loads_or(live["vault_sat_recycle_json"], None),
                next_depth=int(live["vault_next_depth"]),
                trusted_internal=0, confirmed_l1=0, origin_id=wid,
            )
            cur.execute(
                "UPDATE pending_withdrawals SET raw_tx_hex = ?, status = 'BROADCASTING', expires_at = 0 "
                "WHERE withdrawal_id = ? AND status = 'PREPARED'",
                (signed_hex, wid),
            )
            rcpt, p_sync = self._record_withdrawal_settlement_db(
                cur, wid, u_addr, r_addr, amt, 0, "POCKET_WITHDRAW", now_ts, station_fee_sats=live["station_fee_sats"]
            )

        return self._broadcast_and_format_withdrawal(
            wid, txid, signed_hex, r_addr, rcpt, p_sync, cfg, "Bitcoin withdrawal broadcast was rejected"
        )

    def cancel_pocket_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        wid, w_ro, now_ts = self._load_authed_pending_withdrawal(body, cfg, "withdraw_cancel")
        if w_ro is None:
            return {"withdrawal_id": wid, "cancelled": True}
        u_addr = w_ro["user_address"]
        with self.db.write_tx() as cur:
            if (live := self.db.get_pending_withdrawal_ro(cur, wid)) is not None:
                if live["status"] != "PREPARED":
                    raise ValueError(f"Withdrawal is already {live['status']} and cannot be cancelled")
                self.db.apply_pocket_cooldown_db(
                    cur, u_addr, now_ts + CANCEL_WITHDRAW_COOLDOWN_SECONDS, now_ts, full_cooldown=False
                )
                self.db.abort_prepared_withdrawal_db(cur, live)
            p_sync = self.db.read_pocket_sync_state(cur, u_addr)
        return {"withdrawal_id": wid, "cancelled": True, "pocket_sync": p_sync}

    def execute_sponsored_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        if int(cfg.sponsored_nah_per_ksat) <= 0:
            self.node.require_synced_tip()
            raise ValueError("Zero-BTC sponsored withdrawals are disabled on this Station — attach a BTC fee coin instead")

        amt, auth_nonce = self._parse_withdraw_amount_and_nonce(body, cfg.min_l1_withdraw_nah)
        max_fee_nah = parse_strict_int(body.get("max_sponsored_fee_nah"), "Maximum nah fee limit", 1, MAX_CIRCULATING_NAHS)
        clean_u, clean_recip = self._resolve_withdrawal_user_and_recipient(body)
        _, now_ts = self._auth_wallet_action(
            clean_u, body, cfg, "withdraw_spons", clean_u, clean_recip, amt, max_fee_nah, auth_nonce
        )
        pk_recip32 = decode_p2tr_address(clean_recip)

        half_rate = float(self.node.get_fee_estimates()["half_hour_sat_vb"])
        if half_rate > float(cfg.sponsored_max_feerate):
            raise ValueError(
                f"Bitcoin network feerate ({half_rate:.2f} sat/vB) is above this Station's "
                f"zero-BTC sponsorship limit ({cfg.sponsored_max_feerate:.2f} sat/vB)"
            )

        wid = secrets.token_hex(16)
        with self.db.write_tx() as cur:
            self._begin_pocket_withdrawal_db(cur, clean_u, amt + 1, auth_nonce, now_ts)
            v_list = self._select_and_lock_vault_packets_db(cur, amt, now_ts)
            sat_pick, exact_est, _, spons_q = self._price_sponsored_exit_ro(
                cur, v_list, amt, half_rate, now_ts, cfg, recipient_pubkey32=pk_recip32, strict_errors=True
            )

            if (spons_fee_nah := int(spons_q["sponsored_fee_nah"])) > max_fee_nah:
                raise ValueError(
                    f"Sponsored withdrawal fee ({spons_fee_nah:,} nah) exceeds your maximum "
                    f"({max_fee_nah:,} nah) — refresh your quote and confirm again"
                )
            self.db.debit_pocket_balance_db(cur, clean_u, amt + spons_fee_nah, cfg, now_ts, bump_nonce=True)
            tx_plan = build_sponsored_withdraw_tx(
                v_list, sat_pick, pk_recip32, self.vault_pubkey32, amt, half_rate, self._vault_priv32,
                min_vault_sat_change=int(exact_est["min_vault_sat_change"]), min_relay_feerate=cfg.min_relay_feerate,
                unsigned_plan=exact_est.get("plan"),
            )
            sat_metas = [pack_sat_input_meta(s) for s in sat_pick]
            next_d, eff_fee_sats = self._next_vault_mempool_depth(v_list), int(tx_plan["effective_fee_sats"])

            self.db.spend_and_recycle_vault_coins_db(
                cur, tx_plan["txid"], now_ts,
                vault_ops=(*tx_plan["spent_nah_outpoints"], *tx_plan["spent_sat_outpoints"]),
                nah_changes=tx_plan["vault_nah_change_outputs"], sat_changes=tx_plan["vault_sat_change_output"],
                next_depth=next_d, trusted_internal=1, confirmed_l1=0, origin_id=wid,
            )
            _insert_pending_withdrawal_db(
                cur, wid, clean_u, clean_recip, amt, eff_fee_sats,
                v_list, tx_plan["vault_nah_change_outputs"], tx_plan["vault_sat_change_output"],
                next_d, tx_plan["txid"], status="BROADCASTING", now_ts=now_ts,
                operator_fee_nah=spons_fee_nah, is_sponsored=1,
                vault_sat_metas=sat_metas, raw_tx_hex=tx_plan["raw_hex"],
            )
            self.db.adjust_vault_miner_fees_sats_db(cur, EXTERNAL_CARRIER_SATS + eff_fee_sats)
            self.db.ratchet_surge_bps_db(cur, now_ts)
            self.db.apply_pocket_cooldown_db(cur, clean_u, now_ts + SPONSORED_WITHDRAW_COOLDOWN_SECONDS, now_ts, full_cooldown=False)
            rcpt, p_sync = self._record_withdrawal_settlement_db(
                cur, wid, clean_u, clean_recip, amt, spons_fee_nah, "SPONSORED_WITHDRAW", now_ts
            )

        return self._broadcast_and_format_withdrawal(
            wid, tx_plan["txid"], tx_plan["raw_hex"], clean_recip, rcpt, p_sync, cfg,
            "Sponsored Bitcoin withdrawal broadcast was rejected",
            sponsored_fee_nah=spons_fee_nah, fee_sats=eff_fee_sats,
        )

    # --- C. Single-Snapshot Zero-Probe /quote Engine ---
    def _quote_l1_withdrawal(self, rail, p, dest_url, now_ts, cfg):
        half_rate = float(self.node.get_fee_estimates()["half_hour_sat_vb"])
        relay_fl = float(cfg.min_relay_feerate)
        u_ins = parse_strict_int(p.get("user_input_count", 1), "User coin count", 1, MAX_USER_SAT_INPUTS_PER_WITHDRAW)
        clean_s, clean_r = self._parse_quote_addrs(p, default_recip_to_sender=True)
        min_wd, raw_amt = int(cfg.min_l1_withdraw_nah), p.get("amount_nah")

        with self.db.read_cursor() as rcur:
            p_row = self.db.get_pocket_ro(rcur, clean_s) if clean_s else None
            p_bal = int(p_row["nah_balance"]) if p_row is not None else 0
            if raw_amt in (None, ""):
                amt = p_bal if (0 < p_bal < min_wd and rail != "SPONSORED_WITHDRAW") else min_wd
            else:
                amt = parse_strict_int(raw_amt, "Withdrawal amount", 1, MAX_CIRCULATING_NAHS)
                if amt < min_wd and not (rail != "SPONSORED_WITHDRAW" and p_bal > 0 and amt == p_bal):
                    raise ValueError(f"Withdrawal amount must be at least {min_wd:,} nah")

            peel_min = self._resolve_carrier_peel_min_ro(rcur, now_ts, cfg)
            v_list = self._select_and_lock_vault_packets_db(rcur, amt, now_ts, raise_on_shortfall=False)
            std_q = quote_peeled_ceremony(
                half_rate, relay_fl, peel_min, amt, v_list=v_list, st_fee=int(cfg.l1_exit_fee_sats), u_ins=u_ins
            )
            _, _, spons_rec_fee, spons_q = self._price_sponsored_exit_ro(rcur, v_list, amt, half_rate, now_ts, cfg, strict_errors=False)
            if amt < min_wd:
                spons_q = {**spons_q, "available": False}
            bounds = compute_pocket_spendable_bounds(p_row, cfg)

        prefer_spons = rail == "SPONSORED_WITHDRAW" or (rail in ("AUTO", "L1") and bool(dest_url))
        rec_rail = "SPONSORED_WITHDRAW" if (prefer_spons and spons_q["available"]) else "POCKET_WITHDRAW"
        out = {
            "rail": rec_rail,
            "recommended_rail": rec_rail,
            "amount_nah": amt,
            "vault_packets_available": bool(v_list),
            "pocket_bounds": bounds,
            "standard_withdraw": std_q,
            "sponsored_withdraw": {
                **spons_q,
                "recommended_fee_sats": spons_rec_fee,
                "fee_summary": compute_fee_summary(
                    amt, spons_q["sponsored_fee_nah"], 0, 0, "SPONSORED_WITHDRAW",
                    sponsored_sats_covered=spons_q["sponsored_sats_total"],
                ),
            },
        }
        if clean_r:
            out["recipient_address"] = clean_r
        if dest_url:
            out["dest_station_url"] = dest_url
        return out

    def _quote_pocket_transfer(self, p, cfg):
        amt = self._parse_capped_payment_nah(p.get("amount_nah", cfg.min_transfer_nah), cfg)
        clean_s, clean_r = self._parse_quote_addrs(p)
        if clean_s and clean_r and clean_s == clean_r:
            raise ValueError("Sender and recipient Pocket addresses must be different")

        with self.db.read_cursor() as rcur:
            p_row = self.db.get_pocket_ro(rcur, clean_s) if clean_s else None
            bounds = compute_pocket_spendable_bounds(p_row, cfg)
            recip_ok, recip_err = True, ""
            if clean_r:
                try:
                    self.db.assert_recipient_pocket_can_receive_ro(rcur, clean_r, amt, cfg)
                except ValueError as exc:
                    recip_ok, recip_err = False, str(exc)

        op_fee = (
            int(bounds["full_sweep_fee_nah"])
            if (p_row is not None and amt == int(bounds["full_sweep_send_nah"]))
            else compute_operator_fee_nah(amt, cfg.send_fee_ppm)
        )
        out = {
            "rail": "POCKET_TO_POCKET",
            "recommended_rail": "POCKET_TO_POCKET",
            "amount_nah": amt,
            "operator_fee_nah": op_fee,
            "total_debit_nah": amt + op_fee,
            "recipient_eligible": recip_ok,
            "pocket_bounds": bounds,
            "fee_summary": compute_fee_summary(amt, op_fee, 0, 0, "POCKET_TO_POCKET"),
        }
        if clean_r:
            out["recipient_address"] = clean_r
        if recip_err:
            out["recipient_note"] = recip_err
        return out

    def quote_operation(self, params=None):
        p = dict(params) if isinstance(params, dict) else {}
        cfg, now_ts = self.cfg, unix_ts()
        decoded_uri = None
        if raw_uri := (p.get("uri") or p.get("nah_uri")):
            decoded_uri = decode_nah_payment_uri(
                raw_uri, forbidden_addrs=self.forbidden_user_addresses(),
                allow_loopback_http=cfg.allow_loopback_peers, local_station_url=cfg.public_url,
            )
            for src_k, dst_k in _URI_QUOTE_FIELD_MAP:
                if decoded_uri.get(src_k) and not p.get(dst_k):
                    p[dst_k] = decoded_uri[src_k]

        rail = str(p.get("rail") or p.get("action") or "AUTO").strip().upper()
        dest_raw = normalize_optional_peer_url(
            p.get("dest_station_url") or p.get("station_url"), allow_loopback_http=cfg.allow_loopback_peers
        )
        dest_url = "" if (cfg.public_url and dest_raw == cfg.public_url) else dest_raw

        if rail in ("WITHDRAW", "POCKET_WITHDRAW", "SPONSORED_WITHDRAW", "L1") or (rail == "AUTO" and bool(dest_url)):
            res = self._quote_l1_withdrawal(rail, p, dest_url, now_ts, cfg)
        elif rail in ("AUTO", "POCKET", "POCKET_TO_POCKET", "POCKET_SEND"):
            if dest_url:
                raise ValueError(
                    "Recipient QR specifies a remote Station — settle directly on the Bitcoin timechain via POCKET_WITHDRAW or SPONSORED_WITHDRAW"
                )
            res = self._quote_pocket_transfer(p, cfg)
        else:
            raise ValueError("Unsupported payment rail — use AUTO, POCKET_TO_POCKET, POCKET_WITHDRAW, or SPONSORED_WITHDRAW")

        if decoded_uri is not None:
            res["decoded_uri"] = decoded_uri
        return res


# === 2. PEER DIRECTORY MIXIN & STATION BANK COORDINATOR ===
class StationPeersMixin:
    def _fetch_peer_info_dict(self, norm_url):
        info, latency_ms = self.node.fetch_peer_json(norm_url, "/station/v1/info")
        require_json_dict(info, "Peer Station /station/v1/info response")
        return info, latency_ms

    def _query_self_bond_metrics_ro(self, rcur):
        eff_v, tot_l = self.db.vault_backing_and_trusted_ro(rcur)
        bond_s = self.db.vault_bond_sats_ro(rcur)
        return eff_v, tot_l, bond_s, max(0, eff_v - tot_l)

    @staticmethod
    def _can_attribute_peer_failure_ro(cur, station_url, announce_fields=None):
        ex = cur.execute(
            "SELECT vault_address, station_pubkey_hex FROM peer_stations WHERE station_url = ?",
            (station_url,),
        ).fetchone()
        if ex is None:
            return False
        if not isinstance(announce_fields, dict):
            return True
        return (
            ex["vault_address"] == announce_fields["vault_address"]
            and ex["station_pubkey_hex"] == announce_fields["station_pubkey_hex"]
        )

    def _record_attributed_peer_failure(
        self, station_url, *, announce_fields=None, mark_insolvent=False,
        confirmed_bond_nahs=None, confirmed_bond_sats=None,
    ):
        cfg = self.cfg
        with self.db.read_cursor() as rcur:
            should_record = self._can_attribute_peer_failure_ro(rcur, station_url, announce_fields)
        if should_record:
            with self.db.write_tx() as cur:
                if self._can_attribute_peer_failure_ro(cur, station_url, announce_fields):
                    self.db.record_peer_probe_failure_db(
                        cur, station_url, unix_ts(),
                        mark_insolvent=mark_insolvent,
                        confirmed_bond_nahs=confirmed_bond_nahs,
                        confirmed_bond_sats=confirmed_bond_sats,
                        cfg=cfg,
                    )

    def probe_and_verify_peer_url(
        self, station_url, *, bond_utxo_hints=(), is_signed_announce=False,
        announce_fields=None, raise_on_error=False, preverified_bond=None,
    ):
        cfg = self.cfg
        norm_u = normalize_peer_station_url(station_url, allow_loopback_http=cfg.allow_loopback_peers)
        if cfg.public_url and norm_u == cfg.public_url:
            if raise_on_error:
                raise ValueError("Station cannot register itself as a remote peer")
            return {"verified": False, "station_url": norm_u, "error": "self"}

        now_ts = unix_ts()
        obs_bond_n = obs_bond_s = None
        mark_insolvent = False

        try:
            info, latency_ms = self._fetch_peer_info_dict(norm_u)
            env = verify_peer_info_envelope(
                info, forbidden_addrs=self.forbidden_user_addresses(),
                now_ts=now_ts, expected_station_url=norm_u, allow_loopback_http=cfg.allow_loopback_peers,
            )
            if isinstance(announce_fields, dict) and (
                env["vault_address"] != announce_fields["vault_address"]
                or env["station_pubkey_hex"] != announce_fields["station_pubkey_hex"]
            ):
                raise ValueError("Peer Station /info keys do not match signed announcement")
            if not env["reported_solvent"]:
                mark_insolvent = True

            ann_hints = normalize_bond_utxo_hints(bond_utxo_hints, max_hints=MAX_BOND_UTXO_HINTS)
            merged_hints = normalize_bond_utxo_hints(
                list(info.get("bond_utxo_hints") or ()) + ann_hints,
                max_hints=MAX_BOND_UTXO_HINTS,
            )
            if (
                isinstance(preverified_bond, dict)
                and preverified_bond.get("vault_address") == env["vault_address"]
                and set(merged_hints).issubset(set(ann_hints))
            ):
                bond = preverified_bond
            else:
                bond = self.node.verify_peer_vault_bond(env["vault_address"], merged_hints)
            obs_bond_n, obs_bond_s = int(bond["confirmed_bond_nahs"]), int(bond["confirmed_bond_sats"])
            if obs_bond_n < int(env["por_total_liabilities_nah"]):
                mark_insolvent = True

            validated = validate_peer_info_payload(
                info, obs_bond_n, obs_bond_s,
                min_bond_nahs=cfg.min_peer_bond_nahs, min_bond_sats=cfg.min_peer_bond_sats,
                preverified_env=env,
            )

            peer_rec = {
                **validated, "station_url": norm_u,
                "timestamp": int(announce_fields["timestamp"]) if isinstance(announce_fields, dict) else now_ts,
            }
            with self.db.write_tx() as cur:
                stored = self.db.upsert_verified_peer_db(
                    cur, peer_rec, obs_bond_n, True, latency_ms, now_ts,
                    confirmed_bond_sats=obs_bond_s, is_signed_announce=bool(is_signed_announce), cfg=cfg,
                )
            if not stored:
                raise ValueError("Another active peer URL already claims this Station Vault or signing key")

            return {
                "verified": True, "station_url": norm_u,
                "vault_address": validated["vault_address"],
                "station_pubkey_hex": validated["station_pubkey_hex"],
                "confirmed_bond_nahs": obs_bond_n, "confirmed_bond_sats": obs_bond_s,
                "free_unallocated_nahs": int(validated["free_unallocated_nahs"]),
                "latency_ms": latency_ms,
            }
        except SyncBackendError as exc:
            err_s = sanitize_log_str(exc, 140)
            if raise_on_error:
                raise ValueError(err_s) from exc
            return {"verified": False, "station_url": norm_u, "transient_local": True, "error": err_s}
        except (PeerHttpError, ValueError) as exc:
            err_s = sanitize_log_str(exc, 140)
            self._record_attributed_peer_failure(
                norm_u,
                announce_fields=(announce_fields if is_signed_announce else None),
                mark_insolvent=mark_insolvent,
                confirmed_bond_nahs=obs_bond_n,
                confirmed_bond_sats=obs_bond_s,
            )
            if raise_on_error:
                raise ValueError(err_s) from exc
            return {"verified": False, "station_url": norm_u, "error": err_s}

    def scan_and_sync_l1_beacons(self, pub_u="", max_txs=64):
        b_scan = self.node.scan_l1_directory_beacons(max_txs=max_txs)
        self_seen = bool(pub_u and pub_u in (b_scan.get("urls") or ()))
        if self_seen:
            with self.db.read_cursor() as rcur:
                already_set = self.db.get_announced_beacon_url_ro(rcur) == pub_u
            if not already_set:
                with self.db.write_tx() as cur:
                    self.db.set_announced_beacon_url_db(cur, pub_u)
        return b_scan, self_seen

    def build_self_peer_candidate_ro(self, rcur, now_ts):
        cfg = self.cfg
        if not cfg.public_url:
            return None
        eff_v, tot_l, bond_s, free_n = self._query_self_bond_metrics_ro(rcur)
        return {
            "station_url": cfg.public_url,
            "station_pubkey_hex": self.station_pubkey32.hex(),
            "station_address": self.station_address,
            "vault_address": self.vault_address,
            "send_fee_ppm": int(cfg.send_fee_ppm),
            "l1_exit_fee_sats": int(cfg.l1_exit_fee_sats),
            "sponsored_nah_per_ksat": int(cfg.sponsored_nah_per_ksat),
            "sponsored_max_feerate": float(cfg.sponsored_max_feerate),
            "free_unallocated_nahs": int(free_n),
            "confirmed_bond_nahs": int(eff_v),
            "confirmed_bond_sats": int(bond_s),
            "por_total_liabilities_nah": int(tot_l),
            "proof_of_reserves_solvent": bool(eff_v >= tot_l),
            "indexer_synced": bool(self.node.is_indexer_synced()),
            "workers_healthy": bool(self.worker.is_healthy()),
            "latency_ms": 1.0,
            "fail_count": 0,
            "verified_at": int(now_ts),
        }

    def build_signed_self_announcement(self, now_ts=None):
        cfg = self.cfg
        if not (pub_u := cfg.public_url) or not self.node.is_indexer_synced() or not self.worker.is_healthy():
            return None
        ts = unix_ts(now_ts)
        with self.db.read_cursor() as rcur:
            eff_v, tot_l, bond_s, free_n = self._query_self_bond_metrics_ro(rcur)
            if eff_v < tot_l or not meets_peer_directory_bond(
                eff_v, bond_s, tot_l, cfg.min_peer_bond_nahs, cfg.min_peer_bond_sats
            ):
                return None
            u_sats, hints = self.db.usable_vault_sats(rcur, ts), self.db.query_bond_utxo_hints(rcur)

        return sign_peer_announcement(
            pub_u, self._station_priv32, self._vault_priv32,
            int(cfg.send_fee_ppm), int(cfg.l1_exit_fee_sats), free_n,
            usable_sats=u_sats, sponsored_nah_per_ksat=int(cfg.sponsored_nah_per_ksat),
            timestamp=ts, bond_utxo_hints=hints, allow_loopback_http=cfg.allow_loopback_peers,
        )

    def verify_self_public_info_reachable(self):
        cfg = self.cfg
        if not cfg.public_url:
            return False, "STATION_PUBLIC_URL is empty"
        try:
            norm_u = normalize_peer_station_url(cfg.public_url, allow_loopback_http=cfg.allow_loopback_peers)
            info, _ = self._fetch_peer_info_dict(norm_u)
            env = verify_peer_info_envelope(
                info, expected_station_url=norm_u, allow_loopback_http=cfg.allow_loopback_peers
            )
        except (ValueError, PeerHttpError) as exc:
            return False, sanitize_log_str(exc, 120)

        if env["station_pubkey_hex"] != self.station_pubkey32.hex():
            return False, "Public URL /station/v1/info signing key does not match this Station"
        if env["vault_address"] != self.vault_address:
            return False, "Public URL /station/v1/info Vault address does not match this Station"
        if not env["reported_solvent"]:
            return False, "Public URL reports Vault reserve deficit"
        return True, ""

    def list_peers(self, query_params=None):
        cfg, now_ts = self.cfg, unix_ts()
        q = query_params if isinstance(query_params, dict) else {}
        lim = opt_query_int(q, "limit", "Page limit", 1, MAX_PEERS_PAGE_LIMIT, DEFAULT_PEERS_PAGE_LIMIT)
        off = opt_query_int(q, "offset", "Page offset", 0, 1_000_000, 0)
        req_amt = opt_query_int(q, "amount_nah", "Minimum free nah", 0, MAX_CIRCULATING_NAHS, 0)
        req_spons = parse_opt_bool_flag(q.get("require_sponsored", False), "require_sponsored", allow_str=True)
        with self.db.read_cursor() as rcur:
            peers, total = self.db.query_peers_page_ro(
                rcur, cfg, now_ts, self_candidate=self.build_self_peer_candidate_ro(rcur, now_ts),
                limit=lim, offset=off, required_amount_nah=req_amt, require_sponsored=req_spons,
            )
        return {
            "peers": peers, "total": total, "limit": lim, "offset": off,
            "min_peer_bond_nahs": int(cfg.min_peer_bond_nahs), "min_peer_bond_sats": int(cfg.min_peer_bond_sats),
        }

    def announce_peer(self, body, client_ip=""):
        cfg, now_ts = self._require_req_cfg(body), unix_ts()
        if client_ip:
            self._peer_buckets.enforce(f"peer_ip|{normalize_rate_limit_ip(client_ip)}", PEER_ANNOUNCE_RATE_LIMIT_PER_MIN)

        ann = verify_peer_announcement(
            body, now_ts=now_ts, allow_loopback_http=cfg.allow_loopback_peers,
            forbidden_addrs=self.forbidden_user_addresses(),
        )
        if cfg.public_url and ann["station_url"] == cfg.public_url:
            raise ValueError("Station cannot announce to itself")

        self._peer_buckets.enforce(f"peer_v|{ann['vault_address']}", PEER_ANNOUNCE_RATE_LIMIT_PER_MIN)
        with self.db.read_cursor() as rcur:
            self.db.can_accept_peer_announce_ro(rcur, ann, now_ts)

        try:
            pre_bond = self.node.verify_peer_vault_bond(ann["vault_address"], ann["bond_utxo_hints"])
        except SyncBackendError as exc:
            raise ValueError(sanitize_log_str(exc, 140)) from exc
        if not meets_peer_directory_bond(
            pre_bond["confirmed_bond_nahs"], pre_bond["confirmed_bond_sats"],
            0, cfg.min_peer_bond_nahs, cfg.min_peer_bond_sats,
        ):
            self._record_attributed_peer_failure(
                ann["station_url"],
                announce_fields=ann,
                confirmed_bond_nahs=pre_bond["confirmed_bond_nahs"],
                confirmed_bond_sats=pre_bond["confirmed_bond_sats"],
            )
            raise ValueError("Peer Station confirmed Bitcoin Vault bond is below required directory floor")

        return self.probe_and_verify_peer_url(
            ann["station_url"], bond_utxo_hints=ann["bond_utxo_hints"],
            is_signed_announce=True, announce_fields=ann, raise_on_error=True,
            preverified_bond=pre_bond,
        )


def _query_node_and_dashboard_ro(node, db, cfg, vault_address, now_ts, extra_ro_fn=None):
    sync_st, fee_snap = node.get_sync_state(), node.get_fee_estimates()
    with db.read_cursor() as rcur:
        stats = db.query_dashboard_stats(rcur, now_ts, cfg=cfg, vault_address=vault_address)
        extra = extra_ro_fn(rcur, stats) if extra_ro_fn is not None else None
    return sync_st, fee_snap, stats, extra


class StationBank(ConfigHolderMixin, StationPocketMixin, StationPeersMixin):
    def __init__(
        self, cfg, db=None, node=None, *, key_path="", master32=None,
        start_daemons=False, env_path="", config_loader=None, quiet=False,
    ):
        self._init_config_holder(cfg)
        self._closed = False
        eff_key_path = str(key_path or getattr(cfg, "station_key_path", DEFAULT_STATION_KEY_PATH)).strip()
        (
            self._station_priv32, self._vault_priv32, self._blind_seed32,
            self.station_pubkey32, self.vault_pubkey32,
            self.station_address, self.vault_address,
        ) = load_station_subkeys_and_addresses(eff_key_path, master32=master32, auto_init=True)

        self._owns_db = self._owns_node = False
        self.db = self.node = None
        try:
            self._assert_valid_cold_address(cfg)
            self._owns_db = db is None
            self.db = db if db is not None else StationDB(cfg.station_db_path, cfg=cfg)
            self.db.update_config(cfg)
            self.db.init_por_tree(self._blind_seed32, self._station_priv32, self.vault_address, vault_priv32=self._vault_priv32)
            self._owns_node = node is None
            self.node = node if node is not None else StationNodeClient(cfg)
            self.node.update_config(cfg)
            if hasattr(self.node, "pin_scan_cache_address"):
                self.node.pin_scan_cache_address(self.vault_address)

            self._addr_buckets, self._micro_buckets, self._peer_buckets = (
                BoundedLRUBuckets(), BoundedLRUBuckets(), BoundedLRUBuckets()
            )
            self.worker = StationWorker(
                self, env_path=(env_path or getattr(cfg, "env_path", "")), config_loader=config_loader, quiet=quiet
            )
            if start_daemons:
                self.worker.start()
        except BaseException:
            self._close_owned_resources_and_wipe()
            raise

    def _assert_valid_cold_address(self, cfg):
        cold_a = str(getattr(cfg, "cold_address", "") or "").strip().lower()
        if cold_a and cold_a in (self.vault_address, self.station_address, BEACON_ADDRESS):
            raise ValueError(
                "STATION_COLD_ADDRESS must be your separate offline bc1p Cold Wallet, "
                "not this Station's hot Vault or Station signing address"
            )

    def update_config(self, new_cfg):
        self._assert_valid_cold_address(new_cfg)
        super().update_config(new_cfg)
        self.db.update_config(new_cfg)
        self.node.update_config(new_cfg)

    def forbidden_user_addresses(self):
        return (BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, self.vault_address, self.station_address)

    def _close_owned_resources_and_wipe(self):
        try:
            if self._owns_db:
                close_quietly(self.db)
            if self._owns_node:
                close_quietly(self.node)
        finally:
            zero_wipe_bytes(self._station_priv32, self._vault_priv32, self._blind_seed32)

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            close_quietly(self.worker)
        finally:
            self._close_owned_resources_and_wipe()

    def _runtime_status_header(self, now_ts, eff_v, tot_l, db_st, db_note, *, sync_st=None):
        eff_sync = self.node.get_sync_state() if sync_st is None else sync_st
        worker_snap = self.worker.health_snapshot()
        synced, w_ok = bool(eff_sync["synced"]), bool(worker_snap["workers_healthy"])
        solvent, hdr = _status_header(now_ts, eff_v, tot_l, synced, w_ok, db_st=db_st, db_note=db_note)
        hdr["sync_mode"] = eff_sync["sync_mode"]
        hdr["synced_tip"] = int(eff_sync["effective_tip"])
        return solvent, synced, w_ok, worker_snap, hdr

    def get_station_info(self):
        cfg, now_ts = self.cfg, unix_ts()
        sync_st, fee_snap, stats, por_meta = _query_node_and_dashboard_ro(
            self.node, self.db, cfg, self.vault_address, now_ts,
            lambda rcur, _st: self.db.get_por_snapshot_for_cursor(
                rcur, self._blind_seed32, self._station_priv32, self.vault_address,
                now_ts=now_ts, vault_priv32=self._vault_priv32,
            ),
        )
        _, _, _, _, hdr = self._runtime_status_header(
            now_ts, stats["vault_nahs"], stats["pocket_liabilities_nahs"],
            stats["status"], stats["status_note"], sync_st=sync_st,
        )
        return {
            **hdr,
            **_base_identity_status_fields(cfg, sync_st, fee_snap, self.vault_address, self.station_pubkey32.hex()),
            "cold_wallet_url": cfg.cold_wallet_url,
            "station_address": self.station_address,
            **{k: stats[k] for k in _PUBLIC_INFO_KEYS},
            "por_root": dict(por_meta or {}),
            "fee_schedule": cfg.fee_schedule_dict(surge_bps=stats["sponsored_surge_bps"]),
            "treasury_policy": cfg.treasury_policy_dict(),
        }

    def get_healthz(self):
        cfg, now_ts = self.cfg, unix_ts()
        with self.db.read_cursor() as rcur:
            eff_v, tot_l, db_st, db_note = self.db.query_health_status_ro(rcur, cfg, now_ts)
        solvent, synced, w_ok, worker_snap, hdr = self._runtime_status_header(
            now_ts, eff_v, tot_l, db_st, db_note
        )
        return {"ok": bool(solvent and synced and w_ok), **hdr, "worker": worker_snap}


# === 3. OPERATOR CLI & BOUNDED KEEP-ALIVE HTTP/1.1 SERVER ===
def _can_prompt_tty(skip_flag):
    return not bool(skip_flag) and sys.stdin is not None and sys.stdin.isatty()


def _out_or_stdout(out_stream):
    return out_stream if out_stream is not None else sys.stdout


def run_setup_wizard(
    env_path=DEFAULT_ENV_FILE, *, cold_address="", public_url="",
    non_interactive=False, probe_rpc_port=True, out_stream=None,
):
    out = _out_or_stdout(out_stream)
    abs_env = resolve_safe_path(env_path, DEFAULT_ENV_FILE)
    env_dir = os.path.dirname(abs_env) or "."
    os.makedirs(env_dir, mode=0o700, exist_ok=True)

    existing_map = parse_env_file(abs_env) if os.path.exists(abs_env) else {}
    db_path, key_path = resolve_db_and_key_paths(existing_map, env_dir, "STATION_DB_PATH", "STATION_KEY_PATH")
    ident = read_station_identity(key_path, auto_init=True)
    detected = detect_local_sovereign_node(base_dir=env_dir, probe_rpc_port=probe_rpc_port)

    eff_cold = str(cold_address or existing_map.get("STATION_COLD_ADDRESS") or "").strip()
    eff_pub = str(public_url or existing_map.get("STATION_PUBLIC_URL") or "").strip()

    if _can_prompt_tty(non_interactive):
        out.write(f"\n=== nah Micro-Bank Station v{STATION_VERSION} Day-1 Setup ===\nDetected Sync Mode : {detected['mode']}\n")
        if not eff_cold or eff_cold == DEFAULT_COLD_ADDRESS:
            eff_cold = input(f"Enter your offline Cold Wallet bc1p address (from {DEFAULT_COLD_WALLET_URL}): ").strip()
        if not eff_pub:
            eff_pub = input(
                f"Optional public HTTPS URL (e.g. {HTTPS_SCHEME}station.yourdomain.com, or Enter for private): "
            ).strip()

    if not eff_cold or eff_cold.lower() == DEFAULT_COLD_ADDRESS:
        raise ValueError(f"A personal bc1p STATION_COLD_ADDRESS (e.g. generated offline at {DEFAULT_COLD_WALLET_URL}) is required")

    clean_cold = validate_distinct_user_p2tr(
        eff_cold, (DEFAULT_COLD_ADDRESS, ident["vault_address"], ident["station_address"]),
        field_name="STATION_COLD_ADDRESS",
    )
    norm_pub = normalize_optional_peer_url(clean_endpoint(eff_pub), allow_loopback_http=False)
    cfg = StationConfig(
        env_path=abs_env, station_db_path=db_path, station_key_path=key_path,
        nah_core_db=existing_map.get("NAH_CORE_DB") or detected["nah_core_db"],
        btc_rpc_url=existing_map.get("BTC_RPC_URL") or detected["btc_rpc_url"],
        btc_rpc_cookie=existing_map.get("BTC_RPC_COOKIE") or detected["btc_rpc_cookie"],
        explorer_api=existing_map.get("EXPLORER_API", detected["explorer_api"]),
        fallback_mempool_api=existing_map.get("FALLBACK_MEMPOOL_API", detected["fallback_mempool_api"]),
        trust_proxy_headers=bool(norm_pub), cold_address=clean_cold, public_url=norm_pub,
    )
    atomic_write_0600(abs_env, render_station_env_text(cfg).encode("utf-8"), strict_chmod=True)
    lines = [
        f"Station Mode       : {detected['mode']}",
        f"Config Saved (0600): {abs_env}",
        f"Master Key (0600)  : {key_path}  <-- COPY THIS 64-CHAR FILE OFFLINE ONCE ON DAY 1",
        f"Hot Vault Address  : {ident['vault_address']}",
        f"Station Signing Key: {ident['station_pubkey_hex']}",
        f"Cold Sweep Target  : {cfg.cold_address}",
        *([f"Public URL (Auto-Beacon): {cfg.public_url}"] if cfg.public_url else []),
        (
            f"\nDay-1 Funding: Send 75,000-100,000 plain BTC sats in ONE transaction (min {int(cfg.low_usable_sats_alert):,} sats) + "
            f"at least {max(int(cfg.min_peer_bond_nahs), int(cfg.low_free_nahs_alert)):,} nah "
            f"to Hot Vault Address {ident['vault_address']}\n"
        ),
    ]
    out.write("\n".join(lines))
    return {
        "mode": detected["mode"], "env_path": abs_env, "key_path": key_path,
        "vault_address": ident["vault_address"], "station_pubkey_hex": ident["station_pubkey_hex"],
        "cold_address": cfg.cold_address, "public_url": cfg.public_url,
    }


def render_systemd_unit(env_path=DEFAULT_ENV_FILE):
    return render_systemd_service_text(
        env_path, os.path.abspath(__file__), sys.executable or "/usr/bin/python3", getpass.getuser() or "root"
    )


def print_station_status(cfg, as_json=False, out_stream=None):
    out = _out_or_stdout(out_stream)
    ident, now_ts = read_station_identity(cfg.station_key_path, auto_init=False), unix_ts()
    use_ro_disk = cfg.station_db_path != ":memory:" and os.path.exists(cfg.station_db_path)
    db_target = cfg.station_db_path if use_ro_disk else ":memory:"
    with contextlib.closing(StationNodeClient(cfg)) as node, contextlib.closing(
        StationDB(db_target, read_only=use_ro_disk, cfg=cfg)
    ) as db:
        sync_st, fee_snap, stats, _ = _query_node_and_dashboard_ro(node, db, cfg, ident["vault_address"], now_ts)

    base_id = _base_identity_status_fields(cfg, sync_st, fee_snap, ident["vault_address"], ident["station_pubkey_hex"])
    rep = {
        "station_version": STATION_VERSION,
        "server_unix_time": int(now_ts),
        "indexer_synced": bool(sync_st["synced"]),
        "btc_tip": int(sync_st["btc_tip"]),
        "nah_tip": int(sync_st["nah_tip"]),
        "proof_of_reserves_solvent": int(stats["vault_nahs"]) >= int(stats["pocket_liabilities_nahs"]),
        **stats,
        **base_id,
    }
    if as_json:
        out.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
        return rep

    b_lbl = "ANNOUNCED ON L1" if rep["announced_beacon_url"] == rep["public_url"] else "WAITING FOR BOND/HTTPS CHECK"
    lines = [
        f"=== nah Micro-Bank Station v{rep['station_version']} Status ===",
        f"Health Status      : {rep['status']} ({rep['status_note']})",
        f"Sync Mode          : {rep['sync_mode']} (BTC {rep['btc_tip']} | nah {rep['nah_tip']} | synced={rep['indexer_synced']})",
        f"Vault Address      : {rep['vault_address']}",
        f"Cold Sweep Address : {rep['cold_address']}",
        *([f"Public URL         : {rep['public_url']} ({b_lbl})"] if rep["public_url"] else []),
        f"1-for-1 Backing    : {rep['vault_nahs']:,} Vault nah >= {rep['pocket_liabilities_nahs']:,} Pocket nah (Free: {rep['free_unallocated_nahs']:,} nah)",
        f"BTC Fee Reserve    : {rep['usable_sats']:,} confirmed sats (+ {rep['trusted_mempool_sats']:,} confirming | {rep['accreted_carrier_sats']:,} accreted)",
        f"Pockets & Peers    : {rep['active_pockets']:,} Active Pockets | {rep['verified_peer_stations']:,} Verified Peers",
        f"Lifetime Harvest   : {rep['lifetime_earned_fee_nah']:,} nah + {rep['lifetime_earned_fee_sats']:,} sats",
        f"Total Cold Swept   : {rep['total_cold_swept_nahs']:,} nah + {rep['total_cold_swept_sats']:,} sats\n",
    ]
    out.write("\n".join(lines))
    return rep


def run_withdraw_all_evacuation(cfg, assume_yes=False, out_stream=None):
    out = _out_or_stdout(out_stream)
    if not cfg.cold_address or cfg.cold_address == DEFAULT_COLD_ADDRESS:
        raise ValueError("Set a personal STATION_COLD_ADDRESS in nah_station.env before running --withdraw-all")
    cold_pk32 = decode_p2tr_address(cfg.cold_address)

    with contextlib.closing(StationBank(cfg, start_daemons=False, quiet=True)) as bank:
        bank.node.require_synced_tip()
        bank.worker.sync_vault_and_prune(now_ts=unix_ts())
        with bank.db.read_cursor() as rcur:
            tot_liab = bank.db.total_pocket_liabilities(rcur)

        if _can_prompt_tty(assume_yes):
            ans = input(
                f"Evacuate all surplus Vault funds above {tot_liab:,} user Pocket nah "
                f"to {cfg.cold_address}? [y/N]: "
            ).strip().lower()
            if ans not in ("y", "yes"):
                out.write("Evacuation cancelled.\n")
                return {"batches": 0, "swept_nah": 0, "swept_sats": 0}

        res = bank.worker.evacuate_surplus_to_cold(cold_pk32, keep_sats=0, max_batches=32, out_stream=out)
        out.write(
            f"Evacuation complete: {res['batches']} tx(s), {res['swept_nah']:,} nah + "
            f"{res['swept_sats']:,} sats sent to {cfg.cold_address}\n"
        )
        return res


class _PayloadTooLargeError(ValueError):
    pass


class _DeadlineRFile:
    def __init__(self, raw_rfile, sock):
        self._raw, self._sock = raw_rfile, sock
        self.deadline_mono = None

    def _arm_timeout(self):
        if self.deadline_mono is not None:
            if (rem := self.deadline_mono - time.monotonic()) <= 0.0:
                raise TimeoutError("HTTP request deadline exceeded")
            self._sock.settimeout(min(HTTP_SOCKET_TIMEOUT_SEC, rem))

    def readline(self, size=-1):
        self._arm_timeout()
        line = self._raw.readline(size)
        if self.deadline_mono is not None and time.monotonic() > self.deadline_mono:
            raise TimeoutError("HTTP request deadline exceeded")
        return line

    def read(self, size=-1):
        if size is None or size < 0:
            self._arm_timeout()
            return self._raw.read(size)
        rem_bytes = int(size)
        if rem_bytes == 0:
            return b""
        read_chunk = self._raw.read1 if hasattr(self._raw, "read1") else self._raw.read
        chunks = []
        while rem_bytes > 0:
            self._arm_timeout()
            chunk = read_chunk(min(16_384, rem_bytes))
            if not chunk:
                break
            chunks.append(chunk)
            rem_bytes -= len(chunk)
        return b"".join(chunks) if len(chunks) != 1 else chunks[0]

    def __getattr__(self, name):
        return getattr(self._raw, name)


class StationRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"nah-station/{STATION_VERSION}"
    sys_version = ""

    def setup(self):
        super().setup()
        self._deadline_rfile = _DeadlineRFile(self.rfile, self.connection)
        self.rfile = self._deadline_rfile

    def _run_timed_request(self):
        self._deadline_rfile.deadline_mono = time.monotonic() + HTTP_REQUEST_DEADLINE_SEC
        try:
            self.handle_one_request()
        finally:
            self._deadline_rfile.deadline_mono = None

    def handle(self):
        self._reqs_handled = 0
        self.close_connection = True
        with contextlib.suppress(*_CLIENT_DISCONNECT_EXC):
            self._run_timed_request()
            while not self.close_connection and not self.server._shutting_down.is_set():
                if not self._wait_for_keepalive_readable():
                    break
                self._run_timed_request()

    def parse_request(self):
        if len(getattr(self, "raw_requestline", b"")) > HTTP_MAX_HEADER_LINE_BYTES:
            self.requestline, self.request_version, self.command = "", "HTTP/1.1", ""
            self.send_error(414, "Request-URI Too Long")
            return False
        if not super().parse_request():
            return False
        hdr_items = self.headers.items() if self.headers is not None else ()
        if len(self.headers) > HTTP_MAX_HEADERS or any(
            (len(k) + len(v)) > HTTP_MAX_HEADER_LINE_BYTES for k, v in hdr_items
        ):
            self.send_error(431, "Request header fields too large")
            return False
        return True

    def _wait_for_keepalive_readable(self):
        if hasattr(self.rfile, "peek"):
            self.connection.setblocking(False)
            try:
                if self.rfile.peek(1):
                    return True
            except BlockingIOError:
                pass
            except OSError:
                return False
            finally:
                with contextlib.suppress(OSError):
                    self.connection.settimeout(HTTP_SOCKET_TIMEOUT_SEC)

        deadline = time.monotonic() + HTTP_KEEPALIVE_IDLE_SEC
        with selectors.DefaultSelector() as sel:
            try:
                sel.register(self.connection, selectors.EVENT_READ)
            except (OSError, ValueError):
                return False
            while not self.server._shutting_down.is_set():
                if (rem := deadline - time.monotonic()) <= 0.0:
                    return False
                if sel.select(min(0.05, rem)):
                    return not self.server._shutting_down.is_set()
        return False

    def log_message(self, fmt, *args):
        if not getattr(self.server, "quiet", False):
            sys.stderr.write(f"[nah-http] {sanitize_log_str(fmt % args if args else fmt, 180)}\n")

    def _should_keep_alive(self, status_code):
        if int(status_code) >= 400 or getattr(self, "request_version", "") < "HTTP/1.1":
            return False
        if getattr(self, "_reqs_handled", 0) >= HTTP_MAX_KEEPALIVE_REQS:
            return False
        conn_hdr = str(self.headers.get("Connection") or "").lower() if getattr(self, "headers", None) else "close"
        return ("close" not in conn_hdr) and self.server.can_keep_alive()

    def _begin_response(self, status_code, content_length, *, force_close=False):
        self._reqs_handled = getattr(self, "_reqs_handled", 0) + 1
        keep = (not force_close) and self._should_keep_alive(status_code)
        self.close_connection = not keep
        self.send_response(int(status_code))
        self.send_header("Content-Length", str(int(content_length)))
        self.send_header("Access-Control-Allow-Origin", "*")
        if keep:
            self.send_header("Connection", "keep-alive")
            self.send_header("Keep-Alive", f"timeout={int(HTTP_KEEPALIVE_IDLE_SEC)}, max={HTTP_MAX_KEEPALIVE_REQS}")
        else:
            self.send_header("Connection", "close")

    def _send_json(self, status_code, payload_dict, *, force_close=False):
        body = compact_json(payload_dict).encode("utf-8")
        try:
            self._begin_response(status_code, len(body), force_close=force_close)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
        except _CLIENT_DISCONNECT_EXC:
            self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        _ = explain
        self._send_json(int(code), {"error": sanitize_log_str(message or "Bad request", 120)}, force_close=True)

    def _handle_request_error(self, method_label, exc, allow_receipt_404=False):
        if isinstance(exc, _PayloadTooLargeError):
            self._send_json(413, {"error": str(exc)}, force_close=True)
        elif isinstance(exc, ValueError):
            msg = str(exc)
            code = (
                429 if "Too many requests" in msg
                else (404 if (allow_receipt_404 and msg == "Transfer receipt was not found") else 400)
            )
            self._send_json(code, {"error": msg}, force_close=True)
        else:
            self.log_message("%s error: %s", method_label, sanitize_log_str(exc, 140))
            self._send_json(500, {"error": "Internal Station error"}, force_close=True)

    def do_OPTIONS(self):
        try:
            self._begin_response(204, 0)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
            self.send_header("Access-Control-Max-Age", "86400")
            self.end_headers()
        except _CLIENT_DISCONNECT_EXC:
            self.close_connection = True

    def _read_bounded_json_body(self, clean_path):
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("Chunked Transfer-Encoding is not supported — provide Content-Length")
        if (raw_cl := self.headers.get("Content-Length")) is None:
            raise ValueError("Content-Length header is required")
        max_b = MAX_RAW_TX_JSON_BODY_BYTES if clean_path in _RAW_TX_POST_PATHS else MAX_JSON_BODY_BYTES
        if (cl := parse_strict_int(raw_cl, "Content-Length", 0, 10_000_000)) > max_b:
            raise _PayloadTooLargeError(f"Request body exceeds {max_b:,}-byte limit")
        raw = self.rfile.read(cl) if cl > 0 else b"{}"
        if len(raw) != cl:
            raise ValueError("Incomplete request body")
        return parse_strict_json(raw)

    def _dispatch_json_request(self, is_post, route_fn):
        try:
            bank = self.server.bank
            cfg = bank.cfg
            client_ip = resolve_client_ip(
                self.client_address[0] if self.client_address else "127.0.0.1", self.headers, cfg
            )
            buckets = self.server.post_ip_buckets if is_post else self.server.get_ip_buckets
            buckets.enforce(normalize_rate_limit_ip(client_ip), compute_http_ip_rate_limit(cfg, is_post=is_post))

            parts = urllib.parse.urlsplit(self.path)
            path = parts.path.rstrip("/") or "/"
            if (res := route_fn(bank, path, parts.query, client_ip)) is None:
                self._send_json(404, {"error": "Endpoint not found"}, force_close=True)
            else:
                self._send_json(res[0], res[1])
        except _CLIENT_DISCONNECT_EXC:
            self.close_connection = True
        except Exception as exc:
            self._handle_request_error("POST" if is_post else "GET", exc, allow_receipt_404=(not is_post))

    def do_GET(self):
        def _route_get(bank, path, raw_query, _client_ip):
            query = parse_http_query_dict(raw_query)
            if path in ("/station/v1/info", "/info", "/"):
                return 200, bank.get_station_info()
            if path in ("/station/v1/healthz", "/healthz"):
                hz = bank.get_healthz()
                return (200 if hz.get("ok") else 503), hz
            if (q_method := _GET_QUERY_ROUTES.get(path)) is not None:
                return 200, getattr(bank, q_method)(query)
            for prefix, arg_key, pass_query, method_name in _GET_PREFIX_ROUTES:
                if path == prefix or path.startswith(prefix + "/"):
                    arg = urllib.parse.unquote(path[len(prefix) :].lstrip("/")) or query.get(arg_key, "")
                    fn = getattr(bank, method_name)
                    return 200, (fn(arg, query) if pass_query else fn(arg))
            return None

        self._dispatch_json_request(False, _route_get)

    def do_POST(self):
        def _route_post(bank, path, _raw_query, client_ip):
            is_ann = path == "/station/v1/peers/announce"
            method_name = None if is_ann else _POST_ROUTES.get(path)
            if not is_ann and method_name is None:
                return None
            body = self._read_bounded_json_body(path)
            return 200, (bank.announce_peer(body, client_ip=client_ip) if is_ann else getattr(bank, method_name)(body))

        self._dispatch_json_request(True, _route_post)


class StationHTTPServer(http.server.HTTPServer):
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, bank, max_workers=DEFAULT_MAX_HTTP_WORKERS, quiet=False):
        if ":" in str(server_address[0] or ""):
            self.address_family = socket.AF_INET6
        super().__init__(server_address, StationRequestHandler)
        self.bank, self.quiet = bank, bool(quiet)
        workers = max(2, min(256, int(max_workers)))
        self._max_workers, self._keepalive_cap = workers, max(1, (workers * 3) // 4)
        self._per_ip_conn_cap = max(8, workers // 2)
        self._shutting_down = threading.Event()
        self._inflight_lock, self._inflight_count = threading.Lock(), 0
        self._ip_conns = {}
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="nah-http")
        self._inflight_sem = threading.Semaphore(workers * 2)
        self.get_ip_buckets, self.post_ip_buckets = BoundedLRUBuckets(), BoundedLRUBuckets()

    def can_keep_alive(self):
        if self._shutting_down.is_set():
            return False
        with self._inflight_lock:
            return self._inflight_count <= self._keepalive_cap

    def _ip_slot_key(self, client_address):
        raw_ip = str(client_address[0] if client_address else "").strip()
        if not raw_ip or is_loopback_peer(raw_ip):
            return ""
        cfg = self.bank.cfg
        if getattr(cfg, "trust_proxy_headers", False):
            ip_obj = parse_ip_literal(raw_ip)
            if ip_obj is not None and any(ip_obj in net for net in getattr(cfg, "_trusted_proxy_nets", ())):
                return ""
        return normalize_rate_limit_ip(raw_ip)

    def _release_inflight_slot(self, ip_key):
        with self._inflight_lock:
            self._inflight_count = max(0, self._inflight_count - 1)
            if ip_key:
                rem = self._ip_conns.get(ip_key, 1) - 1
                if rem <= 0:
                    self._ip_conns.pop(ip_key, None)
                else:
                    self._ip_conns[ip_key] = rem
        self._inflight_sem.release()

    def process_request(self, request, client_address):
        if self._shutting_down.is_set() or not self._inflight_sem.acquire(blocking=False):
            self.close_request(request)
            return
        ip_key = self._ip_slot_key(client_address)
        ip_saturated = False
        with self._inflight_lock:
            if ip_key:
                cur_ip = self._ip_conns.get(ip_key, 0)
                if cur_ip >= self._per_ip_conn_cap:
                    ip_saturated = True
                else:
                    self._ip_conns[ip_key] = cur_ip + 1
            if not ip_saturated:
                self._inflight_count += 1
        if ip_saturated:
            self._inflight_sem.release()
            self.close_request(request)
            return
        try:
            self._pool.submit(self._handle_pooled_request, request, client_address, ip_key)
        except RuntimeError:
            self._release_inflight_slot(ip_key)
            self.close_request(request)

    def _handle_pooled_request(self, request, client_address, ip_key=""):
        try:
            request.settimeout(HTTP_SOCKET_TIMEOUT_SEC)
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self._release_inflight_slot(ip_key)

    def shutdown(self):
        self._shutting_down.set()
        super().shutdown()

    def server_close(self):
        self._shutting_down.set()
        try:
            super().server_close()
        finally:
            self._pool.shutdown(wait=True, cancel_futures=True)


def build_cli_parser():
    parser = argparse.ArgumentParser(
        prog="nah_back_pocket.py", description=f"nah Micro-Bank Station v{STATION_VERSION} (Sovereign Node First)"
    )
    parser.add_argument("--env", default=DEFAULT_ENV_FILE, help="Path to nah_station.env")
    parser.add_argument("--setup", action="store_true", help="Run Day-1 Sovereign/Cloud setup wizard")
    parser.add_argument("--status", action="store_true", help="Show live Vault backing, sync & harvest status")
    parser.add_argument("--json", action="store_true", help="Format --status output as JSON")
    parser.add_argument("--print-systemd", action="store_true", help="Print systemd service unit file")
    parser.add_argument("--withdraw-all", action="store_true", help="Sweep operator surplus Vault funds to Cold Wallet")
    parser.add_argument("--yes", action="store_true", help="Confirm --withdraw-all without interactive prompt")
    parser.add_argument("--cold-address", default="", help="Cold Wallet bc1p address for --setup")
    parser.add_argument("--public-url", default="", help="Optional public HTTPS URL for --setup")
    parser.add_argument("--non-interactive", action="store_true", help="Run --setup without interactive prompts")
    return parser


def run_station_daemon(cfg):
    bank = StationBank(cfg, start_daemons=True, env_path=cfg.env_path, config_loader=reload_station_config)
    httpd = StationHTTPServer((cfg.station_host, cfg.station_port), bank, max_workers=cfg.max_http_workers)
    stop_once = threading.Event()

    def _on_signal(_signum, _frame):
        if not stop_once.is_set():
            stop_once.set()
            threading.Thread(target=httpd.shutdown, daemon=True).start()

    prev_int = signal.signal(signal.SIGINT, _on_signal)
    prev_term = signal.signal(signal.SIGTERM, _on_signal)
    try:
        sys.stderr.write(
            f"[nah-station] v{STATION_VERSION} listening on {HTTP_SCHEME}{cfg.station_host}:{httpd.server_port} "
            f"| mode={bank.node.sync_mode} | vault={bank.vault_address}\n"
        )
        sys.stderr.flush()
        httpd.serve_forever(poll_interval=0.5)
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        httpd.server_close()
        bank.close()


def main(argv=None):
    args = build_cli_parser().parse_args(argv)
    try:
        if args.print_systemd:
            sys.stdout.write(render_systemd_unit(args.env) + "\n")
            return 0
        if args.setup:
            run_setup_wizard(
                args.env, cold_address=args.cold_address,
                public_url=args.public_url, non_interactive=args.non_interactive,
            )
            return 0
        cfg = load_station_config(args.env)
        if args.status:
            print_station_status(cfg, as_json=args.json)
            return 0
        if args.withdraw_all:
            run_withdraw_all_evacuation(cfg, assume_yes=args.yes)
            return 0
        run_station_daemon(cfg)
        return 0
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
