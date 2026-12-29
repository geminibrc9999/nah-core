#!/usr/bin/env python3
"""nah_back_pocket.py (v8.0 — Merchant Pocket API Service, 5-Action Operator CLI & HTTP/1.1 Server)

LLM Architectural Contract:
- DAG Layer: 5 (imports Python stdlib + nah_back_keys, nah_back_bank, nah_back_node, nah_back_station).
- Public HTTP Surface: Unauthenticated/Schnorr-signed JSON endpoints + read-only /p/<post_id> OpenGraph cards (0 admin endpoints, 0 peer-gossip routes).
- Enforced Invariants:
  1. Auth-first L1 deposit registration & pre-DB broadcast: unbroadcast deposits pass mempool acceptance before writing to SQLite.
  2. Keyless counter QR checkout to STATION_COLD_ADDRESS extinguishes Pocket liability directly into sweepable L1 Cold surplus.
  3. Monotonic auth_nonce + BIP-340 Schnorr verification on state-mutating Pocket endpoints, disarming rejected withdrawals against late rebroadcast.
  4. Hardened RFC 9112/9110 HTTP/1.1 Keep-Alive parser (single Host, zero-body HEAD, Transfer-Encoding rejection, strict ASCII-digit Content-Length, gated 100-continue & proxy-aware per-IP active request concurrency).
  5. Stateless HMAC + SHA-256 PoW starter Faucet & atomic 1-step Proof-of-Zap Free-Speech Forum (50k-char posts, 17k-char threaded comments, Earned-Zap topic unlock & /p/<post_id> social cards).
"""

import argparse
import concurrent.futures
import contextlib
import getpass
import hmac
import html
import http.server
import json
import os
import secrets
import selectors
import signal
import socket
import stat
import sys
import threading
import time
import urllib.parse

from nah_back_keys import (
    BoundedLRUBuckets, CANCEL_WITHDRAW_COOLDOWN_SECONDS, ConfigHolderMixin,
    DEFAULT_COLD_ADDRESS, DEFAULT_COLD_WALLET_URL, DEFAULT_ENV_FILE,
    DEFAULT_MAX_HTTP_WORKERS, DEFAULT_STATION_KEY_PATH, EXTERNAL_CARRIER_SATS,
    HTTPS_SCHEME, HTTP_SCHEME, MAX_CIRCULATING_NAHS, MAX_DEPOSIT_TX_HEX_BYTES,
    MAX_SAFE_FEE_SATS, MAX_SPENT_DEPOSIT_REGISTER_CONFS,
    MAX_USER_SAT_INPUTS_PER_WITHDRAW, MAX_VAULT_INPUTS_PER_WITHDRAW,
    MIN_L1_CONFIRMATIONS, MIN_WITHDRAW_FEE_SATS,
    SPONSORED_WITHDRAW_COOLDOWN_SECONDS, STATION_VERSION, StationConfig,
    assert_db_files_not_symlink, assert_not_symlink, atomic_write_0600,
    clean_endpoint, close_quietly, compact_json, compute_http_ip_rate_limit,
    confirmed_utxo_confs, decode_p2tr_address, fcntl, format_transfer_record,
    format_url_host, hmac_sha256, is_loopback_host, json_loads_or,
    load_station_config, load_station_subkeys_and_addresses,
    normalize_optional_station_url, normalize_outpoint_hints,
    normalize_rate_limit_ip, p2tr_spk, parse_bool_flag, parse_env_file,
    parse_epoch_int, parse_hex_str, parse_http_query_dict, parse_ip_literal,
    parse_opt_p2tr, parse_raw_segwit_tx, parse_strict_int, parse_strict_json,
    parse_user_outpoint_list, project_row, read_station_identity,
    reload_station_config, render_station_env_text,
    render_systemd_service_text, require_json_dict, resolve_client_ip,
    resolve_db_and_key_paths, resolve_safe_path, sanitize_log_str, sha256,
    split_csv_or_seq, try_lock_db_fd, unix_ts, unlock_and_close_fd,
    validate_distinct_user_p2tr, validate_http_endpoint_url,
    verify_por_root_envelope, verify_schnorr_auth_payload, zero_wipe_bytes,
)
from nah_back_bank import (
    assert_ceremony_fee_meets_network, build_sponsored_withdraw_tx,
    build_vault_withdraw_tx, compute_fee_summary, compute_operator_fee_nah,
    compute_pocket_spendable_bounds, decode_nah_payment_uri,
    enforce_payment_nah_cap, format_reserve_deficit_note, pack_ceremony_io,
    pack_sat_input_meta, pack_vault_input_meta, price_sponsored_vault_exit,
    quote_peeled_ceremony, resolve_carrier_peel_threshold_sats,
    resolve_pocket_send_fee, select_vault_packets,
    validate_stateless_pocket_fee_range,
    verify_and_assemble_signed_withdrawal,
)
from nah_back_node import (
    StationNodeClient, SyncBackendError, UNREACHABLE_NODE_ERR,
    detect_local_sovereign_node,
)
from nah_back_station import (
    DEPOSIT_OVERLAP_ERR, FAUCET_CHALLENGE_TTL_SEC, FAUCET_CLAIM_AMOUNT_NAH,
    FAUCET_MAX_CLAIMS_PER_IP_24H, FAUCET_POW_DIFFICULTY_BITS,
    SIGNAL_BOARD_MAX_POSTS, SIGNAL_COMMENT_MAX_BODY_CHARS,
    SIGNAL_COMMENT_MIN_ZAP_NAH, SIGNAL_POST_MAX_BODY_CHARS,
    SIGNAL_POST_MIN_ZAP_NAH, SIGNAL_THREAD_MAX_COMMENTS, StationDB,
    StationWorker, format_bcast_reject, settle_missing_withdrawal_db,
)

DEFAULT_GENESIS_STATION_URL = f"{HTTPS_SCHEME}station.nahkahmotors.com"
FORUM_SITE_NAME = "NAH PAY 💎 Signal Forum"

HTTP_SOCKET_TIMEOUT_SEC, HTTP_REQUEST_DEADLINE_SEC = 12.0, 15.0
HTTP_KEEPALIVE_IDLE_SEC, HTTP_MAX_KEEPALIVE_REQS = 4.0, 64
HTTP_MAX_HEADERS, HTTP_MAX_HEADER_LINE_BYTES = 48, 8_192
MAX_JSON_BODY_BYTES = 65_536
MAX_RAW_TX_JSON_BODY_BYTES = MAX_DEPOSIT_TX_HEX_BYTES + 32_768
MAX_FORUM_JSON_BODY_BYTES = 524_288
COIN_SCAN_IP_LIMIT_PER_MIN = 12
FAUCET_REQ_IP_LIMIT_PER_MIN = 15
BOARD_POST_IP_LIMIT_PER_MIN = 6
BOARD_COMMENT_IP_LIMIT_PER_MIN = 24
BOARD_SEARCH_IP_LIMIT_PER_MIN = 30
_CLIENT_DISCONNECT_EXC = (BrokenPipeError, ConnectionResetError, TimeoutError)

_RAW_TX_POST_PATHS = frozenset(("/station/v1/pocket/deposit",))
_FORUM_POST_PATHS = frozenset(("/station/v1/board/post", "/station/v1/board/comment"))
_SHARE_HTML_PREFIXES = ("/p", "/station/v1/p")
_IP_AWARE_POST_ROUTES = frozenset((
    "/station/v1/faucet/challenge",
    "/station/v1/faucet/claim",
    "/station/v1/board/post",
    "/station/v1/board/comment",
))
_NOT_FOUND_ERRORS = frozenset((
    "Transfer receipt was not found",
    "Forum post was not found",
    "Forum comment was not found",
))
_PUBLIC_INFO_KEYS = (
    "vault_nahs", "pocket_liabilities_nahs", "free_unallocated_nahs",
    "usable_sats", "trusted_mempool_sats", "accreted_carrier_sats",
    "confirmed_vault_packets", "confirmed_sat_utxos", "active_pockets",
    "effective_new_pocket_floor_nah",
    "earned_operator_fees_30d_nah", "earned_ceremony_sats_30d",
    "lifetime_earned_fee_nah", "lifetime_earned_fee_sats",
    "total_cold_swept_nahs", "total_cold_swept_sats",
)
_URI_QUOTE_FIELD_MAP = (
    ("recipient_address", "recipient_address"),
    ("amount_nah", "amount_nah"),
    ("station_url", "dest_station_url"),
    ("preferred_rail", "rail"),
)
_GET_QUERY_ROUTES = {
    "/station/v1/quote": "quote_operation",
}
_GET_PREFIX_ROUTES = (
    ("/station/v1/board/post", "post_id", True, "get_signal_thread"),
    ("/station/v1/state", "address", True, "get_wallet_state"),
    ("/station/v1/coins", "address", True, "get_wallet_coins"),
    ("/station/v1/por/proof", "address", False, "get_por_proof"),
    ("/station/v1/receipt", "transfer_id", False, "get_transfer_receipt"),
    ("/station/v1/faucet/challenge", "address", True, "get_faucet_challenge"),
)
_POST_ROUTES = {
    "/station/v1/quote": "quote_operation",
    "/station/v1/pocket/send": "send_pocket_payment",
    "/station/v1/pocket/deposit": "register_pocket_deposit",
    "/station/v1/pocket/withdraw/prepare": "prepare_pocket_withdrawal",
    "/station/v1/pocket/withdraw/confirm": "confirm_pocket_withdrawal",
    "/station/v1/pocket/withdraw/cancel": "cancel_pocket_withdrawal",
    "/station/v1/pocket/withdraw/sponsored": "execute_sponsored_withdrawal",
    "/station/v1/faucet/challenge": "get_faucet_challenge_post",
    "/station/v1/faucet/claim": "claim_faucet_grant",
    "/station/v1/board/post": "publish_signal_post",
    "/station/v1/board/comment": "publish_signal_comment",
}


# === 1. WALLET VIEW, STATUS HEADER, FORUM TEXT SANITIZERS, OPENGRAPH CARDS & WITHDRAWAL HELPERS ===
def _json_seq(items):
    return compact_json(list(items or ()))


def _parse_auth_nonce(body):
    return parse_epoch_int(body.get("auth_nonce"), "Pocket step number")


def _esc_html(val):
    return html.escape(str(val if val is not None else ""), quote=True)


def _js_safe_string_literal(val):
    return (
        json.dumps(str(val or ""))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _validate_forum_item_id(raw_id, label="Forum ID", *, allow_empty=False):
    clean = str(raw_id or "").strip().lower()
    if not clean:
        if allow_empty:
            return ""
        raise ValueError(f"{label} is required")
    if len(clean) > 64 or not all(ch.isascii() and (ch.isalnum() or ch in "-_") for ch in clean):
        raise ValueError(f"Invalid {label}")
    return clean


def _clean_multiline_text(raw_val, max_len=SIGNAL_POST_MAX_BODY_CHARS, label="Post"):
    txt = str(raw_val or "").replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "".join(
        ch if (ch in ("\n", "\t") or (32 <= ord(ch) < 127) or ord(ch) >= 160) else " "
        for ch in txt
    ).strip()
    cap = int(max_len)
    if len(cleaned) > cap:
        raise ValueError(f"{label} cannot exceed {cap:,} characters")
    return cleaned


def _validate_board_ext_url(raw_url, *, allow_loopback=False):
    clean = str(raw_url or "").strip()
    if not clean:
        return ""
    if len(clean) > 240 or any(ord(c) <= 32 or ord(c) >= 127 for c in clean):
        raise ValueError("External post link must be a valid https:// URL (max 240 characters)")
    base_part, sep, frag = clean.partition("#")
    scheme, _, _, _ = validate_http_endpoint_url(
        base_part, allow_loopback=allow_loopback, allow_query=True, label="External post link"
    )
    if scheme != "https" and not allow_loopback:
        raise ValueError("External post link must use https://")
    return f"{base_part}#{frag}" if sep else base_part


def _build_forum_share_html_doc(
    *, card_title, card_desc, target_app_url, og_url="", redirect_With_js=True, status_heading=""
):
    nonce = secrets.token_hex(16)
    csp = (
        f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
        f"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
    t_esc = _esc_html(card_title)
    d_esc = _esc_html(card_desc)
    site_esc = _esc_html(FORUM_SITE_NAME)
    app_esc = _esc_html(target_app_url)
    og_url_tag = f'\n<meta property="og:url" content="{_esc_html(og_url)}">' if og_url else ""
    script_tag = (
        f'\n<script nonce="{nonce}">window.location.replace({_js_safe_string_literal(target_app_url)});</script>'
        if redirect_With_js else ""
    )
    heading_esc = _esc_html(status_heading or card_title)
    doc = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
        f"<title>{t_esc} | {site_esc}</title>\n"
        f'<meta name="description" content="{d_esc}">\n'
        '<meta property="og:type" content="article">\n'
        f'<meta property="og:site_name" content="{site_esc}">\n'
        f'<meta property="og:title" content="{t_esc}">\n'
        f'<meta property="og:description" content="{d_esc}">{og_url_tag}\n'
        '<meta name="twitter:card" content="summary">\n'
        f'<meta name="twitter:title" content="{t_esc}">\n'
        f'<meta name="twitter:description" content="{d_esc}">{script_tag}\n'
        "<style>"
        "body{margin:0;padding:32px 16px;background:#000;color:#fff;"
        "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;"
        "display:flex;justify-content:center;align-items:center;min-height:80vh}"
        ".card{max-width:540px;width:100%;border:2px solid #ff9500;border-radius:18px;"
        "padding:22px 20px;background:#0a0a0a}"
        ".kicker{color:#ff9500;font-size:11px;font-weight:700;letter-spacing:1px;text-transform:uppercase;margin-bottom:8px}"
        "h1{font-size:19px;line-height:1.35;margin:0 0 10px 0;color:#fff}"
        "p{font-size:14px;line-height:1.55;color:rgba(255,255,255,0.84);margin:0 0 16px 0}"
        "a{display:inline-block;background:#ff9500;color:#000;font-weight:700;font-size:13px;"
        "text-decoration:none;padding:10px 16px;border-radius:12px}"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        '<div class="card">\n'
        f'<div class="kicker">{site_esc}</div>\n'
        f"<h1>{heading_esc}</h1>\n"
        f"<p>{d_esc}</p>\n"
        f'<a href="{app_esc}">Open in NAH PAY Signal Forum &rarr;</a>\n'
        "</div>\n"
        "</body>\n"
        "</html>\n"
    )
    return doc, csp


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
        st_note = str(db_note or "Station is healthy and ready for payments.")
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


def _query_node_and_dashboard_ro(node, db, cfg, now_ts, extra_ro_fn=None):
    sync_st, fee_snap = node.get_sync_state(), node.get_fee_estimates()
    with db.read_cursor() as rcur:
        stats = db.query_dashboard_stats(rcur, now_ts, cfg=cfg)
        extra = extra_ro_fn(rcur, stats) if extra_ro_fn is not None else None
    return sync_st, fee_snap, stats, extra


def _query_wallet_activity_ro(cur, clean_addr, now_ts):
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
    return pend_deps, pend_w, txs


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


def _compute_max_sponsored_withdraw(
    p_bal, v_rows, free_sats, vault_pubkey32, half_rate, surge_bps, mem_sats, cfg
):
    min_wd, min_fl = int(cfg.min_l1_withdraw_nah), int(cfg.min_pocket_balance_nah)
    if (
        p_bal <= min_wd
        or int(cfg.sponsored_nah_per_ksat) <= 0
        or half_rate > float(cfg.sponsored_max_feerate)
        or not v_rows
        or not free_sats
    ):
        return 0, 0

    def _quote_at(cand_amt):
        picked = select_vault_packets(v_rows, cand_amt, raise_on_shortfall=False)
        if not picked:
            return None
        v_metas = [pack_vault_input_meta(x) for x in picked]
        _, _, _, sq = price_sponsored_vault_exit(
            free_sats, v_metas, vault_pubkey32, cand_amt, half_rate, cfg,
            surge_bps=surge_bps, trusted_mempool_sats=mem_sats, strict_errors=False,
        )
        return int(sq["sponsored_fee_nah"]) if sq["available"] else None

    v_cap = sum(
        int(r["nah_amount"])
        for r in sorted(v_rows, key=lambda r: (int(r["confirmed_l1"]), int(r["nah_amount"])), reverse=True)[
            :MAX_VAULT_INPUTS_PER_WITHDRAW
        ]
    )
    if (probe_amt := min(p_bal, v_cap)) < min_wd:
        return 0, 0
    if (fee1 := _quote_at(probe_amt)) is None:
        return 0, 0

    for _ in range(3):
        is_full_sweep = (p_bal - fee1) <= v_cap
        cand = (p_bal - fee1) if is_full_sweep else min(p_bal - min_fl - fee1, v_cap)
        if cand < min_wd or (fee2 := _quote_at(cand)) is None:
            return 0, 0
        rem = p_bal - (cand + fee2)
        if rem == 0 or rem >= min_fl:
            return cand, fee2
        if is_full_sweep and 0 < rem < min_fl and rem <= max(10, fee2 * 3):
            hi_cand = p_bal - fee2
            if hi_cand <= v_cap and (fee_hi := _quote_at(hi_cand)) is not None and fee_hi <= fee2:
                return hi_cand, fee2
            return cand, fee2 + rem
        fee1 = max(fee1 + 1, fee2)
    return 0, 0


# === 2. STATION BANK SERVICE (PUBLIC POCKET, FAUCET & FREE-SPEECH FORUM ENDPOINTS) ===
class StationBank(ConfigHolderMixin):
    def __init__(
        self, cfg, db=None, node=None, *, master32=None,
        start_daemons=False, env_path="", config_loader=None, quiet=False,
    ):
        self._init_config_holder(cfg)
        self._closed = False
        eff_key_path = str(getattr(cfg, "station_key_path", DEFAULT_STATION_KEY_PATH)).strip()
        (
            self._station_priv32, self._vault_priv32, self._blind_seed32,
            self.station_pubkey32, self.vault_pubkey32,
            self.station_address, self.vault_address,
        ) = load_station_subkeys_and_addresses(eff_key_path, master32=master32, auto_init=True)

        self._owns_db = self._owns_node = False
        self.db = self.node = None
        try:
            self._assert_valid_cold_address(cfg, db=None)
            self._owns_db = db is None
            self.db = db if db is not None else StationDB(cfg.station_db_path, cfg=cfg)
            self._assert_valid_cold_address(cfg, db=self.db)
            self.db.update_config(cfg)
            self.db.init_por_tree(self._blind_seed32, self._station_priv32, self.vault_address, vault_priv32=self._vault_priv32)
            self.db.ensure_seeded_signal_posts_db(self._configured_cold_addr(cfg))
            self._owns_node = node is None
            self.node = node if node is not None else StationNodeClient(cfg)
            self.node.update_config(cfg)
            self.node.pin_scan_cache_address(self.vault_address)

            self._addr_buckets, self._micro_buckets = BoundedLRUBuckets(), BoundedLRUBuckets()
            self._scan_ip_buckets = BoundedLRUBuckets()
            self._faucet_ip_buckets = BoundedLRUBuckets()
            self._board_post_ip_buckets = BoundedLRUBuckets()
            self._board_comment_ip_buckets = BoundedLRUBuckets()
            self._board_search_ip_buckets = BoundedLRUBuckets()
            self.worker = StationWorker(
                self, env_path=(env_path or getattr(cfg, "env_path", "")), config_loader=config_loader, quiet=quiet
            )
            if start_daemons:
                self.worker.start()
        except BaseException:
            self._close_owned_resources_and_wipe()
            raise

    @staticmethod
    def _configured_cold_addr(cfg):
        ca = str(getattr(cfg, "cold_address", "") or "").strip().lower()
        return ca if (ca and ca != DEFAULT_COLD_ADDRESS) else ""

    def _assert_not_cold_addr(self, clean_addr, cfg, label="Wallet address"):
        if clean_addr == self._configured_cold_addr(cfg):
            raise ValueError(f"{label} must be a personal bc1p wallet address, not the Station's Cold Wallet address")

    def _assert_valid_cold_address(self, cfg, db=None):
        cold_a = str(getattr(cfg, "cold_address", "") or "").strip().lower()
        if cold_a and cold_a in (self.vault_address, self.station_address):
            raise ValueError(
                "STATION_COLD_ADDRESS must be your separate offline bc1p Cold Wallet, "
                "not this Station's Hot Vault or Station signing address"
            )
        if db is not None and cold_a and cold_a != DEFAULT_COLD_ADDRESS:
            with db.read_cursor() as rcur:
                if db.has_active_hot_pocket_ro(rcur, cold_a):
                    raise ValueError(
                        "STATION_COLD_ADDRESS cannot match an active customer Pocket on this Station — "
                        "use a separate offline bc1p Cold Wallet"
                    )

    def update_config(self, new_cfg):
        lock_ctx = self.db._write_lock if self.db is not None else contextlib.nullcontext()
        with lock_ctx:
            self._assert_valid_cold_address(new_cfg, db=self.db)
            super().update_config(new_cfg)
            if self.db is not None:
                self.db.update_config(new_cfg)
                self.db.ensure_seeded_signal_posts_db(self._configured_cold_addr(new_cfg))
            if self.node is not None:
                self.node.update_config(new_cfg)

    def forbidden_internal_addresses(self):
        return (DEFAULT_COLD_ADDRESS, self.vault_address, self.station_address)

    def forbidden_user_addresses(self):
        return (DEFAULT_COLD_ADDRESS, self.cfg.cold_address, self.vault_address, self.station_address)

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

    # --- A. Public Station Info & Solvency Healthz ---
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
        sync_st, fee_snap, stats, (por_meta, faucet_meta) = _query_node_and_dashboard_ro(
            self.node, self.db, cfg, now_ts,
            lambda rcur, _st: (
                self.db.get_por_snapshot_for_cursor(
                    rcur, self._blind_seed32, self._station_priv32, self.vault_address,
                    now_ts=now_ts, vault_priv32=self._vault_priv32,
                ),
                self.db.get_faucet_status_ro(rcur, cfg, now_ts),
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
            "pay_app_url": cfg.pay_app_url,
            "station_address": self.station_address,
            **{k: stats[k] for k in _PUBLIC_INFO_KEYS},
            "por_root": dict(por_meta or {}),
            "fee_schedule": cfg.fee_schedule_dict(surge_bps=stats["sponsored_surge_bps"]),
            "treasury_policy": cfg.treasury_policy_dict(),
            "faucet": faucet_meta,
        }

    def get_healthz(self):
        cfg, now_ts = self.cfg, unix_ts()
        with self.db.read_cursor() as rcur:
            eff_v, tot_l, db_st, db_note = self.db.query_health_status_ro(rcur, cfg, now_ts)
        solvent, synced, w_ok, worker_snap, hdr = self._runtime_status_header(
            now_ts, eff_v, tot_l, db_st, db_note
        )
        return {"ok": bool(solvent and synced and w_ok), **hdr, "worker": worker_snap}

    # --- B. Auth, Validation & Shared Vault Selection Helpers ---
    def _require_req_cfg(self, body, *, require_synced=False):
        require_json_dict(body)
        cfg = self.cfg
        if require_synced:
            self.node.require_synced_tip()
        return cfg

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

    def _validate_recipient_addr(self, raw_addr, field_name="Recipient address"):
        return validate_distinct_user_p2tr(raw_addr, self.forbidden_internal_addresses(), field_name=field_name)

    def _resolve_withdrawal_user_and_recipient(self, body):
        clean_u = self._validate_user_addr(body.get("user_address"))
        raw_r = body.get("recipient_address")
        if raw_r is None or (isinstance(raw_r, str) and not raw_r.strip()):
            return clean_u, clean_u
        return clean_u, self._validate_recipient_addr(raw_r, field_name="Recipient address")

    def _parse_quote_addrs(self, p, *, default_recip_to_sender=False):
        clean_s = parse_opt_p2tr(p.get("sender_address") or p.get("user_address"), "Sender address")
        raw_r = str(p.get("recipient_address") or "").strip()
        clean_r = (
            self._validate_recipient_addr(raw_r, "Recipient address")
            if raw_r else (clean_s if default_recip_to_sender else "")
        )
        return clean_s, clean_r

    def _auth_wallet_action(self, clean_addr, body, cfg, action, *parts, amount_nah=None):
        pk32 = decode_p2tr_address(clean_addr)
        now_ts = verify_schnorr_auth_payload(pk32, body, self.station_pubkey32, action, *parts)
        self._addr_buckets.enforce(clean_addr, cfg.wallet_tx_limit_per_min)
        if amount_nah is not None and int(amount_nah) < int(cfg.pocket_micro_tx_threshold_nah):
            self._micro_buckets.enforce(clean_addr, cfg.pocket_micro_tx_limit_per_min)
        return pk32, now_ts

    def _auth_withdrawal_initiation(self, body, cfg, min_nah, action, *mid_auth_parts):
        amt = parse_strict_int(body.get("amount_nah"), "Withdrawal amount", int(min_nah), MAX_CIRCULATING_NAHS)
        auth_nonce = _parse_auth_nonce(body)
        clean_u, clean_recip = self._resolve_withdrawal_user_and_recipient(body)
        pk_user32, now_ts = self._auth_wallet_action(
            clean_u, body, cfg, action, clean_u, clean_recip, amt, *mid_auth_parts, auth_nonce
        )
        pk_recip32 = pk_user32 if clean_recip == clean_u else decode_p2tr_address(clean_recip)
        return amt, auth_nonce, clean_u, clean_recip, pk_user32, pk_recip32, now_ts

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

    def _execute_pocket_debit_to_recipient_db(
        self, cur, clean_s, recip_addr, amt, sig_fee, auth_nonce, live_cfg, now_ts, *, sender_label="Sender address"
    ):
        self._assert_not_cold_addr(clean_s, live_cfg, sender_label)
        is_cold_recip = (recip_addr == self._configured_cold_addr(live_cfg))
        p_row = self.db.assert_pocket_ready_for_spend(cur, clean_s, amt + sig_fee, now_ts, auth_nonce=auth_nonce)
        eff_fee = resolve_pocket_send_fee(amt, sig_fee, int(p_row["nah_balance"]), live_cfg.send_fee_ppm)
        new_s_bal = self.db.debit_pocket_balance_db(cur, clean_s, amt + eff_fee, live_cfg, now_ts, bump_nonce=True)
        if is_cold_recip:
            new_r_bal = 0
        else:
            self.db.assert_recipient_pocket_can_receive_ro(cur, recip_addr, amt, live_cfg, now_ts=now_ts)
            new_r_bal = self.db.credit_pocket_balance_db(
                cur, recip_addr, amt, live_cfg, now_ts, enforce_floor=True, allow_over_cap=False
            )
        p_sync = self._assert_solvent_and_read_pocket_sync_db(
            cur, clean_s, "Station Vault 1-for-1 reserve check failed — transfer aborted"
        )
        rcpt = self.db.record_signed_transfer(
            cur, "", clean_s, recip_addr, amt, eff_fee, "POCKET_TO_POCKET", self._station_priv32, now_ts
        )
        return rcpt, new_s_bal, new_r_bal, p_sync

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
            trusted_mempool_sats=self.db.trusted_mempool_vault_sats_ro(cur),
            recipient_pubkey32=recipient_pubkey32,
            strict_errors=strict_errors,
        )

    def _validate_standard_withdraw_ro(self, cur, p_row, clean_u, amt, outpoints, now_ts, cfg):
        min_wd, cur_bal = int(cfg.min_l1_withdraw_nah), int(p_row["nah_balance"])
        if amt < min_wd and amt != cur_bal:
            raise ValueError(
                f"Withdrawal amount must be at least {min_wd:,} nah (or your full Pocket balance of {cur_bal:,} nah)"
            )
        self.db.enforce_pocket_balance_rules(cur, cur_bal, cur_bal - amt, cfg, allow_over_cap=True)
        out = []
        for op in outpoints:
            self.db.assert_user_outpoint_available(cur, op, now_ts, caller_addr=clean_u)
            out.append(op)
        return out

    # --- C. Wallet Views, PoR Account Proofs, Coins & Transfer Receipts ---
    def _read_validated_user_por_ro(self, address, fn):
        clean_a, now_ts = self._validate_recipient_addr(address, "Wallet address"), unix_ts()
        with self.db.read_cursor() as rcur:
            p_row = self.db.get_pocket_ro(rcur, clean_a)
            pocket = dict(p_row) if p_row is not None else None
            bd = self.db.query_por_account_breakdown(rcur, p_row=pocket)
            proof = self.db.get_por_snapshot_for_cursor(
                rcur, self._blind_seed32, self._station_priv32, self.vault_address,
                now_ts=now_ts, vault_priv32=self._vault_priv32, address=clean_a,
            )
            return fn(rcur, clean_a, now_ts, pocket, bd, proof)

    def get_por_proof(self, address):
        return self._read_validated_user_por_ro(
            address, lambda _rcur, _a, _ts, _p, bd, proof: {**proof, "account_breakdown": bd}
        )

    def get_wallet_state(self, address, query_params=None, *, client_ip=""):
        _ = query_params
        cfg = self.cfg

        def _build(rcur, clean_a, now_ts, pocket, bd, proof):
            pend_deps, pend_w, txs = _query_wallet_activity_ro(rcur, clean_a, now_ts)
            forum_refs = self.db.query_forum_refs_ro(rcur, (t["transfer_id"] for t in txs))
            p_sync = self.db.read_pocket_sync_state(rcur, p_row=pocket)
            bounds = compute_pocket_spendable_bounds(pocket, cfg)
            cd_until = int(pocket["cooldown_until"]) if pocket is not None else 0
            w_cd_until = int(pocket["withdraw_cooldown_until"]) if pocket is not None else 0
            is_cold_reg = bool(clean_a == self._configured_cold_addr(cfg))
            faucet_st = (
                {
                    "enabled": False,
                    "claim_amount_nah": int(FAUCET_CLAIM_AMOUNT_NAH),
                    "pow_difficulty_bits": int(FAUCET_POW_DIFFICULTY_BITS),
                    "claims_available_estimate": 0,
                    "already_claimed": False,
                    "can_publish_board_post": False,
                    "has_l1_topup": False,
                    "earned_l1_zaps_nah": 0,
                    "topic_unlock_zaps_required_nah": int(SIGNAL_POST_MIN_ZAP_NAH),
                    "eligible": False,
                }
                if is_cold_reg
                else self.db.get_faucet_status_ro(rcur, cfg, now_ts, address=clean_a, ip_key=client_ip)
            )
            return {
                "address": clean_a, "server_unix_time": now_ts,
                "station_pubkey_hex": self.station_pubkey32.hex(),
                "vault_address": self.vault_address,
                "is_cold_register": is_cold_reg,
                "pocket_sync": p_sync, "pocket_bounds": bounds,
                "cooldown_remaining_sec": max(0, cd_until - now_ts),
                "withdraw_cooldown_remaining_sec": max(0, max(cd_until, w_cd_until) - now_ts),
                "account_breakdown": bd, "por_proof": proof,
                "faucet": faucet_st,
                "pending_deposits": pend_deps, "pending_withdrawals": pend_w,
                "recent_transfers": txs, "forum_refs": forum_refs,
            }

        return self._read_validated_user_por_ro(address, _build)

    def get_wallet_coins(self, address, query_params=None, *, client_ip=""):
        clean_a, now_ts = self._validate_user_addr(address), unix_ts()
        raw_hints = query_params.get("sat_hints", "") if isinstance(query_params, dict) else ""
        sat_hints = normalize_outpoint_hints(split_csv_or_seq(raw_hints)) if raw_hints else []
        allow_scan = False
        if not sat_hints:
            with self.db.read_cursor() as rcur:
                allow_scan = self.db.has_wallet_station_state_ro(rcur, clean_a)
            if not allow_scan:
                allow_scan = self.node.has_unspent_local_nah(clean_a)
            if allow_scan and client_ip:
                self._scan_ip_buckets.enforce(client_ip, COIN_SCAN_IP_LIMIT_PER_MIN)
        raw_coins = self.node.list_verified_wallet_coins(
            clean_a, sat_hints=sat_hints, allow_uncached_scan=allow_scan
        )
        with self.db.read_cursor() as rcur:
            nah_avail = self.db.filter_available_user_utxos_ro(rcur, raw_coins["nah_coins"], now_ts, caller_addr=clean_a)
            btc_avail = self.db.filter_available_user_utxos_ro(rcur, raw_coins["btc_fee_coins"], now_ts, caller_addr=clean_a)
        return {
            "address": clean_a, "synced_tip": int(raw_coins["synced_tip"]),
            "nah_coins": nah_avail, "btc_fee_coins": btc_avail, "confirming_coins": raw_coins["confirming_coins"],
        }

    def get_transfer_receipt(self, transfer_id):
        tid = parse_hex_str(transfer_id, 16, "Transfer receipt ID")
        with self.db.read_cursor() as rcur:
            rec = self.db.get_transfer_ro(rcur, tid, station_pubkey_hex=self.station_pubkey32.hex())
        if rec is None:
            raise ValueError("Transfer receipt was not found")
        return rec

    # --- D. PoW Starter Faucet, Free-Speech Proof-of-Zap Forum & OpenGraph Share Cards ---
    def _forum_header_dict(self, cfg, now_ts, faucet):
        min_tr = int(cfg.min_transfer_nah)
        return {
            "server_unix_time": int(now_ts),
            "station_pubkey_hex": self.station_pubkey32.hex(),
            "cold_address": self._configured_cold_addr(cfg),
            "pay_app_url": cfg.pay_app_url,
            "min_post_zap_nah": max(int(SIGNAL_POST_MIN_ZAP_NAH), min_tr),
            "min_comment_zap_nah": max(int(SIGNAL_COMMENT_MIN_ZAP_NAH), min_tr),
            "max_post_body_chars": int(SIGNAL_POST_MAX_BODY_CHARS),
            "max_comment_body_chars": int(SIGNAL_COMMENT_MAX_BODY_CHARS),
            "min_zap_nah": min_tr,
            "send_fee_ppm": int(cfg.send_fee_ppm),
            "faucet": faucet,
        }

    def get_faucet_challenge(self, address="", query_params=None, *, client_ip=""):
        raw_addr = address or (query_params.get("address", "") if isinstance(query_params, dict) else "")
        clean_a = self._validate_user_addr(raw_addr, "Wallet address")
        ip_k = str(client_ip or "local").strip() or "local"
        self._faucet_ip_buckets.enforce(ip_k, FAUCET_REQ_IP_LIMIT_PER_MIN)
        self.node.require_synced_tip()
        cfg, now_ts = self.cfg, unix_ts()

        with self.db.read_cursor() as rcur:
            self.db.assert_vault_por_solvent_ro(rcur)
            f_st = self.db.get_faucet_status_ro(rcur, cfg, now_ts, address=clean_a, ip_key=ip_k)
            no_ip_st = (
                self.db.get_faucet_status_ro(rcur, cfg, now_ts, address=clean_a, ip_key="")
                if (f_st["enabled"] and not f_st["already_claimed"] and not f_st["eligible"])
                else None
            )

        if f_st["already_claimed"]:
            raise ValueError("This bc1p wallet has already claimed its starter nahs")
        if not f_st["enabled"]:
            raise ValueError("Starter faucet pool is temporarily empty — zaps on the Signal Board replenish it automatically")
        if not f_st["eligible"]:
            if no_ip_st and no_ip_st["eligible"]:
                raise ValueError(f"Starter faucet limit reached for your network ({FAUCET_MAX_CLAIMS_PER_IP_24H} claims per 24h)")
            raise ValueError("Starter faucet is only for brand-new 0-balance Pockets")

        diff = int(FAUCET_POW_DIFFICULTY_BITS)
        nonce_hex = secrets.token_hex(16)
        chal_payload = f"v80|{clean_a}|{ip_k}|{now_ts}|{diff}|{nonce_hex}"
        mac_hex = hmac_sha256(self._blind_seed32, b"nah/faucet_chal/v8|" + chal_payload.encode("utf-8")).hex()
        return {
            "address": clean_a,
            "challenge": f"{now_ts}.{diff}.{nonce_hex}.{mac_hex}",
            "pow_difficulty_bits": diff,
            "claim_amount_nah": int(FAUCET_CLAIM_AMOUNT_NAH),
            "expires_at": now_ts + int(FAUCET_CHALLENGE_TTL_SEC),
            "server_unix_time": now_ts,
        }

    def get_faucet_challenge_post(self, body, *, client_ip=""):
        require_json_dict(body)
        return self.get_faucet_challenge(
            body.get("address") or body.get("user_address"), client_ip=client_ip
        )

    def claim_faucet_grant(self, body, *, client_ip=""):
        cfg = self._require_req_cfg(body, require_synced=True)
        clean_a = self._validate_user_addr(body.get("address") or body.get("user_address"), "Wallet address")
        ip_k = str(client_ip or "local").strip() or "local"
        self._faucet_ip_buckets.enforce(ip_k, FAUCET_REQ_IP_LIMIT_PER_MIN)

        challenge = str(body.get("challenge") or "").strip()
        parts = challenge.split(".")
        if len(parts) != 4:
            raise ValueError("Invalid faucet challenge token — tap Claim again")
        chal_ts = parse_epoch_int(parts[0], "Faucet challenge timestamp")
        diff = parse_strict_int(parts[1], "Faucet challenge difficulty", FAUCET_POW_DIFFICULTY_BITS, 32)
        nonce_clean = parse_hex_str(parts[2], 16, "Faucet challenge nonce")
        mac_clean = parse_hex_str(parts[3], 32, "Faucet challenge signature")
        pow_nonce = parse_strict_int(body.get("pow_nonce"), "Proof-of-work solution", 0, 100_000_000_000)

        chal_payload = f"v80|{clean_a}|{ip_k}|{chal_ts}|{diff}|{nonce_clean}"
        exp_mac = hmac_sha256(self._blind_seed32, b"nah/faucet_chal/v8|" + chal_payload.encode("utf-8")).hex()
        if not hmac.compare_digest(mac_clean, exp_mac):
            raise ValueError("Faucet challenge expired or network IP changed — tap Claim again")

        _, now_ts = self._auth_wallet_action(clean_a, body, cfg, "faucet_claim", clean_a, challenge, str(pow_nonce))
        if not ((now_ts - int(FAUCET_CHALLENGE_TTL_SEC)) <= chal_ts <= (now_ts + 60)):
            raise ValueError("Faucet challenge expired — tap Claim again")

        pow_digest = sha256(f"nah_faucet_pow_v80|{challenge}|{clean_a}|{pow_nonce}".encode("ascii"))
        if (int.from_bytes(pow_digest, "big") >> (256 - diff)) != 0:
            raise ValueError("Invalid proof-of-work solution — retry claiming")

        with self.db.write_tx() as cur:
            live_cfg = self.cfg
            self._assert_not_cold_addr(clean_a, live_cfg, "Wallet address")
            res = self.db.claim_faucet_grant_db(
                cur, clean_a, ip_k, self.station_address, self._station_priv32, cfg=live_cfg, now_ts=now_ts
            )
        return {**res, "server_unix_time": now_ts}

    def get_signal_board(self, query_params=None, *, client_ip=""):
        q = query_params if isinstance(query_params, dict) else {}
        cfg, now_ts = self.cfg, unix_ts()
        opt_addr = parse_opt_p2tr(q.get("address"), "Wallet address")
        author_addr = parse_opt_p2tr(q.get("author") or q.get("author_address"), "Author address")
        is_forum_mode = any(k in q for k in ("sort", "q", "query", "offset", "author", "author_address"))
        limit = (
            parse_strict_int(q["limit"], "Board limit", 1, SIGNAL_BOARD_MAX_POSTS)
            if q.get("limit") else (25 if is_forum_mode else SIGNAL_BOARD_MAX_POSTS)
        )
        offset = parse_strict_int(q["offset"], "Board offset", 0, 100_000) if q.get("offset") else 0
        raw_q = "".join(
            ch if ((32 <= ord(ch) < 127) or ord(ch) >= 160) else " "
            for ch in str(q.get("q") or q.get("query") or "")
        ).strip()[:120]
        if raw_q and client_ip:
            self._board_search_ip_buckets.enforce(client_ip, BOARD_SEARCH_IP_LIMIT_PER_MIN)

        with self.db.read_cursor() as rcur:
            faucet = self.db.get_faucet_status_ro(rcur, cfg, now_ts, address=opt_addr, ip_key=client_ip)
            page = self.db.query_signal_board_ro(
                rcur, sort_mode=q.get("sort", "hot"), search_query=raw_q,
                author_address=author_addr, limit=limit, offset=offset, now_ts=now_ts,
            )

        return {**self._forum_header_dict(cfg, now_ts, faucet), **page}

    def get_signal_thread(self, post_id="", query_params=None, *, client_ip=""):
        q = query_params if isinstance(query_params, dict) else {}
        pid = _validate_forum_item_id(post_id or q.get("post_id"), "Forum post ID")
        cfg, now_ts = self.cfg, unix_ts()
        opt_addr = parse_opt_p2tr(q.get("address"), "Wallet address")
        cmt_limit = (
            parse_strict_int(q["limit"], "Comment limit", 1, SIGNAL_THREAD_MAX_COMMENTS)
            if q.get("limit") else SIGNAL_THREAD_MAX_COMMENTS
        )
        raw_off = q.get("comment_offset") if q.get("comment_offset") is not None else q.get("offset")
        cmt_offset = parse_strict_int(raw_off, "Comment offset", 0, 100_000) if raw_off else 0
        with self.db.read_cursor() as rcur:
            thread = self.db.get_signal_thread_ro(
                rcur, pid, comment_limit=cmt_limit, comment_offset=cmt_offset
            )
            if thread is None:
                raise ValueError("Forum post was not found")
            faucet = self.db.get_faucet_status_ro(rcur, cfg, now_ts, address=opt_addr, ip_key=client_ip)

        return {
            **self._forum_header_dict(cfg, now_ts, faucet),
            "post": thread["post"],
            "comments": thread["comments"],
            "comment_offset": thread["comment_offset"],
            "comment_limit": thread["comment_limit"],
            "total_comments": thread["total_comments"],
            "has_more_comments": thread["has_more_comments"],
        }

    def render_signal_share_html(self, post_id="", query_params=None):
        q = query_params if isinstance(query_params, dict) else {}
        cfg = self.cfg
        pay_base = cfg.pay_app_url
        pub_url = cfg.public_url
        is_custom_station = bool(pub_url and pub_url != DEFAULT_GENESIS_STATION_URL)
        station_suffix = f"@{urllib.parse.quote(pub_url, safe='')}" if is_custom_station else ""
        forum_home_url = f"{pay_base}/#forum"

        try:
            pid = _validate_forum_item_id(post_id or q.get("post_id"), "Forum post ID")
        except ValueError:
            doc, csp = _build_forum_share_html_doc(
                card_title="Topic Not Found",
                card_desc="This Signal Forum topic link is invalid or was not found on this Station.",
                target_app_url=forum_home_url,
                redirect_With_js=False,
                status_heading="Forum Topic Not Found",
            )
            return 404, doc, {"Content-Security-Policy": csp, "Cache-Control": "no-store"}

        raw_cid = q.get("c") or q.get("comment_id") or ""
        cand_cid = ""
        if raw_cid:
            with contextlib.suppress(ValueError):
                cand_cid = _validate_forum_item_id(raw_cid, "Forum comment ID", allow_empty=True)

        with self.db.read_cursor() as rcur:
            post_row = self.db.get_signal_post_ro(rcur, pid)
            if post_row is None:
                doc, csp = _build_forum_share_html_doc(
                    card_title="Topic Not Found",
                    card_desc="This Signal Forum topic was not found on this Station.",
                    target_app_url=forum_home_url,
                    redirect_With_js=False,
                    status_heading="Forum Topic Not Found",
                )
                return 404, doc, {"Content-Security-Policy": csp, "Cache-Control": "no-store"}

            post = self.db.format_signal_post_row(post_row, truncate_body=False)
            cmt = None
            if cand_cid:
                cmt_row = self.db.get_signal_comment_ro(rcur, cand_cid)
                if cmt_row is not None and str(cmt_row["post_id"]) == pid:
                    cmt = self.db.format_signal_comment_row(cmt_row)

        matched_cid = cmt["comment_id"] if cmt is not None else ""
        p_title = post["title"]
        p_author = "Genesis Series" if post["is_seeded"] else (post["author_tag"] or "@anon")
        p_zaps = int(post["total_zapped_nah"])
        p_cmts = int(post["comment_count"])

        if cmt is not None:
            c_author = cmt["author_tag"] or "@anon"
            c_zaps = int(cmt["total_zapped_nah"])
            c_excerpt = sanitize_log_str(" ".join(cmt["body_md"].split()), 190)
            card_title = f'💬 {c_author} on "{p_title}"'
            card_desc = f"⚡ {c_zaps:,} nahs on comment • {p_zaps:,} nahs on topic — {c_excerpt}"
        else:
            raw_excerpt = post["summary"] or " ".join(post["body_md"].split())
            excerpt = sanitize_log_str(raw_excerpt, 190)
            cmt_lbl = "comment" if p_cmts == 1 else "comments"
            card_title = f"{p_title} — {p_author}"
            card_desc = f"⚡ {p_zaps:,} nahs • 💬 {p_cmts:,} {cmt_lbl} — {excerpt}"

        frag = f"post:{pid}" + (f":{matched_cid}" if matched_cid else "") + station_suffix
        target_app_url = f"{pay_base}/#{frag}"
        og_url = ""
        if pub_url:
            og_url = f"{pub_url}/p/{urllib.parse.quote(pid, safe='')}"
            if matched_cid:
                og_url += f"?c={urllib.parse.quote(matched_cid, safe='')}"

        doc, csp = _build_forum_share_html_doc(
            card_title=card_title,
            card_desc=card_desc,
            target_app_url=target_app_url,
            og_url=og_url,
            redirect_With_js=True,
        )
        return 200, doc, {"Content-Security-Policy": csp, "Cache-Control": "public, max-age=60"}

    def publish_signal_post(self, body, *, client_ip=""):
        cfg = self._require_req_cfg(body)
        if not self._configured_cold_addr(cfg):
            raise ValueError("This Station has not configured a Cold Register address for forum posts")

        clean_a = self._validate_user_addr(
            body.get("author_address") or body.get("user_address"), "Author address"
        )
        raw_title = sanitize_log_str(body.get("title"), 124).strip()
        if not (6 <= len(raw_title) <= 120):
            raise ValueError("Post title must be between 6 and 120 characters")

        body_md = _clean_multiline_text(body.get("body_md"), max_len=SIGNAL_POST_MAX_BODY_CHARS, label="Post")
        ext_url = _validate_board_ext_url(body.get("ext_url"), allow_loopback=cfg.allow_loopback_http)
        raw_summary = sanitize_log_str(body.get("summary"), 320).strip()
        if not raw_summary:
            flat_body = " ".join(body_md.split())
            fallback_src = (
                (flat_body[:237].rstrip() + "…" if len(flat_body) > 238 else flat_body)
                if flat_body else (ext_url or raw_title)
            )
            raw_summary = sanitize_log_str(fallback_src, 244).strip()
        if len(raw_summary) < 6:
            raise ValueError("Write at least a few words or include an https:// link for your post")
        if not body_md and not ext_url and raw_summary == raw_title:
            raise ValueError("Add either post content or an external https:// link")

        author_tag = sanitize_log_str(body.get("author_tag"), 28).strip() or "@anon"
        raw_tid = str(body.get("transfer_id") or "").strip()
        ip_k = str(client_ip or "local").strip() or "local"
        post_id = f"post-{secrets.token_hex(6)}"

        if raw_tid:
            tid = parse_hex_str(raw_tid, 16, "Post zap receipt ID")
            self._board_post_ip_buckets.enforce(ip_k, BOARD_POST_IP_LIMIT_PER_MIN)
            _, now_ts = self._auth_wallet_action(clean_a, body, cfg, "board_post", clean_a, tid)

            with self.db.write_tx() as cur:
                live_cfg = self.cfg
                self._assert_not_cold_addr(clean_a, live_cfg, "Author address")
                live_cold = self._configured_cold_addr(live_cfg)
                if not live_cold:
                    raise ValueError("Station Cold Register address is not configured")
                self.db.assert_vault_por_solvent_ro(cur)
                post = self.db.create_signal_post_db(
                    cur, post_id, clean_a, tid, raw_title, raw_summary,
                    body_md, ext_url, author_tag, live_cold, now_ts,
                )
                p_sync = self.db.read_pocket_sync_state(cur, clean_a)
            return {"post": post, "pocket_sync": p_sync, "server_unix_time": now_ts}

        eff_min_post = max(int(SIGNAL_POST_MIN_ZAP_NAH), int(cfg.min_transfer_nah))
        amt = self._parse_capped_payment_nah(body.get("amount_nah", eff_min_post), cfg)
        if amt < int(SIGNAL_POST_MIN_ZAP_NAH):
            raise ValueError(f"Publishing a post requires a {int(SIGNAL_POST_MIN_ZAP_NAH):,}+ nah zap stamp")
        auth_nonce = _parse_auth_nonce(body)
        sig_fee = (
            parse_strict_int(body["signed_fee_nah"], "Quoted fee", 0, MAX_CIRCULATING_NAHS)
            if body.get("signed_fee_nah") is not None
            else compute_operator_fee_nah(amt, cfg.send_fee_ppm)
        )
        validate_stateless_pocket_fee_range(amt, sig_fee, cfg.send_fee_ppm)

        self._board_post_ip_buckets.enforce(ip_k, BOARD_POST_IP_LIMIT_PER_MIN)
        _, now_ts = self._auth_wallet_action(
            clean_a, body, cfg, "board_post_pay", clean_a, amt, sig_fee, auth_nonce, amount_nah=amt
        )

        with self.db.write_tx() as cur:
            live_cfg = self.cfg
            self._assert_not_cold_addr(clean_a, live_cfg, "Author address")
            live_cold = self._configured_cold_addr(live_cfg)
            if not live_cold:
                raise ValueError("Station Cold Register address is not configured")
            clean_a_v, clean_cold_v, title_s, body_s, ts_v = self.db.validate_signal_post_rules_ro(
                cur, clean_a, raw_title, body_md, live_cold, now_ts
            )
            rcpt, new_s_bal, _, p_sync = self._execute_pocket_debit_to_recipient_db(
                cur, clean_a_v, clean_cold_v, amt, sig_fee, auth_nonce, live_cfg, ts_v,
                sender_label="Author address",
            )
            post = self.db.insert_signal_post_record_db(
                cur, post_id, clean_a_v, clean_cold_v, rcpt["transfer_id"], amt,
                title_s, raw_summary, body_s, ext_url, author_tag, ts_v,
            )
        return {
            "post": post, "receipt": rcpt, "sender_balance_nah": new_s_bal,
            "pocket_sync": p_sync, "server_unix_time": now_ts,
        }

    def publish_signal_comment(self, body, *, client_ip=""):
        cfg = self._require_req_cfg(body)
        if not self._configured_cold_addr(cfg):
            raise ValueError("This Station has not configured a Cold Register address for forum comments")

        clean_a = self._validate_user_addr(
            body.get("author_address") or body.get("user_address"), "Author address"
        )
        post_id = _validate_forum_item_id(body.get("post_id"), "Forum post ID")
        parent_id = _validate_forum_item_id(body.get("parent_id"), "Parent comment ID", allow_empty=True)
        body_md = _clean_multiline_text(
            body.get("body_md"), max_len=SIGNAL_COMMENT_MAX_BODY_CHARS, label="Comment"
        )
        if len(body_md) < 2:
            raise ValueError("Comment must be at least 2 characters")
        author_tag = sanitize_log_str(body.get("author_tag"), 28).strip() or "@anon"

        raw_tid = str(body.get("transfer_id") or "").strip()
        ip_k = str(client_ip or "local").strip() or "local"
        comment_id = f"cmt-{secrets.token_hex(6)}"

        if raw_tid:
            tid = parse_hex_str(raw_tid, 16, "Comment zap receipt ID")
            self._board_comment_ip_buckets.enforce(ip_k, BOARD_COMMENT_IP_LIMIT_PER_MIN)
            _, now_ts = self._auth_wallet_action(
                clean_a, body, cfg, "board_comment", clean_a, post_id, parent_id, tid
            )

            with self.db.write_tx() as cur:
                live_cfg = self.cfg
                self._assert_not_cold_addr(clean_a, live_cfg, "Author address")
                live_cold = self._configured_cold_addr(live_cfg)
                if not live_cold:
                    raise ValueError("Station Cold Register address is not configured")
                self.db.assert_vault_por_solvent_ro(cur)
                comment = self.db.create_signal_comment_db(
                    cur, comment_id, post_id, parent_id, clean_a,
                    tid, body_md, author_tag, live_cold, now_ts,
                )
                post = self.db.format_signal_post_row(self.db.get_signal_post_ro(cur, post_id), truncate_body=False)
                p_sync = self.db.read_pocket_sync_state(cur, clean_a)
            return {"comment": comment, "post": post, "pocket_sync": p_sync, "server_unix_time": now_ts}

        eff_min_cmt = max(int(SIGNAL_COMMENT_MIN_ZAP_NAH), int(cfg.min_transfer_nah))
        amt = self._parse_capped_payment_nah(body.get("amount_nah", eff_min_cmt), cfg)
        if amt < int(SIGNAL_COMMENT_MIN_ZAP_NAH):
            raise ValueError(f"Publishing a comment requires a {int(SIGNAL_COMMENT_MIN_ZAP_NAH):,}+ nah zap stamp")
        auth_nonce = _parse_auth_nonce(body)
        sig_fee = (
            parse_strict_int(body["signed_fee_nah"], "Quoted fee", 0, MAX_CIRCULATING_NAHS)
            if body.get("signed_fee_nah") is not None
            else compute_operator_fee_nah(amt, cfg.send_fee_ppm)
        )
        validate_stateless_pocket_fee_range(amt, sig_fee, cfg.send_fee_ppm)

        self._board_comment_ip_buckets.enforce(ip_k, BOARD_COMMENT_IP_LIMIT_PER_MIN)
        _, now_ts = self._auth_wallet_action(
            clean_a, body, cfg, "board_comment_pay",
            clean_a, post_id, parent_id, amt, sig_fee, auth_nonce, amount_nah=amt,
        )

        with self.db.write_tx() as cur:
            live_cfg = self.cfg
            self._assert_not_cold_addr(clean_a, live_cfg, "Author address")
            live_cold = self._configured_cold_addr(live_cfg)
            if not live_cold:
                raise ValueError("Station Cold Register address is not configured")
            clean_a_v, clean_cold_v, pid_v, par_id_v, depth_v, body_s, ts_v = self.db.validate_signal_comment_rules_ro(
                cur, post_id, parent_id, clean_a, body_md, live_cold, now_ts
            )
            rcpt, new_s_bal, _, p_sync = self._execute_pocket_debit_to_recipient_db(
                cur, clean_a_v, clean_cold_v, amt, sig_fee, auth_nonce, live_cfg, ts_v,
                sender_label="Author address",
            )
            comment = self.db.insert_signal_comment_record_db(
                cur, comment_id, pid_v, par_id_v, depth_v, clean_a_v, clean_cold_v,
                rcpt["transfer_id"], amt, body_s, author_tag, ts_v,
            )
            post = self.db.format_signal_post_row(self.db.get_signal_post_ro(cur, pid_v), truncate_body=False)
        return {
            "comment": comment, "post": post, "receipt": rcpt,
            "sender_balance_nah": new_s_bal, "pocket_sync": p_sync, "server_unix_time": now_ts,
        }

    # --- E. 1-for-1 Pocket Deposits, Instant Local Transfers & Direct L1 Withdrawals ---
    def _broadcast_and_resolve_deposit_overlaps(self, overlaps, clean_dep, raw_hex, *, needs_bcast):
        if needs_bcast:
            for ov in overlaps:
                if (ov_st := self.node.get_tx_status(ov["txid"])) is None:
                    raise ValueError(UNREACHABLE_NODE_ERR)
                if ov_st.get("confirmed"):
                    raise ValueError("Previous deposit transaction is already confirmed on Bitcoin")
                if ov["depositor_address"] != clean_dep and ov_st.get("seen"):
                    raise ValueError(DEPOSIT_OVERLAP_ERR)
            b_res = self.node.broadcast_raw_tx(raw_hex)
            if not b_res["accepted"]:
                if b_res["transient"]:
                    raise ValueError(UNREACHABLE_NODE_ERR)
                raise ValueError(
                    format_bcast_reject("Deposit transaction broadcast was rejected by the Bitcoin network", b_res)
                )

        for ov in overlaps:
            if (ov_st := self.node.get_tx_status(ov["txid"])) is None:
                raise ValueError(UNREACHABLE_NODE_ERR)
            if ov_st.get("seen"):
                raise ValueError(DEPOSIT_OVERLAP_ERR)
        return tuple(ov["deposit_id"] for ov in overlaps)

    def register_pocket_deposit(self, body):
        cfg = self._require_req_cfg(body)
        eff_tip = self.node.require_synced_tip()
        dep_vout = parse_strict_int(body.get("vout", 1), "Deposit output number", 0, 63)
        amt = parse_strict_int(body.get("amount_nah"), "Deposit amount", 1, MAX_CIRCULATING_NAHS)
        clean_dep = self._validate_user_addr(
            body.get("depositor_address") or body.get("user_address"), "Depositor address"
        )

        raw_hex = str(body.get("raw_tx_hex") or "").strip().lower()
        raw_txid = body.get("txid")
        req_txid = parse_hex_str(raw_txid, 32, "Deposit transaction ID") if raw_txid else ""
        if raw_hex:
            if len(raw_hex) > MAX_DEPOSIT_TX_HEX_BYTES:
                raise ValueError("Deposit transaction exceeds standard Bitcoin size limit")
            parsed_dep = parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
            if req_txid and parsed_dep["txid"] != req_txid:
                raise ValueError("Deposit transaction ID does not match the signed Bitcoin transaction")
            auth_txid = parsed_dep["txid"]
        elif req_txid:
            parsed_dep, auth_txid = None, req_txid
        else:
            raise ValueError("Please include the signed Bitcoin transaction to prove you own this deposit")

        pk_dep32, now_ts = self._auth_wallet_action(
            clean_dep, body, cfg, "pocket_deposit", clean_dep, f"{auth_txid}:{dep_vout}", amt
        )
        if parsed_dep is None:
            raw_hex = (self.node.get_raw_tx_hex(req_txid) or "").strip().lower()
            if not raw_hex:
                raise ValueError("Please include the signed Bitcoin transaction to prove you own this deposit")
            if len(raw_hex) > MAX_DEPOSIT_TX_HEX_BYTES:
                raise ValueError("Deposit transaction exceeds standard Bitcoin size limit")
            parsed_dep = parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
            if parsed_dep["txid"] != req_txid:
                raise ValueError("Fetched deposit transaction does not match requested transaction ID")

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
            raise ValueError("Confirmed on-chain deposit amount does not match requested nah amount")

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
                raise ValueError("Deposit coin is still waiting for 3 Bitcoin confirmations")
            if sp_ver == "TOO_OLD":
                raise ValueError("This deposit is older than the 7-day (1,008-block) recovery window")
            if sp_ver != "VERIFIED":
                raise ValueError("Confirmed on-chain deposit nah amount could not be verified")
            confirmed_active, coin_unspent = True, False

        dep_row = p_sync = None
        idempotent = False
        for attempt in range(2):
            if pre["idempotent"]:
                if needs_bcast and pre["existing"]["status"] == "CONFIRMING_L1":
                    b_res = self.node.broadcast_raw_tx(raw_hex)
                    if not b_res["accepted"] and not b_res["transient"]:
                        raise ValueError(
                            format_bcast_reject("Deposit transaction broadcast was rejected by the Bitcoin network", b_res)
                        )
                superseded_ids = ()
            else:
                superseded_ids = self._broadcast_and_resolve_deposit_overlaps(
                    pre["overlaps"], clean_dep, raw_hex, needs_bcast=(needs_bcast and attempt == 0)
                )

            try:
                with self.db.write_tx() as cur:
                    live_cfg = self.cfg
                    self._assert_not_cold_addr(clean_dep, live_cfg, "Depositor address")
                    dep_row, idempotent = self.db.register_l1_deposit_db(
                        cur, secrets.token_hex(16), dep_info, clean_dep, raw_hex, live_cfg, now_ts,
                        station_priv32=self._station_priv32, coin_unspent_on_l1=coin_unspent,
                        confirmed_active=confirmed_active, superseded_deposit_ids=superseded_ids,
                    )
                    p_sync = self.db.read_pocket_sync_state(cur, clean_dep)
                break
            except ValueError as exc:
                if attempt == 1 or confirmed_active or str(exc) != DEPOSIT_OVERLAP_ERR:
                    raise
                with self.db.read_cursor() as rcur:
                    pre = self.db.validate_l1_deposit_preconditions_ro(
                        rcur, dep_info, clean_dep, raw_hex, self.cfg, now_ts,
                        confirmed_active=False, allow_overlaps=True,
                    )

        return {
            "deposit": dep_row, "already_registered": bool(idempotent),
            "pocket_sync": p_sync, "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    def send_pocket_payment(self, body):
        cfg = self._require_req_cfg(body)
        amt = self._parse_capped_payment_nah(body.get("amount_nah"), cfg)
        recip_addr = self._validate_recipient_addr(body.get("recipient_address"), "Recipient address")
        auth_nonce = _parse_auth_nonce(body)
        sig_fee = (
            parse_strict_int(body["signed_fee_nah"], "Quoted fee", 0, MAX_CIRCULATING_NAHS)
            if body.get("signed_fee_nah") is not None
            else compute_operator_fee_nah(amt, cfg.send_fee_ppm)
        )
        validate_stateless_pocket_fee_range(amt, sig_fee, cfg.send_fee_ppm)

        raw_board_pid = _validate_forum_item_id(body.get("board_post_id"), "Forum post ID", allow_empty=True)
        raw_board_cid = _validate_forum_item_id(body.get("board_comment_id"), "Forum comment ID", allow_empty=True)
        if raw_board_pid and raw_board_cid:
            raise ValueError("Specify either board_post_id or board_comment_id, not both")

        clean_s = self._validate_user_addr(body.get("sender_address") or body.get("user_address"), "Sender address")
        _, now_ts = self._auth_wallet_action(
            clean_s, body, cfg, "pocket_send", clean_s, recip_addr, amt, sig_fee, auth_nonce, amount_nah=amt
        )
        if clean_s == recip_addr:
            raise ValueError("Sender and recipient Pocket addresses must be different")

        with self.db.write_tx() as cur:
            live_cfg = self.cfg
            rcpt, new_s_bal, new_r_bal, p_sync = self._execute_pocket_debit_to_recipient_db(
                cur, clean_s, recip_addr, amt, sig_fee, auth_nonce, live_cfg, now_ts
            )
            board_post = (
                self.db.record_signal_zap_db(cur, raw_board_pid, rcpt["transfer_id"], clean_s, recip_addr, amt, now_ts)
                if raw_board_pid else None
            )
            board_comment = (
                self.db.record_signal_comment_zap_db(cur, raw_board_cid, rcpt["transfer_id"], clean_s, recip_addr, amt, now_ts)
                if raw_board_cid else None
            )

        out = {"receipt": rcpt, "sender_balance_nah": new_s_bal, "recipient_balance_nah": new_r_bal, "pocket_sync": p_sync}
        if board_post is not None:
            out["board_post"] = board_post
        if board_comment is not None:
            out["board_comment"] = board_comment
        return out

    def _begin_pocket_withdrawal_db(self, cur, clean_u, min_req_nah, auth_nonce, now_ts):
        self.db.sweep_expired_locks(cur, now_ts)
        return self.db.assert_pocket_ready_for_spend(
            cur, clean_u, min_req_nah, now_ts, auth_nonce=auth_nonce,
            check_withdraw_cooldown=True, check_inflight_withdrawal=True,
        )

    def _record_withdrawal_settlement_db(
        self, cur, wid, user_addr, recipient_addr, amount_nah, operator_fee_nah, rail, now_ts, *, station_fee_sats=0
    ):
        rcpt = self.db.record_signed_transfer(
            cur, wid, user_addr, (recipient_addr or user_addr), amount_nah, operator_fee_nah,
            rail, self._station_priv32, now_ts, station_fee_sats=int(station_fee_sats),
        )
        return rcpt, self._assert_solvent_and_read_pocket_sync_db(cur, user_addr)

    def _already_confirmed_withdrawal_resp(self, cur, wid, w_row):
        return {
            "withdrawal_id": wid,
            "txid": w_row["txid"],
            "recipient_address": str(w_row["recipient_address"] or w_row["user_address"]),
            "status": w_row["status"],
            "already_confirmed": True,
            "pocket_sync": self.db.read_pocket_sync_state(cur, w_row["user_address"]),
        }

    def _broadcast_and_format_withdrawal(self, wid, txid, raw_tx_hex, recipient_addr, rcpt, p_sync, cfg, reject_msg, **extra):
        b_res = self.node.broadcast_raw_tx(raw_tx_hex)
        if b_res["accepted"]:
            with self.db.write_tx() as cur:
                self.db.promote_withdrawal_completed_db(cur, wid)
            final_st = "COMPLETED"
        elif not b_res["transient"]:
            tx_st = self.node.get_tx_status(txid)
            if isinstance(tx_st, dict) and tx_st.get("seen"):
                if confirmed_utxo_confs(tx_st, self.node.get_consensus_tip()) >= MIN_L1_CONFIRMATIONS:
                    with self.db.write_tx() as cur:
                        self.db.finalize_confirmed_withdrawal_db(cur, wid, txid)
                    self.worker._last_reconcile_mono = 0.0
                    final_st = "CONFIRMED_L1"
                else:
                    with self.db.write_tx() as cur:
                        self.db.promote_withdrawal_completed_db(cur, wid)
                    final_st = "COMPLETED"
            else:
                with self.db.read_cursor() as rcur:
                    w_row = self.db.get_pending_withdrawal_ro(rcur, wid)
                outcome = (
                    settle_missing_withdrawal_db(
                        self.db, self.node, w_row, cfg=cfg, allow_unbroadcast_revert=True
                    )
                    if w_row is not None else "REVERTED"
                )
                if outcome == "CONFIRMED":
                    self.worker._last_reconcile_mono = 0.0
                    final_st = "CONFIRMED_L1"
                else:
                    if outcome == "WAIT":
                        with self.db.write_tx() as cur:
                            self.db.disarm_withdrawal_rebroadcast_db(cur, wid)
                    raise ValueError(format_bcast_reject(reject_msg, b_res))
        else:
            final_st = "BROADCASTING"
        return {
            "withdrawal_id": wid, "txid": txid, "raw_tx_hex": raw_tx_hex,
            "recipient_address": recipient_addr, "status": final_st,
            **extra, "receipt": rcpt, "pocket_sync": p_sync, "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    def prepare_pocket_withdrawal(self, body):
        cfg = self._require_req_cfg(body, require_synced=True)
        fee_sats = parse_strict_int(body.get("fee_sats"), "Bitcoin network fee", MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS)
        raw_ops = parse_user_outpoint_list(
            body.get("user_sat_outpoints"), max_inputs=MAX_USER_SAT_INPUTS_PER_WITHDRAW, item_label="Bitcoin fee coin"
        )
        req_ops = [f"{t}:{v}" for t, v in raw_ops]
        amt, auth_nonce, clean_u, clean_recip, pk_user32, pk_recip32, now_ts = self._auth_withdrawal_initiation(
            body, cfg, 1, "withdraw_prep", fee_sats, ",".join(req_ops)
        )

        self.db.sweep_expired_locks_committed(now_ts)
        with self.db.read_cursor() as rcur:
            p_pre = self.db.assert_pocket_ready_for_spend(
                rcur, clean_u, amt, now_ts, auth_nonce=auth_nonce,
                check_withdraw_cooldown=True, check_inflight_withdrawal=True,
            )
            self._validate_standard_withdraw_ro(rcur, p_pre, clean_u, amt, req_ops, now_ts, cfg)

        verified_u_sats = self.node.verify_user_pure_btc_inputs(clean_u, body.get("user_sat_outpoints"))
        fees = self.node.get_fee_estimates()
        wid, lock_exp = secrets.token_hex(16), now_ts + int(cfg.prep_lock_seconds)

        with self.db.write_tx() as cur:
            p_row = self._begin_pocket_withdrawal_db(cur, clean_u, amt, auth_nonce, now_ts)
            u_ops = self._validate_standard_withdraw_ro(
                cur, p_row, clean_u, amt, [c["outpoint"] for c in verified_u_sats], now_ts, cfg
            )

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
        cfg = self._require_req_cfg(body, require_synced=True)
        wid, w_ro, now_ts = self._load_authed_pending_withdrawal(body, cfg, "withdraw_conf", include_txid=True)
        if w_ro is None:
            raise ValueError("Prepared withdrawal was not found or expired")
        if w_ro["status"] in ("BROADCASTING", "COMPLETED", "CONFIRMED_L1"):
            with self.db.read_cursor() as rcur:
                return self._already_confirmed_withdrawal_resp(rcur, wid, w_ro)

        exp_err = "Prepared withdrawal expired — prepare a fresh withdrawal"
        if w_ro["status"] != "PREPARED" or int(w_ro["expires_at"]) <= now_ts:
            self.db.sweep_expired_locks_committed(now_ts)
            raise ValueError(exp_err)

        txid, signed_hex = verify_and_assemble_signed_withdrawal(w_ro, body, self._vault_priv32, self.vault_pubkey32)
        with self.db.write_tx() as cur:
            live = self.db.get_pending_withdrawal_ro(cur, wid)
            if live is not None and live["status"] in ("BROADCASTING", "COMPLETED", "CONFIRMED_L1"):
                return self._already_confirmed_withdrawal_resp(cur, wid, live)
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
                "UPDATE pending_withdrawals SET raw_tx_hex = ?, status = 'BROADCASTING', "
                "expires_at = 0, created_at = ? WHERE withdrawal_id = ? AND status = 'PREPARED'",
                (signed_hex, now_ts, wid),
            )
            if cur.rowcount != 1:
                raise ValueError(exp_err)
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
                    if live["status"] == "EVICTED_REVERTED":
                        raise ValueError("This withdrawal was already cancelled or refunded to your Pocket")
                    raise ValueError("This withdrawal has already been sent to Bitcoin and can no longer be cancelled")
                self.db.apply_pocket_cooldown_db(
                    cur, u_addr, now_ts + CANCEL_WITHDRAW_COOLDOWN_SECONDS, now_ts, full_cooldown=False
                )
                self.db.abort_prepared_withdrawal_db(cur, live)
            p_sync = self.db.read_pocket_sync_state(cur, u_addr)
        return {"withdrawal_id": wid, "cancelled": True, "pocket_sync": p_sync}

    def execute_sponsored_withdrawal(self, body):
        cfg = self._require_req_cfg(body, require_synced=True)
        if int(cfg.sponsored_nah_per_ksat) <= 0:
            raise ValueError("Zero-BTC withdrawals are not enabled on this Station — attach a Bitcoin fee coin instead")

        max_fee_nah = parse_strict_int(body.get("max_sponsored_fee_nah"), "Maximum nah fee limit", 1, MAX_CIRCULATING_NAHS)
        amt, auth_nonce, clean_u, clean_recip, _, pk_recip32, now_ts = self._auth_withdrawal_initiation(
            body, cfg, cfg.min_l1_withdraw_nah, "withdraw_spons", max_fee_nah
        )

        half_rate = float(self.node.get_fee_estimates()["half_hour_sat_vb"])
        if half_rate > float(cfg.sponsored_max_feerate):
            raise ValueError(
                f"Bitcoin network fees ({half_rate:.2f} sat/vB) are temporarily above this Station's "
                f"zero-BTC limit ({cfg.sponsored_max_feerate:.2f} sat/vB) — wait for fees to calm down or attach a Bitcoin fee coin"
            )

        wid = secrets.token_hex(16)
        with self.db.write_tx() as cur:
            live_cfg = self.cfg
            self._assert_not_cold_addr(clean_u, live_cfg)
            p_row = self._begin_pocket_withdrawal_db(cur, clean_u, amt + 1, auth_nonce, now_ts)
            cur_bal = int(p_row["nah_balance"])
            v_list = self._select_and_lock_vault_packets_db(cur, amt, now_ts)
            sat_pick, exact_est, _, spons_q = self._price_sponsored_exit_ro(
                cur, v_list, amt, half_rate, now_ts, live_cfg, recipient_pubkey32=pk_recip32, strict_errors=True
            )

            spons_fee_nah = int(spons_q["sponsored_fee_nah"])
            rem_bal = cur_bal - (amt + spons_fee_nah)
            if (
                0 < rem_bal < int(live_cfg.min_pocket_balance_nah)
                and rem_bal <= max(10, spons_fee_nah * 3)
                and (spons_fee_nah + rem_bal) <= max_fee_nah
            ):
                spons_fee_nah += rem_bal
            if spons_fee_nah > max_fee_nah:
                raise ValueError(
                    f"Zero-BTC withdrawal fee ({spons_fee_nah:,} nah) is higher than your approved limit "
                    f"({max_fee_nah:,} nah) — refresh your quote and confirm again"
                )
            self.db.debit_pocket_balance_db(cur, clean_u, amt + spons_fee_nah, live_cfg, now_ts, bump_nonce=True)
            tx_plan = build_sponsored_withdraw_tx(
                exact_est["plan"], self._vault_priv32, expected_recipient_pk32=pk_recip32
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
            self.db.adjust_treasury_metrics_db(cur, miner_fees_sats_d=EXTERNAL_CARRIER_SATS + eff_fee_sats)
            self.db.ratchet_surge_bps_db(cur, now_ts)
            self.db.apply_pocket_cooldown_db(cur, clean_u, now_ts + SPONSORED_WITHDRAW_COOLDOWN_SECONDS, now_ts, full_cooldown=False)
            rcpt, p_sync = self._record_withdrawal_settlement_db(
                cur, wid, clean_u, clean_recip, amt, spons_fee_nah, "SPONSORED_WITHDRAW", now_ts
            )

        return self._broadcast_and_format_withdrawal(
            wid, tx_plan["txid"], tx_plan["raw_hex"], clean_recip, rcpt, p_sync, cfg,
            "Zero-BTC Bitcoin withdrawal was rejected by the Bitcoin network",
            sponsored_fee_nah=spons_fee_nah, fee_sats=eff_fee_sats,
        )

    # --- F. Single-Snapshot Zero-Probe /quote Engine ---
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
            v_rows = self.db.query_unlocked_vault_nah_ro(rcur, now_ts, confirmed_only=False)
            free_sats = self.db.query_unlocked_confirmed_sats_ro(rcur, now_ts)
            surge_bps = self.db.get_decayed_surge_bps(rcur, now_ts)
            mem_sats = self.db.trusted_mempool_vault_sats_ro(rcur)

            picked = select_vault_packets(v_rows, amt, raise_on_shortfall=False)
            v_list = [pack_vault_input_meta(x) for x in picked]
            std_q = quote_peeled_ceremony(
                half_rate, relay_fl, peel_min, amt, v_list=v_list, st_fee=int(cfg.l1_exit_fee_sats), u_ins=u_ins
            )
            _, _, spons_rec_fee, spons_q = price_sponsored_vault_exit(
                free_sats, v_list, self.vault_pubkey32, amt, half_rate, cfg,
                surge_bps=surge_bps, trusted_mempool_sats=mem_sats, strict_errors=False,
            )
            if amt < min_wd:
                spons_q = {**spons_q, "available": False}
            spons_max_wd, spons_max_fee = _compute_max_sponsored_withdraw(
                p_bal, v_rows, free_sats, self.vault_pubkey32, half_rate, surge_bps, mem_sats, cfg
            )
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
                "max_withdraw_nah": spons_max_wd,
                "max_withdraw_fee_nah": spons_max_fee,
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

    def _quote_pocket_transfer(self, p, now_ts, cfg):
        amt = self._parse_capped_payment_nah(p.get("amount_nah", cfg.min_transfer_nah), cfg)
        clean_s, clean_r = self._parse_quote_addrs(p)
        if clean_s and clean_r and clean_s == clean_r:
            raise ValueError("Sender and recipient Pocket addresses must be different")
        is_cold_recip = bool(clean_r and clean_r == self._configured_cold_addr(cfg))

        with self.db.read_cursor() as rcur:
            p_row = self.db.get_pocket_ro(rcur, clean_s) if clean_s else None
            bounds = compute_pocket_spendable_bounds(p_row, cfg)
            recip_ok, recip_err = True, ""
            if clean_r and not is_cold_recip:
                try:
                    self.db.assert_recipient_pocket_can_receive_ro(rcur, clean_r, amt, cfg, now_ts=now_ts)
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
            "direct_to_cold_register": is_cold_recip,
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
                raw_uri, forbidden_addrs=self.forbidden_internal_addresses(),
                allow_loopback_http=cfg.allow_loopback_http, local_station_url=cfg.public_url,
            )
            for src_k, dst_k in _URI_QUOTE_FIELD_MAP:
                if decoded_uri.get(src_k) and not p.get(dst_k):
                    p[dst_k] = decoded_uri[src_k]

        rail = str(p.get("rail") or p.get("action") or "AUTO").strip().upper()
        dest_raw = normalize_optional_station_url(
            p.get("dest_station_url") or p.get("station_url"), allow_loopback_http=cfg.allow_loopback_http
        )
        dest_url = "" if (cfg.public_url and dest_raw == cfg.public_url) else dest_raw

        if rail in ("WITHDRAW", "POCKET_WITHDRAW", "SPONSORED_WITHDRAW", "L1") or (rail == "AUTO" and bool(dest_url)):
            res = self._quote_l1_withdrawal(rail, p, dest_url, now_ts, cfg)
        elif rail in ("AUTO", "POCKET", "POCKET_TO_POCKET", "POCKET_SEND"):
            if dest_url:
                raise ValueError(
                    "This QR code belongs to a different Station — use a direct Bitcoin withdrawal to pay this address"
                )
            res = self._quote_pocket_transfer(p, now_ts, cfg)
        else:
            raise ValueError(
                "Unsupported payment option — choose AUTO, POCKET_TO_POCKET, POCKET_WITHDRAW, or SPONSORED_WITHDRAW"
            )

        if decoded_uri is not None:
            res["decoded_uri"] = decoded_uri
        return res


# === 3. 5-ACTION MERCHANT & LLM CLI (--setup, --status, --doctor, --print-systemd, --withdraw-all) ===
def _can_prompt_tty(skip_flag):
    return not bool(skip_flag) and sys.stdin is not None and sys.stdin.isatty()


def _out_or_stdout(out_stream):
    return out_stream if out_stream is not None else sys.stdout


def _check_posix_0600(path):
    if os.name != "posix":
        return True, "0600 (non-POSIX)"
    mode = stat.S_IMODE(os.stat(path).st_mode)
    return (mode == 0o600), f"0{mode:03o}"


def _open_cli_station_db_ro(cfg, *, probe_daemon_lock=False):
    use_ro_disk = cfg.station_db_path != ":memory:" and os.path.exists(cfg.station_db_path)
    daemon_running = False
    if use_ro_disk and probe_daemon_lock:
        assert_db_files_not_symlink(cfg.station_db_path, include_lock=True)
        if fcntl is not None and os.path.exists(lk_p := cfg.station_db_path + ".lock"):
            if (p_fd := try_lock_db_fd(lk_p, create=False)) is None:
                daemon_running = True
            else:
                unlock_and_close_fd(p_fd)
    db_target = cfg.station_db_path if use_ro_disk else ":memory:"
    return StationDB(db_target, read_only=use_ro_disk, cfg=cfg), use_ro_disk, daemon_running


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
    allow_loop = parse_bool_flag(existing_map.get("ALLOW_LOOPBACK_HTTP", False), "ALLOW_LOOPBACK_HTTP")

    if _can_prompt_tty(non_interactive):
        out.write(f"\n=== nah Micro-Bank Station v{STATION_VERSION} Day-1 Setup ===\nDetected Sync Mode : {detected['mode']}\n")
        if not eff_cold or eff_cold == DEFAULT_COLD_ADDRESS:
            eff_cold = input(f"Enter your offline Cold Wallet bc1p address (from {DEFAULT_COLD_WALLET_URL}): ").strip()
        if not eff_pub:
            eff_pub = input(
                f"Optional public HTTPS checkout URL (e.g. {HTTPS_SCHEME}pay.yourshop.com, or Enter for private): "
            ).strip()

    if not eff_cold or eff_cold.lower() == DEFAULT_COLD_ADDRESS:
        raise ValueError(f"A personal bc1p STATION_COLD_ADDRESS (e.g. generated offline at {DEFAULT_COLD_WALLET_URL}) is required")

    clean_cold = validate_distinct_user_p2tr(
        eff_cold, (ident["vault_address"], ident["station_address"]),
        field_name="STATION_COLD_ADDRESS",
    )
    norm_pub = normalize_optional_station_url(clean_endpoint(eff_pub), allow_loopback_http=allow_loop)
    extra_kw = {"pay_app_url": existing_map["PAY_APP_URL"]} if "PAY_APP_URL" in existing_map else {}
    cfg = StationConfig(
        env_path=abs_env, station_db_path=db_path, station_key_path=key_path,
        nah_core_db=existing_map.get("NAH_CORE_DB") or detected["nah_core_db"],
        btc_rpc_url=existing_map.get("BTC_RPC_URL") or detected["btc_rpc_url"],
        btc_rpc_cookie=existing_map.get("BTC_RPC_COOKIE") or detected["btc_rpc_cookie"],
        explorer_api=existing_map.get("EXPLORER_API", detected["explorer_api"]),
        fallback_mempool_api=existing_map.get("FALLBACK_MEMPOOL_API", detected["fallback_mempool_api"]),
        allow_loopback_http=allow_loop,
        trust_proxy_headers=bool(norm_pub), cold_address=clean_cold, public_url=norm_pub,
        **extra_kw,
    )
    atomic_write_0600(abs_env, render_station_env_text(cfg).encode("utf-8"), strict_chmod=True)
    min_nah_lot = max(1, int(cfg.low_free_nahs_alert))
    lines = [
        f"Station Mode       : {detected['mode']}",
        f"Config Saved (0600): {abs_env}",
        f"Master Key (0600)  : {key_path}  <-- COPY THIS 64-CHAR FILE OFFLINE ONCE ON DAY 1",
        f"Hot Vault Address  : {ident['vault_address']}",
        f"Station Signing Key: {ident['station_pubkey_hex']}",
        f"Cold Wallet & QR   : {cfg.cold_address}  (use on counter QR; 0 keys needed on tablet)",
        *([f"Public Checkout URL: {cfg.public_url}"] if cfg.public_url else []),
        (
            f"\nDay-1 Funding: Send 75,000-100,000 plain BTC sats in ONE transaction (min {int(cfg.low_usable_sats_alert):,} sats) + "
            f"working nah (e.g. {min_nah_lot:,}+ nah) to Hot Vault Address {ident['vault_address']}\n"
            f"Verify Anytime     : python3 nah_back_pocket.py --env {abs_env} --doctor\n"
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
    with contextlib.closing(StationNodeClient(cfg)) as node, contextlib.closing(
        _open_cli_station_db_ro(cfg)[0]
    ) as db:
        sync_st, fee_snap, stats, _ = _query_node_and_dashboard_ro(node, db, cfg, now_ts)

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

    floor_lbl = (
        f"{int(rep['effective_new_pocket_floor_nah']):,} nah"
        if rep["effective_new_pocket_floor_nah"] is not None else "FULL"
    )
    lines = [
        f"=== nah Micro-Bank Station v{rep['station_version']} Status ===",
        f"Health Status      : {rep['status']} ({rep['status_note']})",
        f"Sync Mode          : {rep['sync_mode']} (BTC {rep['btc_tip']} | nah {rep['nah_tip']} | synced={rep['indexer_synced']})",
        f"Hot Vault Address  : {rep['vault_address']}",
        f"Cold Wallet & QR   : {rep['cold_address']}",
        *([f"Public Checkout URL: {rep['public_url']}"] if rep["public_url"] else []),
        f"1-for-1 Backing    : {rep['vault_nahs']:,} Vault nah >= {rep['pocket_liabilities_nahs']:,} Pocket nah (Available: {rep['free_unallocated_nahs']:,} nah)",
        f"BTC Fee Reserve    : {rep['usable_sats']:,} confirmed sats (+ {rep['trusted_mempool_sats']:,} confirming | {rep['accreted_carrier_sats']:,} extra on nah coins)",
        f"Active Pockets     : {rep['active_pockets']:,} Pockets (New-Pocket Minimum: {floor_lbl})",
        f"Lifetime Earned    : {rep['lifetime_earned_fee_nah']:,} nah + {rep['lifetime_earned_fee_sats']:,} sats",
        f"Total Cold Swept   : {rep['total_cold_swept_nahs']:,} nah + {rep['total_cold_swept_sats']:,} sats\n",
    ]
    out.write("\n".join(lines))
    return rep


def run_station_doctor(env_path=DEFAULT_ENV_FILE, *, as_json=False, out_stream=None):
    out = _out_or_stdout(out_stream)
    now_ts = unix_ts()
    checks = []
    add_chk = lambda name, status, detail, action="": checks.append(
        {"name": name, "status": status, "detail": detail, "action": action}
    )

    cfg = None
    try:
        abs_env = resolve_safe_path(env_path, DEFAULT_ENV_FILE)
        cfg = load_station_config(abs_env)
        perm_ok, perm_s = _check_posix_0600(abs_env)
        if perm_ok:
            add_chk("config_file", "PASS", f"Loaded {abs_env} ({perm_s})")
        else:
            add_chk("config_file", "FAIL", f"{abs_env} has mode {perm_s} (expected 0600)", f"Run: chmod 600 {abs_env}")
    except (ValueError, OSError) as exc:
        raw_p = sanitize_log_str(env_path or DEFAULT_ENV_FILE, 120)
        add_chk("config_file", "FAIL", str(exc), f"Run: python3 nah_back_pocket.py --setup --env {raw_p}")

    st_priv = v_priv = blind_seed = st_pk32 = None
    st_addr = v_addr = ""
    daemon_running = False
    stats = sync_st = None

    try:
        if cfg is not None:
            try:
                assert_not_symlink(cfg.station_key_path)
                (
                    st_priv, v_priv, blind_seed, st_pk32, _, st_addr, v_addr
                ) = load_station_subkeys_and_addresses(cfg.station_key_path, auto_init=False)
                k_ok, k_mode = _check_posix_0600(cfg.station_key_path)
                if k_ok:
                    add_chk("master_key", "PASS", f"Verified 64-hex key ({k_mode}) -> Vault {v_addr}")
                else:
                    add_chk(
                        "master_key", "FAIL", f"{cfg.station_key_path} has mode {k_mode} (expected 0600)",
                        f"Run: chmod 600 {cfg.station_key_path}",
                    )
            except (ValueError, OSError) as exc:
                add_chk("master_key", "FAIL", str(exc), f"Run: python3 nah_back_pocket.py --setup --env {cfg.env_path}")

            if v_addr:
                if not cfg.cold_address or cfg.cold_address == DEFAULT_COLD_ADDRESS:
                    add_chk(
                        "cold_wallet", "FAIL", "STATION_COLD_ADDRESS is still set to the unspendable default placeholder",
                        f"Set STATION_COLD_ADDRESS in {cfg.env_path} to your offline {DEFAULT_COLD_WALLET_URL} bc1p address",
                    )
                elif cfg.cold_address in (v_addr, st_addr):
                    add_chk(
                        "cold_wallet", "FAIL", "STATION_COLD_ADDRESS matches this Station's Hot Vault or signing key",
                        f"Set STATION_COLD_ADDRESS in {cfg.env_path} to a separate offline bc1p Cold Wallet",
                    )
                else:
                    add_chk("cold_wallet", "PASS", f"Offline Cold Wallet & counter QR target {cfg.cold_address}")

            if st_pk32 is not None:
                try:
                    db_obj, use_ro_disk, daemon_running = _open_cli_station_db_ro(cfg, probe_daemon_lock=True)
                    with contextlib.closing(db_obj) as db:
                        if not db.quick_check_ro():
                            raise ValueError("Station database health check failed")
                        with db.read_cursor() as rcur:
                            if cfg.cold_address and cfg.cold_address != DEFAULT_COLD_ADDRESS and db.has_active_hot_pocket_ro(rcur, cfg.cold_address):
                                raise ValueError("STATION_COLD_ADDRESS matches an active customer Pocket in the database")
                            stats = db.query_dashboard_stats(rcur, now_ts, cfg=cfg)
                            por_meta = db.get_por_snapshot_for_cursor(
                                rcur, blind_seed, st_priv, v_addr, now_ts=now_ts, vault_priv32=v_priv
                            )
                        verify_por_root_envelope(
                            por_meta, st_pk32, v_addr, require_vault_bind=True,
                            public_url=cfg.public_url, allow_loopback_http=cfg.allow_loopback_http, now_ts=now_ts,
                        )
                    if use_ro_disk:
                        db_ok, db_mode = _check_posix_0600(cfg.station_db_path)
                        d_state = "daemon running" if daemon_running else "daemon stopped"
                        if db_ok:
                            add_chk("sqlite_ledger", "PASS", f"Database + 1-for-1 Vault reserve proof verified ({db_mode}, {d_state})")
                        else:
                            add_chk(
                                "sqlite_ledger", "FAIL", f"{cfg.station_db_path} has mode {db_mode} (expected 0600)",
                                f"Run: chmod 600 {cfg.station_db_path}",
                            )
                    else:
                        add_chk("sqlite_ledger", "PASS", "1-for-1 Vault reserve proof verified (database initializes on first start)")
                except (ValueError, OSError) as exc:
                    add_chk("sqlite_ledger", "FAIL", sanitize_log_str(exc, 140), "Check STATION_DB_PATH permissions and disk health")

                with contextlib.closing(StationNodeClient(cfg)) as node:
                    sync_st = node.get_sync_state(force_refresh=True)
                    if sync_st["synced"]:
                        add_chk(
                            "timechain_sync", "PASS",
                            f"{sync_st['sync_mode']} synced at block {sync_st['effective_tip']} (BTC {sync_st['btc_tip']} / nah {sync_st['nah_tip']})",
                        )
                    else:
                        hint = (
                            "Wait for bitcoind and nah_core.py sync to finish catching up to the Bitcoin tip"
                            if sync_st["sync_mode"] != "CLOUD_EXPLORER"
                            else "Check EXPLORER_API / FALLBACK_MEMPOOL_API network connectivity"
                        )
                        add_chk(
                            "timechain_sync", "FAIL",
                            f"{sync_st['sync_mode']} not yet synced (BTC {sync_st['btc_tip']} / nah {sync_st['nah_tip']})", hint,
                        )

                    if stats is not None:
                        eff_v, tot_l = int(stats["vault_nahs"]), int(stats["pocket_liabilities_nahs"])
                        u_sats, m_sats = int(stats["usable_sats"]), int(stats["trusted_mempool_sats"])
                        if sync_st["synced"] and eff_v == 0 and u_sats == 0 and m_sats == 0 and not daemon_running:
                            if (l1_scan := node.scan_vault_l1_state(v_addr)) is not None:
                                eff_v = sum(int(x[3]) for x in l1_scan["confirmed_nah"])
                                u_sats = sum(int(x[3]) for x in l1_scan["confirmed_sats"])
                        if eff_v < tot_l:
                            add_chk(
                                "vault_reserves", "FAIL",
                                f"RESERVE_DEFICIT: {eff_v:,} Vault nah < {tot_l:,} Pocket balances",
                                format_reserve_deficit_note(tot_l - eff_v),
                            )
                        elif (u_sats + m_sats) < int(cfg.low_usable_sats_alert) or (
                            int(cfg.low_free_nahs_alert) > 0 and (eff_v - tot_l) < int(cfg.low_free_nahs_alert)
                        ):
                            add_chk(
                                "vault_reserves", "WARN",
                                f"Funding needed: {eff_v:,} Vault nah (available {eff_v - tot_l:,}) | {u_sats + m_sats:,} plain sats",
                                f"Send 75,000-100,000 plain BTC sats in ONE tx + working nah to Hot Vault {v_addr} (activates after 3 confirmations)",
                            )
                        else:
                            add_chk(
                                "vault_reserves", "PASS",
                                f"1-for-1 backed: {eff_v:,} Vault nah >= {tot_l:,} Pocket nah | {u_sats:,} confirmed + {m_sats:,} confirming sats",
                            )

                    if not cfg.public_url:
                        add_chk("public_endpoint", "PASS", "Private/local mode (STATION_PUBLIC_URL is blank)")
                    else:
                        local_bind = f"{format_url_host(cfg.station_host)}:{cfg.station_port}"
                        try:
                            pr = node.probe_public_station_info(cfg.public_url)
                            p_info = pr["info"]
                            mismatch = (
                                "Station signing key" if str(p_info.get("station_pubkey_hex") or "").lower() != st_pk32.hex()
                                else ("Vault address" if str(p_info.get("vault_address") or "").lower() != v_addr else "")
                            )
                            if mismatch:
                                add_chk(
                                    "public_endpoint", "FAIL",
                                    f"{cfg.public_url} returned a different {mismatch}",
                                    f"Verify your HTTPS tunnel routes {cfg.public_url} to {local_bind}",
                                )
                            else:
                                verify_por_root_envelope(
                                    p_info.get("por_root"), st_pk32, v_addr, require_vault_bind=True,
                                    public_url=cfg.public_url, allow_loopback_http=cfg.allow_loopback_http, now_ts=unix_ts(),
                                )
                                add_chk(
                                    "public_endpoint", "PASS",
                                    f"Reachable at {cfg.public_url} ({pr['latency_ms']} ms) with verified 1-for-1 Vault reserve proof",
                                )
                        except ValueError as exc:
                            add_chk("public_endpoint", "FAIL", sanitize_log_str(exc, 140), "Check public /station/v1/info proxy setup")
                        except SyncBackendError as exc:
                            add_chk(
                                "public_endpoint", "WARN",
                                f"{cfg.public_url} not reachable yet ({sanitize_log_str(exc, 100)})",
                                f"Start nah-station and route your HTTPS tunnel/proxy to {HTTP_SCHEME}{local_bind}",
                            )
    finally:
        zero_wipe_bytes(st_priv, v_priv, blind_seed)

    fail_cnt = sum(1 for c in checks if c["status"] == "FAIL")
    warn_cnt = sum(1 for c in checks if c["status"] == "WARN")
    rep = {
        "station_version": STATION_VERSION,
        "server_unix_time": now_ts,
        "ok": (fail_cnt == 0),
        "ready_for_payments": (fail_cnt == 0 and warn_cnt == 0),
        "daemon_running": daemon_running,
        "vault_address": v_addr,
        "station_pubkey_hex": (st_pk32.hex() if st_pk32 is not None else ""),
        "sync_mode": (sync_st["sync_mode"] if isinstance(sync_st, dict) else ""),
        "fail_count": fail_cnt,
        "warn_count": warn_cnt,
        "checks": checks,
    }
    if as_json:
        out.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
        return rep

    verdict = "READY FOR PAYMENTS" if rep["ready_for_payments"] else ("OK (ACTION PENDING)" if rep["ok"] else "ACTION REQUIRED")
    lines = [f"=== nah Micro-Bank Station v{STATION_VERSION} Doctor ({verdict}) ==="]
    for c in checks:
        lines.append(f"[{c['status']:4s}] {c['name']:16s}: {c['detail']}")
        if c["action"]:
            lines.append(f"       -> Next Step    : {c['action']}")
    lines.append("")
    out.write("\n".join(lines))
    return rep


def run_withdraw_all_evacuation(cfg, assume_yes=False, out_stream=None):
    out = _out_or_stdout(out_stream)
    if not cfg.cold_address or cfg.cold_address == DEFAULT_COLD_ADDRESS:
        raise ValueError("Set a personal STATION_COLD_ADDRESS in nah_station.env before running --withdraw-all")
    cold_pk32 = decode_p2tr_address(cfg.cold_address)

    with contextlib.closing(StationBank(cfg, start_daemons=False, quiet=True)) as bank:
        eff_tip = bank.node.require_synced_tip()
        now_ts = unix_ts()
        bank.db.sweep_expired_locks_committed(now_ts)
        bank.worker.heal_inflight_l1(eff_tip=eff_tip, now_ts=now_ts)
        bank.worker.sync_vault_and_prune(now_ts=now_ts)
        with bank.db.read_cursor() as rcur:
            tot_liab = bank.db.query_confirmed_sweepable_utxos(rcur, now_ts)[2]

        if _can_prompt_tty(assume_yes):
            ans = input(
                f"Evacuate all surplus Vault funds above {tot_liab:,} customer Pocket nah "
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


# === 4. HARDENED KEEP-ALIVE HTTP/1.1 SERVER & DAEMON ENTRYPOINT ===
class _PayloadTooLargeError(ValueError):
    pass


def _check_framing_headers(hdrs, command="POST", req_version="HTTP/1.1"):
    hosts = hdrs.get_all("Host") or ()
    if req_version >= "HTTP/1.1" and len(hosts) != 1:
        raise ValueError("HTTP/1.1 requests require a single Host header")
    if len(hosts) > 1:
        raise ValueError("Duplicate Host headers are not allowed")
    if hosts:
        h_val = str(hosts[0]).strip()
        if (not h_val and req_version >= "HTTP/1.1") or any(
            ord(c) <= 32 or ord(c) >= 127 or c in "/\\?#@," for c in h_val
        ):
            raise ValueError("Invalid Host header")

    if hdrs.get_all("Transfer-Encoding"):
        raise ValueError("Chunked Transfer-Encoding is not supported — provide Content-Length")
    if (exp_vals := hdrs.get_all("Expect")) and any(str(e).strip().lower() != "100-continue" for e in exp_vals):
        raise ValueError("Unsupported Expect header")

    cl_all = hdrs.get_all("Content-Length") or ()
    if len(cl_all) > 1:
        raise ValueError("Duplicate Content-Length headers are not allowed")
    if not cl_all:
        return None
    raw_cl = str(cl_all[0]).strip()
    if not (raw_cl and raw_cl.isascii() and raw_cl.isdigit()):
        raise ValueError("Invalid Content-Length header")
    cl = parse_strict_int(raw_cl, "Content-Length", 0, 10_000_000)
    if command != "POST" and cl != 0:
        raise ValueError("Request body is only allowed on POST endpoints")
    return cl


def _parse_post_content_length(hdrs, clean_path, req_version="HTTP/1.1"):
    if (cl := _check_framing_headers(hdrs, "POST", req_version)) is None:
        raise ValueError("Content-Length header is required")
    if clean_path in _FORUM_POST_PATHS:
        max_b = MAX_FORUM_JSON_BODY_BYTES
    elif clean_path in _RAW_TX_POST_PATHS:
        max_b = MAX_RAW_TX_JSON_BODY_BYTES
    else:
        max_b = MAX_JSON_BODY_BYTES
    if cl > max_b:
        raise _PayloadTooLargeError(f"Request body exceeds {max_b:,}-byte limit")
    return cl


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
        self._header_err_sent = False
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

    def _reject_header(self, code, msg):
        self._header_err_sent = True
        self.send_error(code, str(msg))
        return False

    def _validate_request_headers(self, *, is_expect_100=False):
        if getattr(self, "_header_err_sent", False):
            return False
        hdrs = self.headers
        hdr_items = hdrs.items() if hdrs is not None else ()
        if hdrs is None or len(hdrs) > HTTP_MAX_HEADERS or any(
            (len(k) + len(v)) > HTTP_MAX_HEADER_LINE_BYTES for k, v in hdr_items
        ):
            return self._reject_header(431, "Request header fields too large")
        req_ver = getattr(self, "request_version", "HTTP/1.1")
        try:
            if not is_expect_100:
                _check_framing_headers(hdrs, self.command, req_ver)
                return True
            clean_p = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
            if self.command != "POST":
                return self._reject_header(400, "Expect: 100-continue is only valid on POST requests")
            if clean_p not in _POST_ROUTES:
                return self._reject_header(404, "Endpoint not found")
            _parse_post_content_length(hdrs, clean_p, req_ver)
            return True
        except _PayloadTooLargeError as exc:
            return self._reject_header(413, exc)
        except ValueError as exc:
            return self._reject_header(400, exc)

    def handle_expect_100(self):
        return super().handle_expect_100() if self._validate_request_headers(is_expect_100=True) else False

    def parse_request(self):
        raw_line = getattr(self, "raw_requestline", b"")
        if len(raw_line) > HTTP_MAX_HEADER_LINE_BYTES:
            self.requestline, self.request_version = "", "HTTP/1.1"
            self.command = "HEAD" if raw_line.startswith(b"HEAD ") else ""
            return self._reject_header(414, "Request-URI Too Long")
        return super().parse_request() and self._validate_request_headers(is_expect_100=False)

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

    def _send_raw_body(self, status_code, body_bytes, content_type, extra_headers=None, *, force_close=False):
        try:
            self._begin_response(status_code, len(body_bytes), force_close=force_close)
            self.send_header("Content-Type", content_type)
            for hk, hv in (extra_headers or {}).items():
                self.send_header(str(hk), str(hv))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if getattr(self, "command", "") != "HEAD":
                self.wfile.write(body_bytes)
        except _CLIENT_DISCONNECT_EXC:
            self.close_connection = True

    def _send_json(self, status_code, payload_dict, *, force_close=False):
        self._send_raw_body(
            status_code,
            compact_json(payload_dict).encode("utf-8"),
            "application/json; charset=utf-8",
            {"Cache-Control": "no-store"},
            force_close=force_close,
        )

    def _send_html(self, status_code, html_text, extra_headers=None, *, force_close=False):
        hdrs = {"Cache-Control": "public, max-age=60", **(extra_headers or {})}
        self._send_raw_body(
            status_code,
            str(html_text).encode("utf-8"),
            "text/html; charset=utf-8",
            hdrs,
            force_close=(force_close or int(status_code) >= 400),
        )

    def send_error(self, code, message=None, explain=None):
        _ = explain
        self._send_json(int(code), {"error": sanitize_log_str(message or "Bad request", 120)}, force_close=True)

    def _handle_request_error(self, method_label, exc, allow_not_found_404=False):
        if isinstance(exc, _PayloadTooLargeError):
            self._send_json(413, {"error": str(exc)}, force_close=True)
        elif isinstance(exc, ValueError):
            msg = str(exc)
            code = (
                429 if "Too many requests" in msg
                else (404 if (allow_not_found_404 and msg in _NOT_FOUND_ERRORS) else 400)
            )
            self._send_json(code, {"error": msg}, force_close=True)
        else:
            self.log_message("%s error: %s", method_label, sanitize_log_str(exc, 140))
            self._send_json(500, {"error": "Internal Station error"}, force_close=True)

    def do_OPTIONS(self):
        try:
            self._begin_response(204, 0)
            self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept, Cache-Control")
            if getattr(self.server.bank.cfg, "allow_loopback_http", False):
                self.send_header("Access-Control-Allow-Private-Network", "true")
            self.send_header("Access-Control-Max-Age", "86400")
            self.end_headers()
        except _CLIENT_DISCONNECT_EXC:
            self.close_connection = True

    def do_HEAD(self):
        self.do_GET()

    def _read_bounded_json_body(self, clean_path):
        cl = _parse_post_content_length(self.headers, clean_path, getattr(self, "request_version", "HTTP/1.1"))
        raw = self.rfile.read(cl) if cl > 0 else b"{}"
        if len(raw) != cl:
            raise ValueError("Incomplete request body")
        return parse_strict_json(raw)

    def _dispatch_json_request(self, is_post, route_fn):
        try:
            bank = self.server.bank
            cfg = bank.cfg
            peer_ip = self.client_address[0] if self.client_address else "127.0.0.1"
            client_ip = resolve_client_ip(peer_ip, self.headers, cfg)
            ip_key = normalize_rate_limit_ip(client_ip)
            socket_ip_key = self.server._ip_slot_key(self.client_address)
            active_slot_key = "" if (socket_ip_key or is_loopback_host(client_ip)) else ip_key

            with self.server.acquire_active_ip_slot(active_slot_key):
                buckets = self.server.post_ip_buckets if is_post else self.server.get_ip_buckets
                buckets.enforce(ip_key, compute_http_ip_rate_limit(cfg, is_post=is_post))

                parts = urllib.parse.urlsplit(self.path)
                path = parts.path.rstrip("/") or "/"
                if (res := route_fn(bank, path, parts.query, ip_key)) is None:
                    self._send_json(404, {"error": "Endpoint not found"}, force_close=True)
                elif len(res) == 3:
                    self._send_html(res[0], res[1], res[2])
                else:
                    self._send_json(res[0], res[1])
        except _CLIENT_DISCONNECT_EXC:
            self.close_connection = True
        except Exception as exc:
            self._handle_request_error("POST" if is_post else "GET", exc, allow_not_found_404=(not is_post))

    def do_GET(self):
        def _route_get(bank, path, raw_query, ip_key):
            query = parse_http_query_dict(raw_query)
            if path in ("/station/v1/info", "/info", "/"):
                return 200, bank.get_station_info()
            if path in ("/station/v1/healthz", "/healthz"):
                hz = bank.get_healthz()
                return (200 if hz.get("ok") else 503), hz
            if path == "/station/v1/board":
                return 200, bank.get_signal_board(query, client_ip=ip_key)
            for share_pfx in _SHARE_HTML_PREFIXES:
                if path == share_pfx or path.startswith(share_pfx + "/"):
                    arg = urllib.parse.unquote(path[len(share_pfx) :].lstrip("/"))
                    return bank.render_signal_share_html(arg, query)
            if (q_method := _GET_QUERY_ROUTES.get(path)) is not None:
                return 200, getattr(bank, q_method)(query)
            for prefix, arg_key, pass_query, method_name in _GET_PREFIX_ROUTES:
                if path == prefix or path.startswith(prefix + "/"):
                    arg = urllib.parse.unquote(path[len(prefix) :].lstrip("/")) or query.get(arg_key, "")
                    fn = getattr(bank, method_name)
                    return 200, (fn(arg, query, client_ip=ip_key) if pass_query else fn(arg))
            return None

        self._dispatch_json_request(False, _route_get)

    def do_POST(self):
        def _route_post(bank, path, _raw_query, ip_key):
            if (method_name := _POST_ROUTES.get(path)) is None:
                return None
            body = self._read_bounded_json_body(path)
            fn = getattr(bank, method_name)
            return 200, (fn(body, client_ip=ip_key) if path in _IP_AWARE_POST_ROUTES else fn(body))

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
        if not raw_ip or is_loopback_host(raw_ip):
            return ""
        cfg = self.bank.cfg
        if getattr(cfg, "trust_proxy_headers", False):
            ip_obj = parse_ip_literal(raw_ip)
            if ip_obj is not None and any(ip_obj in net for net in getattr(cfg, "_trusted_proxy_nets", ())):
                return ""
        return normalize_rate_limit_ip(raw_ip)

    def _decrement_ip_slot_locked(self, ip_key):
        if ip_key:
            rem = self._ip_conns.get(ip_key, 1) - 1
            if rem <= 0:
                self._ip_conns.pop(ip_key, None)
            else:
                self._ip_conns[ip_key] = rem

    @contextlib.contextmanager
    def acquire_active_ip_slot(self, ip_key):
        if not ip_key:
            yield
            return
        with self._inflight_lock:
            cur_ip = self._ip_conns.get(ip_key, 0)
            if cur_ip >= self._per_ip_conn_cap:
                raise ValueError("Too many requests — wait a moment and try again")
            self._ip_conns[ip_key] = cur_ip + 1
        try:
            yield
        finally:
            with self._inflight_lock:
                self._decrement_ip_slot_locked(ip_key)

    def _release_inflight_slot(self, ip_key):
        with self._inflight_lock:
            self._inflight_count = max(0, self._inflight_count - 1)
            self._decrement_ip_slot_locked(ip_key)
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

    def handle_error(self, request, client_address):
        _ = request
        exc = sys.exc_info()[1]
        if isinstance(exc, (_CLIENT_DISCONNECT_EXC, OSError)) or self.quiet:
            return
        ip_s = client_address[0] if client_address else "unknown"
        sys.stderr.write(f"[nah-http] client {sanitize_log_str(ip_s, 48)} error: {sanitize_log_str(exc, 120)}\n")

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
    parser.add_argument("--doctor", action="store_true", help="Run 7-point Merchant & LLM Station readiness diagnostic")
    parser.add_argument("--json", action="store_true", help="Format --status or --doctor output as JSON")
    parser.add_argument("--print-systemd", action="store_true", help="Print systemd service unit file")
    parser.add_argument("--withdraw-all", action="store_true", help="Sweep operator surplus Vault funds to Cold Wallet")
    parser.add_argument("--yes", action="store_true", help="Confirm --withdraw-all without interactive prompt")
    parser.add_argument("--cold-address", default="", help="Cold Wallet bc1p address for --setup")
    parser.add_argument("--public-url", default="", help="Optional public HTTPS checkout URL for --setup")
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
            f"[nah-station] v{STATION_VERSION} listening on {HTTP_SCHEME}{format_url_host(cfg.station_host)}:{httpd.server_port} "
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
        if args.doctor:
            rep = run_station_doctor(args.env, as_json=args.json)
            return 0 if rep["ok"] else 1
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
