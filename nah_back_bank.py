#!/usr/bin/env python3
"""nah_back_bank.py (v8.0 — StationGuard, StationWorker, Mesh Peers, StationBank, CLI & HTTP/1.1)
24/7 L1 watcher, treasury/gossip/hot-reload worker, peer directory, StationBank, CLI & Keep-Alive HTTP."""

import argparse
import collections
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
    BEACON_ADDRESS, BIP125_MIN_RBF_DELTA, CSV_EXIT_BLOCKS,
    DEFAULT_COLD_ADDRESS, HTLC_POST_EXPIRY_GRACE_BLOCKS,
    HTLC_STATION_BROADCAST_LEAD_BLOCKS, HTLC_URGENT_BOOST_LEAD_BLOCKS,
    INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS, MAX_CONSENSUS_TX_HEX_BYTES,
    MIN_L1_CONFIRMATIONS, MuSigSessionPool, RUNE_BLOCK, STATION_VERSION,
    ScopedNonceReplayRing, TERMINAL_CHANNEL_STATUSES_SQL,
    VAULT_EMERGENCY_SATS, append_unique_urls, atomic_write_0600, clean_hex64,
    close_quietly, compact_json, decode_p2tr_address,
    derive_2of2_funding_output, extract_preimage_from_htlc_spend_tx,
    extract_utxo_txid_vout, is_hex64, json_loads_or,
    load_station_subkeys_and_addresses, lru_put_bounded,
    normalize_bond_utxo_hints, normalize_optional_peer_url,
    normalize_p2tr_address, normalize_peer_station_url, p2tr_spk,
    parse_strict_int, parse_tx_hex_or_none, read_station_identity,
    rebuild_channel_commitments, require_json_dict, resolve_safe_path,
    safe_nonneg_int, sanitize_log_str, unix_ts, validate_distinct_user_p2tr,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    BoundedLRUBuckets, ConfigHolderMixin, DEFAULT_COLD_WALLET_URL,
    DEFAULT_ENV_FILE, DEFAULT_MAX_HTTP_WORKERS, DEFAULT_STATION_KEY_PATH,
    HTTPS_SCHEME, HTTP_SCHEME, MAX_GOSSIP_PROBES_PER_CYCLE,
    PEER_MAX_CONSEC_FAILS, REORG_WATCH_WINDOW_SECONDS,
    SINGLE_OPEN_MISSING_TTL_SECONDS, StationConfig,
    append_change_candidate_json, build_self_peer_candidate_dict,
    change_candidates_by_txid, check_rate_limit, clamp_carrier_fee_sats,
    clean_endpoint, compute_adaptive_gossip_cycle_limit,
    compute_http_ip_rate_limit, confirmed_utxo_confs,
    evaluate_outbound_htlc_cancel_readiness, filter_crawled_peer_items,
    format_healthz_payload, format_setup_wizard_summary,
    format_station_info_payload, format_station_status_text,
    is_inbound_grant_reclaim_eligible, load_station_config,
    meets_peer_directory_bond, normalize_rate_limit_ip,
    pack_cli_status_report, parse_env_file, parse_http_query_dict,
    parse_packed_sat_ops, parse_peers_filter_amount_nah,
    parse_peers_page_params, parse_refund_candidates_json, parse_strict_json,
    plan_gossip_probe_queue, reload_station_config, render_station_env_text,
    render_systemd_service_text, resolve_client_ip, resolve_db_and_key_paths,
    sign_peer_announcement, unpack_invalid_funding_blacklist_reason,
    unpack_treasury_meta_json, unpulled_route_hold_remaining_sec,
    validate_peer_info_payload, verify_peer_announcement,
)
from nah_back_vault import (
    CSV_SWEEP_SINGLE_VBYTES, HTLC_SWEEP_SINGLE_VBYTES,
    build_breach_penalty_sweep_tx, build_delayed_csv_sweep_tx,
    build_htlc_sweep_tx, build_l1_beacon_announce_tx, estimate_guard_sweep_fee,
    extract_breach_recovery_targets, extract_recycled_outputs_from_raw_tx,
    filter_reserve_safe_sats, pack_treasury_meta_json, pick_boost_sat_tuple,
    plan_capped_1p1c_boost, plan_evacuation_sweep_batch,
    plan_managed_recovery_sweep_tx, plan_next_treasury_upkeep,
    resolve_onchain_htlc_sweep_mode, select_beacon_sat_coin,
    unpack_1p1c_child_commit_plan,
)
from nah_back_data import StationDB, sql_int_ro
from nah_back_node import (
    PEER_ANNOUNCE_RATE_LIMIT_PER_MIN, PeerHttpError, StationNodeClient,
    SyncBackendError, detect_local_sovereign_node,
)
from nah_back_pocket import StationPocketMixin

# ==============================================================================
# IMMUTABLE DAEMON CADENCES, MESH GOSSIP, HTTP LIMITS & ROUTE TABLES
# ==============================================================================
DEFAULT_GUARD_INTERVAL_SEC = 10.0
GUARD_HEALTH_MAX_AGE_SEC = 90.0
REBROADCAST_INTERVAL_SEC = 45

DEFAULT_TREASURY_INTERVAL_SEC = 20.0
WORKER_HEALTH_MAX_AGE_SEC = 180.0
VAULT_RECONCILE_INTERVAL_SEC = 60.0
HOURLY_MAINTENANCE_INTERVAL_SEC = 3_600.0
BEACON_VERIFY_RETRY_SEC = 60.0
WITHDRAW_MISSING_REVERT_GRACE_SEC = 60

_MAX_ADAPTIVE_SOVEREIGN_PROBES = 24
_PEER_REFRESH_TARGET_WINDOW_SEC = 2 * 86_400
_GOSSIP_DISCOVERY_RESERVE_SLOTS = 4
_CRAWL_PAGE_LIMIT = 100
_FAILED_DISCOVERY_COOLDOWN_SEC = 1_800
_MAX_FAILED_DISCOVERY_CACHE = 4_096
_MAX_CRAWL_OFFSET_PEERS = 256
_SOVEREIGN_SYNC_MODES = ("SOVEREIGN_NODE", "HYBRID_NODE")
_HEALTHY_PEER_WHERE_SQL = "por_solvent = 1 AND fail_count < ?"

HTTP_SOCKET_TIMEOUT_SEC = 12.0
HTTP_KEEPALIVE_IDLE_SEC = 4.0
HTTP_MAX_KEEPALIVE_REQS = 64
MAX_JSON_BODY_BYTES = 65_536
MAX_RAW_TX_JSON_BODY_BYTES = MAX_CONSENSUS_TX_HEX_BYTES + 32_768

_RAW_TX_POST_PATHS = frozenset((
    "/station/v1/pocket/deposit",
    "/station/v1/channel/open/confirm",
))
_GET_QUERY_ROUTES = {
    "/station/v1/peers": "list_peers",
    "/station/v1/bridges": "list_bridges",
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
    "/station/v1/pocket/htlc/offer": "offer_pocket_htlc",
    "/station/v1/pocket/htlc/claim": "claim_pocket_htlc",
    "/station/v1/pocket/htlc/refund": "refund_pocket_htlc",
    "/station/v1/pocket/withdraw/prepare": "prepare_pocket_withdrawal",
    "/station/v1/pocket/withdraw/confirm": "confirm_pocket_withdrawal",
    "/station/v1/pocket/withdraw/cancel": "cancel_pocket_withdrawal",
    "/station/v1/pocket/withdraw/sponsored": "execute_sponsored_withdrawal",
    "/station/v1/channel/open/prepare": "prepare_channel_open",
    "/station/v1/channel/open/confirm": "confirm_channel_open",
    "/station/v1/channel/open/cancel": "cancel_channel_open",
    "/station/v1/channel/session": "create_channel_session",
    "/station/v1/channel/preview": "preview_channel_step",
    "/station/v1/channel/pay": "pay_from_channel_to_pocket",
    "/station/v1/channel/refill": "refill_channel_from_pocket",
    "/station/v1/channel/htlc/offer": "offer_channel_htlc",
    "/station/v1/channel/htlc/pull": "pull_inbound_channel_htlc",
    "/station/v1/channel/htlc/collapse": "collapse_channel_htlc",
    "/station/v1/channel/close/prepare": "prepare_cooperative_close",
    "/station/v1/channel/close/confirm": "confirm_cooperative_close",
    "/station/v1/channel/refund/prepare": "prepare_channel_refund",
    "/station/v1/channel/refund/confirm": "confirm_channel_refund",
    "/station/v1/channel/backups": "export_channel_backups",
    "/station/v1/bridges/quote": "register_bridge_quote",
    "/station/v1/bridges/accept": "accept_bridge_htlc",
}


def _matching_1p1c_child_txid(raw_child_hex, parent_txid, p2a_vout):
    parsed = parse_tx_hex_or_none(raw_child_hex)
    if parsed is None:
        return ""
    p_tx, p_vo = str(parent_txid).lower(), int(p2a_vout)
    return (
        parsed["txid"]
        if any(str(it).lower() == p_tx and int(iv) == p_vo for it, iv, _ in parsed["inputs"])
        else ""
    )


def _settle_retry_due(ch, now_ts):
    return (int(now_ts) - int(ch["last_settle_attempt_at"])) >= REBROADCAST_INTERVAL_SEC


def _is_upstream_channel_deadline_near(rt_row, eff_tip):
    return bool(
        rt_row is not None
        and rt_row["source_type"] == "CHANNEL"
        and (int(eff_tip) + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= int(rt_row["upstream_cltv"])
    )


def _sweep_row_saver(
    table, tx_col, fee_col, extra_col, changes_col, where_sql, where_args, *, touch_ts=None
):
    ts_sql, ts_arg = ((", updated_at = ?", (int(touch_ts),)) if touch_ts is not None else ("", ()))

    def _save(cur, sweep, next_cands):
        cur.execute(
            f"UPDATE {table} SET {tx_col} = ?, {fee_col} = ?, {extra_col} = ?, "
            f"{changes_col} = ?{ts_sql} WHERE {where_sql}",
            (sweep["txid"], int(sweep["fee_sats"]), sweep["spent_extra_sat_op"], next_cands, *ts_arg, *where_args),
        )
    return _save


def _rotate_cursor_list(owner, items, cursor_attr, step):
    if not items:
        return []
    n = len(items)
    off = int(getattr(owner, cursor_attr, 0)) % n
    setattr(owner, cursor_attr, (off + int(step)) % n)
    return items[off:] + items[:off]


def _is_peer_tracked_ro(rcur, station_url):
    return rcur.execute(
        "SELECT 1 FROM peer_stations WHERE station_url = ? LIMIT 1", (station_url,)
    ).fetchone() is not None


def _peer_urls_ro(rcur, sql, params, pub_u=""):
    return [u for (u,) in rcur.execute(sql, params).fetchall() if u and u != pub_u]


def _resolve_vault_input_metas_ro(db, raw_metas):
    """Upgrades confirmed_l1 on chained Vault input metadata whose parent origin is already CONFIRMED_L1."""
    items = [m for m in (raw_metas or ()) if isinstance(m, dict)]
    if not any(int(m.get("confirmed_l1", 0)) != 1 and m.get("origin_id") for m in items):
        return items
    with db.read_cursor() as rcur:
        return [
            (
                {**m, "confirmed_l1": 1}
                if (
                    int(m.get("confirmed_l1", 0)) != 1
                    and db.get_vault_origin_status_ro(rcur, m.get("origin_id")) == "CONFIRMED_L1"
                )
                else m
            )
            for m in items
        ]


class _DaemonServiceBase:
    """Shared daemon thread management, non-blocking cycle locking & heartbeat state."""

    def __init__(self):
        self._stop_evt = threading.Event()
        self._closed = False
        self._last_ok_mono = time.monotonic()
        self._last_ok_ts = unix_ts()
        self._last_error = ""

    def _mark_ok(self, ts=None, clear_error=True):
        self._last_ok_mono = time.monotonic()
        if ts is not None:
            self._last_ok_ts = int(ts)
        if clear_error:
            self._last_error = ""

    def _prepare_start(self, label, *thread_attrs):
        if self._closed:
            raise RuntimeError(f"{label} is already closed")
        if thread_attrs and all(
            (th := getattr(self, a, None)) is not None and th.is_alive() for a in thread_attrs
        ):
            return False
        self._stop_evt.clear()
        self._last_ok_mono = time.monotonic()
        return True

    def _spawn_loop(self, attr, name, cycle_fn, wait_sec_fn, initial_delay_sec=0.0):
        th = getattr(self, attr, None)
        if th is not None and th.is_alive():
            return

        def _loop():
            if initial_delay_sec > 0.0 and self._stop_evt.wait(initial_delay_sec):
                return
            while not self._stop_evt.is_set():
                try:
                    cycle_fn()
                except Exception as exc:
                    self._last_error = sanitize_log_str(exc, 140)
                self._stop_evt.wait(wait_sec_fn())

        new_th = threading.Thread(target=_loop, name=name, daemon=True)
        setattr(self, attr, new_th)
        new_th.start()

    def _stop_threads(self, attrs, timeout):
        self._stop_evt.set()
        wait_each = max(0.5, float(timeout) / max(1, len(attrs)))
        for attr in attrs:
            th = getattr(self, attr, None)
            if th is not None and th.is_alive() and th is not threading.current_thread():
                th.join(timeout=wait_each)
            setattr(self, attr, None)

    def _run_locked_cycle(self, lock, fn, *, record_err=True):
        if self._closed or not lock.acquire(blocking=False):
            return {"skipped": True}
        try:
            return fn()
        except Exception as exc:
            if record_err:
                self._last_error = sanitize_log_str(exc, 140)
            raise
        finally:
            lock.release()

    def _heartbeat_healthy(self, primary_attr, max_age_sec, extra_attr="", check_err_when_idle=False):
        if self._closed:
            return False
        p_th = getattr(self, primary_attr, None)
        if p_th is not None:
            if not p_th.is_alive() or (time.monotonic() - self._last_ok_mono) > float(max_age_sec):
                return False
        elif check_err_when_idle and self._last_error != "":
            return False
        return not (extra_attr and (e_th := getattr(self, extra_attr, None)) is not None and not e_th.is_alive())


# ==============================================================================
# PART 1: STATION GUARD (24/7 L1 BREACH, 1P1C, SWEEP & REORG WATCHER)
# ==============================================================================
def _match_seen_own_txid(node, raw_sp_txid, own_set):
    win_tx = clean_hex64(raw_sp_txid)
    if not win_tx and own_set:
        for cand_tx in own_set:
            st_c = node.get_tx_status(cand_tx)
            if isinstance(st_c, dict) and st_c.get("seen"):
                return cand_tx
    return win_tx


def _reclaim_unused_extra_sat_db(guard, raw_extra_op, origin_tag, clear_sql, clear_args, now_ts):
    if not raw_extra_op:
        return True
    unused_sats = guard.node.collect_unspent_packed_sats(raw_extra_op, fail_on_unavailable=True)
    if unused_sats is None:
        return False
    with guard.db.write_tx() as cur:
        guard.db.purge_unconfirmed_origin_coins_db(cur, origin_tag)
        if unused_sats:
            guard.db.restore_unspent_vault_coins_db(cur, now_ts, sat_tuples=unused_sats)
        cur.execute(clear_sql, clear_args)
    return True


def _filter_live_breach_targets(guard, rev, sp_txid, all_targets, eff_tip):
    """Filters multi-output breach targets by live L1 outspend state so foreign HTLC spends never jam DELAYED confiscation."""
    cur_swept = clean_hex64(rev["swept_penalty_txid"])
    own_set = set(change_candidates_by_txid(rev["penalty_changes_json"])) | ({cur_swept} if cur_swept else set())

    live_targets, any_own_spent, foreign_spends_final = [], False, True
    for tgt in all_targets:
        t_sp = guard.node.get_outpoint_spend(sp_txid, int(tgt["vout"]))
        if t_sp is None:
            return None, False, False
        if not t_sp.get("spent"):
            live_targets.append(tgt)
            continue
        win_tx = _match_seen_own_txid(guard.node, t_sp.get("spending_txid"), own_set)
        if win_tx and win_tx in own_set:
            live_targets.append(tgt)
            any_own_spent = True
        elif guard._resolve_spend_conf_state(t_sp, win_tx, eff_tip)[2] < MIN_L1_CONFIRMATIONS:
            foreign_spends_final = False
    return live_targets, any_own_spent, foreign_spends_final


def _run_managed_recovery_sweep(
    guard, parent_txid, watch_vout, origin_tag, swept_txid, last_fee,
    extra_sat_raw, changes_raw, stake_nah, base_sats, est_vb, feerate,
    eff_tip, now_ts, cfg, *, builder_fn, persist_fn,
    is_breach=False, urgent_preimage=False, allow_unconfirmed_boost=True,
):
    """Executes an RBF-liveness-checked L1 recovery sweep with atomic DB rollback on rejection."""
    own_cands = change_candidates_by_txid(changes_raw)
    cur_swept = clean_hex64(swept_txid)
    last_fee_i, stake_i, base_i, est_i, rate_f = (
        int(last_fee), int(stake_nah), int(base_sats), int(est_vb), float(feerate)
    )

    sp = guard.node.get_outpoint_spend(parent_txid, watch_vout)
    if sp is None:
        return "UNAVAILABLE"

    own_set = set(own_cands) | ({cur_swept} if cur_swept else set())
    req_check = estimate_guard_sweep_fee(
        rate_f, est_i, min_relay_feerate=cfg.min_relay_feerate
    )

    if sp.get("spent"):
        win_tx = _match_seen_own_txid(guard.node, sp.get("spending_txid"), own_set)
        if win_tx in own_set:
            _, sp_bh, confs = guard._resolve_spend_conf_state(sp, win_tx, eff_tip)
            if confs >= MIN_L1_CONFIRMATIONS:
                v_nah, v_sat = guard._resolve_recycled_outputs(
                    own_cands.get(win_tx), win_tx, sp_bh, stake_i
                )
                with guard.db.write_tx() as cur:
                    guard.db.register_recycled_close_outputs_db(
                        cur, origin_tag, win_tx, v_nah, v_sat,
                        confirmed_l1=1, now_ts=now_ts, purge_siblings=True,
                    )
                return "CONFIRMED"
            if sp.get("confirmed") or req_check < (last_fee_i + BIP125_MIN_RBF_DELTA):
                return "CONFIRMING"

    swept_live = False
    if cur_swept:
        swept_st = guard.node.get_tx_status(cur_swept)
        if swept_st is None:
            return "UNAVAILABLE"
        swept_live = bool(swept_st.get("seen"))
        if swept_live and (
            bool(swept_st.get("confirmed"))
            or (last_fee_i > 0 and req_check < (last_fee_i + BIP125_MIN_RBF_DELTA))
        ):
            return "CONFIRMING"

    is_rbf = bool(swept_live and last_fee_i > 0)
    min_fee = (last_fee_i + BIP125_MIN_RBF_DELTA) if is_rbf else 0

    parsed_extra = parse_packed_sat_ops(extra_sat_raw)
    if parsed_extra:
        if swept_live:
            existing_ops = parsed_extra
        else:
            existing_ops = guard.node.collect_unspent_packed_sats(
                extra_sat_raw, fail_on_unavailable=True
            )
            if existing_ops is None:
                return "UNAVAILABLE"
        if not existing_ops:
            extra_sat_raw = ""
    else:
        existing_ops = []

    sweep, extra_utxo, newly_locked_op, defer_code = plan_managed_recovery_sweep_tx(
        rate_f, min_fee, est_i, stake_i, base_i,
        existing_ops, builder_fn, guard._vault_priv32, cfg,
        is_breach=bool(is_breach),
        urgent_preimage=bool(urgent_preimage),
        pick_sat_fn=lambda req_sats, urg: guard._pick_boost_sat_coin(
            now_ts, cfg, req_sats,
            urgent=urg, stake_nah=stake_i, allow_unconfirmed=bool(allow_unconfirmed_boost),
        ),
    )
    if sweep is None:
        return defer_code

    next_cands = append_change_candidate_json(
        changes_raw,
        {
            "txid": sweep["txid"],
            "vault_nah_out": sweep["nah_output"],
            "vault_sat_out": sweep["sat_change_output"],
        },
    )
    with guard.db.write_tx() as cur:
        if newly_locked_op:
            guard.db.tombstone_outpoints_db(cur, now_ts, sat_ops=[newly_locked_op])
        guard.db.register_recycled_close_outputs_db(
            cur, origin_tag, sweep["txid"],
            sweep["nah_output"], sweep["sat_change_output"],
            confirmed_l1=0, now_ts=now_ts, purge_siblings=True,
        )
        persist_fn(cur, sweep, next_cands)

    b_res = guard.node.broadcast_raw_tx(sweep["raw_hex"])
    if not b_res["accepted"] and not b_res["transient"]:
        with guard.db.write_tx() as cur:
            if is_rbf:
                if newly_locked_op:
                    guard.db.restore_unspent_vault_coins_db(cur, now_ts, sat_tuples=[extra_utxo])
                prev_cand = own_cands.get(cur_swept)
                guard.db.register_recycled_close_outputs_db(
                    cur, origin_tag, cur_swept,
                    (prev_cand.get("vault_nah_out") if prev_cand else None),
                    (prev_cand.get("vault_sat_out") if prev_cand else None),
                    confirmed_l1=0, now_ts=now_ts, purge_siblings=True,
                )
                persist_fn(
                    cur,
                    {"txid": cur_swept, "fee_sats": last_fee_i, "spent_extra_sat_op": extra_sat_raw},
                    changes_raw,
                )
            else:
                guard.db.purge_unconfirmed_origin_coins_db(cur, origin_tag)
                restore_ops = [extra_utxo] if newly_locked_op else existing_ops
                if restore_ops:
                    guard.db.restore_unspent_vault_coins_db(cur, now_ts, sat_tuples=restore_ops)
                persist_fn(
                    cur,
                    {"txid": "", "fee_sats": 0, "spent_extra_sat_op": ""},
                    changes_raw,
                )
        return "REJECTED"
    return "BROADCAST"


class StationGuard(_DaemonServiceBase, ConfigHolderMixin):
    """24/7 autonomous L1 watcher for 2-of-2 breach confiscation, sweeps & reorgs."""

    def __init__(
        self, db, node, cfg, channel_priv32, vault_priv32, rev_seed32,
        poll_interval_sec=DEFAULT_GUARD_INTERVAL_SEC, *,
        channel_pubkey32=None, vault_pubkey32=None,
    ):
        super().__init__()
        self._init_config_holder(cfg)
        self.db = db
        self.node = node

        self._channel_priv32 = bytearray(channel_priv32)
        self._vault_priv32 = bytearray(vault_priv32)
        self._rev_seed32 = bytearray(rev_seed32)
        self.channel_pubkey32 = (
            bytes(channel_pubkey32) if channel_pubkey32 is not None else xonly_pubkey_from_priv(self._channel_priv32)
        )
        self.vault_pubkey32 = (
            bytes(vault_pubkey32) if vault_pubkey32 is not None else xonly_pubkey_from_priv(self._vault_priv32)
        )
        self.vault_spk = p2tr_spk(self.vault_pubkey32)

        self.poll_interval_sec = max(1.0, float(poll_interval_sec))
        self._run_lock = threading.Lock()
        self._thread = None
        self._cycles_run = 0

    def start(self):
        if self._prepare_start("StationGuard", "_thread"):
            self._spawn_loop(
                "_thread", "nah-station-guard",
                self.run_cycle, lambda: self.poll_interval_sec,
            )

    def stop(self, timeout=8.0):
        self._stop_threads(("_thread",), timeout)

    def close(self):
        self.stop()
        with self._run_lock:
            self._closed = True
            zero_wipe_bytes(self._channel_priv32, self._vault_priv32, self._rev_seed32)

    def is_healthy(self):
        return self._heartbeat_healthy(
            "_thread", GUARD_HEALTH_MAX_AGE_SEC, check_err_when_idle=True
        )

    def health_snapshot(self):
        return {
            "safety_guard_healthy": self.is_healthy(),
            "last_ok_unix_time": int(self._last_ok_ts),
            "cycles_run": int(self._cycles_run),
            "last_error": str(self._last_error),
        }

    def _rebuild_commitments(self, ch):
        return rebuild_channel_commitments(
            ch, self.channel_pubkey32, self.vault_pubkey32, self._rev_seed32
        )

    def _get_htlc_route_ro(self, payment_hash_hex):
        with self.db.read_cursor() as rcur:
            return self.db.get_htlc_route_ro(rcur, payment_hash_hex)

    @staticmethod
    def _mark_channel_closed_db(cur, cid, holder, sp_txid, status, now_ts):
        ts = int(now_ts)
        cur.execute(
            "UPDATE channels SET closing_holder = ?, closing_txid = ?, "
            "status = ?, closed_at = ?, updated_at = ? WHERE channel_id = ?",
            (str(holder), str(sp_txid).lower(), str(status), ts, ts, str(cid)),
        )

    def _purge_stale_holder_coins_db(self, cur, cid, prev_holder):
        self.db.purge_unconfirmed_origins_db(
            cur, f"udir_{cid}", f"bdir_{cid}", (cid if prev_holder == "UNKNOWN" else "")
        )

    def _release_channel_htlc_route_db(self, cur, ch, eff_tip, now_ts, cfg):
        if int(ch["htlc_amount_nah"]) > 0 and ch["htlc_hash_hex"]:
            ph_h = str(ch["htlc_hash_hex"]).lower()
            if ch["htlc_direction"] == "STATION_TO_USER":
                self.db.timeout_downstream_htlc_route_db(cur, ph_h, eff_tip, now_ts, cfg=cfg)
            else:
                self.db.cancel_unclaimed_htlc_route_db(cur, ph_h, now_ts)

    def _finalize_force_close_3conf(
        self, cid, holder, sp_txid, status, now_ts, *, direct_coin=None, extra_db_fn=None
    ):
        with self.db.write_tx() as cur:
            if direct_coin is not None:
                self._upsert_direct_station_output_db(cur, sp_txid, *direct_coin, True, "", now_ts)
            if extra_db_fn is not None:
                extra_db_fn(cur)
            self._mark_channel_closed_db(cur, cid, holder, sp_txid, status, now_ts)
        return True

    def _resolve_recycled_outputs(self, cand, txid, height_hint, max_nah_cap):
        if cand is not None:
            return cand.get("vault_nah_out"), cand.get("vault_sat_out")
        raw_h = self.node.get_raw_tx_hex(txid, height_hint=height_hint)
        if not raw_h:
            return None, None
        return extract_recycled_outputs_from_raw_tx(
            raw_h, self.vault_spk, int(max_nah_cap), exact_input_nah=True
        )

    def _resolve_spend_conf_state(self, sp, txid, eff_tip):
        sp_conf, sp_bh = bool(sp.get("confirmed")), int(sp.get("block_height") or 0)
        if (not sp_conf or sp_bh <= 0) and is_hex64(txid):
            st_tx = self.node.get_tx_status(txid)
            if isinstance(st_tx, dict) and st_tx.get("confirmed"):
                sp_conf, sp_bh = True, int(st_tx.get("block_height") or sp_bh)
        sp_confs = confirmed_utxo_confs(
            {"confirmed": sp_conf, "block_height": sp_bh},
            eff_tip, default_confirmed_confs=MIN_L1_CONFIRMATIONS,
        )
        return sp_conf, sp_bh, sp_confs

    def _upsert_direct_station_output_db(
        self, cur, sp_txid, vout, nah_amount, sats_value, is_3conf, origin_tag, now_ts
    ):
        if int(nah_amount) > 0 and int(vout) >= 0:
            conf_i = 1 if is_3conf else 0
            self.db.upsert_vault_nah_utxo_db(
                cur, sp_txid, int(vout), int(nah_amount), int(sats_value),
                trusted_internal=conf_i, confirmed_l1=conf_i,
                origin_id=("" if is_3conf else origin_tag),
                now_ts=now_ts, skip_if_spent=True,
            )

    def _check_1p1c_already_reconciled(self, ch):
        if int(ch["closing_sat_reconciled"]) == 1:
            return True, []
        active_ops = parse_packed_sat_ops(ch["closing_sat_outpoint"])
        if not active_ops and not ch["closing_child_hex"]:
            with self.db.write_tx() as cur:
                cur.execute(
                    "UPDATE channels SET closing_sat_reconciled = 1 WHERE channel_id = ?",
                    (ch["channel_id"],),
                )
            return True, []
        return False, active_ops

    def _try_reclaim_abandoned_1p1c_sats(self, ch, now_ts, *, force_finalize=False):
        done, active_ops = self._check_1p1c_already_reconciled(ch)
        if done:
            return True
        unspent_tuples = self.node.collect_unspent_packed_sats(
            ch["closing_sat_outpoint"], fail_on_unavailable=True
        )
        if unspent_tuples is None:
            return False
        if len(unspent_tuples) == len(active_ops) or force_finalize:
            with self.db.write_tx() as cur:
                self.db.reclaim_unspent_closing_sats_db(cur, ch, unspent_tuples, now_ts)
            return True
        return False

    def _reclaim_channel_extra_sats(self, ch, now_ts):
        cid = ch["channel_id"]
        for col, tag in (
            ("station_delayed_extra_sat_op", f"csv_{cid}"),
            ("htlc_extra_sat_op", f"htlc_{cid}"),
        ):
            if ch[col] and not _reclaim_unused_extra_sat_db(
                self, ch[col], tag,
                f"UPDATE channels SET {col} = '' WHERE channel_id = ?",
                (cid,), now_ts,
            ):
                return False
        rev_rows = self.db.fetch_rows_ro(
            "SELECT state_num, extra_sat_outpoint FROM revocations "
            "WHERE channel_id = ? AND extra_sat_outpoint != ''",
            (cid,),
        )
        for r in rev_rows:
            st_n = int(r["state_num"])
            if not _reclaim_unused_extra_sat_db(
                self, r["extra_sat_outpoint"], f"pen_{cid}_{st_n}",
                "UPDATE revocations SET swept_penalty_txid = '', last_fee_sats = 0, "
                "extra_sat_outpoint = '' WHERE channel_id = ? AND state_num = ?",
                (cid, st_n), now_ts,
            ):
                return False
        return True

    def _switch_to_station_force_close(self, ch, eff_tip, now_ts, cfg, fees, *, from_status):
        """Initiates or takes over a force-close with tx_station + cap-bounded 1P1C boost."""
        cid = ch["channel_id"]
        st_txid, st_hex = clean_hex64(ch["latest_station_txid"]), ch["latest_station_tx_hex"]
        if not st_txid or not st_hex:
            return False
        is_takeover = (from_status == "FORCE_CLOSING")
        if is_takeover and (
            not self._try_reclaim_abandoned_1p1c_sats(ch, now_ts)
            or not self._reclaim_channel_extra_sats(ch, now_ts)
        ):
            return False

        with self.db.write_tx() as cur:
            live = self.db.get_channel_ro(cur, cid)
            if live is None or live["status"] != from_status:
                return False
            if is_takeover:
                self._purge_stale_holder_coins_db(cur, cid, live["closing_holder"])
            self.db.release_unpulled_channel_routes(
                cur, cid, now_ts, cfg=cfg, include_downstream_locked=False
            )
            started_at = (int(live["closing_started_at"]) or now_ts) if is_takeover else now_ts
            cur.execute(
                "UPDATE channels SET closing_holder = 'STATION', closing_txid = ?, "
                "closing_tx_hex = ?, closing_child_hex = '', closing_last_fee_sats = 0, "
                "closing_started_at = ?, last_settle_attempt_at = 0, "
                "status = 'FORCE_CLOSING', updated_at = ? WHERE channel_id = ? AND status = ?",
                (st_txid, st_hex, started_at, now_ts, cid, from_status),
            )
            updated = dict(self.db.get_channel_ro(cur, cid))

        return self._drive_unconfirmed_station_close(updated, eff_tip, now_ts, cfg, fees, force_now=True)

    def _finalize_pruned_unknown_close_3conf(self, ch, f_tx, eff_tip, now_ts, cfg):
        """Finalizes an open channel whose funding coin & spender outputs were all spent >144 blocks ago."""
        cid = ch["channel_id"]
        if not self._try_reclaim_abandoned_1p1c_sats(ch, now_ts, force_finalize=True):
            return False
        if not self._reclaim_channel_extra_sats(ch, now_ts):
            return False

        holder = ch["closing_holder"] if ch["closing_holder"] in ("COOP", "USER", "STATION", "BREACH") else "UNKNOWN"
        close_tx = clean_hex64(ch["closing_txid"]) or f_tx
        final_st = "CLOSED" if holder == "COOP" else ("BREACH_CONFIRMED" if holder == "BREACH" else "FORCE_CLOSED")

        with self.db.write_tx() as cur:
            if int(ch["inbound_grant_nah"]) > 0 and ch["open_draft_json"]:
                self.db.finalize_confirmed_channel_open_db(
                    cur, ch, self._channel_priv32, now_ts, activate_channel=False
                )
            self.db.purge_unconfirmed_origins_db(
                cur, cid, f"1p1c_{cid}", f"csv_{cid}", f"htlc_{cid}", f"udir_{cid}", f"bdir_{cid}"
            )
            self.db.release_unpulled_channel_routes(
                cur, cid, now_ts, cfg=cfg, include_downstream_locked=True
            )
            self._release_channel_htlc_route_db(cur, ch, eff_tip, now_ts, cfg)
            self._mark_channel_closed_db(cur, cid, holder, close_tx, final_st, now_ts)
        return True

    def _enter_force_closing_state(
        self, ch, holder, sp_txid, now_ts, cfg, *,
        mark_breach=False, direct_coin=None, direct_3conf=False, direct_origin="",
    ):
        same_close = (
            ch["closing_holder"] == holder
            and str(ch["closing_txid"]).lower() == sp_txid
            and ch["status"] == "FORCE_CLOSING"
        )
        if same_close:
            if direct_3conf and direct_coin is not None and int(direct_coin[1]) > 0 and int(direct_coin[0]) >= 0:
                op = f"{sp_txid}:{int(direct_coin[0])}"
                with self.db.read_cursor() as rcur:
                    needs_promote = rcur.execute(
                        "SELECT 1 FROM vault_utxos WHERE outpoint = ? AND confirmed_l1 = 0 LIMIT 1",
                        (op,),
                    ).fetchone() is not None
                if needs_promote:
                    with self.db.write_tx() as cur:
                        self._upsert_direct_station_output_db(
                            cur, sp_txid, *direct_coin, True, "", now_ts
                        )
            return

        cid = ch["channel_id"]
        b_ts = int(ch["breach_detected_at"]) or now_ts
        breach_sql, breach_arg = ((", breach_detected_at = ?", (b_ts,)) if mark_breach else ("", ()))

        with self.db.write_tx() as cur:
            if ch["closing_holder"] and (
                ch["closing_holder"] != holder or str(ch["closing_txid"]).lower() != sp_txid
            ):
                self._purge_stale_holder_coins_db(cur, cid, ch["closing_holder"])
            self.db.release_unpulled_channel_routes(
                cur, cid, now_ts, cfg=cfg, include_downstream_locked=False
            )
            if direct_coin is not None:
                self._upsert_direct_station_output_db(
                    cur, sp_txid, *direct_coin, direct_3conf, direct_origin, now_ts
                )
            cur.execute(
                f"UPDATE channels SET closing_holder = ?, closing_txid = ?{breach_sql}, "
                f"status = 'FORCE_CLOSING', updated_at = ? WHERE channel_id = ?",
                (holder, sp_txid, *breach_arg, now_ts, cid),
            )

    def run_cycle(self, now_ts=None):
        def _cycle():
            eff_tip = self.node.get_consensus_tip()
            if eff_tip < RUNE_BLOCK:
                self._mark_ok(clear_error=False)
                return {"skipped": True, "reason": "syncing"}

            ts, cfg, fees = unix_ts(now_ts), self._get_cfg(), self.node.get_fee_estimates()
            self._watch_recent_closed_channels_for_reorg(eff_tip, ts)

            rows = self.db.fetch_rows_ro(
                f"SELECT * FROM channels WHERE status NOT IN {TERMINAL_CHANNEL_STATUSES_SQL} "
                f"AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL', 'CONFIRMING_L1') "
                f"ORDER BY updated_at ASC"
            )
            actions = 0
            for ch in rows:
                if self._stop_evt.is_set():
                    break
                if self._inspect_open_channel(ch, eff_tip, ts, cfg, fees):
                    actions += 1

            self._cycles_run += 1
            self._mark_ok(ts)
            return {"skipped": False, "inspected": len(rows), "actions": actions}

        return self._run_locked_cycle(self._run_lock, _cycle)

    def _inspect_open_channel(self, ch, eff_tip, now_ts, cfg, fees):
        cid = ch["channel_id"]
        f_tx, f_vo = str(ch["funding_txid"]).lower(), int(ch["funding_vout"])
        sp = self.node.get_outpoint_spend(f_tx, f_vo)
        if sp is None:
            return False

        sp_txid = ""
        if sp.get("spent"):
            sp_txid = self._resolve_funding_spender_txid(ch, sp)
        elif not sp.get("parent_seen"):
            live_f = self.node.get_live_outpoint(f_tx, f_vo, include_mempool=True)
            if live_f is None:
                return False
            if not live_f.get("unspent"):
                sp_txid = self._resolve_funding_spender_txid(ch, sp)
                if not sp_txid:
                    f_st, _ = self.node._probe_outpoint_l1_state(
                        f_tx, f_vo, eff_tip, known_confirmed=True
                    )
                    if f_st == "SPENT_3CONF":
                        return self._finalize_pruned_unknown_close_3conf(
                            ch, f_tx, eff_tip, now_ts, cfg
                        )
                    return False

        if not sp.get("spent") and not sp_txid:
            if ch["status"] == "ACTIVE":
                return (
                    self._switch_to_station_force_close(
                        ch, eff_tip, now_ts, cfg, fees, from_status="ACTIVE"
                    )
                    if self._should_force_close_active_channel(ch, eff_tip, now_ts, cfg, fees)
                    else False
                )
            if ch["status"] == "COOP_CLOSING" and ch["closing_tx_hex"]:
                if _settle_retry_due(ch, now_ts):
                    self.node.broadcast_raw_tx(ch["closing_tx_hex"])
                    self._touch_settle_attempt(cid, now_ts)
                    return True
                return False
            if ch["status"] == "FORCE_CLOSING" and ch["latest_station_tx_hex"]:
                if ch["closing_holder"] != "STATION":
                    return self._switch_to_station_force_close(
                        ch, eff_tip, now_ts, cfg, fees, from_status="FORCE_CLOSING"
                    )
                return self._drive_unconfirmed_station_close(ch, eff_tip, now_ts, cfg, fees)
            return False

        if not is_hex64(sp_txid):
            return False

        sp_conf, sp_bh, sp_confs = self._resolve_spend_conf_state(sp, sp_txid, eff_tip)

        if int(ch["inbound_grant_nah"]) > 0 and ch["open_draft_json"]:
            with self.db.write_tx() as cur:
                self.db.finalize_confirmed_channel_open_db(
                    cur, ch, self._channel_priv32, now_ts, activate_channel=False
                )

        with self.db.read_cursor() as rcur:
            rev = rcur.execute(
                "SELECT * FROM revocations WHERE channel_id = ? AND revoked_user_txid = ? LIMIT 1",
                (cid, sp_txid),
            ).fetchone()

        if rev is not None:
            return self._handle_revoked_breach(
                ch, dict(rev), sp_txid, sp_conf, sp_confs, now_ts, cfg, fees, eff_tip=eff_tip
            )

        coop_cands = change_candidates_by_txid(ch["closing_sat_change_json"])
        if (ch["closing_holder"] == "COOP" and sp_txid == str(ch["closing_txid"]).lower()) or (sp_txid in coop_cands):
            return self._handle_coop_or_unknown_close_spend(
                ch, sp_txid, sp_bh, sp_confs, now_ts, cfg, known_coop=True
            )
        if sp_txid == str(ch["latest_user_txid"]).lower():
            return self._handle_valid_user_force_close(
                ch, sp_txid, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees
            )
        if sp_txid == str(ch["latest_station_txid"]).lower():
            return self._handle_valid_station_force_close(
                ch, sp_txid, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees
            )
        return self._handle_coop_or_unknown_close_spend(
            ch, sp_txid, sp_bh, sp_confs, now_ts, cfg, known_coop=False
        )

    def _resolve_funding_spender_txid(self, ch, sp):
        direct = clean_hex64(sp.get("spending_txid"))
        if direct:
            return direct

        raw_candidates = [
            ch.get("closing_txid"),
            ch.get("latest_user_txid"),
            ch.get("latest_station_txid"),
            *change_candidates_by_txid(ch["closing_sat_change_json"]),
        ]
        with self.db.read_cursor() as rcur:
            raw_candidates.extend(
                r[0] for r in rcur.execute(
                    "SELECT revoked_user_txid FROM revocations WHERE channel_id = ? ORDER BY state_num DESC",
                    (ch["channel_id"],),
                ).fetchall()
            )

        seen = set()
        for raw_tx in raw_candidates:
            cand = clean_hex64(raw_tx)
            if cand and cand not in seen:
                seen.add(cand)
                st = self.node.get_tx_status(cand)
                if isinstance(st, dict) and st.get("seen"):
                    return cand
        return ""

    def _should_force_close_active_channel(self, ch, eff_tip, now_ts, cfg, fees):
        if not ch["latest_station_tx_hex"]:
            return False

        if int(ch["htlc_amount_nah"]) > 0:
            h_dir, h_cltv = ch["htlc_direction"], int(ch["htlc_cltv_expiry"])
            rt = self._get_htlc_route_ro(ch["htlc_hash_hex"])
            if rt is None:
                return False
            if h_dir == "USER_TO_STATION":
                return bool(rt["preimage_hex"] != "" and (eff_tip + HTLC_STATION_BROADCAST_LEAD_BLOCKS) >= h_cltv)
            if h_dir == "STATION_TO_USER" and rt["preimage_hex"] == "" and eff_tip >= h_cltv:
                return _is_upstream_channel_deadline_near(rt, eff_tip) or bool(
                    eff_tip >= (h_cltv + HTLC_POST_EXPIRY_GRACE_BLOCKS)
                )
            return False

        if float(fees["economy_sat_vb"]) > float(cfg.auto_split_max_feerate):
            return False
        return is_inbound_grant_reclaim_eligible(
            ch, now_ts,
            cfg.depleted_channel_reclaim_bps,
            cfg.depleted_channel_idle_seconds,
            cfg.zero_volume_grant_idle_seconds,
            cfg.inbound_idle_reclaim_seconds,
            cfg.grant_volume_reclaim_bps,
            min_reclaim_nahs=cfg.min_economical_sweep_nahs,
        )

    def _plan_1p1c_boost(self, tx_parent, stake_nah, rate, now_ts, cfg, **kw):
        with self.db.read_cursor() as rcur:
            conf_sats = self.db.query_unlocked_confirmed_sats_ro(
                rcur, now_ts, exclude_nonterminal_channels=True
            )
        return plan_capped_1p1c_boost(
            tx_parent, stake_nah, rate, conf_sats, self._vault_priv32, cfg, **kw
        )

    def _persist_1p1c_child_plan_db(
        self, cid, child_plan, now_ts, *, active_ops=(), touch_settle=False
    ):
        packed_ops, used_sat_ops, dropped_tuples, sat_chg = unpack_1p1c_child_commit_plan(
            child_plan, active_ops
        )
        settle_sql, settle_arg = ((", last_settle_attempt_at = ?", (now_ts,)) if touch_settle else ("", ()))
        with self.db.write_tx() as cur:
            if dropped_tuples:
                self.db.restore_unspent_vault_coins_db(cur, now_ts, sat_tuples=dropped_tuples)
            self.db.tombstone_outpoints_db(cur, now_ts, sat_ops=used_sat_ops)
            self.db.register_recycled_close_outputs_db(
                cur, f"1p1c_{cid}", child_plan["child_txid"],
                None, sat_chg, confirmed_l1=0, now_ts=now_ts, purge_siblings=True,
            )
            cur.execute(
                f"UPDATE channels SET closing_child_hex = ?, closing_sat_outpoint = ?, "
                f"closing_last_fee_sats = ?, closing_sat_reconciled = 0{settle_sql}, "
                f"updated_at = ? WHERE channel_id = ?",
                (
                    child_plan["raw_child_tx_hex"], packed_ops,
                    int(child_plan["fee_sats"]), *settle_arg, now_ts, cid,
                ),
            )

    def _drive_unconfirmed_commitment_1p1c(
        self, ch, tx_commit, parent_raw_hex, stake_nah, urgent,
        now_ts, cfg, fees, *, force_now=False, rebroadcast_parent=True,
    ):
        cid = ch["channel_id"]
        if not force_now and not _settle_retry_due(ch, now_ts):
            return False

        p2a_sp = self.node.get_outpoint_spend(tx_commit["txid"], tx_commit["p2a_vout"])
        own_child_txid = _matching_1p1c_child_txid(
            ch["closing_child_hex"], tx_commit["txid"], tx_commit["p2a_vout"]
        )
        child_live = False
        if own_child_txid:
            c_st = self.node.get_tx_status(own_child_txid)
            child_live = bool(isinstance(c_st, dict) and c_st.get("seen"))

        active_ops = parse_packed_sat_ops(ch["closing_sat_outpoint"])
        if active_ops and not child_live:
            active_ops = self.node.collect_unspent_packed_sats(
                ch["closing_sat_outpoint"], fail_on_unavailable=True
            )
            if active_ops is None:
                return False

        prev_child_fee = int(ch["closing_last_fee_sats"])
        has_rbf = bool(child_live and prev_child_fee > 0)
        foreign_p2a = bool(
            isinstance(p2a_sp, dict)
            and p2a_sp.get("spent")
            and p2a_sp.get("spending_txid")
            and p2a_sp.get("spending_txid") != own_child_txid
        )
        if not rebroadcast_parent and isinstance(p2a_sp, dict) and p2a_sp.get("spent") and not has_rbf:
            return False

        rate = float(fees["fastest_sat_vb"] if urgent else fees["half_hour_sat_vb"])
        child_plan = self._plan_1p1c_boost(
            tx_commit, stake_nah, rate, now_ts, cfg,
            urgent=urgent, foreign_p2a=foreign_p2a, has_rbf=has_rbf,
            prev_child_fee=prev_child_fee, active_ops=active_ops,
        )
        if child_plan is not None:
            self._persist_1p1c_child_plan_db(
                cid, child_plan, now_ts, active_ops=active_ops, touch_settle=True
            )
            if parent_raw_hex:
                pkg = self.node.broadcast_1p1c_package(parent_raw_hex, child_plan["raw_child_tx_hex"])
                if not pkg["accepted"] and not has_rbf:
                    if rebroadcast_parent:
                        self.node.broadcast_raw_tx(parent_raw_hex)
                    else:
                        self.node.broadcast_raw_tx(child_plan["raw_child_tx_hex"])
            else:
                self.node.broadcast_raw_tx(child_plan["raw_child_tx_hex"])
            return True

        if rebroadcast_parent and parent_raw_hex:
            if ch["closing_child_hex"] and child_live:
                self.node.broadcast_1p1c_package(parent_raw_hex, ch["closing_child_hex"])
            else:
                self.node.broadcast_raw_tx(parent_raw_hex)
            self._touch_settle_attempt(cid, now_ts)
            return True
        return False

    def _drive_unconfirmed_station_close(self, ch, eff_tip, now_ts, cfg, fees, force_now=False):
        tx_st = self._rebuild_commitments(ch)["tx_station"]
        urgent = self._is_channel_htlc_urgent(ch, eff_tip)
        stake_nah = int(ch["station_nah"]) + (int(ch["htlc_amount_nah"]) if urgent else 0)
        return self._drive_unconfirmed_commitment_1p1c(
            ch, tx_st, ch["latest_station_tx_hex"], stake_nah, urgent,
            now_ts, cfg, fees, force_now=force_now, rebroadcast_parent=True,
        )

    def _reconcile_confirmed_1p1c_sats(self, ch, parent_txid, p2a_vout, eff_tip, now_ts, *, parent_confs=0):
        """Reconciles 1P1C boost coins, waiting for 3 confirmations on any active 1P1C child before returning True."""
        done, _ = self._check_1p1c_already_reconciled(ch)
        if done:
            return True
        cid = ch["channel_id"]

        own_child_txid = _matching_1p1c_child_txid(
            ch["closing_child_hex"], parent_txid, p2a_vout
        )
        if not own_child_txid:
            return self._try_reclaim_abandoned_1p1c_sats(
                ch, now_ts, force_finalize=(int(parent_confs) >= MIN_L1_CONFIRMATIONS)
            )

        p2a_sp = self.node.get_outpoint_spend(parent_txid, p2a_vout)
        if p2a_sp is None:
            return False

        if p2a_sp.get("spent"):
            win_tx = _match_seen_own_txid(self.node, p2a_sp.get("spending_txid"), {own_child_txid})
            _, _, p2a_confs = self._resolve_spend_conf_state(p2a_sp, win_tx, eff_tip)
            if win_tx == own_child_txid:
                if p2a_confs < MIN_L1_CONFIRMATIONS:
                    return False
                with self.db.write_tx() as cur:
                    self.db.promote_origin_vault_coins_db(cur, f"1p1c_{cid}", own_child_txid)
                    cur.execute(
                        "UPDATE channels SET closing_sat_reconciled = 1, closing_sat_outpoint = '', "
                        "updated_at = ? WHERE channel_id = ?",
                        (now_ts, cid),
                    )
                return True
            if p2a_confs >= MIN_L1_CONFIRMATIONS:
                return self._try_reclaim_abandoned_1p1c_sats(ch, now_ts, force_finalize=True)
            return False

        c_st = self.node.get_tx_status(own_child_txid)
        if c_st is None or c_st.get("seen"):
            return False
        return self._try_reclaim_abandoned_1p1c_sats(
            ch, now_ts, force_finalize=(int(parent_confs) >= MIN_L1_CONFIRMATIONS)
        )

    def _handle_coop_or_unknown_close_spend(
        self, ch, sp_txid, sp_bh, sp_confs, now_ts, cfg, *, known_coop=True
    ):
        holder_lbl = "COOP" if known_coop else "UNKNOWN"
        pend_st = "COOP_CLOSING" if known_coop else "FORCE_CLOSING"
        final_st = "CLOSED" if known_coop else "FORCE_CLOSED"
        is_final = (sp_confs >= MIN_L1_CONFIRMATIONS)

        sats_ok = self._try_reclaim_abandoned_1p1c_sats(ch, now_ts, force_finalize=is_final)
        can_finalize = bool(is_final and sats_ok)
        if (
            not can_finalize
            and ch["status"] == pend_st
            and ch["closing_holder"] == holder_lbl
            and str(ch["closing_txid"]).lower() == sp_txid
        ):
            return False

        cid = ch["channel_id"]
        cand = change_candidates_by_txid(ch["closing_sat_change_json"]).get(sp_txid) if known_coop else None
        v_nah_out, v_sat_out = self._resolve_recycled_outputs(
            cand, sp_txid, sp_bh, int(ch["total_nah"])
        )
        st_fee_sats = (
            max(0, int(cand.get("station_fee_sats", 0)))
            if cand is not None
            else (int(v_sat_out["sats_value"]) if (known_coop and isinstance(v_sat_out, dict)) else 0)
        )

        with self.db.write_tx() as cur:
            self.db.release_unpulled_channel_routes(
                cur, cid, now_ts, cfg=cfg, include_downstream_locked=can_finalize
            )
            self.db.register_recycled_close_outputs_db(
                cur, cid, sp_txid, v_nah_out, v_sat_out,
                confirmed_l1=(1 if is_final else 0), now_ts=now_ts, purge_siblings=True,
            )
            if not can_finalize:
                cur.execute(
                    "UPDATE channels SET closing_holder = ?, closing_txid = ?, "
                    "status = ?, updated_at = ? WHERE channel_id = ?",
                    (holder_lbl, sp_txid, pend_st, now_ts, cid),
                )
                return True

            if known_coop:
                eff_st_fee = clamp_carrier_fee_sats(st_fee_sats)
                if eff_st_fee > 0 or int(ch["user_nah"]) > 0:
                    self.db.record_signed_transfer(
                        cur, sp_txid[:32], ch["user_address"], ch["user_address"],
                        int(ch["user_nah"]), 0, "COOP_CLOSE", self._channel_priv32,
                        now_ts, station_fee_sats=eff_st_fee,
                    )
            self._mark_channel_closed_db(cur, cid, holder_lbl, sp_txid, final_st, now_ts)
        return True

    def _handle_revoked_breach(self, ch, rev, sp_txid, sp_conf, sp_confs, now_ts, cfg, fees, eff_tip=0):
        cid, rev_state = ch["channel_id"], int(rev["state_num"])
        rev_sec32 = bytes.fromhex(rev["rev_secret_hex"])
        origin_tag = f"pen_{cid}_{rev_state}"
        tip_here = int(eff_tip) if int(eff_tip) >= RUNE_BLOCK else (self.node.get_consensus_tip() or RUNE_BLOCK)

        all_targets, direct_coin = extract_breach_recovery_targets(rev["revoked_outputs_json"])
        is_3conf = (sp_confs >= MIN_L1_CONFIRMATIONS)
        sats_ok = self._try_reclaim_abandoned_1p1c_sats(ch, now_ts, force_finalize=is_3conf)
        self._enter_force_closing_state(
            ch, "BREACH", sp_txid, now_ts, cfg,
            mark_breach=True, direct_coin=direct_coin,
            direct_3conf=is_3conf, direct_origin=f"bdir_{cid}",
        )

        if all_targets:
            live_targets, any_own_spent, foreign_spends_final = _filter_live_breach_targets(
                self, rev, sp_txid, all_targets, tip_here
            )
            if live_targets is None:
                return False
        else:
            live_targets, any_own_spent, foreign_spends_final = [], False, True

        if live_targets:
            keep_rbf_floor = bool(any_own_spent or len(live_targets) == len(all_targets))
            st_pen = _run_managed_recovery_sweep(
                self, sp_txid, int(live_targets[0]["vout"]), origin_tag,
                (rev["swept_penalty_txid"] if keep_rbf_floor else ""),
                (rev["last_fee_sats"] if keep_rbf_floor else 0),
                rev["extra_sat_outpoint"], rev["penalty_changes_json"],
                sum(int(t.get("nah_amount", 0)) for t in live_targets),
                sum(int(t.get("sats", 0)) for t in live_targets),
                58 * len(live_targets) + 90, fees["fastest_sat_vb"],
                tip_here, now_ts, cfg,
                is_breach=True, allow_unconfirmed_boost=bool(sp_conf),
                builder_fn=lambda rate, **kw: build_breach_penalty_sweep_tx(
                    sp_txid, live_targets, self._channel_priv32, rev_sec32,
                    self.vault_pubkey32, rate, parent_confirmed=bool(sp_conf), **kw,
                ),
                persist_fn=_sweep_row_saver(
                    "revocations", "swept_penalty_txid", "last_fee_sats",
                    "extra_sat_outpoint", "penalty_changes_json",
                    "channel_id = ? AND state_num = ?", (cid, rev_state),
                ),
            )
            penalty_done = bool(foreign_spends_final and st_pen == "CONFIRMED")
        else:
            reclaimed_ok = _reclaim_unused_extra_sat_db(
                self, rev["extra_sat_outpoint"], origin_tag,
                "UPDATE revocations SET extra_sat_outpoint = '' WHERE channel_id = ? AND state_num = ?",
                (cid, rev_state), now_ts,
            )
            st_pen, penalty_done = "", bool(foreign_spends_final and reclaimed_ok)

        if is_3conf and penalty_done and sats_ok:
            def _clean_breach_routes(cur):
                self.db.release_unpulled_channel_routes(
                    cur, cid, now_ts, cfg=cfg, include_downstream_locked=True
                )
                if int(ch["htlc_amount_nah"]) > 0 and ch["htlc_hash_hex"]:
                    ph_h = str(ch["htlc_hash_hex"]).lower()
                    rt_b = self.db.get_htlc_route_ro(cur, ph_h)
                    if ch["htlc_direction"] == "USER_TO_STATION" or (
                        rt_b is not None and rt_b["recipient_channel_id"] == cid
                    ):
                        self._release_channel_htlc_route_db(cur, ch, tip_here, now_ts, cfg)

            return self._finalize_force_close_3conf(
                cid, "BREACH", sp_txid, "BREACH_CONFIRMED", now_ts,
                direct_coin=direct_coin,
                extra_db_fn=_clean_breach_routes,
            )
        return (st_pen == "BROADCAST") if live_targets else False

    def _handle_valid_user_force_close(self, ch, sp_txid, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees):
        cid = ch["channel_id"]
        tx_u = self._rebuild_commitments(ch)["tx_user"]
        direct_coin = (int(tx_u["station_vout"]), int(ch["station_nah"]), INTERNAL_CARRIER_SATS)
        is_3conf = (sp_confs >= MIN_L1_CONFIRMATIONS)

        self._enter_force_closing_state(
            ch, "USER", sp_txid, now_ts, cfg,
            direct_coin=direct_coin, direct_3conf=is_3conf, direct_origin=f"udir_{cid}",
        )
        if not sp_conf:
            if self._is_channel_htlc_urgent(ch, eff_tip):
                stake_nah = int(ch["station_nah"]) + int(ch["htlc_amount_nah"])
                self._drive_unconfirmed_commitment_1p1c(
                    ch, tx_u, ch["latest_user_tx_hex"], stake_nah, True,
                    now_ts, cfg, fees, rebroadcast_parent=False,
                )
            return False

        sats_ok = self._reconcile_confirmed_1p1c_sats(
            ch, sp_txid, tx_u["p2a_vout"], eff_tip, now_ts, parent_confs=sp_confs
        )
        htlc_done = self._resolve_onchain_commitment_htlc(
            ch, sp_txid, tx_u["htlc_meta"], True, sp_confs, eff_tip, now_ts, cfg, fees
        )
        if is_3conf and htlc_done and sats_ok:
            return self._finalize_force_close_3conf(
                cid, "USER", sp_txid, "FORCE_CLOSED", now_ts, direct_coin=direct_coin
            )
        return False

    def _handle_valid_station_force_close(self, ch, sp_txid, sp_conf, sp_confs, eff_tip, now_ts, cfg, fees):
        cid = ch["channel_id"]
        tx_st = self._rebuild_commitments(ch)["tx_station"]

        self._enter_force_closing_state(ch, "STATION", sp_txid, now_ts, cfg)
        if not sp_conf:
            return self._drive_unconfirmed_station_close(ch, eff_tip, now_ts, cfg, fees)

        sats_ok = self._reconcile_confirmed_1p1c_sats(
            ch, sp_txid, tx_st["p2a_vout"], eff_tip, now_ts, parent_confs=sp_confs
        )

        csv_done = True
        dm = tx_st["delayed_meta"]
        if dm is not None and int(dm["nah_amount"]) > 0:
            if sp_confs < CSV_EXIT_BLOCKS:
                csv_done = False
            else:
                st_csv = _run_managed_recovery_sweep(
                    self, sp_txid, int(dm["vout"]), f"csv_{cid}",
                    ch["station_delayed_swept_txid"], ch["station_delayed_last_fee"],
                    ch["station_delayed_extra_sat_op"], ch["station_delayed_changes_json"],
                    dm["nah_amount"], dm["sats"], CSV_SWEEP_SINGLE_VBYTES,
                    fees["economy_sat_vb"], eff_tip, now_ts, cfg,
                    builder_fn=lambda rate, **kw: build_delayed_csv_sweep_tx(
                        sp_txid, dm["vout"], dm["sats"], dm["nah_amount"],
                        dm["spk"], dm["leaf_script"], dm["ctrl_block"],
                        self._channel_priv32, self.vault_pubkey32, rate,
                        csv_blocks=CSV_EXIT_BLOCKS, tx_version=2, **kw,
                    ),
                    persist_fn=_sweep_row_saver(
                        "channels", "station_delayed_swept_txid",
                        "station_delayed_last_fee", "station_delayed_extra_sat_op",
                        "station_delayed_changes_json", "channel_id = ?", (cid,), touch_ts=now_ts,
                    ),
                )
                csv_done = (st_csv == "CONFIRMED")

        htlc_done = self._resolve_onchain_commitment_htlc(
            ch, sp_txid, tx_st["htlc_meta"], True, sp_confs, eff_tip, now_ts, cfg, fees
        )
        if sp_confs >= MIN_L1_CONFIRMATIONS and csv_done and htlc_done and sats_ok:
            return self._finalize_force_close_3conf(
                cid, "STATION", sp_txid, "FORCE_CLOSED", now_ts
            )
        return False

    def _resolve_onchain_commitment_htlc(
        self, ch, parent_txid, hm, parent_confirmed, parent_confs, eff_tip, now_ts, cfg, fees
    ):
        if hm is None:
            return True
        cid = ch["channel_id"]
        h_vo, h_dir = int(hm["vout"]), hm["direction"]
        ph32 = bytes(hm["payment_hash32"])
        ph_hex = ph32.hex()
        origin_tag = f"htlc_{cid}"

        h_sp = self.node.get_outpoint_spend(parent_txid, h_vo)
        if h_sp is None:
            return False

        rt = self._get_htlc_route_ro(ph_hex)
        pre_hex = str(rt["preimage_hex"] or "").strip().lower() if rt is not None else ""

        if h_sp.get("spent"):
            cur_h_swept = clean_hex64(ch["htlc_swept_txid"])
            own_cands = set(change_candidates_by_txid(ch["htlc_changes_json"])) | (
                {cur_h_swept} if cur_h_swept else set()
            )
            sp_tx = _match_seen_own_txid(self.node, h_sp.get("spending_txid"), own_cands)

            if not sp_tx or sp_tx not in own_cands:
                if sp_tx and h_dir == "STATION_TO_USER" and not pre_hex:
                    raw_h = self.node.get_raw_tx_hex(sp_tx, height_hint=int(h_sp.get("block_height") or 0))
                    if raw_h and (ext_pre := extract_preimage_from_htlc_spend_tx(raw_h, parent_txid, h_vo, ph32)) is not None:
                        with self.db.write_tx() as cur:
                            self.db.mark_route_settled_db(
                                cur, ph_hex, ext_pre, now_ts,
                                self._channel_priv32, cfg=cfg, btc_tip=eff_tip,
                                from_onchain=True, preimage_verified=True,
                            )

                reclaimed_ok = _reclaim_unused_extra_sat_db(
                    self, ch["htlc_extra_sat_op"], origin_tag,
                    "UPDATE channels SET htlc_extra_sat_op = '' WHERE channel_id = ?",
                    (cid,), now_ts,
                )
                if not reclaimed_ok:
                    return False
                if self._resolve_spend_conf_state(h_sp, sp_tx, eff_tip)[2] >= MIN_L1_CONFIRMATIONS:
                    if h_dir == "USER_TO_STATION" and not pre_hex:
                        with self.db.write_tx() as cur:
                            self.db.cancel_unclaimed_htlc_route_db(cur, ph_hex, now_ts)
                    return True
                return False

        if not parent_confirmed:
            return False

        mode_info = resolve_onchain_htlc_sweep_mode(
            hm, pre_hex, parent_confs, eff_tip,
            upstream_deadline_near=_is_upstream_channel_deadline_near(rt, eff_tip),
        )
        if mode_info is None:
            return False
        sweep_mode, pre_bytes, urgent_pre = mode_info

        st_htlc = _run_managed_recovery_sweep(
            self, parent_txid, h_vo, origin_tag,
            ch["htlc_swept_txid"], ch["htlc_last_fee_sats"],
            ch["htlc_extra_sat_op"], ch["htlc_changes_json"],
            hm["nah_amount"], hm["sats"], HTLC_SWEEP_SINGLE_VBYTES,
            (fees["fastest_sat_vb"] if urgent_pre else fees["half_hour_sat_vb"]),
            eff_tip, now_ts, cfg,
            urgent_preimage=urgent_pre,
            builder_fn=lambda eff_r, **kw: build_htlc_sweep_tx(
                parent_txid, hm, sweep_mode, self._channel_priv32,
                self.vault_pubkey32, eff_r, preimage32=pre_bytes, tx_version=2, **kw,
            ),
            persist_fn=_sweep_row_saver(
                "channels", "htlc_swept_txid", "htlc_last_fee_sats",
                "htlc_extra_sat_op", "htlc_changes_json", "channel_id = ?", (cid,), touch_ts=now_ts,
            ),
        )
        if st_htlc == "CONFIRMED":
            if sweep_mode == "TIMEOUT":
                with self.db.write_tx() as cur:
                    self.db.timeout_downstream_htlc_route_db(cur, ph_hex, eff_tip, now_ts, cfg=cfg)
            return True
        return False

    def _watch_recent_closed_channels_for_reorg(self, eff_tip, now_ts):
        terminal_closed = ("CLOSED", "FORCE_CLOSED", "BREACH_CONFIRMED")
        recent = self.db.fetch_rows_ro(
            "SELECT * FROM channels WHERE status IN ('CLOSED', 'FORCE_CLOSED', 'BREACH_CONFIRMED') "
            "AND closed_at >= ? AND closing_txid != ''",
            (int(now_ts) - REORG_WATCH_WINDOW_SECONDS,),
        )
        for ch in recent:
            st = self.node.get_tx_status(str(ch["closing_txid"]).lower())
            if st is None or confirmed_utxo_confs(st, eff_tip, default_confirmed_confs=MIN_L1_CONFIRMATIONS) >= MIN_L1_CONFIRMATIONS:
                continue
            if not st.get("seen"):
                f_st, _ = self.node._probe_outpoint_l1_state(
                    str(ch["funding_txid"]).lower(), int(ch["funding_vout"]),
                    eff_tip, known_confirmed=True,
                )
                if f_st in ("UNAVAILABLE", "SPENT_3CONF"):
                    continue

            reopen_st = "COOP_CLOSING" if (ch["closing_holder"] == "COOP" and ch["closing_tx_hex"]) else "FORCE_CLOSING"
            with self.db.write_tx() as cur:
                live = self.db.get_channel_ro(cur, ch["channel_id"])
                if live is not None and live["status"] in terminal_closed:
                    self.db.demote_reorged_channel_sats_db(cur, live)
                    cur.execute(
                        "UPDATE channels SET status = ?, closed_at = 0, updated_at = ? WHERE channel_id = ?",
                        (reopen_st, int(now_ts), ch["channel_id"]),
                    )

    def _is_channel_htlc_urgent(self, ch, eff_tip):
        if int(ch["htlc_amount_nah"]) <= 0:
            return False
        h_cltv = int(ch["htlc_cltv_expiry"])
        if ch["htlc_direction"] == "USER_TO_STATION":
            rt = self._get_htlc_route_ro(ch["htlc_hash_hex"])
            return bool(rt is not None and rt["preimage_hex"] != "" and (eff_tip + HTLC_URGENT_BOOST_LEAD_BLOCKS) >= h_cltv)
        return bool(eff_tip >= h_cltv)

    def _pick_boost_sat_coin(self, now_ts, cfg, req_fee_sats, *, urgent, stake_nah, allow_unconfirmed):
        with self.db.read_cursor() as rcur:
            conf_sats = self.db.query_unlocked_confirmed_sats_ro(
                rcur, now_ts, exclude_nonterminal_channels=True
            )
            pool = filter_reserve_safe_sats(conf_sats, cfg, urgent=urgent, stake_nah=stake_nah)
            if not pool and urgent and allow_unconfirmed:
                pool = self.db.query_unlocked_trusted_mempool_sats_ro(
                    rcur, now_ts, exclude_nonterminal_channels=True
                )
        return pick_boost_sat_tuple(pool, req_fee_sats)

    def _touch_settle_attempt(self, cid, now_ts):
        with self.db.write_tx() as cur:
            cur.execute(
                "UPDATE channels SET last_settle_attempt_at = ? WHERE channel_id = ?",
                (int(now_ts), str(cid)),
            )


# ==============================================================================
# PART 2: STATION WORKER (HEALER, TREASURY, INTEGRATED MESH GOSSIP & HOT-RELOAD)
# ==============================================================================
def _crawl_peer_directory_page(worker, cfg, pub_u):
    if worker._stop_evt.is_set():
        return []
    db, node = worker.bank.db, worker.bank.node
    with db.read_cursor() as rcur:
        sources = _peer_urls_ro(
            rcur,
            f"SELECT station_url FROM peer_stations "
            f"WHERE {_HEALTHY_PEER_WHERE_SQL} AND verified_at > 0 "
            f"ORDER BY is_sticky DESC, fail_count ASC, latency_ms ASC, send_fee_ppm ASC, verified_at DESC, station_url ASC LIMIT 32",
            (PEER_MAX_CONSEC_FAILS,),
            pub_u,
        )
    append_unique_urls(sources, cfg.seed_peers, exclude_url=pub_u)
    if not sources:
        return []

    src_u = sources[int(worker._crawl_peer_cursor) % len(sources)]
    worker._crawl_peer_cursor = (int(worker._crawl_peer_cursor) + 1) % 1_000_000
    off = int(worker._crawl_offsets.get(src_u, 0))

    try:
        payload, _ = node.fetch_peer_json(
            src_u, f"/station/v1/peers?limit={_CRAWL_PAGE_LIMIT}&offset={off}"
        )
    except Exception:
        return []
    if not isinstance(payload, dict) or not isinstance(payload.get("peers"), list):
        return []

    raw_peers = payload["peers"]
    total = safe_nonneg_int(payload.get("total"))
    next_off = (
        0
        if (
            len(raw_peers) < _CRAWL_PAGE_LIMIT
            or (total is not None and (off + len(raw_peers)) >= int(total))
            or (off + _CRAWL_PAGE_LIMIT) > 1_000_000
        )
        else (off + _CRAWL_PAGE_LIMIT)
    )
    lru_put_bounded(worker._crawl_offsets, src_u, next_off, _MAX_CRAWL_OFFSET_PEERS)

    parsed_cands = filter_crawled_peer_items(
        raw_peers, cfg, pub_u, worker.bank.forbidden_user_addresses(), limit=_CRAWL_PAGE_LIMIT
    )
    if not parsed_cands:
        return []

    with db.read_cursor() as rcur:
        db_filtered = [
            (cand_u, raw_v)
            for cand_u, raw_v, raw_pk in parsed_cands
            if not _is_peer_tracked_ro(rcur, cand_u)
            and not rcur.execute(
                f"SELECT 1 FROM peer_stations "
                f"WHERE (vault_address = ? OR channel_pubkey_hex = ?) "
                f"AND {_HEALTHY_PEER_WHERE_SQL} LIMIT 1",
                (raw_v, raw_pk, PEER_MAX_CONSEC_FAILS),
            ).fetchone()
        ]

    use_local_nah = (
        getattr(node, "_local_nah", None) is not None
        and getattr(node, "sync_mode", "") in _SOVEREIGN_SYNC_MODES
        and type(node).verify_peer_vault_bond is StationNodeClient.verify_peer_vault_bond
        and "verify_peer_vault_bond" not in getattr(node, "__dict__", {})
    )
    local_nah = node._local_nah if use_local_nah else None
    min_bn = int(cfg.min_peer_bond_nahs)

    out = []
    for cand_u, raw_v in db_filtered:
        if local_nah is not None and min_bn > 0:
            with contextlib.suppress(Exception):
                unspent_nah = sum(
                    int(r["nah_amount"]) for r in local_nah.get_unspent_address_nah(raw_v)
                )
                if unspent_nah < min_bn:
                    continue
        out.append(cand_u)
    return out


def _build_worker_gossip_queue(worker, cfg, pub_u, beacon_urls, crawled_urls, now_ts):
    rot_beacons = _rotate_cursor_list(
        worker, beacon_urls, "_beacon_cursor", _GOSSIP_DISCOVERY_RESERVE_SLOTS
    )
    is_sovereign = getattr(worker.bank.node, "sync_mode", "") in _SOVEREIGN_SYNC_MODES

    with worker.bank.db.read_cursor() as rcur:
        tracked_cnt = sql_int_ro(rcur, "SELECT COUNT(*) FROM peer_stations")
        cycle_limit = compute_adaptive_gossip_cycle_limit(
            is_sovereign, tracked_cnt, cfg.peer_gossip_interval_sec,
            target_window_sec=_PEER_REFRESH_TARGET_WINDOW_SEC,
            max_adaptive=_MAX_ADAPTIVE_SOVEREIGN_PROBES,
            discovery_reserve=_GOSSIP_DISCOVERY_RESERVE_SLOTS,
        )
        refresh_db_urls = _peer_urls_ro(
            rcur,
            "SELECT station_url FROM peer_stations "
            "ORDER BY last_seen_at ASC, verified_at ASC, station_url ASC LIMIT ?",
            (cycle_limit * 2,),
            pub_u,
        )

        def _untracked(candidates, exclude=()):
            excl = set(exclude)
            return append_unique_urls(
                [], candidates, exclude_url=pub_u,
                predicate=lambda u: u not in excl and not _is_peer_tracked_ro(rcur, u),
            )

        unbootstrapped_seeds = _untracked(cfg.seed_peers)
        unseen_discovery = _untracked((*rot_beacons, *crawled_urls), exclude=unbootstrapped_seeds)

    return plan_gossip_probe_queue(
        worker._failed_discovery_until, now_ts, cycle_limit, pub_u,
        refresh_db_urls, unbootstrapped_seeds, unseen_discovery, tracked_cnt,
        discovery_reserve=_GOSSIP_DISCOVERY_RESERVE_SLOTS,
        failed_cooldown_sec=_FAILED_DISCOVERY_COOLDOWN_SEC,
    )


def _select_worker_announce_targets(worker, cfg, pub_u):
    with worker.bank.db.read_cursor() as rcur:
        seed_sticky = worker.bank.db.list_seed_and_sticky_peer_urls_ro(rcur, cfg)
        total_healthy = sql_int_ro(
            rcur,
            f"SELECT COUNT(*) FROM peer_stations WHERE {_HEALTHY_PEER_WHERE_SQL}",
            (PEER_MAX_CONSEC_FAILS,),
        )
        rot_extra = []
        if total_healthy > 0:
            off = int(worker._announce_cursor) % total_healthy
            worker._announce_cursor = (off + 4) % total_healthy
            rot_extra = _peer_urls_ro(
                rcur,
                f"SELECT station_url FROM peer_stations "
                f"WHERE {_HEALTHY_PEER_WHERE_SQL} "
                f"ORDER BY fail_count ASC, latency_ms ASC, send_fee_ppm ASC, verified_at DESC, station_url ASC LIMIT ? OFFSET ?",
                (PEER_MAX_CONSEC_FAILS, MAX_GOSSIP_PROBES_PER_CYCLE, off),
                pub_u,
            )

    sticky_pick = (
        seed_sticky
        if len(seed_sticky) <= 4
        else _rotate_cursor_list(worker, seed_sticky, "_sticky_announce_cursor", 4)[:4]
    )
    return append_unique_urls(
        [], (*sticky_pick, *rot_extra, *seed_sticky),
        exclude_url=pub_u, max_total=MAX_GOSSIP_PROBES_PER_CYCLE,
    )


class StationWorker(_DaemonServiceBase):
    """24/7 autonomous treasury healer, starvation-proof mesh gossiper, auto-beacon & .env hot-reloader."""

    def __init__(
        self, bank, treasury_interval_sec=DEFAULT_TREASURY_INTERVAL_SEC,
        env_path="", config_loader=None, quiet=False,
    ):
        super().__init__()
        self.bank = bank
        self.treasury_interval_sec = max(2.0, float(treasury_interval_sec))
        self._config_loader = config_loader
        self._quiet = bool(quiet)

        self._env_path = str(env_path or getattr(bank.cfg, "env_path", "") or "").strip()
        self._last_env_sig = self._stat_env_sig(self._env_path)
        self._last_reload_ts = 0
        self._last_reload_error = ""
        self._reload_count = 0

        self._treasury_lock = threading.Lock()
        self._gossip_lock = threading.Lock()
        self._treasury_thread = None
        self._gossip_thread = None

        self._last_reconcile_mono = 0.0
        self._last_hourly_mono = self._last_ok_mono
        self._last_beacon_probe_mono = 0.0
        self._last_gossip_ok_ts = 0
        self._treasury_cycles = 0
        self._gossip_cycles = 0

        self._beacon_cursor = 0
        self._crawl_peer_cursor = 0
        self._announce_cursor = 0
        self._sticky_announce_cursor = 0
        self._crawl_offsets = collections.OrderedDict()
        self._failed_discovery_until = collections.OrderedDict()

    @staticmethod
    def _stat_env_sig(path, raise_on_error=False):
        raw_p = str(path or "").strip()
        if not raw_p:
            return None
        try:
            abs_p = resolve_safe_path(raw_p)
            if not os.path.exists(abs_p):
                return None
            st = os.stat(abs_p)
            return (int(st.st_mtime_ns), int(st.st_size))
        except (OSError, ValueError):
            if raise_on_error:
                raise
            return None

    @staticmethod
    def _has_inflight_treasury_tx_ro(cur):
        return cur.execute(
            "SELECT 1 FROM vault_txs WHERE status = 'MEMPOOL' AND tx_kind != 'REFUND' LIMIT 1"
        ).fetchone() is not None

    def _log_note(self, msg):
        if not self._quiet:
            sys.stderr.write(f"[nah-worker] {sanitize_log_str(msg, 200)}\n")
            sys.stderr.flush()

    def _fail_hot_reload(self, exc, *, log_skip=False):
        self._last_reload_error = sanitize_log_str(exc, 140)
        if log_skip:
            self._log_note(
                f"nah_station.env reload skipped (keeping previous valid config): {self._last_reload_error}"
            )
        return {"reloaded": False, "changed_keys": [], "error": self._last_reload_error}

    def start(self):
        if self._prepare_start("StationWorker", "_treasury_thread", "_gossip_thread"):
            self._spawn_loop(
                "_treasury_thread", "nah-station-treasury",
                self.run_treasury_cycle, lambda: self.treasury_interval_sec,
            )
            self._spawn_loop(
                "_gossip_thread", "nah-station-gossip",
                self.run_gossip_cycle,
                lambda: max(15.0, float(self.bank.cfg.peer_gossip_interval_sec)),
                initial_delay_sec=3.0,
            )

    def stop(self, timeout=8.0):
        self._stop_threads(("_treasury_thread", "_gossip_thread"), timeout)

    def close(self):
        self.stop()
        with self._treasury_lock:
            self._closed = True
        with self._gossip_lock:
            self._crawl_offsets.clear()
            self._failed_discovery_until.clear()

    def is_healthy(self):
        return self._heartbeat_healthy(
            "_treasury_thread", WORKER_HEALTH_MAX_AGE_SEC, extra_attr="_gossip_thread"
        )

    def health_snapshot(self):
        return {
            "workers_healthy": self.is_healthy(),
            "treasury_cycles": int(self._treasury_cycles),
            "gossip_cycles": int(self._gossip_cycles),
            "last_treasury_ok_unix_time": int(self._last_ok_ts),
            "last_gossip_ok_unix_time": int(self._last_gossip_ok_ts),
            "hot_reload_count": int(self._reload_count),
            "last_reload_unix_time": int(self._last_reload_ts),
            "last_reload_error": str(self._last_reload_error),
            "last_error": str(self._last_error),
        }

    def check_hot_reload(self, force=False):
        cur_cfg = self.bank.cfg
        raw_path = str(self._env_path or getattr(cur_cfg, "env_path", "") or "").strip()
        noop = {"reloaded": False, "changed_keys": []}
        if not raw_path:
            return noop

        try:
            path = resolve_safe_path(raw_path)
            self._env_path = path
            sig = self._stat_env_sig(path, raise_on_error=True)
        except (OSError, ValueError) as exc:
            return self._fail_hot_reload(exc)
        if sig is None or (not force and self._last_env_sig is not None and sig == self._last_env_sig):
            return noop

        self._last_env_sig = sig
        try:
            loader = self._config_loader or reload_station_config
            res = loader(path, cur_cfg)
            new_cfg, changed_keys = (
                (res[0], list(res[1] or ()))
                if (isinstance(res, tuple) and len(res) == 2)
                else (res, [])
            )
            if new_cfg is None:
                return noop

            if changed_keys or force:
                self.bank.update_config(new_cfg)
                self._reload_count += 1
                self._last_reload_ts = unix_ts()
                if changed_keys:
                    self._log_note(
                        f"Hot-reloaded {os.path.basename(path)} ({', '.join(changed_keys[:10])})"
                    )
            self._last_reload_error = ""
            return {"reloaded": bool(changed_keys or force), "changed_keys": list(changed_keys)}
        except (ValueError, OSError) as exc:
            return self._fail_hot_reload(exc, log_skip=True)

    def run_treasury_cycle(self, now_ts=None):
        def _cycle():
            reload_res = self.check_hot_reload(force=False)
            ts, cfg = unix_ts(now_ts), self.bank.cfg

            self.bank._session_pool.sweep_expired()
            self.bank.db.sweep_expired_locks_committed(ts, cfg=cfg)

            now_m = time.monotonic()
            if (now_m - self._last_hourly_mono) >= HOURLY_MAINTENANCE_INTERVAL_SEC:
                self.bank.db.run_hourly_maintenance()
                self._last_hourly_mono = now_m

            eff_tip = self.bank.node.get_consensus_tip()
            if eff_tip < RUNE_BLOCK:
                self._mark_ok(ts, clear_error=False)
                return {
                    "skipped": True,
                    "reason": "syncing",
                    "hot_reloaded": reload_res["reloaded"],
                }

            healed = (
                self._heal_confirming_deposits(eff_tip, ts, cfg)
                + self._heal_confirming_channels(eff_tip, ts, cfg)
                + self._heal_mempool_vault_txs(eff_tip, ts)
                + self._heal_pending_withdrawals(eff_tip, ts, cfg)
                + self._heal_expired_htlc_routes(eff_tip, ts, cfg)
            )

            reconciled = False
            if (
                self._last_reconcile_mono == 0.0
                or (time.monotonic() - self._last_reconcile_mono) >= VAULT_RECONCILE_INTERVAL_SEC
            ):
                reconciled = self.sync_vault_and_prune(now_ts=ts)
                if reconciled:
                    self._last_reconcile_mono = time.monotonic()

            upkeep_action = self._run_treasury_upkeep(ts, cfg)
            self._treasury_cycles += 1
            self._mark_ok(ts)
            return {
                "skipped": False,
                "hot_reloaded": reload_res["reloaded"],
                "healed": healed,
                "reconciled": reconciled,
                "upkeep_action": upkeep_action,
            }

        return self._run_locked_cycle(self._treasury_lock, _cycle)

    def _rebroadcast_missing_tx(self, raw_tx_hex):
        if not raw_tx_hex:
            return "MISSING", False
        b_res = self.bank.node.broadcast_raw_tx(raw_tx_hex)
        if b_res["accepted"]:
            return "REBCAST_ACCEPTED", False
        if b_res["transient"]:
            return "UNAVAILABLE", False
        return "MISSING", bool(b_res["conflict"])

    def _probe_mempool_tx_state(self, txid, raw_tx_hex, eff_tip):
        st = self.bank.node.get_tx_status(txid)
        if st is None:
            return "UNAVAILABLE", False
        if st.get("seen"):
            confs = confirmed_utxo_confs(st, eff_tip)
            return ("CONFIRMED" if confs >= MIN_L1_CONFIRMATIONS else "SEEN"), False
        return self._rebroadcast_missing_tx(raw_tx_hex)

    def _should_abandon_missing_tx(self, raw_tx_hex, created_at, now_ts):
        state, conflict = self._rebroadcast_missing_tx(raw_tx_hex)
        if state != "MISSING":
            return False, False
        return bool(conflict or (int(now_ts) - int(created_at)) >= SINGLE_OPEN_MISSING_TTL_SECONDS), conflict

    def _is_dual_funding_tx_3conf_on_l1(self, tx_l, eff_tip, vault_items_fn):
        tx_st = self.bank.node.get_tx_status(tx_l)
        if tx_st is None:
            return False
        if confirmed_utxo_confs(tx_st, eff_tip) >= MIN_L1_CONFIRMATIONS:
            return True
        v_items = vault_items_fn()
        return bool(v_items and self.bank.node.are_vault_inputs_3conf_spent(v_items, tx_l, eff_tip))

    def _heal_confirming_outpoints(
        self, table, now_ts, target_fn, on_match_fn, on_fail_fn, on_spent_fn
    ):
        node = self.bank.node
        rows = self.bank.db.fetch_rows_ro(
            f"SELECT * FROM {table} WHERE status = 'CONFIRMING_L1' ORDER BY created_at ASC"
        )
        healed = 0
        for row in rows:
            tx_l, vo_i, exp_spk, exp_sats, exp_nah, raw_hex = target_fn(row)
            state = node.inspect_funding_outpoint(tx_l, vo_i, exp_spk, exp_sats, exp_nah)["state"]
            if state == "CONFIRMED_MATCH":
                healed += int(bool(on_match_fn(row, True)))
            elif state == "SPENT":
                healed += int(bool(on_spent_fn(row, tx_l, vo_i, exp_sats, exp_nah)))
            elif state == "CONFIRMED_MISMATCH":
                healed += int(bool(on_fail_fn(row, False)))
            elif state == "MISSING":
                abandon, conflict = self._should_abandon_missing_tx(raw_hex, row["created_at"], now_ts)
                if abandon:
                    healed += int(bool(on_fail_fn(row, conflict)))
        return healed

    def _heal_confirming_deposits(self, eff_tip, now_ts, cfg):
        db, node = self.bank.db, self.bank.node
        vault_spk = p2tr_spk(self.bank.vault_pubkey32)

        def _credit_dep(dep_row, coin_unspent):
            with contextlib.suppress(ValueError):
                with db.write_tx() as cur:
                    return db.credit_confirmed_l1_deposit_db(
                        cur, dep_row, self.bank._channel_priv32, now_ts,
                        cfg=cfg, coin_unspent_on_l1=coin_unspent,
                    )
            return False

        def _fail_dep(dep_row, _conflict=False):
            with db.write_tx() as cur:
                db.fail_l1_deposit_db(cur, dep_row["deposit_id"], now_ts)
            return True

        def _on_spent(dep_row, tx_l, vo_i, exp_sats, exp_nah):
            sp_ver = node.verify_spent_deposit_confirmed(
                tx_l, vo_i, exp_nah, eff_tip, expected_sats=exp_sats
            )
            if sp_ver == "VERIFIED":
                return _credit_dep(dep_row, False)
            return _fail_dep(dep_row) if sp_ver == "MISMATCH" else False

        return self._heal_confirming_outpoints(
            "l1_deposits", now_ts,
            lambda dep: (
                str(dep["txid"]).lower(), int(dep["vout"]), vault_spk,
                int(dep["sats_value"]), int(dep["amount_nah"]), dep["raw_tx_hex"],
            ),
            _credit_dep, _fail_dep, _on_spent,
        )

    def _heal_resurrected_dual_opens(self, eff_tip, now_ts):
        """Detects resurrected 3-conf INVALID_FUNDING dual-opens & hands them to StationGuard for grant sweep."""
        db, node = self.bank.db, self.bank.node
        rows = db.fetch_rows_ro(
            "SELECT c.*, b.reason AS bl_reason FROM channels c "
            "JOIN blacklisted_outpoints b "
            "ON b.outpoint = (c.funding_txid || ':' || c.funding_vout) "
            "WHERE c.status = 'INVALID_FUNDING' AND c.inbound_grant_nah > 0 "
            "AND c.latest_station_tx_hex != '' ORDER BY c.created_at ASC"
        )
        healed = 0
        for ch in rows:
            tx_l, vo_i = str(ch["funding_txid"]).lower(), int(ch["funding_vout"])
            exp_sats = int(ch["funding_sats"])
            exp_spk = derive_2of2_funding_output(
                bytes.fromhex(ch["user_pubkey"]), self.bank.channel_pubkey32
            )[1]
            insp = node.inspect_funding_outpoint(
                tx_l, vo_i, exp_spk, exp_sats, int(ch["total_nah"])
            )
            state = insp["state"]
            resurrected = (
                state == "CONFIRMED_MATCH"
                or (
                    state == "CONFIRMED_MISMATCH"
                    and bool(insp.get("spk_matches"))
                    and int(insp.get("sats_value", 0)) == exp_sats
                )
            )
            if state == "SPENT":
                resurrected = self._is_dual_funding_tx_3conf_on_l1(
                    tx_l, eff_tip,
                    lambda: [
                        {"outpoint": op, "confirmed_l1": 1}
                        for op in unpack_invalid_funding_blacklist_reason(ch.get("bl_reason", ""))[1]
                    ],
                )
            if resurrected:
                with db.write_tx() as cur:
                    revived = db.revive_resurrected_dual_open_db(cur, ch["channel_id"], now_ts)
                if revived:
                    healed += 1
                    self._last_reconcile_mono = 0.0
        return healed

    def _heal_confirming_channels(self, eff_tip, now_ts, cfg):
        db, node = self.bank.db, self.bank.node

        def _activate_ch(ch_row, _unspent):
            with db.write_tx() as cur:
                db.finalize_confirmed_channel_open_db(
                    cur, ch_row, self.bank._channel_priv32, now_ts, activate_channel=True
                )
            return True

        def _enter_spent_force_closing(ch_row):
            cid = ch_row["channel_id"]
            with db.write_tx() as cur:
                live = db.get_channel_ro(cur, cid)
                if live is None or live["status"] != "CONFIRMING_L1":
                    return False
                db.finalize_confirmed_channel_open_db(
                    cur, live, self.bank._channel_priv32, now_ts, activate_channel=False
                )
                db.release_unpulled_channel_routes(
                    cur, cid, now_ts, cfg=cfg, include_downstream_locked=False
                )
                cur.execute(
                    "UPDATE channels SET status = 'FORCE_CLOSING', updated_at = ? "
                    "WHERE channel_id = ? AND status = 'CONFIRMING_L1'",
                    (now_ts, cid),
                )
                return cur.rowcount == 1

        def _on_spent_ch(ch_row, tx_l, vo_i, exp_sats, exp_nah):
            if int(ch_row["inbound_grant_nah"]) > 0:
                return (
                    _enter_spent_force_closing(ch_row)
                    if self._is_dual_funding_tx_3conf_on_l1(
                        tx_l, eff_tip,
                        lambda: _resolve_vault_input_metas_ro(
                            db, (json_loads_or(ch_row["open_draft_json"], {}) or {}).get("vault_inputs_meta")
                        ),
                    )
                    else False
                )

            sp_ver = node.verify_spent_deposit_confirmed(
                tx_l, vo_i, exp_nah, eff_tip, expected_sats=exp_sats
            )
            if sp_ver == "VERIFIED":
                return _enter_spent_force_closing(ch_row)
            if sp_ver in ("MISMATCH", "UNKNOWN_NAH"):
                return self.bank.rollback_failed_channel_open(ch_row, False, now_ts, cfg)
            return False

        return self._heal_confirming_outpoints(
            "channels", now_ts,
            lambda ch: (
                ch["funding_txid"], int(ch["funding_vout"]),
                derive_2of2_funding_output(
                    bytes.fromhex(ch["user_pubkey"]), self.bank.channel_pubkey32
                )[1],
                int(ch["funding_sats"]), int(ch["total_nah"]), ch["pending_funding_hex"],
            ),
            _activate_ch,
            lambda ch, conflict: self.bank.rollback_failed_channel_open(ch, conflict, now_ts, cfg),
            _on_spent_ch,
        ) + self._heal_resurrected_dual_opens(eff_tip, now_ts)

    def _heal_pending_withdrawals(self, eff_tip, now_ts, cfg):
        db, node = self.bank.db, self.bank.node
        rows = db.fetch_rows_ro(
            "SELECT * FROM pending_withdrawals "
            "WHERE status IN ('BROADCASTING', 'COMPLETED') ORDER BY created_at ASC"
        )
        healed = 0
        for w in rows:
            wid, w_tx = w["withdrawal_id"], str(w["txid"]).lower()
            state, b_conflict = self._probe_mempool_tx_state(w_tx, w["raw_tx_hex"], eff_tip)
            if state == "UNAVAILABLE":
                continue
            if state == "CONFIRMED":
                with db.write_tx() as cur:
                    db.finalize_confirmed_withdrawal_db(cur, wid, w_tx)
                healed += 1
                continue
            if state in ("SEEN", "REBCAST_ACCEPTED"):
                if w["status"] == "BROADCASTING":
                    with db.write_tx() as cur:
                        healed += int(db.promote_withdrawal_completed_db(cur, wid))
                continue

            v_metas = _resolve_vault_input_metas_ro(
                db,
                (
                    *json_loads_or(w["vault_inputs_meta_json"], ()),
                    *json_loads_or(w["vault_sat_inputs_meta_json"], ()),
                ),
            )
            if node.are_vault_inputs_3conf_spent(v_metas, w_tx, eff_tip):
                with db.write_tx() as cur:
                    db.finalize_confirmed_withdrawal_db(cur, wid, w_tx)
                healed += 1
                self._last_reconcile_mono = 0.0
            elif (
                b_conflict or (now_ts - int(w["created_at"])) >= WITHDRAW_MISSING_REVERT_GRACE_SEC
            ) and self.bank.inspect_and_revert_withdrawal(
                w, b_conflict=b_conflict, now_ts=now_ts, cfg=cfg, check_target_txid=True
            ):
                healed += 1
        return healed

    def _heal_mempool_vault_txs(self, eff_tip, now_ts):
        db, node = self.bank.db, self.bank.node
        rows = db.fetch_rows_ro(
            "SELECT * FROM vault_txs WHERE status = 'MEMPOOL' ORDER BY created_at ASC"
        )
        healed = 0
        for vtx in rows:
            vid, v_tx = vtx["vtx_id"], str(vtx["txid"]).lower()
            if vtx["tx_kind"] == "REFUND":
                p_tx, p_vo = extract_utxo_txid_vout(vtx["parent_outpoint"])
                if p_tx and p_vo >= 0:
                    st_op, sp = node._probe_outpoint_l1_state(
                        p_tx, p_vo, eff_tip, known_confirmed=True
                    )
                    if st_op == "UNAVAILABLE":
                        continue
                    if st_op == "SPENT_3CONF":
                        cands = {c["txid"] for c in parse_refund_candidates_json(vtx["parent_meta_json"])} | {v_tx}
                        win_tx = str(sp.get("spending_txid") or "").lower() if isinstance(sp, dict) else ""
                        new_st = "CONFIRMED_L1" if (not win_tx or win_tx in cands) else "REVERTED"
                        with db.write_tx() as cur:
                            healed += int(db.finalize_vault_tx_status_db(cur, vid, new_st, now_ts))
                        continue
                if vtx["raw_tx_hex"]:
                    r_state, r_conflict = self._probe_mempool_tx_state(v_tx, vtx["raw_tx_hex"], eff_tip)
                    if r_state == "MISSING" and r_conflict and (now_ts - int(vtx["updated_at"])) >= SINGLE_OPEN_MISSING_TTL_SECONDS:
                        with db.write_tx() as cur:
                            healed += int(db.revert_vault_tx_db(cur, vtx, now_ts))
                continue

            state, _ = self._probe_mempool_tx_state(v_tx, vtx["raw_tx_hex"], eff_tip)
            if state in ("UNAVAILABLE", "SEEN", "REBCAST_ACCEPTED"):
                continue
            if state == "CONFIRMED":
                with db.write_tx() as cur:
                    healed += int(db.finalize_vault_tx_status_db(
                        cur, vid, "CONFIRMED_L1", now_ts, txid=v_tx, promote_origin=True
                    ))
                continue

            nah_metas, sat_metas = unpack_treasury_meta_json(vtx["parent_meta_json"])
            all_metas = _resolve_vault_input_metas_ro(db, (*nah_metas, *sat_metas))
            if node.are_vault_inputs_3conf_spent(all_metas, v_tx, eff_tip):
                with db.write_tx() as cur:
                    if db.finalize_vault_tx_status_db(
                        cur, vid, "CONFIRMED_L1", now_ts, txid=v_tx, promote_origin=True
                    ):
                        healed += 1
                        self._last_reconcile_mono = 0.0
                continue

            unspent_ops, _ = node.inspect_evicted_inputs(
                all_metas, target_txid=v_tx, keep_raw_items=False, allow_unknown_spender=False
            )
            if unspent_ops is not None and len(unspent_ops) == len(all_metas):
                with db.write_tx() as cur:
                    healed += int(db.revert_vault_tx_db(cur, vtx, now_ts, unspent_ops_set=set(unspent_ops)))
        return healed

    def _heal_expired_htlc_routes(self, eff_tip, now_ts, cfg):
        db = self.bank.db
        rows = db.fetch_rows_ro(
            "SELECT * FROM htlc_routes WHERE preimage_hex = '' "
            "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED', 'DOWNSTREAM_TIMED_OUT') "
            "ORDER BY created_at ASC"
        )
        healed = 0
        for rt in rows:
            ph = rt["payment_hash_hex"]
            if rt["source_type"] == "POCKET":
                if evaluate_outbound_htlc_cancel_readiness(rt, eff_tip, now_ts)[0]:
                    with db.write_tx() as cur:
                        if not db.has_active_downstream_channel_htlc_ro(cur, ph) and db.refund_pocket_route_db(
                            cur, rt, now_ts, cfg=cfg
                        ):
                            healed += 1
            elif (
                rt["source_type"] == "CHANNEL"
                and rt["route_status"] == "UPSTREAM_LOCKED"
                and unpulled_route_hold_remaining_sec(rt, eff_tip, now_ts) <= 0
            ):
                with db.write_tx() as cur:
                    if not db.has_active_downstream_channel_htlc_ro(cur, ph):
                        cur.execute(
                            "UPDATE htlc_routes SET route_status = 'DOWNSTREAM_TIMED_OUT', updated_at = ? "
                            "WHERE payment_hash_hex = ? AND route_status = 'UPSTREAM_LOCKED' AND preimage_hex = ''",
                            (now_ts, ph),
                        )
                        healed += int(cur.rowcount == 1)
        return healed

    def sync_vault_and_prune(self, now_ts=None):
        ts, cfg, db = unix_ts(now_ts), self.bank.cfg, self.bank.db

        with db.read_cursor() as rcur:
            v_rows, s_rows, bl_rows = (
                [dict(r) for r in rcur.execute(f"SELECT * FROM {tbl}").fetchall()]
                for tbl in ("vault_utxos", "sat_utxos", "blacklisted_outpoints")
            )
            inflight = db.collect_busy_vault_outpoints(rcur, include_channel_boosts=True)

        scan = self.bank.node.scan_vault_l1_state(
            self.bank.vault_address,
            known_vault_rows=v_rows,
            known_sat_rows=s_rows,
            blacklist_rows=bl_rows,
            inflight_spent_ops=inflight,
            now_ts=ts,
        )
        if scan is None:
            return False

        db.prune_and_reconcile_l1(
            ts, scan["confirmed_nah"], scan["confirmed_sats"],
            spent_nah_ops=scan["spent_nah_ops"],
            spent_sat_ops=scan["spent_sat_ops"],
            revived_vault_ops=scan["revived_vault_ops"],
            confirmed_spent_blacklists=scan["confirmed_spent_blacklists"],
            checked_unspent_blacklists=scan["checked_unspent_blacklists"],
            missing_abandoned_blacklists=scan["missing_abandoned_blacklists"],
            transfers_ring_limit=cfg.max_transfers_ring_buffer,
            micro_tx_threshold_nah=cfg.pocket_micro_tx_threshold_nah,
            cfg=cfg,
        )
        return True

    def commit_and_broadcast_treasury_plan(
        self, tx_kind, plan, meta_json, now_ts, cfg, *,
        announced_url="", allow_parallel_mempool=False,
        require_accepted=False, reject_label="Treasury transaction",
    ):
        db = self.bank.db
        vid = secrets.token_hex(16)
        spent_ops = [str(op).lower() for op in (plan.get("spent_outpoints") or ())]
        with db.write_tx() as cur:
            if not allow_parallel_mempool and self._has_inflight_treasury_tx_ro(cur):
                return ""
            busy = db.collect_busy_vault_outpoints(cur, include_channel_boosts=True)
            if any(op in busy for op in spent_ops):
                if require_accepted:
                    raise ValueError(f"{reject_label} inputs are currently busy")
                return ""
            db.commit_vault_tx_db(
                cur, vid, tx_kind, plan, meta_json, now_ts,
                dual_lock_sec=cfg.prep_lock_seconds, announced_url=announced_url,
            )

        b_res = self.bank.node.broadcast_raw_tx(plan["raw_hex"])
        failed = (not b_res["accepted"]) if require_accepted else (not b_res["accepted"] and not b_res["transient"])
        if failed:
            with db.write_tx() as cur:
                v_row = db.get_vault_tx_ro(cur, vid)
                if v_row is not None:
                    db.revert_vault_tx_db(cur, v_row, unix_ts(), unspent_ops_set=set(spent_ops))
            if require_accepted:
                raise ValueError(f"{reject_label} rejected by Bitcoin network: {b_res['error']}")
            return ""
        return tx_kind

    def evacuate_surplus_to_cold(self, cold_pk32, keep_sats, *, max_batches=32, out_stream=None):
        cfg = self.bank.cfg
        rate = float(self.bank.node.get_fee_estimates()["half_hour_sat_vb"])
        relay_fl = float(cfg.min_relay_feerate)
        batches = tot_nah = tot_sats = 0

        for _ in range(max(1, int(max_batches))):
            now_ts = unix_ts()
            with self.bank.db.read_cursor() as rcur:
                conf_v, conf_s, live_liab, dual_hold = self.bank.db.query_confirmed_sweepable_utxos(
                    rcur, now_ts, dual_lock_sec=cfg.prep_lock_seconds
                )
            plan, meta_j = plan_evacuation_sweep_batch(
                conf_v, conf_s, live_liab + dual_hold, keep_sats, rate,
                self.bank._vault_priv32, cold_pk32, min_relay_feerate=relay_fl,
            )
            if plan is None:
                break
            self.commit_and_broadcast_treasury_plan(
                "EVACUATION_SWEEP", plan, meta_j, now_ts, cfg,
                allow_parallel_mempool=True,
                require_accepted=True,
                reject_label="Evacuation batch",
            )
            batches += 1
            tot_nah += int(plan["swept_nah"])
            tot_sats += int(plan["swept_sats"]) + int(plan["cold_nah_carrier_sats"])
            if out_stream is not None:
                out_stream.write(
                    f"[Batch {batches}] Broadcast {plan['txid']} "
                    f"(+{int(plan['swept_nah']):,} nah, +{int(plan['swept_sats']):,} sats)\n"
                )
        return {"batches": batches, "swept_nah": tot_nah, "swept_sats": tot_sats}

    def _try_auto_beacon_announce(self, conf_vault, conf_sats, tot_liab, bond_sats, econ_rate, now_ts, cfg):
        pub_u = cfg.public_url
        if not pub_u or not conf_sats:
            return ""

        db = self.bank.db
        with db.read_cursor() as rcur:
            eff_v, live_liab, _ = db.vault_backing_and_trusted_ro(rcur, now_ts, cfg)
            if db.get_announced_beacon_url_ro(rcur) == pub_u or eff_v < max(tot_liab, live_liab):
                return ""

        tot_conf_nah = sum(int(v["nah_amount"]) for v in conf_vault)
        if not meets_peer_directory_bond(
            tot_conf_nah, int(bond_sats or 0), tot_liab,
            cfg.min_peer_bond_nahs, cfg.min_peer_bond_sats,
        ):
            return ""

        now_m = time.monotonic()
        if self._last_beacon_probe_mono > 0.0 and (now_m - self._last_beacon_probe_mono) < BEACON_VERIFY_RETRY_SEC:
            return ""
        self._last_beacon_probe_mono = now_m

        b_scan, self_seen = self.bank.scan_and_sync_l1_beacons(pub_u, max_txs=64)
        if self_seen:
            return "BEACON_ALREADY_ON_L1"
        if not b_scan.get("complete", False) or not self.bank.verify_self_public_info_reachable()[0]:
            return ""

        try:
            sat_coin, min_chg = select_beacon_sat_coin(
                conf_sats,
                protected_sat_floor=VAULT_EMERGENCY_SATS,
                total_vault_bond_sats=bond_sats,
                min_peer_bond_sats=cfg.min_peer_bond_sats,
                feerate_sat_vb=econ_rate,
            )
            plan = build_l1_beacon_announce_tx(
                pub_u, sat_coin, econ_rate, self.bank._vault_priv32,
                min_vault_sat_change=min_chg,
                allow_loopback_http=cfg.allow_loopback_peers,
                min_relay_feerate=cfg.min_relay_feerate,
            )
        except ValueError:
            return ""

        return self.commit_and_broadcast_treasury_plan(
            "BEACON_ANNOUNCE", plan, pack_treasury_meta_json(sat_inputs=(sat_coin,)),
            now_ts, cfg, announced_url=pub_u,
        )

    def _run_treasury_upkeep(self, now_ts, cfg):
        db = self.bank.db
        with db.read_cursor() as rcur:
            if self._has_inflight_treasury_tx_ro(rcur):
                return ""
            conf_vault, conf_sats, tot_liab, dual_hold = db.query_confirmed_sweepable_utxos(
                rcur, now_ts, dual_lock_sec=cfg.prep_lock_seconds
            )
            bond_sats = (
                db.vault_bond_sats_ro(rcur, include_trusted_mempool=False)
                if cfg.public_url else None
            )

        if not conf_vault and not conf_sats:
            return ""

        econ_rate = float(self.bank.node.get_fee_estimates()["economy_sat_vb"])
        beacon_res = self._try_auto_beacon_announce(
            conf_vault, conf_sats, tot_liab, bond_sats, econ_rate, now_ts, cfg
        )
        if beacon_res:
            return beacon_res

        tx_kind, plan, meta_j = plan_next_treasury_upkeep(
            conf_vault, conf_sats, tot_liab, dual_hold, econ_rate, cfg,
            self.bank._vault_priv32, total_vault_bond_sats=bond_sats,
        )
        if plan is not None:
            return self.commit_and_broadcast_treasury_plan(tx_kind, plan, meta_j, now_ts, cfg)
        return ""

    def run_gossip_cycle(self, now_ts=None):
        def _cycle():
            if not self.bank.node.is_indexer_synced():
                return {"skipped": True, "reason": "syncing"}
            ts, cfg = unix_ts(now_ts), self.bank.cfg
            pub_u = cfg.public_url

            b_scan, _ = self.bank.scan_and_sync_l1_beacons(pub_u, max_txs=64)
            beacon_urls = [u for u in (b_scan.get("urls") or ()) if u and u != pub_u]
            crawled_urls = _crawl_peer_directory_page(self, cfg, pub_u)
            probe_queue = _build_worker_gossip_queue(
                self, cfg, pub_u, beacon_urls, crawled_urls, ts
            )

            verified_cnt = 0
            for u in probe_queue:
                if self._stop_evt.is_set():
                    break
                res = self.bank.probe_and_verify_peer_url(u, raise_on_error=False)
                if res.get("verified"):
                    verified_cnt += 1
                    self._failed_discovery_until.pop(u, None)
                elif u and not res.get("transient_local"):
                    lru_put_bounded(
                        self._failed_discovery_until, u,
                        ts + _FAILED_DISCOVERY_COOLDOWN_SEC,
                        _MAX_FAILED_DISCOVERY_CACHE,
                    )

            pushed_cnt = 0
            if pub_u and not self._stop_evt.is_set():
                ann = self.bank.build_signed_self_announcement(now_ts=unix_ts())
                if ann is not None:
                    for tgt_u in _select_worker_announce_targets(self, cfg, pub_u):
                        if self._stop_evt.is_set():
                            break
                        with contextlib.suppress(PeerHttpError, ValueError):
                            self.bank.node.post_peer_json(tgt_u, "/station/v1/peers/announce", ann)
                            pushed_cnt += 1

            self._gossip_cycles += 1
            self._last_gossip_ok_ts = ts
            return {
                "skipped": False,
                "probed": len(probe_queue),
                "verified": verified_cnt,
                "announced": pushed_cnt,
            }

        return self._run_locked_cycle(self._gossip_lock, _cycle, record_err=False)


# ==============================================================================
# PART 3: PEER DIRECTORY MIXIN & STATION BANK COORDINATOR
# ==============================================================================
class StationPeersMixin:
    """Peer directory endpoints, L1 beacon sync & 4-hop Vault bond verification."""

    def _fetch_peer_info_dict(self, norm_url):
        info, latency_ms = self.node.fetch_peer_json(norm_url, "/station/v1/info")
        require_json_dict(info, "Peer Station /station/v1/info response")
        return info, latency_ms

    def _guard_and_workers_healthy(self):
        return (bool(self.guard.is_healthy()), bool(self.worker.is_healthy()))

    def _query_self_bond_metrics_ro(self, rcur, now_ts, cfg):
        eff_v, tot_l, trusted_n = self.db.vault_backing_and_trusted_ro(rcur, now_ts, cfg)
        bond_s = self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=True)
        return eff_v, tot_l, trusted_n, bond_s, max(0, min(eff_v, trusted_n) - tot_l)

    def probe_and_verify_peer_url(
        self, station_url, *, bond_utxo_hints=(), is_signed_announce=False,
        announce_fields=None, raise_on_error=False,
    ):
        """Probes a peer Station's /info, audits its 4-hop L1 Vault bond & updates peer_stations."""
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
            if info.get("proof_of_reserves_solvent") is False:
                mark_insolvent = True

            v_addr = normalize_p2tr_address(str(info.get("vault_address") or "").strip(), "Peer Vault address")
            merged_hints = normalize_bond_utxo_hints(
                list(info.get("bond_utxo_hints") or ()) + list(bond_utxo_hints or ()),
                max_hints=MAX_BOND_UTXO_HINTS,
            )

            bond = self.node.verify_peer_vault_bond(v_addr, merged_hints)
            obs_bond_n = int(bond["confirmed_bond_nahs"])
            obs_bond_s = int(bond["confirmed_bond_sats"])

            por_obj = info.get("por_root") if isinstance(info.get("por_root"), dict) else {}
            rep_liab = safe_nonneg_int(por_obj.get("por_total_liabilities_nah"))
            if rep_liab is not None and obs_bond_n < int(rep_liab):
                mark_insolvent = True

            validated = validate_peer_info_payload(
                info, obs_bond_n, obs_bond_s,
                min_bond_nahs=cfg.min_peer_bond_nahs,
                min_bond_sats=cfg.min_peer_bond_sats,
                forbidden_addrs=self.forbidden_user_addresses(),
                now_ts=now_ts, expected_station_url=norm_u,
                allow_loopback_http=cfg.allow_loopback_peers,
            )
            if isinstance(announce_fields, dict) and (
                validated["vault_address"] != announce_fields["vault_address"]
                or validated["channel_pubkey_hex"] != announce_fields["channel_pubkey_hex"]
            ):
                raise ValueError("Peer Station /info keys do not match signed announcement")

            peer_rec = {
                **validated,
                "station_url": norm_u,
                "timestamp": int(announce_fields["timestamp"]) if isinstance(announce_fields, dict) else now_ts,
            }
            with self.db.write_tx() as cur:
                stored = self.db.upsert_verified_peer_db(
                    cur, peer_rec, obs_bond_n, True, latency_ms, now_ts,
                    confirmed_bond_sats=obs_bond_s,
                    is_signed_announce=bool(is_signed_announce), cfg=cfg,
                )
            if not stored:
                raise ValueError("Another active peer URL already claims this Station Vault or account key")

            return {
                "verified": True,
                "station_url": norm_u,
                "vault_address": validated["vault_address"],
                "channel_pubkey_hex": validated["channel_pubkey_hex"],
                "confirmed_bond_nahs": obs_bond_n,
                "confirmed_bond_sats": obs_bond_s,
                "free_unallocated_nahs": int(validated["free_unallocated_nahs"]),
                "latency_ms": latency_ms,
            }
        except SyncBackendError as exc:
            err_s = sanitize_log_str(exc, 140)
            if raise_on_error:
                raise ValueError(err_s) from exc
            return {
                "verified": False,
                "station_url": norm_u,
                "transient_local": True,
                "error": err_s,
            }
        except (PeerHttpError, ValueError) as exc:
            err_s = sanitize_log_str(exc, 140)
            with self.db.write_tx() as cur:
                self.db.record_peer_probe_failure_db(
                    cur, norm_u, unix_ts(),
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
                already_set = (self.db.get_announced_beacon_url_ro(rcur) == pub_u)
            if not already_set:
                with self.db.write_tx() as cur:
                    self.db.set_announced_beacon_url_db(cur, pub_u)
        return b_scan, self_seen

    def build_self_peer_candidate_ro(self, rcur, now_ts):
        cfg = self.cfg
        if not cfg.public_url:
            return None
        eff_v, tot_l, trusted_n, bond_s, free_n = self._query_self_bond_metrics_ro(rcur, now_ts, cfg)
        guard_ok, workers_ok = self._guard_and_workers_healthy()
        return build_self_peer_candidate_dict(
            cfg, now_ts, self.channel_pubkey32, self.channel_station_address,
            self.vault_address, eff_v, tot_l, trusted_n, bond_s, free_n,
            self.node.is_indexer_synced(), guard_ok, workers_ok,
        )

    def build_signed_self_announcement(self, now_ts=None):
        cfg = self.cfg
        pub_u = cfg.public_url
        if not pub_u or not self.node.is_indexer_synced() or not all(self._guard_and_workers_healthy()):
            return None

        ts = unix_ts(now_ts)
        with self.db.read_cursor() as rcur:
            eff_v, tot_l, trusted_n, bond_s, free_n = self._query_self_bond_metrics_ro(rcur, ts, cfg)
            if eff_v < tot_l or not meets_peer_directory_bond(
                trusted_n, bond_s, tot_l, cfg.min_peer_bond_nahs, cfg.min_peer_bond_sats
            ):
                return None
            u_sats = self.db.usable_vault_sats(rcur, ts)
            hints = self.db.query_bond_utxo_hints(rcur)

        return sign_peer_announcement(
            pub_u, self._channel_priv32, self._vault_priv32,
            int(cfg.send_fee_ppm), int(cfg.l1_exit_fee_sats),
            free_n, usable_sats=u_sats,
            dual_open_fee_sats=int(cfg.dual_open_fee_sats),
            timestamp=ts, bond_utxo_hints=hints,
            allow_loopback_http=cfg.allow_loopback_peers,
        )

    def verify_self_public_info_reachable(self):
        cfg = self.cfg
        if not cfg.public_url:
            return False, "STATION_PUBLIC_URL is empty"
        try:
            norm_u = normalize_peer_station_url(cfg.public_url, allow_loopback_http=cfg.allow_loopback_peers)
            info, _ = self._fetch_peer_info_dict(norm_u)
            rep_u = normalize_optional_peer_url(
                clean_endpoint(info.get("public_url")),
                allow_loopback_http=cfg.allow_loopback_peers,
            )
        except (ValueError, PeerHttpError) as exc:
            return False, sanitize_log_str(exc, 120)

        if rep_u != norm_u:
            return False, "Public URL /station/v1/info public_url does not match this Station"
        if clean_hex64(info.get("channel_station_pubkey")) != self.channel_pubkey32.hex():
            return False, "Public URL /station/v1/info account key does not match this Station"
        if str(info.get("vault_address") or "").strip().lower() != self.vault_address:
            return False, "Public URL /station/v1/info Vault address does not match this Station"
        if not bool(info.get("proof_of_reserves_solvent", False)):
            return False, "Public URL reports Vault reserve deficit"
        return True, ""

    def list_peers(self, query_params=None):
        cfg, now_ts = self.cfg, unix_ts()
        lim, off = parse_peers_page_params(query_params)
        req_amt = parse_peers_filter_amount_nah(query_params)

        with self.db.read_cursor() as rcur:
            self_cand = self.build_self_peer_candidate_ro(rcur, now_ts)
            peers, total = self.db.query_peers_page_ro(
                rcur, cfg, now_ts,
                self_candidate=self_cand,
                limit=lim, offset=off, required_amount_nah=req_amt,
            )

        return {
            "peers": peers,
            "total": total,
            "limit": lim,
            "offset": off,
            "min_peer_bond_nahs": int(cfg.min_peer_bond_nahs),
            "min_peer_bond_sats": int(cfg.min_peer_bond_sats),
        }

    def announce_peer(self, body, client_ip=""):
        cfg = self._require_req_cfg(body)
        now_ts = unix_ts()
        if client_ip:
            check_rate_limit(
                self._peer_buckets,
                f"peer_ip|{normalize_rate_limit_ip(client_ip)}",
                PEER_ANNOUNCE_RATE_LIMIT_PER_MIN,
            )

        ann = verify_peer_announcement(
            body, now_ts=now_ts, allow_loopback_http=cfg.allow_loopback_peers
        )
        if cfg.public_url and ann["station_url"] == cfg.public_url:
            raise ValueError("Station cannot announce to itself")
        forbidden = self.forbidden_user_addresses()
        if ann["vault_address"] in forbidden or ann["channel_station_address"] in forbidden:
            raise ValueError("Peer announcement keys conflict with this Station's own keys")

        check_rate_limit(self._peer_buckets, f"peer_v|{ann['vault_address']}", PEER_ANNOUNCE_RATE_LIMIT_PER_MIN)
        with self.db.read_cursor() as rcur:
            self.db.can_accept_peer_announce_ro(rcur, ann, now_ts)

        return self.probe_and_verify_peer_url(
            ann["station_url"],
            bond_utxo_hints=ann["bond_utxo_hints"],
            is_signed_announce=True,
            announce_fields=ann,
            raise_on_error=True,
        )


def _query_node_and_dashboard_ro(node, db, cfg, vault_address, now_ts, extra_ro_fn=None):
    sync_st = node.get_sync_state()
    fee_snap = node.get_fee_estimates()
    with db.read_cursor() as rcur:
        stats = db.query_dashboard_stats(
            rcur, now_ts, cfg=cfg, vault_address=vault_address
        )
        extra = extra_ro_fn(rcur, stats) if extra_ro_fn is not None else None
    return sync_st, fee_snap, stats, extra


class StationBank(ConfigHolderMixin, StationPocketMixin, StationPeersMixin):
    """Unified runtime coordinator for all Pocket, 2-of-2, Peer, and Bitcoin L1 rails."""

    def __init__(
        self, cfg, db=None, node=None, *, key_path="", master32=None,
        start_daemons=False, env_path="", config_loader=None, quiet=False,
    ):
        self._init_config_holder(cfg)
        self._closed = False

        eff_key_path = str(key_path or getattr(cfg, "station_key_path", DEFAULT_STATION_KEY_PATH)).strip()
        (
            self._channel_priv32, self._vault_priv32, self._rev_seed32,
            self.channel_pubkey32, self.vault_pubkey32,
            self.channel_station_address, self.vault_address,
        ) = load_station_subkeys_and_addresses(eff_key_path, master32=master32, auto_init=True)

        self._owns_db = self._owns_node = False
        self.db = self.node = None
        try:
            self._assert_valid_cold_address(cfg)
            self._owns_db = (db is None)
            self.db = db if db is not None else StationDB(cfg.station_db_path, cfg=cfg)
            self.db.update_config(cfg)
            self.db.init_por_tree(
                self._rev_seed32, self._channel_priv32,
                self.vault_address, vault_priv32=self._vault_priv32,
            )
            self._owns_node = (node is None)
            self.node = node if node is not None else StationNodeClient(cfg)
            if getattr(self.node, "cfg", None) is None:
                self.node.update_config(cfg)
            if hasattr(self.node, "pin_scan_cache_address"):
                self.node.pin_scan_cache_address(self.vault_address)

            self._addr_buckets = BoundedLRUBuckets()
            self._micro_buckets = BoundedLRUBuckets()
            self._peer_buckets = BoundedLRUBuckets()
            self._nonce_ring = ScopedNonceReplayRing()
            self._session_pool = MuSigSessionPool()

            self.guard = StationGuard(
                self.db, self.node, cfg,
                self._channel_priv32, self._vault_priv32, self._rev_seed32,
                channel_pubkey32=self.channel_pubkey32,
                vault_pubkey32=self.vault_pubkey32,
            )
            self.worker = StationWorker(
                self,
                env_path=(env_path or getattr(cfg, "env_path", "")),
                config_loader=config_loader,
                quiet=quiet,
            )
            if start_daemons:
                self.start_background_services()
        except BaseException:
            self._close_owned_resources_and_wipe()
            raise

    def _assert_valid_cold_address(self, cfg):
        cold_a = str(getattr(cfg, "cold_address", "") or "").strip().lower()
        if cold_a and cold_a in (self.vault_address, self.channel_station_address, BEACON_ADDRESS):
            raise ValueError(
                "STATION_COLD_ADDRESS must be your separate offline bc1p Cold Wallet, "
                "not this Station's hot Vault or 2-of-2 account address"
            )

    def update_config(self, new_cfg):
        self._assert_valid_cold_address(new_cfg)
        super().update_config(new_cfg)
        self.db.update_config(new_cfg)
        self.node.update_config(new_cfg)
        self.guard.update_config(new_cfg)

    def forbidden_user_addresses(self):
        return (
            BEACON_ADDRESS, DEFAULT_COLD_ADDRESS,
            self.vault_address, self.channel_station_address,
        )

    def _close_owned_resources_and_wipe(self):
        try:
            if self._owns_db:
                close_quietly(self.db)
            if self._owns_node:
                close_quietly(self.node)
        finally:
            zero_wipe_bytes(self._channel_priv32, self._vault_priv32, self._rev_seed32)

    def start_background_services(self):
        self.guard.start()
        self.worker.start()

    def stop_background_services(self, timeout=8.0):
        half = max(1.0, float(timeout) / 2.0)
        self.worker.stop(timeout=half)
        self.guard.stop(timeout=half)

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            close_quietly(self.worker, self.guard)
            self._session_pool.clear()
            self._nonce_ring.clear()
        finally:
            self._close_owned_resources_and_wipe()

    def get_station_info(self):
        cfg, now_ts = self.cfg, unix_ts()
        guard_ok = self.guard.is_healthy()
        worker_snap = self.worker.health_snapshot()
        sync_st, fee_snap, stats, por_meta = _query_node_and_dashboard_ro(
            self.node, self.db, cfg, self.vault_address, now_ts,
            lambda rcur, st: self.db.get_por_snapshot_for_cursor(
                rcur, self._rev_seed32, self._channel_priv32, self.vault_address,
                expected_total_nah=st["pocket_liabilities_nahs"],
                now_ts=now_ts, vault_priv32=self._vault_priv32,
            ),
        )
        payload = format_station_info_payload(
            cfg, now_ts, self.channel_pubkey32, self.vault_address,
            bool(sync_st["synced"]), guard_ok, stats,
            fee_snap=fee_snap, loop_health=worker_snap, por_tree=por_meta,
        )
        payload["sync_mode"] = sync_st["sync_mode"]
        payload["synced_tip"] = int(sync_st["effective_tip"])
        return payload

    def get_healthz(self):
        cfg, now_ts = self.cfg, unix_ts()
        sync_st = self.node.get_sync_state()
        guard_snap = self.guard.health_snapshot()
        worker_snap = self.worker.health_snapshot()
        with self.db.read_cursor() as rcur:
            eff_v, tot_l, db_st, db_note = self.db.query_health_status_ro(rcur, cfg, now_ts)
        return format_healthz_payload(
            now_ts, sync_st, guard_snap, worker_snap, eff_v, tot_l, db_st, db_note
        )


# ==============================================================================
# PART 4: OPERATOR CLI & BOUNDED KEEP-ALIVE HTTP/1.1 SERVER
# ==============================================================================
def _can_prompt_tty(skip_flag):
    return not bool(skip_flag) and sys.stdin is not None and sys.stdin.isatty()


def _out_or_stdout(out_stream):
    return out_stream if out_stream is not None else sys.stdout


def run_setup_wizard(
    env_path=DEFAULT_ENV_FILE, *, cold_address="", public_url="",
    non_interactive=False, probe_rpc_port=True, out_stream=None,
):
    """Day-1 Sovereign-first setup wizard generating 0600 nah_station.key + nah_station.env."""
    out = _out_or_stdout(out_stream)
    abs_env = resolve_safe_path(env_path, DEFAULT_ENV_FILE)
    env_dir = os.path.dirname(abs_env) or "."
    os.makedirs(env_dir, mode=0o700, exist_ok=True)

    existing_map = parse_env_file(abs_env) if os.path.exists(abs_env) else {}
    db_path, key_path = resolve_db_and_key_paths(
        existing_map, env_dir, "STATION_DB_PATH", "STATION_KEY_PATH"
    )

    ident = read_station_identity(key_path, auto_init=True)
    detected = detect_local_sovereign_node(base_dir=env_dir, probe_rpc_port=probe_rpc_port)

    eff_cold = str(cold_address or existing_map.get("STATION_COLD_ADDRESS") or "").strip()
    eff_pub = str(public_url or existing_map.get("STATION_PUBLIC_URL") or "").strip()

    if _can_prompt_tty(non_interactive):
        out.write(f"\n=== nah Micro-Bank Station v{STATION_VERSION} Day-1 Setup ===\n")
        out.write(f"Detected Sync Mode : {detected['mode']}\n")
        if not eff_cold or eff_cold == DEFAULT_COLD_ADDRESS:
            eff_cold = input(
                f"Enter your offline Cold Wallet bc1p address (from {DEFAULT_COLD_WALLET_URL}): "
            ).strip()
        if not eff_pub:
            eff_pub = input(
                f"Optional public HTTPS URL (e.g. {HTTPS_SCHEME}station.yourdomain.com, or Enter for private): "
            ).strip()

    if not eff_cold or eff_cold.lower() == DEFAULT_COLD_ADDRESS:
        raise ValueError(
            f"A personal bc1p STATION_COLD_ADDRESS (e.g. generated offline at {DEFAULT_COLD_WALLET_URL}) is required"
        )

    clean_cold = validate_distinct_user_p2tr(
        eff_cold,
        (BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, ident["vault_address"], ident["channel_station_address"]),
        field_name="STATION_COLD_ADDRESS",
    )
    norm_pub = normalize_optional_peer_url(clean_endpoint(eff_pub), allow_loopback_http=False)

    cfg = StationConfig(
        env_path=abs_env,
        station_db_path=db_path,
        station_key_path=key_path,
        nah_core_db=existing_map.get("NAH_CORE_DB") or detected["nah_core_db"],
        btc_rpc_url=existing_map.get("BTC_RPC_URL") or detected["btc_rpc_url"],
        btc_rpc_cookie=existing_map.get("BTC_RPC_COOKIE") or detected["btc_rpc_cookie"],
        explorer_api=existing_map.get("EXPLORER_API", detected["explorer_api"]),
        fallback_mempool_api=existing_map.get("FALLBACK_MEMPOOL_API", detected["fallback_mempool_api"]),
        trust_proxy_headers=bool(norm_pub),
        cold_address=clean_cold,
        public_url=norm_pub,
    )
    atomic_write_0600(abs_env, render_station_env_text(cfg).encode("utf-8"), strict_chmod=True)
    out.write(format_setup_wizard_summary(detected["mode"], abs_env, key_path, ident, cfg))
    return {
        "mode": detected["mode"],
        "env_path": abs_env,
        "key_path": key_path,
        "vault_address": ident["vault_address"],
        "channel_station_pubkey": ident["channel_station_pubkey"],
        "cold_address": cfg.cold_address,
        "public_url": cfg.public_url,
    }


def render_systemd_unit(env_path=DEFAULT_ENV_FILE):
    return render_systemd_service_text(
        env_path, os.path.abspath(__file__),
        sys.executable or "/usr/bin/python3",
        getpass.getuser() or "root",
    )


def collect_station_status_report(cfg):
    ident = read_station_identity(cfg.station_key_path, auto_init=False)
    now_ts = unix_ts()
    use_ro_disk = (cfg.station_db_path != ":memory:" and os.path.exists(cfg.station_db_path))
    db_target = cfg.station_db_path if use_ro_disk else ":memory:"

    with contextlib.closing(StationNodeClient(cfg)) as node, contextlib.closing(
        StationDB(db_target, read_only=use_ro_disk, cfg=cfg)
    ) as db:
        sync_st, fee_snap, stats, _ = _query_node_and_dashboard_ro(
            node, db, cfg, ident["vault_address"], now_ts
        )
    return pack_cli_status_report(cfg, ident, now_ts, sync_st, fee_snap, stats)


def print_station_status(cfg, as_json=False, out_stream=None):
    out = _out_or_stdout(out_stream)
    rep = collect_station_status_report(cfg)
    if as_json:
        out.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
    else:
        out.write(format_station_status_text(rep))
    return rep


def run_withdraw_all_evacuation(cfg, assume_yes=False, out_stream=None):
    out = _out_or_stdout(out_stream)
    if not cfg.cold_address or cfg.cold_address == DEFAULT_COLD_ADDRESS:
        raise ValueError("Set a personal STATION_COLD_ADDRESS in nah_station.env before running --withdraw-all")
    cold_pk32 = decode_p2tr_address(cfg.cold_address)

    with contextlib.closing(StationBank(cfg, start_daemons=False, quiet=True)) as bank:
        bank.node.require_synced_tip()
        now_ts = unix_ts()
        bank.worker.sync_vault_and_prune(now_ts=now_ts)

        with bank.db.read_cursor() as rcur:
            open_ch, _ = bank.db.open_channels_summary_ro(rcur)
            tot_liab = bank.db.total_pocket_liabilities(rcur) + bank.db.pending_dual_open_holds_nah_ro(
                rcur, now_ts, cfg.prep_lock_seconds
            )

        keep_sats = VAULT_EMERGENCY_SATS if open_ch > 0 else 0
        if _can_prompt_tty(assume_yes):
            ans = input(
                f"Evacuate all surplus Vault funds above {tot_liab:,} user Pocket nah "
                f"(and {keep_sats:,} guard sats for {open_ch} open 2-of-2 accounts) "
                f"to {cfg.cold_address}? [y/N]: "
            ).strip().lower()
            if ans not in ("y", "yes"):
                out.write("Evacuation cancelled.\n")
                return {"batches": 0, "swept_nah": 0, "swept_sats": 0}

        res = bank.worker.evacuate_surplus_to_cold(
            cold_pk32, keep_sats, max_batches=32, out_stream=out
        )
        out.write(
            f"Evacuation complete: {res['batches']} tx(s), {res['swept_nah']:,} nah + "
            f"{res['swept_sats']:,} sats sent to {cfg.cold_address}\n"
        )
        return res


class _PayloadTooLargeError(ValueError):
    """Raised when an HTTP POST body exceeds the endpoint's strict byte limit."""


def _subpath_or_query_arg(path, prefix, query, fallback_key):
    return urllib.parse.unquote(path[len(prefix) :].lstrip("/")) or query.get(fallback_key, "")


class StationRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"nah-station/{STATION_VERSION}"
    sys_version = ""

    def handle(self):
        self._reqs_handled = 0
        self.close_connection = True
        self.handle_one_request()
        while not self.close_connection and not self.server._shutting_down.is_set():
            if not self._wait_for_keepalive_readable():
                break
            self.handle_one_request()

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
                rem = deadline - time.monotonic()
                if rem <= 0.0:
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
            self.send_header(
                "Keep-Alive",
                f"timeout={int(HTTP_KEEPALIVE_IDLE_SEC)}, max={HTTP_MAX_KEEPALIVE_REQS}",
            )
        else:
            self.send_header("Connection", "close")

    def _send_json(self, status_code, payload_dict, *, force_close=False):
        body = compact_json(payload_dict).encode("utf-8")
        self._begin_response(status_code, len(body), force_close=force_close)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        _ = explain
        self._send_json(
            int(code),
            {"error": sanitize_log_str(message or "Bad request", 120)},
            force_close=True,
        )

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
        self._begin_response(204, 0)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
        self.send_header("Access-Control-Max-Age", "86400")
        self.end_headers()

    def _read_bounded_json_body(self, clean_path):
        if self.headers.get("Transfer-Encoding"):
            raise ValueError("Chunked Transfer-Encoding is not supported — provide Content-Length")
        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            raise ValueError("Content-Length header is required")
        max_b = MAX_RAW_TX_JSON_BODY_BYTES if clean_path in _RAW_TX_POST_PATHS else MAX_JSON_BODY_BYTES
        cl = parse_strict_int(raw_cl, "Content-Length", 0, 10_000_000)
        if cl > max_b:
            raise _PayloadTooLargeError(f"Request body exceeds {max_b:,}-byte limit")
        raw = self.rfile.read(cl) if cl > 0 else b"{}"
        if len(raw) != cl:
            raise ValueError("Incomplete request body")
        return parse_strict_json(raw)

    def _dispatch_json_request(self, is_post, route_fn):
        method_lbl = "POST" if is_post else "GET"
        try:
            bank = self.server.bank
            cfg = bank.cfg
            client_ip = resolve_client_ip(
                self.client_address[0] if self.client_address else "127.0.0.1",
                self.headers, cfg,
            )
            buckets = self.server.post_ip_buckets if is_post else self.server.get_ip_buckets
            lim = compute_http_ip_rate_limit(cfg, is_post=is_post)
            check_rate_limit(buckets, normalize_rate_limit_ip(client_ip), lim)

            parts = urllib.parse.urlsplit(self.path)
            path = parts.path.rstrip("/") or "/"
            res = route_fn(bank, path, parts.query, client_ip)
            if res is None:
                self._send_json(404, {"error": "Endpoint not found"}, force_close=True)
            else:
                self._send_json(res[0], res[1])
        except Exception as exc:
            self._handle_request_error(method_lbl, exc, allow_receipt_404=(not is_post))

    def do_GET(self):
        def _route_get(bank, path, raw_query, _client_ip):
            query = parse_http_query_dict(raw_query)
            if path in ("/station/v1/info", "/info", "/"):
                return 200, bank.get_station_info()
            if path in ("/station/v1/healthz", "/healthz"):
                hz = bank.get_healthz()
                return (200 if hz.get("ok") else 503), hz
            q_method = _GET_QUERY_ROUTES.get(path)
            if q_method is not None:
                return 200, getattr(bank, q_method)(query)
            for prefix, arg_key, pass_query, method_name in _GET_PREFIX_ROUTES:
                if path == prefix or path.startswith(prefix + "/"):
                    arg = _subpath_or_query_arg(path, prefix, query, arg_key)
                    fn = getattr(bank, method_name)
                    return 200, (fn(arg, query) if pass_query else fn(arg))
            return None

        self._dispatch_json_request(False, _route_get)

    def do_POST(self):
        def _route_post(bank, path, _raw_query, client_ip):
            body = self._read_bounded_json_body(path)
            if path == "/station/v1/peers/announce":
                return 200, bank.announce_peer(body, client_ip=client_ip)
            method_name = _POST_ROUTES.get(path)
            return (200, getattr(bank, method_name)(body)) if method_name is not None else None

        self._dispatch_json_request(True, _route_post)


class StationHTTPServer(http.server.HTTPServer):
    """Bounded thread-pool Keep-Alive HTTP/1.1 server preventing thread-exhaustion & slowloris DoS."""

    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, bank, max_workers=DEFAULT_MAX_HTTP_WORKERS, quiet=False):
        if ":" in str(server_address[0] or ""):
            self.address_family = socket.AF_INET6
        super().__init__(server_address, StationRequestHandler)
        self.bank = bank
        self.quiet = bool(quiet)
        workers = max(2, min(256, int(max_workers)))
        self._max_workers = workers
        self._keepalive_cap = max(1, (workers * 3) // 4)
        self._shutting_down = threading.Event()
        self._inflight_lock = threading.Lock()
        self._inflight_count = 0
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="nah-http"
        )
        self._inflight_sem = threading.Semaphore(workers * 2)
        self.get_ip_buckets = BoundedLRUBuckets()
        self.post_ip_buckets = BoundedLRUBuckets()

    def can_keep_alive(self):
        if self._shutting_down.is_set():
            return False
        with self._inflight_lock:
            return self._inflight_count <= self._keepalive_cap

    def process_request(self, request, client_address):
        if self._shutting_down.is_set() or not self._inflight_sem.acquire(blocking=False):
            self.close_request(request)
            return
        with self._inflight_lock:
            self._inflight_count += 1
        try:
            self._pool.submit(self._handle_pooled_request, request, client_address)
        except RuntimeError:
            with self._inflight_lock:
                self._inflight_count = max(0, self._inflight_count - 1)
            self._inflight_sem.release()
            self.close_request(request)

    def _handle_pooled_request(self, request, client_address):
        try:
            request.settimeout(HTTP_SOCKET_TIMEOUT_SEC)
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            with self._inflight_lock:
                self._inflight_count = max(0, self._inflight_count - 1)
            self._inflight_sem.release()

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
        prog="nah_back_bank.py",
        description=f"nah Micro-Bank Station v{STATION_VERSION} (Sovereign Node First)",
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
    bank = StationBank(
        cfg,
        start_daemons=True,
        env_path=cfg.env_path,
        config_loader=reload_station_config,
    )
    httpd = StationHTTPServer(
        (cfg.station_host, cfg.station_port),
        bank,
        max_workers=cfg.max_http_workers,
    )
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
                args.env,
                cold_address=args.cold_address,
                public_url=args.public_url,
                non_interactive=args.non_interactive,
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
