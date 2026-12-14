#!/usr/bin/env python3
"""
nah_back_station.py (v8.0 — StationBank Coordinator, Config, CLI & HTTP Server)
Unified runtime coordinator (StationBank), hot-reloadable configuration manager
(StationConfig), operator CLI, and DoS-hardened HTTP/1.1 server for the nah
Micro-Bank Station (Rune 946855:118 — NAH•SOVEREIGN•DIAMOND):
  1. StationBank coordinator (inheriting StationAccountsMixin and
     StationPeersMixin): key management, MVCC PoR Merkle-Sum initialization,
     public /info, /healthz, /state, /coins, /por/proof, /receipt endpoints,
     flat-fee Pocket transfers with 2-nah full-sweep dust absorption, 0s/3-conf
     Pocket deposits, Pocket HTLCs, and standard + zero-BTC L1 withdrawals.
  2. Two-block StationConfig & nah_station.env parser/renderer with zero-restart
     20-second hot-reloading for appreciation, fee, and treasury constants.
  3. Sovereign-first --setup wizard, non-blocking --status [--json],
     --print-systemd, and --withdraw-all Cold Wallet evacuation tools.
  4. Bounded-pool HTTP/1.1 server with strict body caps, trusted-proxy IP
     extraction, IPv6 /64 rate limits, and CORS support.
Requires Files 1..9 (keys .. worker).
"""

import argparse
import concurrent.futures
import contextlib
import getpass
import http.server
import ipaddress
import json
import os
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.parse

import nah_back_keys as _keys
from nah_back_keys import (
    BEACON_ADDRESS, DEFAULT_BTC_RPC_URL, DEFAULT_COLD_ADDRESS,
    DEFAULT_COLD_WALLET_URL, DEFAULT_ENV_FILE, DEFAULT_EXPLORER_API,
    DEFAULT_NAH_CORE_DB, DEFAULT_SEED_PEERS, EXTERNAL_CARRIER_SATS,
    MAX_CIRCULATING_NAHS, MAX_CONSENSUS_TX_HEX_BYTES, MAX_DUAL_OPEN_FEE_SATS,
    MAX_FEERATE_SAT_VB, MAX_HTLC_HOLD_FEE_NAH, MAX_L1_EXIT_FEE_SATS,
    MAX_SAFE_FEE_SATS, MAX_SATS_SUPPLY, MAX_SEND_FEE_PPM, MAX_SPLIT_PACKETS,
    MAX_SPONSORED_NAH_PER_KSAT, MAX_USER_SAT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_INPUTS_PER_WITHDRAW, MIN_L1_CONFIRMATIONS,
    MIN_RELAY_FEERATE_SAT_VB, MIN_WITHDRAW_FEE_SATS, PROTOCOL_TAG_V,
    SPONSORED_WITHDRAW_COOLDOWN_SECONDS, STATION_VERSION, SURGE_BASE_BPS,
    VAULT_EMERGENCY_SATS, assert_not_symlink, atomic_write_0600,
    decode_p2tr_address, derive_2of2_funding_output, derive_master_subkeys,
    encode_bech32m_p2tr, load_or_init_autonomous_keys, p2tr_spk,
    parse_raw_segwit_tx, parse_strict_hex, parse_strict_int,
    read_station_identity, sha256, validate_distinct_user_p2tr,
    xonly_pubkey_from_priv, zero_wipe_bytes,
)
from nah_back_rules import (
    BoundedLRUBuckets, MuSigSessionPool, ScopedNonceReplayRing,
    check_rate_limit, clamp_carrier_fee_sats, clamp_feerate,
    compute_fee_summary, compute_pocket_send_fee_nah,
    compute_sponsored_fee_nah, effective_pocket_exit_fee_sats,
    enforce_payment_nah_cap, evaluate_outbound_htlc_cancel_readiness,
    format_station_info_payload, normalize_optional_peer_url,
    normalize_peer_station_url, normalize_rate_limit_ip, pack_sat_input_meta,
    pack_vault_input_meta, parse_ip_literal, parse_opt_bool_flag,
    parse_pocket_auth_nonce, parse_sat_hints_query, parse_strict_json,
    parse_user_outpoint_list, resolve_carrier_peel_threshold_sats,
    resolve_pocket_send_fees, resolve_station_operational_status,
    safe_pos_float, sanitize_log_str, validate_ceremony_fee_sats,
    validate_stateless_pocket_fee_range, verify_htlc_target_auth,
    verify_schnorr_auth_payload, verify_user_auth_address,
)
from nah_back_vault import (
    assert_ceremony_fee_meets_network, build_sponsored_withdraw_tx,
    build_vault_withdraw_tx, find_verified_deposit_owner_input,
    select_vault_packets, verify_and_assemble_signed_withdrawal,
    verify_and_extract_l1_deposit_tx,
)
from nah_back_pockets import CANCEL_WITHDRAW_COOLDOWN_SECONDS
from nah_back_storage import StationDB
from nah_back_sync import DEFAULT_FALLBACK_MEMPOOL_API, clean_endpoint
from nah_back_accounts import StationAccountsMixin
from nah_back_network import StationNodeClient, StationPeersMixin
from nah_back_worker import StationGuard, StationWorker

# ==============================================================================
# IMMUTABLE HTTP LISTENER, CONFIG & ROUTE CONSTANTS
# ==============================================================================
DEFAULT_STATION_HOST = "127.0.0.1"
DEFAULT_STATION_PORT = 8090
DEFAULT_MAX_HTTP_WORKERS = 32
DEFAULT_STATION_DB_PATH = "nah_station.sqlite"
DEFAULT_STATION_KEY_PATH = "nah_station.key"
DEFAULT_PROXY_IP_HEADER = "CF-Connecting-IP"

HTTP_SOCKET_TIMEOUT_SEC = 12.0
MAX_JSON_BODY_BYTES = 65_536
MAX_RAW_TX_JSON_BODY_BYTES = MAX_CONSENSUS_TX_HEX_BYTES + 32_768
HTTP_GET_LIMIT_PER_MIN = 360
HTTP_POST_LIMIT_PER_MIN = 180

_RAW_TX_POST_PATHS = frozenset((
    "/station/v1/pocket/deposit",
    "/station/v1/channel/open/confirm",
))

_BOOT_ATTRS = (
    "station_host", "station_port", "max_http_workers",
    "trust_proxy_headers", "trusted_proxy_ips", "proxy_ip_header",
    "station_db_path", "station_key_path", "nah_core_db",
    "btc_rpc_url", "btc_rpc_cookie", "btc_rpc_user", "btc_rpc_pass",
    "explorer_api", "fallback_mempool_api", "allow_loopback_peers",
)

_ENV_KEY_OVERRIDES = {
    "cold_address": "STATION_COLD_ADDRESS",
    "public_url": "STATION_PUBLIC_URL",
}
_NONE_IF_EMPTY_ATTRS = frozenset((
    "nah_core_db", "btc_rpc_url", "btc_rpc_cookie",
    "explorer_api", "fallback_mempool_api", "seed_peers",
))


def _kdef(attr_name):
    return getattr(_keys, f"DEFAULT_{attr_name.upper()}")


_CEREMONY_FEE_SPECS = (
    ("dual_open_fee_sats", _kdef("dual_open_fee_sats"), MAX_DUAL_OPEN_FEE_SATS),
    ("l1_exit_fee_sats", _kdef("l1_exit_fee_sats"), MAX_L1_EXIT_FEE_SATS),
)

_FEERATE_FIELD_SPECS = (
    ("sponsored_max_feerate", _kdef("sponsored_max_feerate")),
    ("min_relay_feerate", MIN_RELAY_FEERATE_SAT_VB),
    ("cold_sweep_max_feerate", _kdef("cold_sweep_max_feerate")),
    ("auto_split_max_feerate", _kdef("auto_split_max_feerate")),
    ("bootstrap_split_max_feerate", _kdef("bootstrap_split_max_feerate")),
)

_HOT_INT_FIELD_SPECS = tuple(
    (attr_k, _kdef(attr_k), min_b, max_b)
    for attr_k, min_b, max_b in (
        ("peer_gossip_interval_sec", 15, 86_400),
        ("max_tracked_peers", 16, 100_000),
        ("max_sticky_peers", 1, 512),
        ("max_tracked_bridges", 16, 100_000),
        ("max_bridges_per_dest", 1, 256),
        ("max_bridges_per_address", 1, 128),
        ("send_fee_ppm", 0, MAX_SEND_FEE_PPM),
        ("htlc_hold_fee_nah", 0, MAX_HTLC_HOLD_FEE_NAH),
        ("max_bridge_jam_fee_nah", 0, MAX_CIRCULATING_NAHS),
        ("sponsored_nah_per_ksat", 0, MAX_SPONSORED_NAH_PER_KSAT),
        ("min_transfer_nah", 1, MAX_CIRCULATING_NAHS),
        ("min_channel_htlc_nah", 1, MAX_CIRCULATING_NAHS),
        ("min_l1_withdraw_nah", 1, MAX_CIRCULATING_NAHS),
        ("min_pocket_balance_nah", 1, MAX_CIRCULATING_NAHS),
        ("max_pocket_nahs", "min_pocket_balance_nah", MAX_CIRCULATING_NAHS),
        ("max_payment_nahs", "min_transfer_nah", MAX_CIRCULATING_NAHS),
        ("max_channel_nahs", "min_transfer_nah", MAX_CIRCULATING_NAHS),
        ("min_inbound_grant_nahs", 1, "max_channel_nahs"),
        ("max_inbound_grant_nahs", "min_inbound_grant_nahs", "max_channel_nahs"),
        ("max_active_pockets", 1, 50_000_000),
        ("max_active_user_channels", 1, 64),
        ("pocket_micro_tx_threshold_nah", 1, MAX_CIRCULATING_NAHS),
        ("pocket_micro_tx_limit_per_min", 1, 10_000),
        ("wallet_tx_limit_per_min", 1, 10_000),
        ("max_transfers_ring_buffer", 1_000, 10_000_000),
        ("prep_lock_seconds", 30, 3_600),
        ("vault_keep_nahs", 0, MAX_CIRCULATING_NAHS),
        ("cold_sweep_min_nahs", 1, MAX_CIRCULATING_NAHS),
        ("vault_keep_sats", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
        ("cold_sweep_min_sats", EXTERNAL_CARRIER_SATS, MAX_SATS_SUPPLY),
        ("min_nah_sweep_gas_sats", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
        ("target_vault_packets", 1, MAX_SPLIT_PACKETS * 4),
        ("target_sat_utxos", 1, MAX_SPLIT_PACKETS * 4),
        ("min_lump_split_nahs", 2, MAX_CIRCULATING_NAHS),
        ("min_economical_sweep_nahs", 1, MAX_CIRCULATING_NAHS),
        ("max_urgent_subfloor_boost_sats", 0, MAX_SAFE_FEE_SATS),
        ("min_por_reserve_bps", 0, 9_000),
        ("min_peer_bond_nahs", 1, MAX_CIRCULATING_NAHS),
        ("min_peer_bond_sats", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
        ("low_free_nahs_alert", 0, MAX_CIRCULATING_NAHS),
        ("low_usable_sats_alert", VAULT_EMERGENCY_SATS, MAX_SATS_SUPPLY),
        ("depleted_channel_reclaim_bps", 5_000, 10_000),
        ("depleted_channel_idle_seconds", 600, 365 * 86_400),
        ("zero_volume_grant_idle_seconds", 600, 365 * 86_400),
        ("grant_volume_reclaim_bps", 100, 10_000),
        ("inbound_idle_reclaim_seconds", 600, 365 * 86_400),
    )
)

_TREASURY_POLICY_KEYS = (
    "min_transfer_nah", "min_channel_htlc_nah", "min_l1_withdraw_nah",
    "min_pocket_balance_nah", "max_pocket_nahs", "max_payment_nahs",
    "max_channel_nahs", "min_inbound_grant_nahs", "max_inbound_grant_nahs",
    "max_active_pockets", "max_active_user_channels", "min_por_reserve_bps",
    "min_peer_bond_nahs", "min_peer_bond_sats",
    "target_vault_packets", "target_sat_utxos",
)


def _env_key_for_attr(attr_name):
    return _ENV_KEY_OVERRIDES.get(attr_name, attr_name.upper())


_HOT_RELOAD_FIELDS = (
    "cold_address", "public_url", "cold_wallet_url", "seed_peers",
    *(attr_k for attr_k, *_ in (*_CEREMONY_FEE_SPECS, *_FEERATE_FIELD_SPECS, *_HOT_INT_FIELD_SPECS)),
)
_BOOT_ENV_MAP = tuple((_env_key_for_attr(a), a) for a in _BOOT_ATTRS)
_HOT_RELOAD_ENV_MAP = tuple((_env_key_for_attr(a), a) for a in _HOT_RELOAD_FIELDS)
_ENV_TO_KW_MAP = _BOOT_ENV_MAP + _HOT_RELOAD_ENV_MAP

_ENV_RENDER_SECTIONS = (
    (
        (
            "# --- BLOCK 1: SET ONCE ON DAY 1 (LISTENER, STORAGE & NODE CONNECTION) ---",
            "# Changing listener, database, key, or node connection settings requires restarting nah-station.",
        ),
        _BOOT_ATTRS[:8],
    ),
    (
        ("# Sovereign Node Mode (local Bitcoin Core + nah_core.py v2.2 SQLite) vs. Cloud VM Explorer Mode:",),
        _BOOT_ATTRS[8:15],
    ),
    (
        (
            "# --- BLOCK 2: HOT-RELOADED IDENTITY, APPRECIATION, FEE & TREASURY CONSTANTS ---",
            "# Saving edits below applies automatically within 20 seconds with ZERO restarts.",
            "# Scale nah-denominated bounds down as nah appreciates from 1M nah/sat toward 3 sats/nah.",
        ),
        ("cold_address", "public_url", "cold_wallet_url", "seed_peers", "peer_gossip_interval_sec"),
    ),
    (
        ("# Fee Schedule:",),
        (
            "send_fee_ppm", "dual_open_fee_sats", "l1_exit_fee_sats",
            "htlc_hold_fee_nah", "max_bridge_jam_fee_nah",
            "sponsored_nah_per_ksat", "sponsored_max_feerate", "min_relay_feerate",
        ),
    ),
    (
        ("# Micro-Transaction & Account Bounds:",),
        _TREASURY_POLICY_KEYS[:11] + (
            "pocket_micro_tx_threshold_nah", "pocket_micro_tx_limit_per_min",
            "wallet_tx_limit_per_min", "max_transfers_ring_buffer", "prep_lock_seconds",
        ),
    ),
    (
        ("# Vault Harvest, Splits, Directory Bond & Idle Grant Reclaim:",),
        (
            "vault_keep_nahs", "cold_sweep_min_nahs",
            "vault_keep_sats", "cold_sweep_min_sats", "min_nah_sweep_gas_sats",
            "cold_sweep_max_feerate", "auto_split_max_feerate", "bootstrap_split_max_feerate",
            "target_vault_packets", "target_sat_utxos",
            "min_lump_split_nahs", "min_economical_sweep_nahs", "max_urgent_subfloor_boost_sats",
            "min_por_reserve_bps", "min_peer_bond_nahs", "min_peer_bond_sats",
            "low_free_nahs_alert", "low_usable_sats_alert",
            "depleted_channel_reclaim_bps", "depleted_channel_idle_seconds",
            "zero_volume_grant_idle_seconds", "grant_volume_reclaim_bps",
            "inbound_idle_reclaim_seconds",
        ),
    ),
)

_GET_QUERY_ROUTES = {
    "/station/v1/peers": "list_peers",
    "/station/v1/bridges": "list_bridges",
    "/station/v1/quote": "quote_operation",
}
_GET_PREFIX_ROUTES = (
    ("/station/v1/state", "address", True, "get_wallet_state"),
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


# ==============================================================================
# PART 1: STATION BANK COORDINATOR, POCKETS & BITCOIN L1 WITHDRAWALS
# ==============================================================================
def _body_role_addr(body, role_key):
    return body.get(role_key) if body.get(role_key) else body.get("user_address")


def _json_list(items):
    return json.dumps(list(items or ()), separators=(",", ":"))


def _parse_opt_quoted_fee_nah(body):
    if body.get("signed_fee_nah") is None:
        return None
    return parse_strict_int(body.get("signed_fee_nah"), "Quoted fee", 0, MAX_CIRCULATING_NAHS)


class StationBank(StationAccountsMixin, StationPeersMixin):
    """Unified runtime coordinator for all Pocket, 2-of-2, Peer, and Bitcoin L1 rails."""

    def __init__(
        self, cfg, db=None, node=None, *, key_path="", master32=None,
        start_daemons=False, env_path="", config_loader=None, quiet=False,
    ):
        self._cfg_lock = threading.RLock()
        self._cfg = cfg
        self._closed = False

        if master32 is not None:
            ch_priv, v_priv, rev_seed = derive_master_subkeys(master32)
        else:
            eff_key_path = str(key_path or getattr(cfg, "station_key_path", DEFAULT_STATION_KEY_PATH)).strip()
            ch_priv, v_priv, rev_seed = load_or_init_autonomous_keys(eff_key_path)

        self._channel_priv32 = ch_priv
        self._vault_priv32 = v_priv
        self._rev_seed32 = rev_seed

        self.channel_pubkey32 = xonly_pubkey_from_priv(self._channel_priv32)
        self.vault_pubkey32 = xonly_pubkey_from_priv(self._vault_priv32)
        self.channel_station_address = encode_bech32m_p2tr(self.channel_pubkey32)
        self.vault_address = encode_bech32m_p2tr(self.vault_pubkey32)

        self._owns_db, self._owns_node = False, False
        self.db, self.node = None, None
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

            self._addr_buckets = BoundedLRUBuckets()
            self._micro_buckets = BoundedLRUBuckets()
            self._peer_buckets = BoundedLRUBuckets()
            self._nonce_ring = ScopedNonceReplayRing()
            self._session_pool = MuSigSessionPool()

            self.guard = StationGuard(
                self.db, self.node, cfg,
                self._channel_priv32, self._vault_priv32, self._rev_seed32,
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

    @property
    def cfg(self):
        with self._cfg_lock:
            return self._cfg

    def _require_req_cfg(self, body):
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        return self.cfg

    @staticmethod
    def _parse_capped_payment_nah(
        body, cfg, *, min_nah=None,
        field_label="Payment amount", cap_label="Payment",
    ):
        floor_nah = int(cfg.min_transfer_nah) if min_nah is None else int(min_nah)
        amt = parse_strict_int(
            body.get("amount_nah"), field_label, floor_nah, MAX_CIRCULATING_NAHS
        )
        enforce_payment_nah_cap(amt, cfg.max_payment_nahs, cfg.cold_wallet_url, label=cap_label)
        return amt

    def _check_wallet_rate_limits(self, clean_addr, cfg, amount_nah=None):
        check_rate_limit(self._addr_buckets, clean_addr, cfg.wallet_tx_limit_per_min)
        if amount_nah is not None and int(amount_nah) < int(cfg.pocket_micro_tx_threshold_nah):
            check_rate_limit(self._micro_buckets, clean_addr, cfg.pocket_micro_tx_limit_per_min)

    def _verify_role_auth(
        self, body, msg_builder, *,
        role_key="user_address", field_name="Wallet address",
        rate_cfg=None, amount_nah=None,
    ):
        clean, pk32, now_ts = verify_user_auth_address(
            _body_role_addr(body, role_key),
            self.forbidden_user_addresses(),
            body,
            msg_builder,
            self.channel_pubkey32,
            field_name=field_name,
        )
        if rate_cfg is not None:
            self._check_wallet_rate_limits(clean, rate_cfg, amount_nah=amount_nah)
        return clean, pk32, now_ts

    def _assert_solvent_and_read_pocket_sync_db(
        self, cur, addr, now_ts, cfg,
        err_msg="Station Vault 1-for-1 reserve check failed",
    ):
        self.db.assert_vault_por_solvent_ro(cur, now_ts, err_msg, cfg=cfg)
        return self.db.read_pocket_sync_state(cur, addr)

    def _select_and_lock_vault_packets_db(
        self, cur, required_nah, now_ts,
        max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
        confirmed_only=False, lock_until=0, raise_on_shortfall=True,
    ):
        ts = int(now_ts)
        rows = self.db.query_unlocked_vault_nah_ro(cur, ts, confirmed_only=confirmed_only)
        picked = select_vault_packets(
            rows, required_nah, max_inputs=max_inputs, raise_on_shortfall=raise_on_shortfall
        )
        if int(lock_until) > ts:
            for p in picked:
                cur.execute(
                    "UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?",
                    (int(lock_until), p["outpoint"]),
                )
        return [pack_vault_input_meta(p) for p in picked]

    def _resolve_carrier_peel_min_ro(self, cur, now_ts, cfg):
        return resolve_carrier_peel_threshold_sats(
            usable_sats=self.db.usable_vault_sats(cur, now_ts),
            protected_sat_floor=cfg.protected_vault_sat_floor(),
            sat_utxo_count=self.db.count_confirmed_sat_utxos_ro(cur),
            target_sat_utxos=cfg.target_sat_utxos,
        )

    @staticmethod
    def _pack_ceremony_io(plan_dict):
        ins = [
            [t, int(v), int(val), bytes(spk).hex(), int(sq)]
            for t, v, val, spk, sq in plan_dict["inputs"]
        ]
        outs = [[int(val), bytes(spk).hex()] for val, spk in plan_dict["outputs"]]
        return ins, outs

    def _assert_valid_cold_address(self, cfg):
        cold_a = str(getattr(cfg, "cold_address", "") or "").strip().lower()
        if cold_a and cold_a in (self.vault_address, self.channel_station_address, BEACON_ADDRESS):
            raise ValueError(
                "STATION_COLD_ADDRESS must be your separate offline bc1p Cold Wallet, "
                "not this Station's hot Vault or 2-of-2 account address"
            )

    def update_config(self, new_cfg):
        """Atomically swaps hot-reloaded configuration across Bank, DB, Node & Guard."""
        self._assert_valid_cold_address(new_cfg)
        with self._cfg_lock:
            self._cfg = new_cfg
        self.db.update_config(new_cfg)
        self.node.update_config(new_cfg)
        self.guard.update_config(new_cfg)

    def forbidden_user_addresses(self):
        return (
            BEACON_ADDRESS, DEFAULT_COLD_ADDRESS,
            self.vault_address, self.channel_station_address,
        )

    def _validate_user_recipient_address(self, raw_addr, field_name="Recipient address"):
        return validate_distinct_user_p2tr(
            raw_addr, self.forbidden_user_addresses(), field_name=field_name
        )

    def _derive_user_2of2_address(self, clean_addr):
        return derive_2of2_funding_output(
            decode_p2tr_address(clean_addr), self.channel_pubkey32
        )[2]

    def _close_owned_resources_and_wipe(self):
        try:
            if self._owns_node and self.node is not None:
                self.node.close()
        finally:
            try:
                if self._owns_db and self.db is not None:
                    self.db.close()
            finally:
                zero_wipe_bytes(self._channel_priv32)
                zero_wipe_bytes(self._vault_priv32)
                zero_wipe_bytes(self._rev_seed32)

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
            self.worker.close()
        finally:
            try:
                self.guard.close()
            finally:
                self._session_pool.clear()
                self._nonce_ring.clear()
                self._close_owned_resources_and_wipe()

    # --- 1. Public Info, Healthz, Wallet State, Coins, PoR & Receipts ---
    def _query_por_account_and_proof_ro(self, rcur, clean_addr, now_ts):
        bd = self.db.query_por_account_breakdown(rcur, clean_addr)
        proof = self.db.get_por_account_proof(
            rcur, clean_addr, self._rev_seed32, self._channel_priv32,
            self.vault_address, now_ts=now_ts,
            expected_account_nah=bd["por_account_liability_nah"],
            vault_priv32=self._vault_priv32,
        )
        return bd, proof

    def _list_available_coins(self, target_addr, caller_addr, now_ts, sat_hints=()):
        raw_coins = self.node.list_verified_wallet_coins(target_addr, sat_hints=sat_hints)
        with self.db.read_cursor() as rcur:
            nah_avail = self.db.filter_available_user_utxos_ro(
                rcur, raw_coins["nah_coins"], now_ts, caller_addr=caller_addr
            )
            btc_avail = self.db.filter_available_user_utxos_ro(
                rcur, raw_coins["btc_fee_coins"], now_ts, caller_addr=caller_addr
            )
        return raw_coins, nah_avail, btc_avail

    def get_station_info(self):
        cfg = self.cfg
        now_ts = int(time.time())
        sync_st = self.node.get_sync_state()
        fee_snap = self.node.get_fee_estimates()
        guard_ok = self.guard.is_healthy()
        worker_snap = self.worker.health_snapshot()

        with self.db.read_cursor() as rcur:
            stats = self.db.query_dashboard_stats(
                rcur, now_ts, cfg=cfg, vault_address=self.vault_address
            )
            por_meta = self.db.get_por_snapshot_for_cursor(
                rcur, self._rev_seed32, self._channel_priv32, self.vault_address,
                expected_total_nah=stats["pocket_liabilities_nahs"],
                now_ts=now_ts, vault_priv32=self._vault_priv32,
            )

        payload = format_station_info_payload(
            cfg, now_ts, self.channel_pubkey32, self.vault_address,
            cfg.cold_address, bool(sync_st["synced"]), guard_ok, stats,
            fee_snap=fee_snap, loop_health=worker_snap, por_tree=por_meta,
        )
        payload["sync_mode"] = sync_st["sync_mode"]
        payload["synced_tip"] = int(sync_st["effective_tip"])
        return payload

    def get_healthz(self):
        cfg = self.cfg
        now_ts = int(time.time())
        sync_st = self.node.get_sync_state()
        guard_snap = self.guard.health_snapshot()
        worker_snap = self.worker.health_snapshot()

        with self.db.read_cursor() as rcur:
            eff_v = self.db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds)
            tot_l = self.db.total_pocket_liabilities(rcur)
            db_st, db_note = self.db.compute_station_status(
                rcur, cfg, now_ts, eff_v=eff_v, tot_l=tot_l
            )

        synced = bool(sync_st["synced"])
        g_ok = bool(guard_snap["safety_guard_healthy"])
        w_ok = bool(worker_snap["workers_healthy"])
        solvent, st_code, st_note = resolve_station_operational_status(
            eff_v, tot_l, synced, g_ok, w_ok, db_status=db_st, db_note=db_note
        )
        return {
            "ok": bool(solvent and synced and g_ok and w_ok),
            "station_version": STATION_VERSION,
            "server_unix_time": now_ts,
            "status": st_code,
            "status_note": st_note,
            "proof_of_reserves_solvent": solvent,
            "indexer_synced": synced,
            "safety_guard_healthy": g_ok,
            "workers_healthy": w_ok,
            "sync_mode": sync_st["sync_mode"],
            "synced_tip": int(sync_st["effective_tip"]),
            "guard": guard_snap,
            "worker": worker_snap,
        }

    def get_por_proof(self, address):
        clean_a = self._validate_user_recipient_address(address, field_name="Wallet address")
        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            bd, proof = self._query_por_account_and_proof_ro(rcur, clean_a, now_ts)
        return {**proof, "account_breakdown": bd}

    def get_wallet_state(self, address, query_params=None):
        _ = query_params
        cfg = self.cfg
        clean_a = self._validate_user_recipient_address(address, field_name="Wallet address")
        dep_2of2_addr = self._derive_user_2of2_address(clean_a)
        now_ts = int(time.time())

        with self.db.read_cursor() as rcur:
            pocket, escrows, pend_w, txs = self.db.query_address_activity(
                rcur, clean_a, now_ts=now_ts
            )
            in_htlcs, pend_deps = self.db.query_inbound_pocket_htlcs_and_deposits(rcur, clean_a)
            channels = self.db.query_channel_views_for_address(
                rcur, clean_a, now_ts, backup_mode=False, cfg=cfg
            )
            p_sync = self.db.read_pocket_sync_state(rcur, clean_a)
            bounds = self.db.compute_pocket_spendable_bounds(
                rcur, clean_a, pocket, cfg.send_fee_ppm, cfg, bridge_fee_ppm=0
            )
            bd, proof = self._query_por_account_and_proof_ro(rcur, clean_a, now_ts)

        cd_until = int(pocket["cooldown_until"]) if pocket is not None else 0
        w_cd_until = int(pocket["withdraw_cooldown_until"]) if pocket is not None else 0
        return {
            "address": clean_a,
            "server_unix_time": now_ts,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "vault_address": self.vault_address,
            "deposit_2of2_address": dep_2of2_addr,
            "pocket_sync": p_sync,
            "pocket_bounds": bounds,
            "cooldown_remaining_sec": max(0, cd_until - now_ts),
            "withdraw_cooldown_remaining_sec": max(0, max(cd_until, w_cd_until) - now_ts),
            "account_breakdown": bd,
            "por_proof": proof,
            "channels": channels,
            "outbound_htlc_escrows": escrows,
            "inbound_htlcs": in_htlcs,
            "pending_deposits": pend_deps,
            "pending_withdrawals": pend_w,
            "recent_transfers": txs,
        }

    def get_wallet_coins(self, address, query_params=None):
        q = query_params if isinstance(query_params, dict) else {}
        clean_a = self._validate_user_recipient_address(address, field_name="Wallet address")
        sat_hints = parse_sat_hints_query(q.get("sat_hints", ""))
        inc_2of2 = parse_opt_bool_flag(
            q.get("include_2of2_deposit", False), "include_2of2_deposit", allow_str=True
        )
        now_ts = int(time.time())

        raw_coins, nah_avail, btc_avail = self._list_available_coins(
            clean_a, clean_a, now_ts, sat_hints=sat_hints
        )
        out = {
            "address": clean_a,
            "synced_tip": int(raw_coins["synced_tip"]),
            "nah_coins": nah_avail,
            "btc_fee_coins": btc_avail,
            "confirming_coins": raw_coins["confirming_coins"],
        }
        if inc_2of2:
            dep_2of2_addr = self._derive_user_2of2_address(clean_a)
            _, dep_nah, dep_btc = self._list_available_coins(dep_2of2_addr, clean_a, now_ts)
            out["deposit_2of2_address"] = dep_2of2_addr
            out["refundable_2of2_coins"] = dep_nah + dep_btc
        return out

    def get_transfer_receipt(self, transfer_id):
        with self.db.read_cursor() as rcur:
            rec = self.db.resolve_or_sign_transfer_receipt_ro(
                rcur, transfer_id, self.channel_pubkey32,
                station_priv32=self._channel_priv32,
            )
        if rec is None:
            raise ValueError("Transfer receipt was not found")
        return rec

    # --- 2. Instant Pocket Transfers, 0s/3-Conf Deposits & Pocket HTLCs ---
    def send_pocket_payment(self, body):
        cfg = self._require_req_cfg(body)
        amt = self._parse_capped_payment_nah(body, cfg)
        recip_addr = self._validate_user_recipient_address(body.get("recipient_address"))
        auth_nonce = parse_pocket_auth_nonce(body)

        opt_fee = _parse_opt_quoted_fee_nah(body)
        sig_fee = (
            opt_fee if opt_fee is not None
            else compute_pocket_send_fee_nah(amt, cfg.send_fee_ppm, 0)[2]
        )
        validate_stateless_pocket_fee_range(amt, sig_fee, cfg.send_fee_ppm, 0)

        clean_s, _, now_ts = self._verify_role_auth(
            body,
            lambda addr, ts: (
                f"nah_pocket_send_{PROTOCOL_TAG_V}|{addr}|{recip_addr}|"
                f"{amt}|{sig_fee}|{auth_nonce}|{ts}"
            ),
            role_key="sender_address", field_name="Sender address",
            rate_cfg=cfg, amount_nah=amt,
        )
        if clean_s == recip_addr:
            raise ValueError("Sender and recipient Pocket addresses must be different")

        with self.db.write_tx() as cur:
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, clean_s, amt + sig_fee, now_ts, auth_nonce=auth_nonce
            )
            loc_fee, _, tot_fee = resolve_pocket_send_fees(
                amt, sig_fee, int(p_row["nah_balance"]), cfg.send_fee_ppm, 0
            )
            self.db.assert_recipient_pocket_can_receive_ro(cur, recip_addr, amt, cfg)

            new_s_bal = self.db.debit_pocket_balance_db(
                cur, clean_s, amt + tot_fee, cfg, now_ts, bump_nonce=True
            )
            new_r_bal = self.db.credit_pocket_balance_db(
                cur, recip_addr, amt, cfg, now_ts,
                enforce_floor=True, allow_over_cap=False,
            )
            p_sync = self._assert_solvent_and_read_pocket_sync_db(
                cur, clean_s, now_ts, cfg,
                "Station Vault 1-for-1 reserve check failed — transfer aborted",
            )
            rcpt = self.db.record_signed_transfer(
                cur, "", clean_s, recip_addr, amt, loc_fee,
                "POCKET_TO_POCKET", self._channel_priv32, now_ts,
            )

        return {
            "receipt": rcpt,
            "sender_balance_nah": new_s_bal,
            "recipient_balance_nah": new_r_bal,
            "pocket_sync": p_sync,
        }

    def register_pocket_deposit(self, body):
        """Registers a 0-conf or confirmed L1 Vault deposit using input-signature ownership proof."""
        cfg = self._require_req_cfg(body)
        eff_tip = self.node.require_synced_tip()

        dep_vout = parse_strict_int(body.get("vout", 1), "Deposit output number", 0, 63)
        amt = parse_strict_int(body.get("amount_nah"), "Deposit amount", 1, MAX_CIRCULATING_NAHS)
        raw_hex = str(body.get("raw_tx_hex") or "").strip().lower()
        if not raw_hex and body.get("txid"):
            tx_hint = parse_strict_hex(body.get("txid"), 32, "Deposit transaction ID").hex()
            raw_hex = self.node.get_raw_tx_hex(tx_hint) or ""
        if not raw_hex:
            raise ValueError("Signed deposit raw_tx_hex is required to prove coin ownership")

        parsed_dep = parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
        clean_dep, pk_dep32, now_ts = self._verify_role_auth(
            body,
            lambda addr, ts: (
                f"nah_pocket_deposit_{PROTOCOL_TAG_V}|{addr}|"
                f"{parsed_dep['txid']}:{dep_vout}|{amt}|{ts}"
            ),
            role_key="depositor_address", field_name="Depositor address",
            rate_cfg=cfg,
        )
        dep_info = verify_and_extract_l1_deposit_tx(
            raw_hex, dep_vout, amt, self.vault_pubkey32,
            current_height=eff_tip, current_time=now_ts, parsed_tx=parsed_dep,
        )

        prevouts = self.node.resolve_tx_input_prevouts(parsed_dep)
        _, owner_tx, owner_vo = find_verified_deposit_owner_input(
            raw_hex, pk_dep32, prevouts, parsed_tx=parsed_dep
        )
        dep_info["owner_input_txid"] = owner_tx
        dep_info["owner_input_vout"] = owner_vo

        insp = self.node.inspect_funding_outpoint(
            dep_info["txid"], dep_vout, p2tr_spk(self.vault_pubkey32),
            dep_info["sats_value"], amt,
        )
        state = insp["state"]
        if state == "UNAVAILABLE":
            raise ValueError("Bitcoin node or explorer is temporarily unreachable — retry in a few seconds")
        if state == "CONFIRMED_MISMATCH":
            raise ValueError("Confirmed on-chain deposit output amount does not match requested nah amount")

        confirmed_active = (state == "CONFIRMED_MATCH")
        coin_unspent = True

        if state == "SPENT":
            sp_ver = self.worker.verify_spent_deposit_confirmed(
                dep_info["txid"], dep_vout, amt, eff_tip
            )
            if sp_ver in ("UNAVAILABLE", "UNCONFIRMED"):
                raise ValueError("Deposit output is not yet finalized at 3 Bitcoin confirmations")
            if sp_ver != "VERIFIED":
                raise ValueError("Confirmed on-chain deposit nah amount could not be verified")
            confirmed_active, coin_unspent = True, False
        elif state == "MISSING":
            self.node.broadcast_or_raise(raw_hex, label="Deposit transaction")

        with self.db.write_tx() as cur:
            dep_row, idempotent = self.db.register_l1_deposit_db(
                cur, secrets.token_hex(16), dep_info, clean_dep, raw_hex,
                cfg, now_ts, station_priv32=self._channel_priv32,
                coin_unspent_on_l1=coin_unspent,
                confirmed_active=confirmed_active,
                dual_lock_sec=cfg.prep_lock_seconds,
            )
            p_sync = self.db.read_pocket_sync_state(cur, clean_dep)

        return {
            "deposit": dep_row,
            "already_registered": bool(idempotent),
            "pocket_sync": p_sync,
            "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    def offer_pocket_htlc(self, body):
        cfg = self._require_req_cfg(body)
        btc_tip = self.node.require_synced_tip()

        deliver_nah = self._parse_capped_payment_nah(
            body, cfg, field_label="Locked-payment amount", cap_label="Locked payment"
        )
        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        auth_nonce = parse_pocket_auth_nonce(body)
        req_fee_nah = _parse_opt_quoted_fee_nah(body)

        clean_s = self._validate_user_recipient_address(
            _body_role_addr(body, "sender_address"), field_name="Sender address"
        )
        pk_s32 = decode_p2tr_address(clean_s)

        with self.db.read_cursor() as rcur:
            p_bal_ro = self.db.pocket_balance_ro(rcur, clean_s)

        plan = self.resolve_outbound_htlc_target(
            body, clean_s, deliver_nah, btc_tip, int(time.time()),
            source_type="POCKET", base_fee_ppm=cfg.send_fee_ppm,
            pocket_balance_nah=p_bal_ro, signed_fee_nah=req_fee_nah,
        )
        tot_debit = int(plan["total_debit_nah"])
        tot_fee = tot_debit - deliver_nah
        up_cltv = int(plan["upstream_cltv"])

        now_ts = verify_htlc_target_auth(
            pk_s32, body,
            plan["final_recipient_channel_id"], plan["final_recipient_address"],
            plan["dest_station_url"],
            lambda tgt, ts: (
                f"nah_pocket_htlc_offer_{PROTOCOL_TAG_V}|{clean_s}|{tgt}|{deliver_nah}|"
                f"{tot_fee}|{ph_hex}|{up_cltv}|{auth_nonce}|{ts}"
            ),
            self.channel_pubkey32,
        )
        self._check_wallet_rate_limits(clean_s, cfg, amount_nah=deliver_nah)

        route_id = secrets.token_hex(16)
        with self.db.write_tx() as cur:
            p_live = self.db.assert_pocket_ready_for_spend(
                cur, clean_s, tot_debit, now_ts, auth_nonce=auth_nonce
            )
            loc_fee, br_fee, _ = resolve_pocket_send_fees(
                deliver_nah, tot_fee, int(p_live["nah_balance"]),
                cfg.send_fee_ppm, int(plan["bridge_fee_ppm"]),
            )
            self.db.debit_pocket_balance_db(
                cur, clean_s, deliver_nah + loc_fee + br_fee, cfg, now_ts, bump_nonce=True
            )
            lock_ack, init_st = self.db.insert_outbound_htlc_route_db(
                cur, route_id, "POCKET", clean_s, "",
                ph_hex, plan["target_channel_id"], plan["target_address"],
                plan["final_recipient_address"], plan["dest_station_url"],
                deliver_nah, plan["route_amount_nah"], loc_fee, br_fee,
                up_cltv, plan["downstream_cltv"],
                plan["forward_envelope_json"], plan["emit_lock_ack"],
                self._channel_priv32, cfg, now_ts,
            )
            p_sync = self._assert_solvent_and_read_pocket_sync_db(
                cur, clean_s, now_ts, cfg,
                "Station Vault 1-for-1 reserve check failed — locked payment aborted",
            )

        out = {
            "route_id": route_id,
            "payment_hash_hex": ph_hex,
            "route_status": init_st,
            "deliver_nah": deliver_nah,
            "operator_fee_nah": loc_fee,
            "bridge_fee_nah": br_fee,
            "total_locked_nah": deliver_nah + loc_fee + br_fee,
            "cltv_expiry": up_cltv,
            "pocket_sync": p_sync,
        }
        if lock_ack is not None:
            out["lock_ack"] = lock_ack
        return out

    def claim_pocket_htlc(self, body):
        cfg = self._require_req_cfg(body)
        btc_tip = self.node.require_synced_tip()

        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        pre_b = parse_strict_hex(body.get("preimage_hex"), 32, "Payment unlock code")
        if sha256(pre_b).hex() != ph_hex:
            raise ValueError("Payment unlock code does not match payment lock ID")

        clean_r, _, now_ts = self._verify_role_auth(
            body,
            lambda addr, ts: f"nah_pocket_htlc_claim_{PROTOCOL_TAG_V}|{addr}|{ph_hex}|{pre_b.hex()}|{ts}",
            role_key="recipient_address", field_name="Recipient address", rate_cfg=cfg,
        )

        with self.db.write_tx() as cur:
            res = self.db.claim_pocket_htlc_db(
                cur, ph_hex, clean_r, pre_b, self._channel_priv32,
                now_ts, cfg=cfg, btc_tip=btc_tip,
            )
            p_sync = self._assert_solvent_and_read_pocket_sync_db(
                cur, clean_r, now_ts, cfg,
                "Station Vault liquidity is temporarily busy — retry in a few seconds",
            )

        already = bool(res.pop("already_claimed", False))
        return {"receipt": res, "already_claimed": already, "pocket_sync": p_sync}

    def refund_pocket_htlc(self, body):
        cfg = self._require_req_cfg(body)
        btc_tip = self.node.require_synced_tip()
        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()

        clean_s, _, now_ts = self._verify_role_auth(
            body,
            lambda addr, ts: f"nah_pocket_htlc_refund_{PROTOCOL_TAG_V}|{addr}|{ph_hex}|{ts}",
            role_key="sender_address", field_name="Sender address", rate_cfg=cfg,
        )

        terms = {}
        with self.db.write_tx() as cur:
            rt = self.db.get_htlc_route_ro(cur, ph_hex)
            if rt is None or rt["source_type"] != "POCKET" or rt["sender_address"] != clean_s:
                raise ValueError("No matching outgoing Pocket locked payment found for this wallet")
            if rt["route_status"] == "CANCELLED":
                return {
                    "payment_hash_hex": ph_hex,
                    "refunded": True,
                    "already_refunded": True,
                    "pocket_sync": self.db.read_pocket_sync_state(cur, clean_s),
                }
            has_down = self.db.has_active_downstream_channel_htlc_ro(cur, ph_hex)
            ready, reason, _ = evaluate_outbound_htlc_cancel_readiness(
                rt, btc_tip, now_ts,
                has_active_downstream_htlc=has_down,
                allow_already_cancelled=False,
            )
            if not ready:
                raise ValueError(reason)

            self.db.refund_pocket_route_db(cur, rt, now_ts, cfg=cfg, out_terms=terms)
            p_sync = self.db.read_pocket_sync_state(cur, clean_s)

        return {
            "payment_hash_hex": ph_hex,
            "refunded": True,
            "already_refunded": False,
            "settlement": terms,
            "pocket_sync": p_sync,
        }

    # --- 3. Bitcoin L1 Pocket Withdrawals (Standard & Zero-BTC Sponsored) ---
    @staticmethod
    def _vault_change_depth_and_nah(v_list, tx_plan):
        next_d = max((int(v.get("mempool_depth", 0)) for v in v_list), default=0) + 1
        chg_nah = sum(int(c["nah_amount"]) for c in tx_plan["vault_nah_change_outputs"])
        return next_d, chg_nah

    def _parse_withdraw_amount_and_nonce(self, body, cfg):
        self.node.require_synced_tip()
        amt = parse_strict_int(
            body.get("amount_nah"), "Withdrawal amount", cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS
        )
        return amt, parse_pocket_auth_nonce(body)

    def _load_and_auth_pending_withdrawal_ro(self, body, cfg, msg_fn):
        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()
        with self.db.read_cursor() as rcur:
            w_ro = self.db.get_pending_withdrawal_ro(rcur, wid)
        if w_ro is None:
            return wid, None, 0
        pk_user32 = decode_p2tr_address(w_ro["user_address"])
        now_ts = verify_schnorr_auth_payload(
            pk_user32, body, lambda ts: msg_fn(wid, w_ro, ts), self.channel_pubkey32
        )
        self._check_wallet_rate_limits(w_ro["user_address"], cfg)
        return wid, w_ro, now_ts

    def _insert_pending_withdrawal_db(
        self, cur, wid, user_addr, amount_nah, operator_fee_nah, vault_change_nah,
        fee_sats, station_fee_sats, is_sponsored, user_sat_ops, vault_sat_ops,
        vault_sat_metas, vault_ops, vault_metas, vault_nah_changes, sat_recycle_obj,
        vault_next_depth, txid, *, inputs=(), outputs=(), sh_vault=(), sh_user=(),
        raw_tx_hex="", status, expires_at, now_ts,
    ):
        cur.execute(
            "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, "
            "operator_fee_nah, vault_change_nah, fee_sats, station_fee_sats, is_sponsored, "
            "user_sat_outpoints_json, vault_sat_outpoints_json, vault_sat_inputs_meta_json, "
            "vault_outpoints_json, vault_inputs_meta_json, vault_nah_changes_json, "
            "vault_sat_recycle_json, vault_next_depth, txid, inputs_json, outputs_json, "
            "sighashes_vault_json, sighashes_user_json, raw_tx_hex, status, expires_at, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                wid, user_addr, int(amount_nah), int(operator_fee_nah), int(vault_change_nah),
                int(fee_sats), int(station_fee_sats), (1 if is_sponsored else 0),
                _json_list(user_sat_ops), _json_list(vault_sat_ops), _json_list(vault_sat_metas),
                _json_list(vault_ops), _json_list(vault_metas), _json_list(vault_nah_changes),
                (json.dumps(sat_recycle_obj, separators=(",", ":")) if sat_recycle_obj is not None else ""),
                int(vault_next_depth), txid,
                _json_list(inputs), _json_list(outputs), _json_list(sh_vault), _json_list(sh_user),
                str(raw_tx_hex or ""), status, int(expires_at), int(now_ts),
            ),
        )

    def _record_withdrawal_settlement_db(
        self, cur, wid, user_addr, amount_nah, operator_fee_nah, rail,
        now_ts, cfg, *, station_fee_sats=0,
    ):
        rcpt = self.db.record_signed_transfer(
            cur, wid, user_addr, user_addr, amount_nah, operator_fee_nah,
            rail, self._channel_priv32, now_ts,
            station_fee_sats=clamp_carrier_fee_sats(station_fee_sats),
        )
        p_sync = self._assert_solvent_and_read_pocket_sync_db(cur, user_addr, now_ts, cfg)
        return rcpt, p_sync

    def _broadcast_and_format_withdrawal(
        self, wid, txid, raw_tx_hex, rcpt, p_sync, cfg, reject_msg, **extra
    ):
        b_res = self.node.broadcast_raw_tx(raw_tx_hex)
        if b_res["accepted"]:
            with self.db.write_tx() as cur:
                self.db.promote_withdrawal_completed_db(cur, wid)
            final_st = "COMPLETED"
        elif not b_res["transient"]:
            self.worker.inspect_and_revert_withdrawal(
                wid, b_conflict=bool(b_res.get("conflict")),
                cfg=cfg, check_target_txid=False,
            )
            raise ValueError(f"{reject_msg}: {b_res['error'] or 'rejected'}")
        else:
            final_st = "BROADCASTING"

        return {
            "withdrawal_id": wid,
            "txid": txid,
            "raw_tx_hex": raw_tx_hex,
            "status": final_st,
            **extra,
            "receipt": rcpt,
            "pocket_sync": p_sync,
            "confirmations_required": MIN_L1_CONFIRMATIONS,
        }

    def prepare_pocket_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        amt, auth_nonce = self._parse_withdraw_amount_and_nonce(body, cfg)
        fee_sats = parse_strict_int(
            body.get("fee_sats"), "Bitcoin network fee", MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS
        )
        u_pairs = parse_user_outpoint_list(
            body.get("user_sat_outpoints"),
            max_inputs=MAX_USER_SAT_INPUTS_PER_WITHDRAW,
            item_label="BTC fee coin",
        )
        ops_csv = ",".join(f"{t}:{v}" for t, v in u_pairs)

        clean_u, pk_user32, now_ts = self._verify_role_auth(
            body,
            lambda addr, ts: (
                f"nah_withdraw_prep_{PROTOCOL_TAG_V}|{addr}|{amt}|"
                f"{fee_sats}|{ops_csv}|{auth_nonce}|{ts}"
            ),
            rate_cfg=cfg,
        )

        verified_u_sats = self.node.verify_user_pure_btc_inputs(clean_u, body.get("user_sat_outpoints"))
        fees = self.node.get_fee_estimates()
        st_exit_fee = effective_pocket_exit_fee_sats(cfg)

        wid = secrets.token_hex(16)
        lock_exp = now_ts + int(cfg.prep_lock_seconds)

        with self.db.write_tx() as cur:
            self.db.sweep_expired_locks(cur, now_ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, clean_u, amt, now_ts, auth_nonce=auth_nonce,
                check_withdraw_cooldown=True, check_inflight_withdrawal=True,
            )
            cur_bal = int(p_row["nah_balance"])
            self.db.enforce_pocket_balance_rules(
                cur, clean_u, cur_bal, cur_bal - amt, cfg, allow_over_cap=True
            )
            for us in verified_u_sats:
                self.db.assert_user_outpoint_available(cur, us["outpoint"], now_ts, caller_addr=clean_u)

            v_list = self._select_and_lock_vault_packets_db(
                cur, amt, now_ts,
                max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
                confirmed_only=False, lock_until=lock_exp,
            )
            peel_min = self._resolve_carrier_peel_min_ro(cur, now_ts, cfg)
            plan = build_vault_withdraw_tx(
                v_list, verified_u_sats, pk_user32, self.vault_pubkey32,
                amt, fee_sats, station_fee_sats=st_exit_fee,
                min_relay_feerate=cfg.relay_feerate_floor(),
                peel_threshold_sats=peel_min,
            )
            assert_ceremony_fee_meets_network(
                plan["user_paid_fee_sats"], plan["vsize"], fees["half_hour_sat_vb"],
                min_mempool_rate=fees["minimum_sat_vb"],
                min_relay_feerate=cfg.relay_feerate_floor(),
                floor_sats=MIN_WITHDRAW_FEE_SATS,
                action_label="Bitcoin withdrawal",
            )

            u_ops = [u["outpoint"] for u in verified_u_sats]
            v_ops = [v["outpoint"] for v in v_list]
            next_d, v_chg_nah = self._vault_change_depth_and_nah(v_list, plan)
            ins_raw, outs_raw = self._pack_ceremony_io(plan)
            u_paid_fee, st_f_sats = int(plan["user_paid_fee_sats"]), int(plan["station_fee_sats"])

            self.db.lock_user_outpoints_db(
                cur, clean_u, u_ops, lock_exp,
                withdrawal_id=wid, verified_owner=1, now_ts=now_ts,
            )
            self._insert_pending_withdrawal_db(
                cur, wid, clean_u, amt, 0, v_chg_nah,
                u_paid_fee, st_f_sats, 0,
                u_ops, (), (), v_ops, v_list,
                plan["vault_nah_change_outputs"], plan["vault_sat_recycle_output"],
                next_d, plan["txid"],
                inputs=ins_raw, outputs=outs_raw,
                sh_vault=plan["sighashes_vault"], sh_user=plan["sighashes_user"],
                status="PREPARED", expires_at=lock_exp, now_ts=now_ts,
            )

        return {
            "withdrawal_id": wid,
            "txid": plan["txid"],
            "unsigned_hex": plan["unsigned_hex"],
            "sighashes_user": plan["sighashes_user"],
            "amount_nah": amt,
            "vsize": int(plan["vsize"]),
            "user_paid_fee_sats": u_paid_fee,
            "station_fee_sats": st_f_sats,
            "expires_at": lock_exp,
            "fee_summary": compute_fee_summary(amt, 0, u_paid_fee, st_f_sats, "POCKET_WITHDRAW"),
        }

    def confirm_pocket_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        self.node.require_synced_tip()
        wid, w_ro, now_ts = self._load_and_auth_pending_withdrawal_ro(
            body, cfg,
            lambda w_id, row, ts: f"nah_withdraw_conf_{PROTOCOL_TAG_V}|{w_id}|{row['txid']}|{ts}",
        )
        if w_ro is None:
            raise ValueError("Prepared withdrawal was not found or expired")

        if w_ro["status"] in ("BROADCASTING", "COMPLETED", "CONFIRMED_L1"):
            with self.db.read_cursor() as rcur:
                p_sync = self.db.read_pocket_sync_state(rcur, w_ro["user_address"])
            return {
                "withdrawal_id": wid,
                "txid": w_ro["txid"],
                "status": w_ro["status"],
                "already_confirmed": True,
                "pocket_sync": p_sync,
            }

        if w_ro["status"] != "PREPARED" or int(w_ro["expires_at"]) <= now_ts:
            self.db.sweep_expired_locks_committed(now_ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)
            raise ValueError("Prepared withdrawal expired — prepare a fresh withdrawal")

        txid, signed_hex = verify_and_assemble_signed_withdrawal(
            w_ro, body, self._vault_priv32, self.vault_pubkey32
        )

        with self.db.write_tx() as cur:
            live = self.db.get_pending_withdrawal_ro(cur, wid)
            if live is None or live["status"] != "PREPARED" or int(live["expires_at"]) <= now_ts:
                raise ValueError("Prepared withdrawal expired — prepare a fresh withdrawal")

            amt, u_addr = int(live["amount_nah"]), live["user_address"]
            self.db.assert_pocket_ready_for_spend(
                cur, u_addr, amt, now_ts,
                check_withdraw_cooldown=True, check_inflight_withdrawal=False,
            )
            self.db.debit_pocket_balance_db(cur, u_addr, amt, cfg, now_ts, bump_nonce=True)
            sat_rec = (
                json.loads(live["vault_sat_recycle_json"])
                if live["vault_sat_recycle_json"] else None
            )
            self.db.spend_and_recycle_vault_coins_db(
                cur, txid, now_ts,
                vault_ops=json.loads(live["vault_outpoints_json"]),
                user_ops=json.loads(live["user_sat_outpoints_json"]),
                nah_changes=json.loads(live["vault_nah_changes_json"] or "[]"),
                sat_recycle=sat_rec,
                next_depth=int(live["vault_next_depth"]),
                trusted_internal=1, confirmed_l1=0, origin_id=wid,
            )
            cur.execute(
                "UPDATE pending_withdrawals SET raw_tx_hex = ?, status = 'BROADCASTING', expires_at = 0 "
                "WHERE withdrawal_id = ? AND status = 'PREPARED'",
                (signed_hex, wid),
            )
            rcpt, p_sync = self._record_withdrawal_settlement_db(
                cur, wid, u_addr, amt, 0, "POCKET_WITHDRAW", now_ts, cfg,
                station_fee_sats=live["station_fee_sats"],
            )

        return self._broadcast_and_format_withdrawal(
            wid, txid, signed_hex, rcpt, p_sync, cfg,
            "Bitcoin withdrawal broadcast was rejected",
        )

    def cancel_pocket_withdrawal(self, body):
        cfg = self._require_req_cfg(body)
        wid, w_ro, now_ts = self._load_and_auth_pending_withdrawal_ro(
            body, cfg,
            lambda w_id, _row, ts: f"nah_withdraw_cancel_{PROTOCOL_TAG_V}|{w_id}|{ts}",
        )
        if w_ro is None:
            return {"withdrawal_id": wid, "cancelled": True}

        with self.db.write_tx() as cur:
            live = self.db.get_pending_withdrawal_ro(cur, wid)
            if live is None:
                return {"withdrawal_id": wid, "cancelled": True}
            if live["status"] != "PREPARED":
                raise ValueError(f"Withdrawal is already {live['status']} and cannot be cancelled")

            self.db.apply_pocket_cooldown_db(
                cur, live["user_address"],
                now_ts + CANCEL_WITHDRAW_COOLDOWN_SECONDS, now_ts,
                full_cooldown=False, cfg=cfg,
            )
            self.db.abort_prepared_withdrawal_db(cur, live)
        return {"withdrawal_id": wid, "cancelled": True}

    def execute_sponsored_withdrawal(self, body):
        """1-round zero-BTC Bitcoin withdrawal paying network & service fees in nah."""
        cfg = self._require_req_cfg(body)
        if int(cfg.sponsored_nah_per_ksat) <= 0:
            self.node.require_synced_tip()
            raise ValueError(
                "Zero-BTC sponsored withdrawals are disabled on this Station — attach a BTC fee coin instead"
            )

        amt, auth_nonce = self._parse_withdraw_amount_and_nonce(body, cfg)
        max_fee_nah = parse_strict_int(
            body.get("max_sponsored_fee_nah"), "Maximum nah fee limit", 1, MAX_CIRCULATING_NAHS
        )

        clean_u, pk_user32, now_ts = self._verify_role_auth(
            body,
            lambda addr, ts: (
                f"nah_withdraw_spons_{PROTOCOL_TAG_V}|{addr}|{amt}|"
                f"{max_fee_nah}|{auth_nonce}|{ts}"
            ),
            rate_cfg=cfg,
        )

        half_rate = float(self.node.get_fee_estimates()["half_hour_sat_vb"])
        if half_rate > float(cfg.sponsored_max_feerate):
            raise ValueError(
                f"Bitcoin network feerate ({half_rate:.2f} sat/vB) is above this Station's "
                f"zero-BTC sponsorship limit ({cfg.sponsored_max_feerate:.2f} sat/vB)"
            )

        wid = secrets.token_hex(16)
        with self.db.write_tx() as cur:
            self.db.sweep_expired_locks(cur, now_ts, dual_lock_sec=cfg.prep_lock_seconds, cfg=cfg)
            self.db.assert_pocket_ready_for_spend(
                cur, clean_u, amt + 1, now_ts, auth_nonce=auth_nonce,
                check_withdraw_cooldown=True, check_inflight_withdrawal=True,
            )

            v_list = self._select_and_lock_vault_packets_db(
                cur, amt, now_ts,
                max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW,
                confirmed_only=False,
            )
            sat_pick, exact_est, _, spons_q = self._evaluate_sponsored_withdraw_ro(
                cur, v_list, amt, half_rate, now_ts, cfg, strict_errors=True
            )

            spons_fee_nah = int(spons_q["sponsored_fee_nah"])
            if spons_fee_nah > max_fee_nah:
                raise ValueError(
                    f"Sponsored withdrawal fee ({spons_fee_nah:,} nah) exceeds your maximum "
                    f"({max_fee_nah:,} nah) — refresh your quote and confirm again"
                )

            self.db.debit_pocket_balance_db(
                cur, clean_u, amt + spons_fee_nah, cfg, now_ts, bump_nonce=True
            )
            tx_plan = build_sponsored_withdraw_tx(
                v_list, sat_pick, pk_user32, self.vault_pubkey32,
                amt, half_rate, self._vault_priv32,
                min_vault_sat_change=int(exact_est["min_vault_sat_change"]),
                min_relay_feerate=cfg.relay_feerate_floor(),
            )

            sat_metas = [pack_sat_input_meta(s) for s in sat_pick]
            next_d, v_chg_nah = self._vault_change_depth_and_nah(v_list, tx_plan)
            eff_fee_sats = int(tx_plan["effective_fee_sats"])

            self.db.spend_and_recycle_vault_coins_db(
                cur, tx_plan["txid"], now_ts,
                vault_ops=tx_plan["spent_nah_outpoints"],
                sat_ops=tx_plan["spent_sat_outpoints"],
                nah_changes=tx_plan["vault_nah_change_outputs"],
                sat_recycle=tx_plan["vault_sat_change_output"],
                next_depth=next_d, trusted_internal=1, confirmed_l1=0, origin_id=wid,
            )
            self._insert_pending_withdrawal_db(
                cur, wid, clean_u, amt, spons_fee_nah, v_chg_nah,
                eff_fee_sats, 0, 1,
                (), tx_plan["spent_sat_outpoints"], sat_metas,
                tx_plan["spent_nah_outpoints"], v_list,
                tx_plan["vault_nah_change_outputs"], tx_plan["vault_sat_change_output"],
                next_d, tx_plan["txid"],
                raw_tx_hex=tx_plan["raw_hex"], status="BROADCASTING",
                expires_at=0, now_ts=now_ts,
            )
            self.db.adjust_vault_miner_fees_sats_db(cur, EXTERNAL_CARRIER_SATS + eff_fee_sats)
            self.db.ratchet_surge_bps_db(cur, now_ts)
            self.db.apply_pocket_cooldown_db(
                cur, clean_u, now_ts + SPONSORED_WITHDRAW_COOLDOWN_SECONDS,
                now_ts, full_cooldown=False, cfg=cfg,
            )
            rcpt, p_sync = self._record_withdrawal_settlement_db(
                cur, wid, clean_u, amt, spons_fee_nah, "SPONSORED_WITHDRAW", now_ts, cfg
            )

        return self._broadcast_and_format_withdrawal(
            wid, tx_plan["txid"], tx_plan["raw_hex"], rcpt, p_sync, cfg,
            "Sponsored Bitcoin withdrawal broadcast was rejected",
            sponsored_fee_nah=spons_fee_nah,
            fee_sats=eff_fee_sats,
        )


# ==============================================================================
# PART 2: .ENV PARSER, STATION CONFIG, CLI WORKFLOWS & HTTP/1.1 SERVER
# ==============================================================================
def _abs_expanded_path(raw_path, default=""):
    return os.path.abspath(os.path.expanduser(str(raw_path or default).strip()))


def _can_prompt_tty(skip_flag):
    return not bool(skip_flag) and sys.stdin is not None and sys.stdin.isatty()


def _out_or_stdout(out_stream):
    return out_stream if out_stream is not None else sys.stdout


def _split_csv_or_seq(raw_val):
    if isinstance(raw_val, str):
        return [s.strip() for s in raw_val.split(",") if s.strip()]
    return [str(s).strip() for s in (raw_val or ()) if str(s).strip()]


def _parse_feerate(val, field_name, min_rate=MIN_RELAY_FEERATE_SAT_VB, max_rate=MAX_FEERATE_SAT_VB):
    f = safe_pos_float(val, None)
    if f is None or f < float(min_rate) or f > float(max_rate):
        raise ValueError(f"{field_name} must be between {min_rate} and {max_rate} sat/vB")
    return round(float(f), 3)


def parse_env_file(env_path):
    """Parses a KEY=VALUE .env file without shell evaluation."""
    abs_p = _abs_expanded_path(env_path)
    assert_not_symlink(abs_p)
    if not os.path.exists(abs_p):
        raise ValueError(f"Configuration file not found ({abs_p})")
    with open(abs_p, "r", encoding="utf-8") as f:
        lines = f.readlines()

    env = {}
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export ") and "=" in line:
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, _, v = line.partition("=")
        key = k.strip().upper()
        if not key:
            continue
        val = v.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        elif "#" in val:
            for idx, ch in enumerate(val):
                if ch == "#" and idx > 0 and val[idx - 1].isspace():
                    val = val[:idx].strip()
                    break
        env[key] = val
    return env


class StationConfig:
    """Validated runtime configuration supporting live Block-2 hot-reloads."""

    def __init__(self, **kw):
        self.env_path = str(kw.get("env_path", "") or "").strip()
        self.allow_loopback_peers = parse_opt_bool_flag(
            kw.get("allow_loopback_peers", False), "ALLOW_LOOPBACK_PEERS", allow_str=True
        )

        self.station_host = str(kw.get("station_host", DEFAULT_STATION_HOST) or DEFAULT_STATION_HOST).strip()
        self.station_port = parse_strict_int(kw.get("station_port", DEFAULT_STATION_PORT), "STATION_PORT", 0, 65535)
        self.max_http_workers = parse_strict_int(
            kw.get("max_http_workers", DEFAULT_MAX_HTTP_WORKERS), "MAX_HTTP_WORKERS", 2, 256
        )
        self.trust_proxy_headers = parse_opt_bool_flag(
            kw.get("trust_proxy_headers", False), "TRUST_PROXY_HEADERS", allow_str=True
        )
        proxy_items = _split_csv_or_seq(kw.get("trusted_proxy_ips", ("127.0.0.1", "::1")))
        proxy_nets = []
        for p_tok in proxy_items:
            try:
                proxy_nets.append(ipaddress.ip_network(p_tok, strict=False))
            except ValueError as exc:
                raise ValueError(f"Invalid TRUSTED_PROXY_IPS entry '{sanitize_log_str(p_tok, 32)}'") from exc
        self.trusted_proxy_ips = tuple(proxy_items)
        self._trusted_proxy_nets = tuple(proxy_nets)
        self.proxy_ip_header = str(kw.get("proxy_ip_header", DEFAULT_PROXY_IP_HEADER) or DEFAULT_PROXY_IP_HEADER).strip()

        self.station_db_path = str(kw.get("station_db_path", DEFAULT_STATION_DB_PATH) or DEFAULT_STATION_DB_PATH).strip()
        self.station_key_path = str(kw.get("station_key_path", DEFAULT_STATION_KEY_PATH) or DEFAULT_STATION_KEY_PATH).strip()
        if self.station_db_path != ":memory:":
            assert_not_symlink(self.station_db_path)
        assert_not_symlink(self.station_key_path)

        self.nah_core_db = clean_endpoint(kw.get("nah_core_db", ""))
        self.btc_rpc_url = clean_endpoint(kw.get("btc_rpc_url", ""))
        self.btc_rpc_cookie = clean_endpoint(kw.get("btc_rpc_cookie", ""))
        self.btc_rpc_user = str(kw.get("btc_rpc_user", "") or "").strip()
        self.btc_rpc_pass = str(kw.get("btc_rpc_pass", "") or "")
        self.explorer_api = clean_endpoint(kw.get("explorer_api", DEFAULT_EXPLORER_API))
        self.fallback_mempool_api = clean_endpoint(
            kw.get("fallback_mempool_api", DEFAULT_FALLBACK_MEMPOOL_API if self.explorer_api else "")
        )
        if not self.explorer_api and not (self.nah_core_db and self.btc_rpc_url):
            raise ValueError(
                "Configure either local Sovereign Node (NAH_CORE_DB + BTC_RPC_URL) or EXPLORER_API"
            )

        raw_cold = str(kw.get("cold_address", DEFAULT_COLD_ADDRESS) or DEFAULT_COLD_ADDRESS).strip()
        self.cold_address = (
            DEFAULT_COLD_ADDRESS
            if raw_cold.lower() == DEFAULT_COLD_ADDRESS
            else validate_distinct_user_p2tr(raw_cold, (BEACON_ADDRESS,), field_name="STATION_COLD_ADDRESS")
        )
        self.public_url = normalize_optional_peer_url(
            clean_endpoint(kw.get("public_url", "")),
            allow_loopback_http=self.allow_loopback_peers,
        )
        self.cold_wallet_url = str(kw.get("cold_wallet_url", DEFAULT_COLD_WALLET_URL) or DEFAULT_COLD_WALLET_URL).strip()

        norm_seeds = []
        for s_u in _split_csv_or_seq(kw.get("seed_peers", DEFAULT_SEED_PEERS)):
            if not clean_endpoint(s_u):
                continue
            nu = normalize_peer_station_url(s_u, allow_loopback_http=self.allow_loopback_peers)
            if nu != self.public_url and nu not in norm_seeds:
                norm_seeds.append(nu)
        self.seed_peers = tuple(norm_seeds)

        for attr_k, def_val, max_sats in _CEREMONY_FEE_SPECS:
            setattr(
                self, attr_k,
                validate_ceremony_fee_sats(kw.get(attr_k, def_val), attr_k.upper(), max_sats),
            )
        for attr_k, def_val in _FEERATE_FIELD_SPECS:
            setattr(self, attr_k, _parse_feerate(kw.get(attr_k, def_val), attr_k.upper()))
        for attr_k, def_val, min_b, max_b in _HOT_INT_FIELD_SPECS:
            lo = getattr(self, min_b) if isinstance(min_b, str) else min_b
            hi = getattr(self, max_b) if isinstance(max_b, str) else max_b
            setattr(
                self, attr_k,
                parse_strict_int(kw.get(attr_k, def_val), attr_k.upper(), lo, hi),
            )

    def relay_feerate_floor(self):
        return clamp_feerate(self.min_relay_feerate)

    @staticmethod
    def protected_vault_sat_floor():
        return VAULT_EMERGENCY_SATS

    def cold_sweep_keep_sats(self):
        return max(VAULT_EMERGENCY_SATS, int(self.vault_keep_sats))

    def effective_min_lump_split_nahs(self):
        return max(int(self.min_lump_split_nahs), int(self.min_l1_withdraw_nah) * 2)

    def effective_dual_open_fee_sats(self):
        return clamp_carrier_fee_sats(self.dual_open_fee_sats)

    def effective_low_sats_alert(self):
        return max(VAULT_EMERGENCY_SATS, int(self.low_usable_sats_alert))

    def effective_low_nahs_alert(self):
        return max(0, int(self.low_free_nahs_alert))

    def fee_schedule_dict(self, surge_bps=SURGE_BASE_BPS):
        eff_ksat, _ = compute_sponsored_fee_nah(
            1_000, self.sponsored_nah_per_ksat, surge_bps=surge_bps
        )
        return {
            "send_fee_ppm": int(self.send_fee_ppm),
            "dual_open_fee_sats": int(self.effective_dual_open_fee_sats()),
            "l1_exit_fee_sats": int(effective_pocket_exit_fee_sats(self)),
            "htlc_hold_fee_nah": int(self.htlc_hold_fee_nah),
            "max_bridge_jam_fee_nah": int(self.max_bridge_jam_fee_nah),
            "sponsored_nah_per_ksat": int(self.sponsored_nah_per_ksat),
            "effective_sponsored_nah_per_ksat": int(eff_ksat),
            "sponsored_surge_bps": int(surge_bps),
            "sponsored_max_feerate": float(self.sponsored_max_feerate),
            "min_relay_feerate": float(self.relay_feerate_floor()),
        }

    def treasury_policy_dict(self):
        return {k: int(getattr(self, k)) for k in _TREASURY_POLICY_KEYS}

    def reload_from_env_file(self, env_path=""):
        target_p = str(env_path or self.env_path or DEFAULT_ENV_FILE).strip()
        return reload_station_config(target_p, self)


def _resolve_relative_to_env(path_str, env_dir):
    s = str(path_str or "").strip()
    if not clean_endpoint(s) or s == ":memory:":
        return s
    exp = os.path.expanduser(s)
    return exp if os.path.isabs(exp) else os.path.abspath(os.path.join(env_dir, exp))


def _resolve_db_and_key_paths(mapping, env_dir, db_key, key_key):
    return (
        _resolve_relative_to_env(mapping.get(db_key) or DEFAULT_STATION_DB_PATH, env_dir),
        _resolve_relative_to_env(mapping.get(key_key) or DEFAULT_STATION_KEY_PATH, env_dir),
    )


def _parse_env_kwargs(env_path, env_map, default_path=DEFAULT_ENV_FILE):
    abs_env = _abs_expanded_path(env_path, default_path)
    raw_map = parse_env_file(abs_env)
    kw = {"env_path": abs_env}
    for env_k, attr_k in env_map:
        if env_k in raw_map:
            kw[attr_k] = raw_map[env_k]
    return abs_env, kw


def load_station_config(env_path=DEFAULT_ENV_FILE):
    abs_env, kw = _parse_env_kwargs(env_path, _ENV_TO_KW_MAP)
    env_dir = os.path.dirname(abs_env) or "."

    kw["station_db_path"], kw["station_key_path"] = _resolve_db_and_key_paths(
        kw, env_dir, "station_db_path", "station_key_path"
    )
    for path_attr in ("nah_core_db", "btc_rpc_cookie"):
        if kw.get(path_attr):
            kw[path_attr] = _resolve_relative_to_env(kw[path_attr], env_dir)

    return StationConfig(**kw)


def reload_station_config(env_path, prev_cfg):
    """Hot-reloads Block 2 & routing settings from env_path while pinning boot-only listener/DB/node fields."""
    abs_env, hot_kw = _parse_env_kwargs(env_path, _HOT_RELOAD_ENV_MAP, prev_cfg.env_path)
    kw = {attr_k: getattr(prev_cfg, attr_k) for attr_k in _BOOT_ATTRS}
    kw.update(hot_kw)
    kw["env_path"] = abs_env

    new_cfg = StationConfig(**kw)
    changed = [
        _env_key_for_attr(f_name) for f_name in _HOT_RELOAD_FIELDS
        if getattr(new_cfg, f_name) != getattr(prev_cfg, f_name)
    ]
    return new_cfg, changed


def _format_env_attr_line(cfg, attr_name):
    val = getattr(cfg, attr_name)
    if isinstance(val, bool):
        rendered = "true" if val else "false"
    elif isinstance(val, tuple):
        joined = ",".join(val)
        rendered = (joined or "none") if attr_name in _NONE_IF_EMPTY_ATTRS else joined
    elif attr_name in _NONE_IF_EMPTY_ATTRS:
        rendered = val or "none"
    else:
        rendered = val
    return f"{_env_key_for_attr(attr_name)}={rendered}"


def render_station_env_text(cfg):
    """Renders nah_station.env in a clean two-block layout (Boot-Only vs. Hot-Reloaded Appreciation Constants)."""
    lines = [
        "# ==============================================================================",
        f"# nah Micro-Bank Station v{STATION_VERSION} Configuration (nah_station.env)",
        "# Sovereign Node First | Zero-Dependency Pure Python Stdlib",
        "# ==============================================================================",
        "",
    ]
    for comments, attrs in _ENV_RENDER_SECTIONS:
        lines.extend(comments)
        lines.extend(_format_env_attr_line(cfg, a) for a in attrs)
        lines.append("")
    return "\n".join(lines)


# === 2. SOVEREIGN NODE AUTO-DETECTION & OPERATOR CLI WORKFLOWS ===
def _probe_tcp_port(host, port, timeout=0.35):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _first_existing_regular_file(candidates):
    for cand in candidates:
        c = str(cand or "").strip()
        if c and os.path.isfile(c) and not os.path.islink(c):
            return os.path.abspath(c)
    return ""


def detect_local_sovereign_node(base_dir=".", probe_rpc_port=True):
    """Auto-detects local Bitcoin Core + nah_core.py v2.2 SQLite vs. Cloud VM Explorer mode."""
    abs_base = _abs_expanded_path(base_dir, ".")
    search_dirs = (abs_base, "/opt/nah-core", os.path.expanduser("~/nah-core"))

    found_nah_db = _first_existing_regular_file((
        os.getenv("NAH_DB_PATH", ""),
        *(os.path.join(d, DEFAULT_NAH_CORE_DB) for d in search_dirs),
        *(os.path.join(d, "nah_core.sqlite") for d in search_dirs[:2]),
    ))
    if not found_nah_db:
        for script_dir in search_dirs:
            sp = os.path.join(script_dir, "nah_core.py")
            if os.path.isfile(sp) and not os.path.islink(sp):
                found_nah_db = os.path.join(os.path.abspath(script_dir), DEFAULT_NAH_CORE_DB)
                break

    found_cookie = _first_existing_regular_file((
        os.getenv("BTC_RPC_COOKIE", ""),
        os.path.expanduser("~/.bitcoin/.cookie"),
        "/var/lib/bitcoind/.cookie",
        "/data/bitcoin/.cookie",
        os.path.expanduser("~/umbrel/app-data/bitcoin/data/bitcoin/.cookie"),
    ))

    rpc_alive = bool(found_cookie) or (bool(probe_rpc_port) and _probe_tcp_port("127.0.0.1", 8332))
    if found_nah_db and rpc_alive:
        return {
            "mode": "SOVEREIGN_NODE",
            "nah_core_db": found_nah_db,
            "btc_rpc_url": os.getenv("BTC_RPC_URL", DEFAULT_BTC_RPC_URL).strip() or DEFAULT_BTC_RPC_URL,
            "btc_rpc_cookie": found_cookie or os.path.expanduser("~/.bitcoin/.cookie"),
            "explorer_api": "",
            "fallback_mempool_api": "",
        }

    return {
        "mode": "CLOUD_EXPLORER",
        "nah_core_db": "",
        "btc_rpc_url": "",
        "btc_rpc_cookie": "",
        "explorer_api": DEFAULT_EXPLORER_API,
        "fallback_mempool_api": DEFAULT_FALLBACK_MEMPOOL_API,
    }


def run_setup_wizard(
    env_path=DEFAULT_ENV_FILE, *, cold_address="", public_url="",
    non_interactive=False, probe_rpc_port=True, out_stream=None,
):
    """Day-1 Sovereign-first setup wizard generating 0600 nah_station.key + nah_station.env."""
    out = _out_or_stdout(out_stream)
    abs_env = _abs_expanded_path(env_path, DEFAULT_ENV_FILE)
    assert_not_symlink(abs_env)
    env_dir = os.path.dirname(abs_env) or "."
    os.makedirs(env_dir, mode=0o700, exist_ok=True)

    existing_map = parse_env_file(abs_env) if os.path.exists(abs_env) else {}
    db_path, key_path = _resolve_db_and_key_paths(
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
                "Optional public HTTPS URL (e.g. https://station.yourdomain.com, or Enter for private): "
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

    out.write(f"Station Mode       : {detected['mode']}\n")
    out.write(f"Config Saved (0600): {abs_env}\n")
    out.write(f"Master Key (0600)  : {key_path}  <-- COPY THIS 64-CHAR FILE OFFLINE ONCE ON DAY 1\n")
    out.write(f"Hot Vault Address  : {ident['vault_address']}\n")
    out.write(f"2-of-2 Account Key : {ident['channel_station_pubkey']}\n")
    out.write(f"Cold Sweep Target  : {cfg.cold_address}\n")
    if cfg.public_url:
        out.write(f"Public URL (Auto-Beacon): {cfg.public_url}\n")
    out.write(
        f"\nDay-1 Funding: Send at least {cfg.effective_low_sats_alert():,} plain BTC sats + "
        f"at least {max(cfg.min_peer_bond_nahs, cfg.effective_low_nahs_alert()):,} nah "
        f"to Hot Vault Address {ident['vault_address']}\n"
    )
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
    abs_env = _abs_expanded_path(env_path, DEFAULT_ENV_FILE)
    work_dir = os.path.dirname(abs_env) or os.getcwd()
    script_p = os.path.abspath(__file__)
    py_bin = sys.executable or "/usr/bin/python3"
    run_user = getpass.getuser() or "root"
    return "\n".join([
        "[Unit]",
        f"Description=nah Micro-Bank Station v{STATION_VERSION} (Sovereign-First)",
        "After=network-online.target bitcoind.service nah-core.service",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        f"User={run_user}",
        f"WorkingDirectory={work_dir}",
        f"ExecStart={py_bin} {script_p} --env {abs_env}",
        "Restart=always",
        "RestartSec=5",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "LimitNOFILE=65535",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ])


def collect_station_status_report(cfg):
    """Reads live Station Vault backing, node sync & harvest metrics without blocking a running daemon."""
    ident = read_station_identity(cfg.station_key_path, auto_init=False)
    now_ts = int(time.time())
    with contextlib.closing(StationNodeClient(cfg)) as node:
        sync_st = node.get_sync_state()
        fee_snap = node.get_fee_estimates()

    use_ro_disk = (cfg.station_db_path != ":memory:" and os.path.exists(cfg.station_db_path))
    db_target = cfg.station_db_path if use_ro_disk else ":memory:"
    with contextlib.closing(StationDB(db_target, read_only=use_ro_disk, cfg=cfg)) as db:
        with db.read_cursor() as rcur:
            stats = db.query_dashboard_stats(
                rcur, now_ts, cfg=cfg, vault_address=ident["vault_address"]
            )

    return {
        "station_version": STATION_VERSION,
        "server_unix_time": now_ts,
        "sync_mode": sync_st["sync_mode"],
        "indexer_synced": bool(sync_st["synced"]),
        "btc_tip": int(sync_st["btc_tip"]),
        "nah_tip": int(sync_st["nah_tip"]),
        "public_url": cfg.public_url,
        "vault_address": ident["vault_address"],
        "channel_station_pubkey": ident["channel_station_pubkey"],
        "cold_address": cfg.cold_address,
        "proof_of_reserves_solvent": int(stats["vault_nahs"]) >= int(stats["pocket_liabilities_nahs"]),
        "feerates_sat_vb": fee_snap,
        **stats,
    }


def print_station_status(cfg, as_json=False, out_stream=None):
    out = _out_or_stdout(out_stream)
    rep = collect_station_status_report(cfg)
    if as_json:
        out.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
        return rep

    out.write(f"=== nah Micro-Bank Station v{rep['station_version']} Status ===\n")
    out.write(f"Health Status      : {rep['status']} ({rep['status_note']})\n")
    out.write(f"Sync Mode          : {rep['sync_mode']} (BTC {rep['btc_tip']} | nah {rep['nah_tip']} | synced={rep['indexer_synced']})\n")
    out.write(f"Vault Address      : {rep['vault_address']}\n")
    out.write(f"Cold Sweep Address : {rep['cold_address']}\n")
    if rep["public_url"]:
        b_lbl = "ANNOUNCED ON L1" if rep["announced_beacon_url"] == rep["public_url"] else "WAITING FOR BOND/HTTPS CHECK"
        out.write(f"Public URL         : {rep['public_url']} ({b_lbl})\n")
    out.write(f"1-for-1 Backing    : {rep['vault_nahs']:,} Vault nah >= {rep['pocket_liabilities_nahs']:,} Pocket nah (Free: {rep['free_unallocated_nahs']:,} nah)\n")
    out.write(f"BTC Fee Reserve    : {rep['usable_sats']:,} confirmed sats (+ {rep['trusted_mempool_sats']:,} confirming | {rep['accreted_carrier_sats']:,} accreted)\n")
    out.write(f"Accounts & Peers   : {rep['active_pockets']:,} Pockets | {rep['active_channels']:,} 2-of-2 Accounts | {rep['verified_peer_stations']:,} Verified Peers\n")
    out.write(f"Lifetime Harvest   : {rep['lifetime_earned_fee_nah']:,} nah + {rep['lifetime_earned_fee_sats']:,} sats\n")
    out.write(f"Total Cold Swept   : {rep['total_cold_swept_nahs']:,} nah + {rep['total_cold_swept_sats']:,} sats\n")
    return rep


def run_withdraw_all_evacuation(cfg, assume_yes=False, out_stream=None):
    """Sweeps all operator surplus Vault nah & BTC sats to STATION_COLD_ADDRESS (daemon must be stopped)."""
    out = _out_or_stdout(out_stream)
    if not cfg.cold_address or cfg.cold_address == DEFAULT_COLD_ADDRESS:
        raise ValueError("Set a personal STATION_COLD_ADDRESS in nah_station.env before running --withdraw-all")
    cold_pk32 = decode_p2tr_address(cfg.cold_address)

    with contextlib.closing(StationBank(cfg, start_daemons=False, quiet=True)) as bank:
        bank.node.require_synced_tip()
        bank.worker.sync_vault_and_prune(now_ts=int(time.time()))

        with bank.db.read_cursor() as rcur:
            open_ch, _ = bank.db.open_channels_summary_ro(rcur)
            tot_liab = bank.db.total_pocket_liabilities(rcur)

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


# === 3. BOUNDED, DOS-HARDENED HTTP/1.1 SERVER & JSON ROUTER ===
class _PayloadTooLargeError(ValueError):
    """Raised when an HTTP POST body exceeds the endpoint's strict byte limit."""


def _parse_query_dict(query_str):
    if not query_str:
        return {}
    pairs = urllib.parse.parse_qsl(query_str, keep_blank_values=False, max_num_fields=32)
    return {str(k).strip(): str(v).strip() for k, v in pairs if str(k).strip()}


def _subpath_or_query_arg(path, prefix, query, fallback_key):
    return urllib.parse.unquote(path[len(prefix) :].lstrip("/")) or query.get(fallback_key, "")


def _resolve_client_ip(raw_peer_ip, headers, cfg):
    peer_s = str(raw_peer_ip or "127.0.0.1").strip()
    if not getattr(cfg, "trust_proxy_headers", False):
        return peer_s
    peer_obj = parse_ip_literal(peer_s)
    if peer_obj is None:
        return peer_s

    proxy_nets = getattr(cfg, "_trusted_proxy_nets", ())
    if not any(peer_obj in net for net in proxy_nets):
        return peer_s

    hdr_name = str(getattr(cfg, "proxy_ip_header", DEFAULT_PROXY_IP_HEADER) or DEFAULT_PROXY_IP_HEADER)
    raw_fwd = headers.get(hdr_name) or headers.get("X-Forwarded-For") or ""
    if raw_fwd:
        first_hop = raw_fwd.split(",", 1)[0].strip()
        if parse_ip_literal(first_hop) is not None:
            return first_hop
    return peer_s


class StationRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"nah-station/{STATION_VERSION}"
    sys_version = ""

    def log_message(self, fmt, *args):
        if getattr(self.server, "quiet", False):
            return
        sys.stderr.write(f"[nah-http] {sanitize_log_str(fmt % args if args else fmt, 180)}\n")

    def _begin_close_response(self, status_code, content_length):
        self.close_connection = True
        self.send_response(int(status_code))
        self.send_header("Content-Length", str(int(content_length)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Connection", "close")

    def _send_json(self, status_code, payload_dict):
        body = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
        self._begin_close_response(status_code, len(body))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _handle_request_error(self, method_label, exc, allow_receipt_404=False):
        if isinstance(exc, _PayloadTooLargeError):
            self._send_json(413, {"error": str(exc)})
        elif isinstance(exc, ValueError):
            msg = str(exc)
            if "Too many requests" in msg:
                code = 429
            elif allow_receipt_404 and msg == "Transfer receipt was not found":
                code = 404
            else:
                code = 400
            self._send_json(code, {"error": msg})
        else:
            self.log_message("%s error: %s", method_label, sanitize_log_str(exc, 140))
            self._send_json(500, {"error": "Internal Station error"})

    def do_OPTIONS(self):
        self._begin_close_response(204, 0)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
        self.send_header("Access-Control-Max-Age", "86400")
        self.end_headers()

    def _split_clean_path(self):
        parts = urllib.parse.urlsplit(self.path)
        return (parts.path.rstrip("/") or "/"), parts.query

    def _check_http_ip_rate(self, is_post):
        client_ip = _resolve_client_ip(
            self.client_address[0] if self.client_address else "127.0.0.1",
            self.headers, self.server.bank.cfg,
        )
        buckets = self.server.post_ip_buckets if is_post else self.server.get_ip_buckets
        lim = HTTP_POST_LIMIT_PER_MIN if is_post else HTTP_GET_LIMIT_PER_MIN
        check_rate_limit(buckets, normalize_rate_limit_ip(client_ip), lim)
        return client_ip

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

    def do_GET(self):
        try:
            self._check_http_ip_rate(is_post=False)
            path, raw_query = self._split_clean_path()
            query = _parse_query_dict(raw_query)
            bank = self.server.bank

            if path in ("/station/v1/info", "/info", "/"):
                self._send_json(200, bank.get_station_info())
                return
            if path in ("/station/v1/healthz", "/healthz"):
                hz = bank.get_healthz()
                self._send_json(200 if hz.get("ok") else 503, hz)
                return

            q_method = _GET_QUERY_ROUTES.get(path)
            if q_method is not None:
                self._send_json(200, getattr(bank, q_method)(query))
                return

            for prefix, arg_key, pass_query, method_name in _GET_PREFIX_ROUTES:
                if path.startswith(prefix):
                    arg = _subpath_or_query_arg(path, prefix, query, arg_key)
                    fn = getattr(bank, method_name)
                    self._send_json(200, fn(arg, query) if pass_query else fn(arg))
                    return

            self._send_json(404, {"error": "Endpoint not found"})
        except Exception as exc:
            self._handle_request_error("GET", exc, allow_receipt_404=True)

    def do_POST(self):
        try:
            client_ip = self._check_http_ip_rate(is_post=True)
            path, _ = self._split_clean_path()
            body = self._read_bounded_json_body(path)
            bank = self.server.bank

            if path == "/station/v1/peers/announce":
                self._send_json(200, bank.announce_peer(body, client_ip=client_ip))
                return
            method_name = _POST_ROUTES.get(path)
            if method_name is None:
                self._send_json(404, {"error": "Endpoint not found"})
                return
            self._send_json(200, getattr(bank, method_name)(body))
        except Exception as exc:
            self._handle_request_error("POST", exc)


class StationHTTPServer(http.server.HTTPServer):
    """Bounded thread-pool HTTP/1.1 server preventing thread-exhaustion & slowloris DoS."""

    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, bank, max_workers=DEFAULT_MAX_HTTP_WORKERS, quiet=False):
        if ":" in str(server_address[0] or ""):
            self.address_family = socket.AF_INET6
        super().__init__(server_address, StationRequestHandler)
        self.bank = bank
        self.quiet = bool(quiet)
        workers = max(2, min(256, int(max_workers)))
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="nah-http"
        )
        self._inflight_sem = threading.Semaphore(workers * 2)
        self.get_ip_buckets = BoundedLRUBuckets()
        self.post_ip_buckets = BoundedLRUBuckets()

    def process_request(self, request, client_address):
        if not self._inflight_sem.acquire(blocking=False):
            self.close_request(request)
            return
        try:
            self._pool.submit(self._handle_pooled_request, request, client_address)
        except RuntimeError:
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
            self._inflight_sem.release()

    def server_close(self):
        try:
            super().server_close()
        finally:
            self._pool.shutdown(wait=True, cancel_futures=True)


# === 4. CLI PARSER & DAEMON RUNNER ===
def build_cli_parser():
    parser = argparse.ArgumentParser(
        prog="nah_back_station.py",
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
            f"[nah-station] v{STATION_VERSION} listening on http://{cfg.station_host}:{httpd.server_port} "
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


__all__ = [
    "DEFAULT_MAX_HTTP_WORKERS", "DEFAULT_PROXY_IP_HEADER",
    "DEFAULT_STATION_DB_PATH", "DEFAULT_STATION_HOST",
    "DEFAULT_STATION_KEY_PATH", "DEFAULT_STATION_PORT",
    "StationBank", "StationConfig", "StationHTTPServer",
    "StationRequestHandler", "build_cli_parser",
    "collect_station_status_report", "detect_local_sovereign_node",
    "load_station_config", "main", "parse_env_file", "print_station_status",
    "reload_station_config", "render_station_env_text", "render_systemd_unit",
    "run_setup_wizard", "run_station_daemon", "run_withdraw_all_evacuation",
]


if __name__ == "__main__":
    sys.exit(main())
