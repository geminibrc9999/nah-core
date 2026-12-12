#!/usr/bin/env python3
"""
nah_back_peers.py (v8.0 — Peer Directory, Cross-Station Connectors, Route Planning & Quotes)
Peer Station directory, cross-Station locked-payment connector registry,
unified outbound locked-payment route planner, and zero-outbound-probe
pre-flight quote mixin (BridgeAndQuoteMixin) inherited by StationBank:
validates dual-signed peer announcements against 3-confirmation Bitcoin Vault
bonds and Vault-ownership proofs, keeps self-peer directory scoring consistent
across trusted internal mempool churn, enforces skin-in-the-game and
cursor-free JIT peer checks on connectors, guarantees deadlock-free downstream
forwarding windows, records connector-funded destination lock receipts, flags
already-paid QR requests, and serves rail-aware carrier-accretion-aware quotes
across all instant, locked, cross-Station, and Bitcoin timechain rails.
Requires Files 1..3 and 10 (keys, rules, signing, accounts).
"""

import json
import time

from nah_back_keys import (
    BIP125_MIN_RBF_DELTA, BRIDGE_DEST_MIN_FORWARD_BLOCKS, BRIDGE_MIN_CLTV_GAP,
    BRIDGE_OUTBOUND_HTLC_CLTV_DELTA, BRIDGE_POCKET_ACK_SAFETY_BLOCKS,
    EXTERNAL_CARRIER_SATS, HTLC_CHANNEL_MIN_CLTV_GAP, HTLC_POCKET_MIN_CLTV_GAP,
    INBOUND_HTLC_CLTV_DELTA, INTERNAL_CARRIER_SATS,
    LOCK_ACK_MIN_CLTV_LEAD_BLOCKS, MAX_CIRCULATING_NAHS,
    MAX_USER_SAT_INPUTS_PER_WITHDRAW, MAX_VAULT_MEMPOOL_DEPTH,
    OUTBOUND_HTLC_CLTV_DELTA, PROTOCOL_TAG_V, REORG_DEMOTED_MEMPOOL_DEPTH,
    RUNE_BLOCK, STATION_VERSION, decode_p2tr_address, is_hex64,
    musig2_key_agg, parse_optional_user_p2tr, parse_strict_hex,
    parse_strict_int, validate_distinct_user_p2tr,
)
from nah_back_rules import (
    check_rate_limit, compute_fee_summary, compute_grandfathered_send_fee_nah,
    compute_operator_fee_nah, compute_outbound_channel_htlc_min_delta,
    compute_por_lease_headroom_nah, compute_refund_vtx_id,
    compute_sponsored_exit_quote, decode_nah_payment_uri,
    effective_channel_close_fee_sats, effective_channel_fee_ppm,
    evaluate_bridge_quote_window, extract_utxo_txid_vout,
    normalize_peer_station_url, parse_opt_bool_flag,
    parse_peers_filter_amount_nah, parse_peers_page_params,
    parse_refund_candidates_json, resolve_effective_pocket_exit_sats,
    safe_nonneg_int, validate_lock_ack_cltv_lead, validate_outbound_htlc_cltv,
    validate_peer_info_payload, verify_bridge_quote, verify_htlc_lock_ack,
    verify_peer_announcement, verify_recipient_htlc_invoice_payload,
    verify_user_auth_address,
)
from nah_back_signing import (
    estimate_exact_sponsored_withdraw_fee_sats, estimate_l1_ceremony_fee_quote,
    select_sponsored_sat_inputs, will_ceremony_peel_sats,
)
from nah_back_accounts import min_channel_htlc_floor

# ==============================================================================
# IMMUTABLE & RATE-LIMIT CONSTANTS
# ==============================================================================
PEER_ANNOUNCE_LIMIT_PER_MIN = 4
BRIDGE_REGISTER_LIMIT_PER_MIN = 12
BRIDGE_ACK_LIMIT_PER_MIN = 30

_SUPPORTED_QUOTE_RAILS = frozenset((
    "AUTO", "POCKET_PAY", "CHANNEL_TO_POCKET", "POCKET_TO_CHANNEL",
    "HTLC_CHANNEL_TO_CHANNEL", "HTLC_CHANNEL_TO_POCKET",
    "POCKET_TO_HTLC_CHANNEL", "POCKET_TO_HTLC_POCKET", "BRIDGE_HTLC_SEND",
    "POCKET_WITHDRAW", "SPONSORED_WITHDRAW", "DUAL_OPEN", "SINGLE_OPEN",
    "POCKET_DEPOSIT", "COOP_CLOSE", "REFUND",
))
_HTLC_QUOTE_RAILS = frozenset((
    "HTLC_CHANNEL_TO_CHANNEL", "HTLC_CHANNEL_TO_POCKET",
    "POCKET_TO_HTLC_CHANNEL", "POCKET_TO_HTLC_POCKET", "BRIDGE_HTLC_SEND",
))
_OFFCHAIN_PAYMENT_CAP_RAILS = frozenset((
    "POCKET_PAY", "CHANNEL_TO_POCKET", "POCKET_TO_CHANNEL",
    "HTLC_CHANNEL_TO_CHANNEL", "HTLC_CHANNEL_TO_POCKET",
    "POCKET_TO_HTLC_CHANNEL", "POCKET_TO_HTLC_POCKET", "BRIDGE_HTLC_SEND",
))


def parse_htlc_target_and_ack_fields(body, cfg, forbidden_addrs, require_target=True):
    """Normalizes local or cross-Station locked-payment destination & lock-receipt flags."""
    if not isinstance(body, dict):
        raise ValueError("Locked-payment request must be a JSON object")
    raw_rcid = str(body.get("recipient_channel_id") or "").strip()
    recip_ch_id = (
        parse_strict_hex(raw_rcid, 16, "Recipient 2-of-2 account ID").hex()
        if raw_rcid else ""
    )
    recip_addr = parse_optional_user_p2tr(
        body.get("recipient_address"), forbidden_addrs, field_name="Recipient address"
    )
    allow_loop = bool(getattr(cfg, "allow_loopback_peers", False)) if cfg is not None else False
    pub_url = str(getattr(cfg, "public_url", "") or "") if cfg is not None else ""
    raw_dest = str(body.get("dest_station_url") or body.get("station_url") or "").strip()
    dest_url = (
        normalize_peer_station_url(raw_dest, allow_loopback_http=allow_loop)
        if raw_dest else ""
    )
    if dest_url and pub_url and dest_url == pub_url:
        dest_url = ""

    bridge_addr = parse_optional_user_p2tr(
        body.get("bridge_address"), forbidden_addrs, field_name="Connector address"
    )
    raw_bcid = str(body.get("bridge_channel_id") or "").strip()
    bridge_ch_id = (
        parse_strict_hex(raw_bcid, 16, "Connector 2-of-2 account ID").hex()
        if raw_bcid else ""
    )
    emit_ack = parse_opt_bool_flag(body.get("emit_lock_ack", False), "Lock receipt option")

    if require_target:
        if dest_url:
            if not recip_addr:
                raise ValueError("Final recipient bc1p wallet address is required for cross-Station payments")
        elif not recip_ch_id and not recip_addr:
            raise ValueError("Specify a recipient wallet address or recipient 2-of-2 account ID")

    return {
        "recip_ch_id": recip_ch_id,
        "recip_addr": recip_addr,
        "dest_url": dest_url,
        "bridge_addr": bridge_addr,
        "bridge_ch_id": bridge_ch_id,
        "emit_ack": bool(emit_ack),
    }


def _format_pocket_balance_gap_note(p_bal, needed_nah, min_pocket_nah, bounds):
    if p_bal < needed_nah:
        return (
            f"Not enough nah in your Pocket ({p_bal:,} nah available, "
            f"{needed_nah:,} nah needed including fee)."
        )
    rem_p = p_bal - needed_nah
    if rem_p == 0 and bounds["sub_floor_inbound_htlc_hold"]:
        return (
            f"Keep at least {min_pocket_nah:,} nah in your Pocket until your small "
            f"incoming locked payment is claimed."
        )
    part_max = int(bounds["max_partial_send_nah"])
    fs_send = int(bounds["full_sweep_send_nah"])
    if part_max > 0 and fs_send > 0:
        return (
            f"Pocket must keep at least {min_pocket_nah:,} nah or send everything — "
            f"send up to {part_max:,} nah, or sweep all {fs_send:,} nah."
        )
    if fs_send > 0:
        return (
            f"Remaining Pocket balance would drop below {min_pocket_nah:,} nah — "
            f"send your full {fs_send:,} nah balance instead."
        )
    return f"Remaining Pocket balance cannot be between 1 and {min_pocket_nah - 1:,} nah."


class BridgeAndQuoteMixin:
    """Peer directory, cross-Station connectors, outbound HTLC planner & quote engine."""

    # === 1. SELF-CANDIDATE, PEER DIRECTORY & ANTI-SYBIL ANNOUNCEMENTS ===
    def _build_self_peer_candidate_ro(self, rcur, now_ts):
        if not self.cfg.public_url:
            return None
        lock_sec = self._prep_lock_seconds()
        eff_v = self.db.effective_vault_nah(rcur, now_ts, lock_sec)
        tot_l = self.db.total_pocket_liabilities(rcur)
        b_sats = self.db.effective_vault_bond_sats(rcur)
        trusted_v_nah = int(rcur.execute(
            "SELECT COALESCE(SUM(v.nah_amount), 0) FROM vault_utxos v "
            "WHERE (v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= ?)) "
            "AND v.mempool_depth < ? "
            "AND NOT EXISTS (SELECT 1 FROM l1_deposits d WHERE d.outpoint = v.outpoint AND d.status = 'CONFIRMING_L1')",
            (MAX_VAULT_MEMPOOL_DEPTH, REORG_DEMOTED_MEMPOOL_DEPTH),
        ).fetchone()[0])
        lh = self._get_worker_loop_health()
        return {
            "station_url": self.cfg.public_url,
            "channel_pubkey_hex": self.channel_pubkey32.hex(),
            "channel_station_address": self.channel_station_address,
            "vault_address": self.vault_address,
            "send_fee_ppm": int(self.cfg.send_fee_ppm),
            "dual_open_fee_sats": int(self.cfg.dual_open_fee_sats),
            "l1_exit_fee_sats": int(self.cfg.l1_exit_fee_sats),
            "free_unallocated_nahs": max(0, eff_v - tot_l),
            "confirmed_bond_nahs": min(eff_v, trusted_v_nah),
            "confirmed_bond_sats": b_sats,
            "proof_of_reserves_solvent": bool(eff_v >= tot_l),
            "indexer_synced": self.is_indexer_synced(),
            "safety_guard_healthy": self.is_safety_guard_healthy(),
            "startup_vault_synced": bool(lh.get("startup_vault_synced", True)),
            "workers_healthy": bool(lh.get("workers_healthy", True)),
            "latency_ms": 1.0,
            "fail_count": 0,
            "verified_at": int(now_ts),
        }

    def _ensure_dest_peer_verified(self, dest_url, now_ts, require_existing_bridge=False):
        """Verifies destination peer without holding read_cursor open across network probes."""
        norm_u = normalize_peer_station_url(
            dest_url, allow_loopback_http=self.cfg.allow_loopback_peers
        )
        if self.cfg.public_url and norm_u == self.cfg.public_url:
            raise ValueError("Destination Station URL points to this Station — use a local payment instead")

        ts = int(now_ts)
        with self.db.read_cursor() as rcur:
            peer = self.db.get_verified_peer_ro(rcur, norm_u, self.cfg, ts)
            if peer is not None:
                return peer
            if require_existing_bridge:
                has_bridge = rcur.execute(
                    "SELECT 1 FROM bridge_quotes WHERE dest_station_url = ? AND expires_at > ? LIMIT 1",
                    (norm_u, ts),
                ).fetchone()
                if has_bridge is None:
                    raise ValueError("No active cross-Station connector is available for that destination Station")

        if self.worker is not None:
            self.worker.jit_verify_peer_url(norm_u, now_ts=ts)

        with self.db.read_cursor() as rcur:
            peer = self.db.get_verified_peer_ro(rcur, norm_u, self.cfg, int(time.time()))
        if peer is None:
            raise ValueError(
                "Destination Station could not be verified or does not meet the Bitcoin Vault bond requirement"
            )
        return peer

    def get_peers(self, query_params=None):
        lim, off = parse_peers_page_params(query_params)
        req_amt = parse_peers_filter_amount_nah(query_params)
        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            self_cand = self._build_self_peer_candidate_ro(rcur, now_ts)
            peers, total = self.db.query_peers_page_ro(
                rcur, self.cfg, now_ts, self_candidate=self_cand,
                limit=lim, offset=off, required_amount_nah=req_amt,
            )
        clean_peers = []
        for p in peers:
            item = dict(p)
            for internal_k in (
                "indexer_synced", "safety_guard_healthy",
                "startup_vault_synced", "workers_healthy", "fail_count",
            ):
                item.pop(internal_k, None)
            clean_peers.append(item)

        return {
            "station_version": STATION_VERSION,
            "server_unix_time": now_ts,
            "total_verified": total,
            "limit": lim,
            "offset": off,
            "min_peer_bond_nahs": int(self.cfg.min_peer_bond_nahs),
            "min_peer_bond_sats": int(self.cfg.min_peer_bond_sats),
            "peers": clean_peers,
        }

    def receive_peer_announcement(self, body):
        """Verifies a dual-signed peer Station announcement, 3-conf Bitcoin bond & live /info proof."""
        self.assert_vault_ready()
        now_ts = int(time.time())
        ann = verify_peer_announcement(
            body, now_ts=now_ts, allow_loopback_http=self.cfg.allow_loopback_peers
        )
        st_url = ann["station_url"]
        if self.cfg.public_url and st_url == self.cfg.public_url:
            raise ValueError("Cannot announce this Station's own public URL as a peer")
        if (
            ann["vault_address"] in self._forbidden_user_addrs
            or ann["channel_station_address"] in self._forbidden_user_addrs
        ):
            raise ValueError("Peer Station cannot share Vault or account keys with this Station")

        check_rate_limit(self._peer_announce_buckets, st_url, PEER_ANNOUNCE_LIMIT_PER_MIN)
        check_rate_limit(self._peer_announce_buckets, ann["vault_address"], PEER_ANNOUNCE_LIMIT_PER_MIN)

        with self.db.read_cursor() as rcur:
            self.db.can_accept_peer_announce_ro(rcur, ann, now_ts)

        bond_pair = self.node.verify_peer_vault_bond(
            ann["vault_address"], bond_utxo_hints=ann["bond_utxo_hints"]
        )
        if bond_pair is None:
            raise ValueError(
                "Could not verify peer Station Vault balance on Bitcoin — try again once explorer is synced"
            )
        bond_nah, bond_sats = int(bond_pair[0]), int(bond_pair[1])
        if bond_nah < int(self.cfg.min_peer_bond_nahs) or bond_sats < int(self.cfg.min_peer_bond_sats):
            raise ValueError(
                f"Peer Station Vault balance ({bond_nah:,} nah, {bond_sats:,} sats) is below the directory "
                f"bond requirement ({self.cfg.min_peer_bond_nahs:,} nah, {self.cfg.min_peer_bond_sats:,} sats)"
            )

        info, lat_ms = self.node.probe_peer_station_info(st_url)
        validated = validate_peer_info_payload(
            info, bond_nah, bond_sats,
            min_bond_nahs=self.cfg.min_peer_bond_nahs,
            min_bond_sats=self.cfg.min_peer_bond_sats,
            forbidden_addrs=self._forbidden_user_addrs,
            now_ts=int(time.time()), expected_station_url=st_url,
            allow_loopback_http=self.cfg.allow_loopback_peers,
        )
        if (
            validated["channel_pubkey_hex"] != ann["channel_pubkey_hex"]
            or validated["vault_address"] != ann["vault_address"]
        ):
            raise ValueError("Peer Station status keys do not match the signed announcement")

        peer_rec = {
            "station_url": st_url,
            **validated,
            "timestamp": int(ann["timestamp"]),
        }
        with self.db.write_tx() as cur:
            now_w = int(time.time())
            self.db.can_accept_peer_announce_ro(cur, ann, now_w)
            self.db.upsert_verified_peer_db(
                cur, peer_rec, bond_nah, True, lat_ms, now_w,
                confirmed_bond_sats=bond_sats, is_signed_announce=True, cfg=self.cfg,
            )

        return {
            "accepted": True,
            "station_url": st_url,
            "confirmed_bond_nahs": bond_nah,
            "confirmed_bond_sats": bond_sats,
            "free_unallocated_nahs": int(validated["free_unallocated_nahs"]),
            "latency_ms": lat_ms,
        }

    # === 2. CROSS-STATION CONNECTORS, LOCK RECEIPTS & OUTBOUND ROUTE PLANNER ===
    def get_bridges(self, query_params=None):
        q = query_params if isinstance(query_params, dict) else {}
        lim, off = parse_peers_page_params(q)
        req_amt = parse_peers_filter_amount_nah(q)
        raw_src = str(q.get("source_station_url") or q.get("source_url") or "").strip()
        src_u = (
            normalize_peer_station_url(raw_src, allow_loopback_http=self.cfg.allow_loopback_peers)
            if raw_src else (self.cfg.public_url or "")
        )
        raw_dst = str(q.get("dest_station_url") or q.get("dest_url") or "").strip()
        dst_u = (
            normalize_peer_station_url(raw_dst, allow_loopback_http=self.cfg.allow_loopback_peers)
            if raw_dst else ""
        )
        b_addr = parse_optional_user_p2tr(
            q.get("bridge_address"), self._forbidden_user_addrs, field_name="Connector address"
        )
        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            matches = self.db.list_active_bridges_ro(
                rcur, now_ts, source_url=src_u, dest_url=dst_u,
                amount_nah=req_amt, cfg=self.cfg, bridge_address=b_addr,
                limit=min(1_000, off + lim),
            )
        page = matches[off : off + lim]
        return {
            "station_version": STATION_VERSION,
            "server_unix_time": now_ts,
            "count": len(page),
            "limit": lim,
            "offset": off,
            "bridges": page,
        }

    def register_bridge_quote(self, body):
        """Registers a signed cross-Station connector quote (requiring local funded skin-in-the-game first)."""
        self.assert_vault_ready()
        if not self.cfg.public_url:
            raise ValueError(
                "Set a public Station URL (STATION_PUBLIC_URL) before hosting cross-Station connectors"
            )
        now_ts = int(time.time())
        q_info = verify_bridge_quote(
            body, now_ts=now_ts, allow_loopback_http=self.cfg.allow_loopback_peers
        )
        b_addr = validate_distinct_user_p2tr(
            q_info["bridge_address"], self._forbidden_user_addrs, field_name="Connector address"
        )
        if q_info["source_station_url"] != self.cfg.public_url:
            raise ValueError("Connector quote source Station URL does not match this Station's public URL")
        check_rate_limit(self._bridge_buckets, b_addr, BRIDGE_REGISTER_LIMIT_PER_MIN)

        min_ch_fl = min_channel_htlc_floor(self.cfg)
        with self.db.read_cursor() as rcur:
            rm_ro = self.db.compute_bridge_account_room_ro(
                rcur, b_addr, self.cfg, now_ts, require_free_vault=False
            )
        win_ro = evaluate_bridge_quote_window(
            q_info["min_amount_nah"], q_info["max_amount_nah"], q_info["max_amount_nah"],
            q_info["fee_ppm"], rm_ro, min_channel_htlc_nah=min_ch_fl,
        )
        if not rm_ro["has_skin_in_game"]:
            raise ValueError(
                "Open a funded Pocket or 2-of-2 account on this Station before registering as a cross-Station connector"
            )
        if not win_ro["eligible"]:
            raise ValueError(
                "Your Pocket or 2-of-2 account does not have enough receiving room for this connector quote"
            )

        self._ensure_dest_peer_verified(
            q_info["dest_station_url"], now_ts, require_existing_bridge=False
        )

        with self.db.write_tx() as cur:
            now_w = int(time.time())
            rm = self.db.compute_bridge_account_room_ro(
                cur, b_addr, self.cfg, now_w, require_free_vault=False
            )
            win = evaluate_bridge_quote_window(
                q_info["min_amount_nah"], q_info["max_amount_nah"], q_info["max_amount_nah"],
                q_info["fee_ppm"], rm, min_channel_htlc_nah=min_ch_fl,
            )
            if not win["eligible"]:
                raise ValueError(
                    "Your Pocket or 2-of-2 account does not have enough receiving room for this connector quote"
                )
            bid = self.db.upsert_bridge_quote_db(
                cur, q_info, win["max_deliver_nah"], now_w,
                max_per_address=self.cfg.max_bridges_per_address,
                max_per_dest=self.cfg.max_bridges_per_dest,
                max_tracked=self.cfg.max_tracked_bridges,
            )

        return {
            "registered": True,
            "bridge_id": bid,
            **q_info,
            "available_nah": int(win["max_deliver_nah"]),
            "best_bridge_channel_id": rm["best_bridge_channel_id"] if win["channel_ok"] else "",
        }

    def accept_bridge_htlc(self, body):
        """Records a destination Station's signed payment lock receipt funded by the assigned connector."""
        self.assert_vault_ready()
        if not isinstance(body, dict):
            raise ValueError("Connector lock acceptance must be a JSON object")

        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        raw_ack = body.get("lock_ack")
        if not isinstance(raw_ack, dict):
            raise ValueError("Destination Station lock receipt is required")
        ack_sig_hex = parse_strict_hex(
            raw_ack.get("lock_ack_sig_hex"), 64, "Destination lock receipt signature"
        ).hex()
        raw_down = body.get("downstream_cltv")
        down_req = (
            0 if raw_down in (None, "", 0)
            else parse_strict_int(raw_down, "Connector timeout block", RUNE_BLOCK, 10_000_000)
        )
        req_b_addr = parse_optional_user_p2tr(
            body.get("bridge_address") or body.get("user_address") or body.get("address"),
            self._forbidden_user_addrs,
            field_name="Connector address",
        )

        with self.db.read_cursor() as rcur:
            rt_ro = rcur.execute(
                "SELECT dest_station_url, recipient_address FROM htlc_routes WHERE payment_hash_hex = ?",
                (ph_hex,),
            ).fetchone()
        if rt_ro is None or not rt_ro["dest_station_url"]:
            raise ValueError("No matching cross-Station locked payment found for this payment lock ID")
        if req_b_addr and rt_ro["recipient_address"] != req_b_addr:
            raise ValueError("Cross-Station locked payment is assigned to a different connector address")

        b_addr, _, now_ts = verify_user_auth_address(
            rt_ro["recipient_address"],
            self._forbidden_user_addrs, body,
            lambda addr, ts: f"nah_bridge_accept_{PROTOCOL_TAG_V}|{addr}|{ph_hex}|{ack_sig_hex}|{down_req}|{ts}",
            self.channel_pubkey32,
            field_name="Connector address",
        )
        check_rate_limit(self._bridge_ack_buckets, b_addr, BRIDGE_ACK_LIMIT_PER_MIN)

        dest_peer = self._ensure_dest_peer_verified(
            rt_ro["dest_station_url"], now_ts, require_existing_bridge=False
        )
        ack_info = verify_htlc_lock_ack(
            raw_ack, bytes.fromhex(dest_peer["channel_pubkey_hex"]),
            now_ts=now_ts, allow_loopback_http=self.cfg.allow_loopback_peers,
        )
        _, btc_tip = self.node.live_tips()
        validate_lock_ack_cltv_lead(ack_info["cltv_expiry"], btc_tip)

        with self.db.write_tx() as cur:
            now_w = int(time.time())
            updated, already = self.db.accept_bridge_htlc_db(
                cur, ph_hex, b_addr, ack_info, down_req, now_w
            )

        return {
            "accepted": True,
            "already_accepted": bool(already),
            "payment_hash_hex": ph_hex,
            "bridge_address": b_addr,
            "recipient_channel_id": updated["recipient_channel_id"],
            "dest_station_url": updated["dest_station_url"],
            "downstream_cltv": int(updated["downstream_cltv"]),
            "upstream_cltv": int(updated["upstream_cltv"]),
            "route_status": updated["route_status"],
            "lock_ack_issued": bool(int(updated["lock_ack_issued"])),
        }

    def _parse_htlc_target_fields(self, body, require_target=True):
        return parse_htlc_target_and_ack_fields(
            body, self.cfg, self._forbidden_user_addrs, require_target=require_target
        )

    def _plan_cross_station_bridge_htlc_ro(
        self, rcur, source_type, sender_addr, amount_nah, local_fee_ppm,
        pay_hash_hex, cltv_expiry, btc_tip, now_ts,
        recip_ch_id, recip_addr, dest_url, bridge_addr, bridge_ch_id, body,
        upstream_cid="",
    ):
        """Selects an eligible cross-Station connector & guarantees >=1,440 blocks of destination forwarding room."""
        if not self.cfg.public_url:
            raise ValueError(
                "This Station does not have a public HTTPS URL configured for cross-Station payments"
            )
        dest_peer = self.db.get_verified_peer_ro(rcur, dest_url, self.cfg, now_ts)
        if dest_peer is None:
            raise ValueError("Destination Station is not verified or is currently unavailable")

        verify_recipient_htlc_invoice_payload(
            body, recip_ch_id, amount_nah, pay_hash_hex,
            decode_p2tr_address(recip_addr).hex(),
            now_ts=now_ts, station_url=dest_url,
            allow_loopback_http=self.cfg.allow_loopback_peers,
        )

        is_ch_src = (str(source_type).upper() == "CHANNEL")
        cands = self.db.list_active_bridges_ro(
            rcur, now_ts, source_url=self.cfg.public_url, dest_url=dest_url,
            amount_nah=amount_nah, cfg=self.cfg, bridge_address=bridge_addr,
            limit=32, exclude_cid=upstream_cid, require_free_vault=is_ch_src,
        )
        if not cands:
            raise ValueError(
                "No active cross-Station connector has enough receiving room for this payment amount"
            )

        if bridge_ch_id:
            if bridge_ch_id == upstream_cid:
                raise ValueError("Sender and connector 2-of-2 accounts must be different")
            bch = rcur.execute(
                "SELECT user_address, status, station_nah FROM channels WHERE channel_id = ?",
                (bridge_ch_id,),
            ).fetchone()
            if bch is None or bch["status"] != "ACTIVE":
                raise ValueError("Selected cross-Station connector 2-of-2 account is not open")
            if bch["user_address"] == sender_addr:
                raise ValueError("Sender cannot act as their own cross-Station connector")
            chosen = next((c for c in cands if c["bridge_address"] == bch["user_address"]), None)
            if chosen is None:
                raise ValueError(
                    "Selected cross-Station connector account does not have an active quote for this amount"
                )
            br_fee_chk = compute_operator_fee_nah(amount_nah, chosen["fee_ppm"])
            route_amt_chk = int(amount_nah) + br_fee_chk
            if route_amt_chk < min_channel_htlc_floor(self.cfg):
                raise ValueError("Payment amount is below the minimum 2-of-2 locked-payment floor")
            if (int(bch["station_nah"]) - self.db.inbound_reserved_nah(rcur, bridge_ch_id)) < route_amt_chk:
                raise ValueError(
                    "Selected cross-Station connector 2-of-2 account does not have enough free receiving room"
                )
            target_ch_id = bridge_ch_id
        else:
            viable = [c for c in cands if c["bridge_address"] != sender_addr]
            if not viable:
                raise ValueError("No eligible cross-Station connector distinct from your wallet is available")
            chosen = viable[0]
            target_ch_id = chosen["best_bridge_channel_id"]

        if target_ch_id:
            self._require_safety_guard_ready()
            up_gap = HTLC_CHANNEL_MIN_CLTV_GAP if is_ch_src else HTLC_POCKET_MIN_CLTV_GAP
        else:
            up_gap = HTLC_CHANNEL_MIN_CLTV_GAP if is_ch_src else BRIDGE_POCKET_ACK_SAFETY_BLOCKS

        min_out_delta = up_gap + BRIDGE_MIN_CLTV_GAP + BRIDGE_DEST_MIN_FORWARD_BLOCKS
        validate_outbound_htlc_cltv(cltv_expiry, btc_tip, min_out_delta, emit_lock_ack=False)
        down_cltv = int(cltv_expiry) - up_gap
        max_dest_cltv = down_cltv - BRIDGE_MIN_CLTV_GAP

        br_ppm = int(chosen["fee_ppm"])
        loc_fee = compute_operator_fee_nah(amount_nah, local_fee_ppm)
        br_fee = compute_operator_fee_nah(amount_nah, br_ppm)

        fwd_env = {
            "source_station_url": self.cfg.public_url,
            "dest_station_url": dest_url,
            "dest_station_pubkey_hex": dest_peer["channel_pubkey_hex"],
            "final_recipient_address": recip_addr,
            "final_recipient_channel_id": recip_ch_id,
            "final_deliver_nah": int(amount_nah),
            "bridge_fee_nah": br_fee,
            "payment_hash_hex": pay_hash_hex,
            "max_downstream_cltv": max_dest_cltv,
            "invoice_expiry": int(body["invoice_expiry"]),
            "invoice_sig_hex": str(body["invoice_sig_hex"]).strip().lower(),
        }
        return {
            "target_ch_id": target_ch_id,
            "target_addr": chosen["bridge_address"],
            "final_recip_addr": recip_addr,
            "final_recip_ch_id": recip_ch_id,
            "dest_url": dest_url,
            "bridge_id": chosen["bridge_id"],
            "bridge_ppm": br_ppm,
            "loc_fee": loc_fee,
            "br_fee": br_fee,
            "route_amt": int(amount_nah) + br_fee,
            "down_cltv": down_cltv,
            "fwd_env_json": json.dumps(fwd_env, separators=(",", ":")),
            "emit_ack": False,
            "rail": "BRIDGE_HTLC_SEND",
        }

    def _plan_outbound_htlc_route(
        self, source_type, sender_addr, amount_nah, local_fee_ppm,
        pay_hash_hex, cltv_expiry, btc_tip, now_ts, t_fields, body,
        upstream_cid="",
    ):
        """Plans & validates any local or cross-Station outbound locked-payment route."""
        dest_url = t_fields["dest_url"]
        if dest_url:
            self._ensure_dest_peer_verified(dest_url, now_ts, require_existing_bridge=True)

        is_ch_src = (str(source_type).strip().upper() == "CHANNEL")
        recip_ch_id = t_fields["recip_ch_id"]
        recip_addr = t_fields["recip_addr"]
        emit_ack = bool(t_fields["emit_ack"])

        with self.db.read_cursor() as rcur:
            self.db.assert_hash_available_ro(rcur, pay_hash_hex)
            if dest_url:
                return self._plan_cross_station_bridge_htlc_ro(
                    rcur, source_type, sender_addr, amount_nah, local_fee_ppm,
                    pay_hash_hex, cltv_expiry, btc_tip, now_ts,
                    recip_ch_id, recip_addr, dest_url,
                    t_fields["bridge_addr"], t_fields["bridge_ch_id"], body,
                    upstream_cid=upstream_cid,
                )

            if emit_ack and not self.cfg.public_url:
                raise ValueError(
                    "This Station does not have a public URL configured to issue destination lock receipts"
                )

            if recip_ch_id:
                self._require_safety_guard_ready()
                if upstream_cid and recip_ch_id == upstream_cid:
                    raise ValueError("Sender and recipient 2-of-2 accounts must be different")
                min_ch_fl = min_channel_htlc_floor(self.cfg)
                if int(amount_nah) < min_ch_fl:
                    raise ValueError(f"Minimum 2-of-2 locked-payment amount is {min_ch_fl:,} nah")
                rch = rcur.execute(
                    "SELECT user_address, user_pubkey, status, station_nah FROM channels WHERE channel_id = ?",
                    (recip_ch_id,),
                ).fetchone()
                if rch is None or rch["status"] != "ACTIVE":
                    raise ValueError("Recipient 2-of-2 account is not open")
                if recip_addr and recip_addr != rch["user_address"]:
                    raise ValueError("Recipient wallet address does not match the recipient 2-of-2 account owner")
                if (int(rch["station_nah"]) - self.db.inbound_reserved_nah(rcur, recip_ch_id)) < int(amount_nah):
                    raise ValueError("Not enough free receiving room on recipient 2-of-2 account")

                verify_recipient_htlc_invoice_payload(
                    body, recip_ch_id, amount_nah, pay_hash_hex, rch["user_pubkey"],
                    now_ts=now_ts, local_station_url=self.cfg.public_url,
                    allow_loopback_http=self.cfg.allow_loopback_peers,
                )
                up_gap = HTLC_CHANNEL_MIN_CLTV_GAP if is_ch_src else HTLC_POCKET_MIN_CLTV_GAP
                min_delta = compute_outbound_channel_htlc_min_delta(up_gap, emit_lock_ack=emit_ack)
                validate_outbound_htlc_cltv(cltv_expiry, btc_tip, min_delta, emit_lock_ack=emit_ack)
                down_cltv = int(cltv_expiry) - up_gap
                target_ch_id = recip_ch_id
                target_addr = rch["user_address"]
                rail_name = "HTLC_CHANNEL_TO_CHANNEL" if is_ch_src else "POCKET_TO_HTLC_CHANNEL"
            else:
                if not recip_addr:
                    raise ValueError("Recipient wallet address is required")
                if recip_addr == sender_addr:
                    raise ValueError("Sender and recipient must be different wallet addresses")
                self.db.assert_recipient_pocket_can_receive_ro(rcur, recip_addr, int(amount_nah), self.cfg)

                verify_recipient_htlc_invoice_payload(
                    body, "", amount_nah, pay_hash_hex,
                    decode_p2tr_address(recip_addr).hex(),
                    now_ts=now_ts, local_station_url=self.cfg.public_url,
                    allow_loopback_http=self.cfg.allow_loopback_peers,
                )
                if is_ch_src:
                    min_delta = compute_outbound_channel_htlc_min_delta(
                        HTLC_CHANNEL_MIN_CLTV_GAP, emit_lock_ack=emit_ack
                    )
                    validate_outbound_htlc_cltv(cltv_expiry, btc_tip, min_delta, emit_lock_ack=emit_ack)
                    down_cltv = int(cltv_expiry) - HTLC_CHANNEL_MIN_CLTV_GAP
                    rail_name = "HTLC_CHANNEL_TO_POCKET"
                else:
                    min_delta = (
                        (BRIDGE_MIN_CLTV_GAP + LOCK_ACK_MIN_CLTV_LEAD_BLOCKS)
                        if emit_ack else INBOUND_HTLC_CLTV_DELTA
                    )
                    validate_outbound_htlc_cltv(cltv_expiry, btc_tip, min_delta, emit_lock_ack=emit_ack)
                    down_cltv = int(cltv_expiry)
                    rail_name = "POCKET_TO_HTLC_POCKET"
                target_ch_id = ""
                target_addr = recip_addr

            loc_fee = compute_operator_fee_nah(amount_nah, local_fee_ppm)
            return {
                "target_ch_id": target_ch_id,
                "target_addr": target_addr,
                "final_recip_addr": target_addr,
                "final_recip_ch_id": target_ch_id,
                "dest_url": "",
                "bridge_id": "",
                "bridge_ppm": 0,
                "loc_fee": loc_fee,
                "br_fee": 0,
                "route_amt": int(amount_nah),
                "down_cltv": down_cltv,
                "fwd_env_json": "",
                "emit_ack": emit_ack,
                "rail": rail_name,
            }

    def _format_outbound_htlc_response(
        self, base_fields, route_id, pay_hash_hex, plan, deliver_amount_nah,
        tot_fee, tot_locked_nah, cltv_expiry, init_st, signed_local_ack,
    ):
        out = {
            **base_fields,
            "route_id": route_id,
            "payment_hash_hex": pay_hash_hex,
            "rail": plan["rail"],
            "recipient_address": plan["final_recip_addr"],
            "recipient_channel_id": plan["final_recip_ch_id"],
            "dest_station_url": plan["dest_url"],
            "amount_nah": int(deliver_amount_nah),
            "route_amount_nah": int(plan["route_amt"]),
            "operator_fee_nah": int(tot_fee),
            "bridge_fee_nah": int(plan["br_fee"]),
            "total_locked_nah": int(tot_locked_nah),
            "cltv_expiry": int(cltv_expiry),
            "downstream_cltv": int(plan["down_cltv"]),
            "route_status": init_st,
            "station_pubkey_hex": self.channel_pubkey32.hex(),
            "fee_summary": compute_fee_summary(deliver_amount_nah, tot_fee, 0, 0, plan["rail"]),
        }
        if plan["dest_url"]:
            out["bridge_id"] = plan["bridge_id"]
            out["bridge_address"] = plan["target_addr"]
            out["bridge_channel_id"] = plan["target_ch_id"]
        if signed_local_ack is not None:
            out["lock_ack"] = signed_local_ack
        return out

    # === 3. UNIFIED PRE-FLIGHT FEE & READINESS QUOTE ENGINE (ZERO SSRF PROBES) ===
    def _default_quote_amount_for_rail(self, rail_u, ch_row=None):
        if rail_u in ("POCKET_WITHDRAW", "SPONSORED_WITHDRAW"):
            return int(self.cfg.min_l1_withdraw_nah)
        if rail_u in ("HTLC_CHANNEL_TO_CHANNEL", "HTLC_CHANNEL_TO_POCKET", "POCKET_TO_HTLC_CHANNEL"):
            return min_channel_htlc_floor(self.cfg)
        if rail_u == "DUAL_OPEN":
            return 0
        if rail_u == "COOP_CLOSE":
            return int(ch_row["user_nah"]) if ch_row is not None else 0
        if rail_u == "REFUND":
            return int(ch_row["total_nah"]) if ch_row is not None else 0
        return int(self.cfg.min_transfer_nah)

    def get_quote(self, params_or_body=None):
        """Returns exact carrier-accretion fees, QR decoding & readiness with zero outbound probes."""
        q = dict(params_or_body) if isinstance(params_or_body, dict) else {}
        now_ts = int(time.time())

        raw_amt = q.get("amount_nah") if q.get("amount_nah") not in (None, "") else q.get("amount")
        has_explicit_amt = raw_amt not in (None, "")
        if has_explicit_amt:
            parsed_explicit_amt = parse_strict_int(raw_amt, "Amount", 0, MAX_CIRCULATING_NAHS)
        else:
            parsed_explicit_amt = None

        raw_uri = str(q.get("uri") or q.get("qr_uri") or q.get("payment_uri") or "").strip()
        uri_info = None
        if raw_uri:
            uri_info = decode_nah_payment_uri(
                raw_uri, forbidden_addrs=self._forbidden_user_addrs,
                verify_sig=False, now_ts=now_ts,
                allow_loopback_http=self.cfg.allow_loopback_peers,
                local_station_url=self.cfg.public_url,
            )
            if (
                uri_info["payment_hash_hex"]
                or uri_info["invoice_sig_hex"]
                or int(uri_info["invoice_expiry"]) > 0
            ):
                if not (
                    uri_info["payment_hash_hex"]
                    and uri_info["invoice_sig_hex"]
                    and int(uri_info["invoice_expiry"]) > 0
                    and (int(uri_info["amount_nah"]) > 0 or has_explicit_amt)
                ):
                    raise ValueError(
                        "Locked-payment QR code is missing amount, lock ID, expiry, or signature"
                    )

        raw_rail = str(q.get("rail") or "").strip().upper()
        if raw_rail in ("", "AUTO") and uri_info is not None and uri_info["preferred_rail"] not in ("", "AUTO"):
            raw_rail = uri_info["preferred_rail"]
        rail_req = raw_rail or "AUTO"
        if rail_req not in _SUPPORTED_QUOTE_RAILS:
            raise ValueError(f"Unsupported payment rail '{rail_req}'")

        sender_addr = parse_optional_user_p2tr(
            q.get("sender_address") or q.get("user_address"),
            self._forbidden_user_addrs, field_name="Sender address",
        )
        raw_cid = str(q.get("channel_id") or "").strip()
        channel_id = parse_strict_hex(raw_cid, 16, "2-of-2 account ID").hex() if raw_cid else ""

        recip_raw = q.get("recipient_address") or (uri_info["recipient_address"] if uri_info else "")
        recip_addr = parse_optional_user_p2tr(
            recip_raw, self._forbidden_user_addrs, field_name="Recipient address"
        )
        raw_rcid = str(q.get("recipient_channel_id") or (uri_info["recipient_channel_id"] if uri_info else "") or "").strip()
        recip_ch_id = parse_strict_hex(raw_rcid, 16, "Recipient 2-of-2 account ID").hex() if raw_rcid else ""

        raw_dest = str(
            q.get("dest_station_url") or q.get("station_url")
            or (uri_info["station_url"] if uri_info else "") or ""
        ).strip()
        dest_url = (
            normalize_peer_station_url(raw_dest, allow_loopback_http=self.cfg.allow_loopback_peers)
            if raw_dest else ""
        )
        if dest_url and dest_url == self.cfg.public_url:
            dest_url = ""

        bridge_addr = parse_optional_user_p2tr(
            q.get("bridge_address"), self._forbidden_user_addrs, field_name="Connector address"
        )
        raw_grant = q.get("station_inbound_nah")
        has_explicit_grant = raw_grant not in (None, "")
        grant_nah = (
            parse_strict_int(raw_grant, "Requested receiving room", 0, MAX_CIRCULATING_NAHS)
            if has_explicit_grant else 0
        )
        u_in_cnt = parse_strict_int(
            q.get("user_input_count", 1), "Wallet coin count", 1, MAX_USER_SAT_INPUTS_PER_WITHDRAW
        )

        raw_ph = str(q.get("payment_hash_hex") or (uri_info["payment_hash_hex"] if uri_info else "") or "").strip()
        ph_hex = parse_strict_hex(raw_ph, 32, "Payment lock ID").hex() if raw_ph else ""
        inv_exp = q.get("invoice_expiry") if q.get("invoice_expiry") not in (None, "") else (uri_info["invoice_expiry"] if uri_info else 0)
        inv_sig = str(q.get("invoice_sig_hex") or (uri_info["invoice_sig_hex"] if uri_info else "") or "").strip().lower()

        _, half_hr_rate, _ = self.node.feerates()
        _, btc_tip = self.node.live_tips()
        relay_fl = self.cfg.relay_feerate_floor()
        lock_sec = self._prep_lock_seconds()

        with self.db.read_cursor() as rcur:
            eff_v = self.db.effective_vault_nah(rcur, now_ts, lock_sec)
            tot_l = self.db.total_pocket_liabilities(rcur)
            free_vault_nah = max(0, eff_v - tot_l)

            ch_row = None
            if channel_id:
                r_ch = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (channel_id,)).fetchone()
                if r_ch is None:
                    raise ValueError("2-of-2 account not found")
                ch_row = dict(r_ch)
                if not sender_addr:
                    sender_addr = ch_row["user_address"]
            elif sender_addr and rail_req in ("AUTO", "CHANNEL_TO_POCKET", "HTLC_CHANNEL_TO_CHANNEL", "HTLC_CHANNEL_TO_POCKET", "BRIDGE_HTLC_SEND", "COOP_CLOSE"):
                r_best = rcur.execute(
                    "SELECT * FROM channels WHERE user_address = ? AND status = 'ACTIVE' "
                    "AND htlc_amount_nah = 0 ORDER BY user_nah DESC LIMIT 1",
                    (sender_addr,),
                ).fetchone()
                if r_best is not None:
                    ch_row = dict(r_best)

            p_row = (
                rcur.execute("SELECT * FROM pockets WHERE address = ?", (sender_addr,)).fetchone()
                if sender_addr else None
            )
            p_bal = int(p_row["nah_balance"]) if p_row is not None else 0
            has_inflight_w = bool(
                sender_addr and rcur.execute(
                    "SELECT 1 FROM pending_withdrawals WHERE user_address = ? AND status IN ('PREPARED', 'BROADCASTING') LIMIT 1",
                    (sender_addr,),
                ).fetchone()
            )
            p_cd_rem = max(0, int(p_row["cooldown_until"]) - now_ts) if p_row is not None else 0
            w_cd_rem = max(
                p_cd_rem,
                (max(0, int(p_row["withdraw_cooldown_until"]) - now_ts) if p_row is not None else 0),
            )

            probe_amt = (
                parsed_explicit_amt if has_explicit_amt
                else (int(uri_info["amount_nah"]) if (uri_info is not None and int(uri_info["amount_nah"]) > 0) else int(self.cfg.min_transfer_nah))
            )

            # Smart AUTO rail resolution
            if rail_req == "AUTO":
                if dest_url:
                    rail_u = "BRIDGE_HTLC_SEND"
                elif recip_ch_id:
                    can_ch = bool(ch_row is not None and ch_row["status"] == "ACTIVE" and int(ch_row["user_nah"]) >= probe_amt and recip_ch_id != ch_row["channel_id"])
                    rail_u = "HTLC_CHANNEL_TO_CHANNEL" if (bool(channel_id) or (can_ch and p_bal < probe_amt)) else "POCKET_TO_HTLC_CHANNEL"
                elif ph_hex:
                    can_ch = bool(ch_row is not None and ch_row["status"] == "ACTIVE" and int(ch_row["user_nah"]) >= probe_amt)
                    rail_u = "HTLC_CHANNEL_TO_POCKET" if (bool(channel_id) or (can_ch and p_bal < probe_amt)) else "POCKET_TO_HTLC_POCKET"
                elif sender_addr and recip_addr and sender_addr == recip_addr:
                    rail_u = "POCKET_TO_CHANNEL" if channel_id else "POCKET_WITHDRAW"
                else:
                    can_ch = bool(ch_row is not None and ch_row["status"] == "ACTIVE" and int(ch_row["user_nah"]) >= probe_amt)
                    rail_u = "CHANNEL_TO_POCKET" if (bool(channel_id) or (can_ch and p_bal < probe_amt)) else "POCKET_PAY"
            else:
                rail_u = rail_req

            if has_explicit_amt:
                amount_nah = parsed_explicit_amt
            elif uri_info is not None and int(uri_info["amount_nah"]) > 0:
                amount_nah = int(uri_info["amount_nah"])
            else:
                amount_nah = self._default_quote_amount_for_rail(rail_u, ch_row=ch_row)

            hash_already_used = False
            if ph_hex and rail_u in _HTLC_QUOTE_RAILS:
                try:
                    self.db.assert_hash_available_ro(rcur, ph_hex)
                except ValueError:
                    hash_already_used = True

            op_fee_nah, br_fee_nah, miner_sats, st_fee_sats, cov_sats = 0, 0, 0, 0, 0
            est_vsize = 0
            rec_cltv = 0
            sel_bridge = None
            req_invoice = False
            inv_verified = False
            sender_ready = True
            ready_note = "Ready to confirm."

            def _verify_quote_invoice(rcid_for_inv, pubkey_hex_for_inv, remote_url=""):
                nonlocal inv_verified, sender_ready, ready_note
                try:
                    verify_recipient_htlc_invoice_payload(
                        {"invoice_expiry": inv_exp, "invoice_sig_hex": inv_sig},
                        rcid_for_inv, amount_nah, ph_hex, pubkey_hex_for_inv,
                        now_ts=now_ts, station_url=remote_url,
                        local_station_url=("" if remote_url else self.cfg.public_url),
                        allow_loopback_http=self.cfg.allow_loopback_peers,
                    )
                    inv_verified = True
                except ValueError as exc:
                    inv_verified = False
                    if sender_ready:
                        sender_ready = False
                        ready_note = str(exc)

            def _check_quote_recipient_pocket(target_r_addr, amt_check):
                nonlocal sender_ready, ready_note
                if not sender_ready or not target_r_addr:
                    return
                try:
                    self.db.assert_recipient_pocket_can_receive_ro(
                        rcur, target_r_addr, max(1, int(amt_check)), self.cfg
                    )
                except ValueError as exc:
                    sender_ready = False
                    ready_note = f"{str(exc)}."

            # 1. Cross-Station Connector Quote (zero outbound network probes)
            if rail_u == "BRIDGE_HTLC_SEND":
                req_invoice = not bool(ph_hex and safe_nonneg_int(inv_exp) and inv_sig)
                use_ch_src = bool(channel_id or (ch_row is not None and p_bal < amount_nah and int(ch_row["user_nah"]) >= amount_nah))
                min_br_fl = min_channel_htlc_floor(self.cfg) if use_ch_src else int(self.cfg.min_transfer_nah)
                if not has_explicit_amt and (uri_info is None or int(uri_info["amount_nah"]) <= 0):
                    amount_nah = min_br_fl
                if btc_tip >= RUNE_BLOCK:
                    rec_cltv = btc_tip + BRIDGE_OUTBOUND_HTLC_CLTV_DELTA

                if amount_nah < min_br_fl:
                    sender_ready, ready_note = False, f"Minimum transfer amount is {min_br_fl:,} nah."
                elif not dest_url:
                    sender_ready, ready_note = False, "Select a destination Station URL for a cross-Station payment."
                elif not self.cfg.public_url:
                    sender_ready, ready_note = False, "This Station does not have a public HTTPS URL configured for cross-Station payments."
                elif self.db.get_verified_peer_ro(rcur, dest_url, self.cfg, now_ts) is None:
                    sender_ready, ready_note = False, "Destination Station is not verified in this Station's peer directory yet."
                else:
                    excl_cid = ch_row["channel_id"] if (use_ch_src and ch_row is not None) else ""
                    bridges = self.db.list_active_bridges_ro(
                        rcur, now_ts, source_url=self.cfg.public_url, dest_url=dest_url,
                        amount_nah=max(1, amount_nah), cfg=self.cfg, bridge_address=bridge_addr,
                        limit=8, exclude_cid=excl_cid, require_free_vault=use_ch_src,
                    )
                    viable = [b for b in bridges if not sender_addr or b["bridge_address"] != sender_addr]
                    if not viable:
                        sender_ready, ready_note = False, "No active cross-Station connector has enough receiving room for this amount."
                    else:
                        sel_bridge = viable[0]
                        br_ppm = int(sel_bridge["fee_ppm"])
                        br_fee_nah = compute_operator_fee_nah(amount_nah, br_ppm)
                        if use_ch_src and ch_row is not None:
                            loc_ppm = effective_channel_fee_ppm(ch_row, self.cfg)
                            loc_fee = compute_operator_fee_nah(amount_nah, loc_ppm)
                            op_fee_nah = loc_fee + br_fee_nah
                            if ch_row["status"] != "ACTIVE":
                                sender_ready, ready_note = False, "Select an open 2-of-2 account to send from."
                            elif int(ch_row["htlc_amount_nah"]) > 0:
                                sender_ready, ready_note = False, "Finish or cancel the pending locked payment on your 2-of-2 account first."
                            elif int(ch_row["user_nah"]) < (amount_nah + op_fee_nah):
                                sender_ready, ready_note = False, "Not enough nah in your 2-of-2 account to cover amount plus fees."
                        else:
                            bounds = self.db.compute_pocket_spendable_bounds(
                                rcur, sender_addr, p_row, self.cfg.send_fee_ppm, self.cfg, bridge_fee_ppm=br_ppm
                            )
                            _, _, gf_tot = compute_grandfathered_send_fee_nah(
                                amount_nah, bounds["locked_send_fee_ppm"], bounds["grandfathered_nah"],
                                self.cfg.send_fee_ppm, bridge_fee_ppm=br_ppm,
                            )
                            op_fee_nah = int(bounds["full_sweep_fee_nah"]) if (amount_nah == int(bounds["full_sweep_send_nah"]) and amount_nah > 0) else gf_tot
                            if sender_addr:
                                if p_cd_rem > 0:
                                    sender_ready, ready_note = False, f"Account cooldown active ({p_cd_rem}s remaining) — wait a moment and try again."
                                elif has_inflight_w:
                                    sender_ready, ready_note = False, "A Bitcoin withdrawal is already in progress for your Pocket — finish or cancel it first."
                                elif amount_nah > int(bounds["max_spendable_send_nah"]):
                                    sender_ready = False
                                    ready_note = _format_pocket_balance_gap_note(
                                        p_bal, amount_nah + op_fee_nah, int(self.cfg.min_pocket_balance_nah), bounds
                                    )

                if not req_invoice and recip_addr and amount_nah > 0 and dest_url:
                    _verify_quote_invoice(
                        recip_ch_id, decode_p2tr_address(recip_addr).hex(), remote_url=dest_url
                    )

            # 2. Pocket Instant & Local Pocket Locked-Payment Rails
            elif rail_u in ("POCKET_PAY", "POCKET_TO_HTLC_CHANNEL", "POCKET_TO_HTLC_POCKET", "POCKET_TO_CHANNEL"):
                bounds = self.db.compute_pocket_spendable_bounds(
                    rcur, sender_addr, p_row, self.cfg.send_fee_ppm, self.cfg
                )
                if rail_u == "POCKET_TO_CHANNEL":
                    op_fee_nah = 0
                    if ch_row is None or ch_row["status"] != "ACTIVE":
                        sender_ready, ready_note = False, "Select an open 2-of-2 account to refill."
                    elif int(ch_row["htlc_amount_nah"]) > 0:
                        sender_ready, ready_note = False, "Finish or cancel the pending locked payment on your 2-of-2 account before refilling."
                    else:
                        room = max(0, int(ch_row["station_nah"]) - self.db.inbound_reserved_nah(rcur, ch_row["channel_id"]))
                        if amount_nah > room:
                            sender_ready, ready_note = False, f"Not enough receiving room on your 2-of-2 account ({room:,} nah available)."
                else:
                    _, _, gf_tot = compute_grandfathered_send_fee_nah(
                        amount_nah, bounds["locked_send_fee_ppm"], bounds["grandfathered_nah"], self.cfg.send_fee_ppm
                    )
                    op_fee_nah = int(bounds["full_sweep_fee_nah"]) if (amount_nah == int(bounds["full_sweep_send_nah"]) and amount_nah > 0) else gf_tot

                min_req_fl = min_channel_htlc_floor(self.cfg) if rail_u == "POCKET_TO_HTLC_CHANNEL" else int(self.cfg.min_transfer_nah)
                if amount_nah < min_req_fl:
                    sender_ready, ready_note = False, f"Minimum transfer amount is {min_req_fl:,} nah."
                elif rail_u in ("POCKET_PAY", "POCKET_TO_HTLC_POCKET") and sender_addr and recip_addr and sender_addr == recip_addr:
                    sender_ready, ready_note = False, "Sender and recipient must be different wallet addresses."
                elif sender_addr and sender_ready:
                    rem_p = p_bal - (amount_nah + op_fee_nah)
                    if p_cd_rem > 0:
                        sender_ready, ready_note = False, f"Account cooldown active ({p_cd_rem}s remaining) — wait a moment and try again."
                    elif has_inflight_w:
                        sender_ready, ready_note = False, "A Bitcoin withdrawal is already in progress for your Pocket — finish or cancel it first."
                    elif rem_p < 0 or (0 < rem_p < int(self.cfg.min_pocket_balance_nah)) or (rem_p == 0 and bounds["sub_floor_inbound_htlc_hold"]):
                        sender_ready = False
                        ready_note = _format_pocket_balance_gap_note(
                            p_bal, amount_nah + op_fee_nah, int(self.cfg.min_pocket_balance_nah), bounds
                        )

                if rail_u in ("POCKET_PAY", "POCKET_TO_HTLC_POCKET") and recip_addr:
                    _check_quote_recipient_pocket(recip_addr, amount_nah)

                if rail_u in ("POCKET_TO_HTLC_CHANNEL", "POCKET_TO_HTLC_POCKET"):
                    req_invoice = not bool(ph_hex and safe_nonneg_int(inv_exp) and inv_sig)
                    if btc_tip >= RUNE_BLOCK:
                        rec_cltv = btc_tip + (
                            OUTBOUND_HTLC_CLTV_DELTA
                            if rail_u == "POCKET_TO_HTLC_CHANNEL"
                            else INBOUND_HTLC_CLTV_DELTA
                        )
                    rch_pub = ""
                    if rail_u == "POCKET_TO_HTLC_CHANNEL":
                        if not recip_ch_id:
                            sender_ready, ready_note = False, "Recipient 2-of-2 account ID is required."
                        else:
                            rch = rcur.execute("SELECT user_pubkey, status, station_nah FROM channels WHERE channel_id = ?", (recip_ch_id,)).fetchone()
                            if rch is None or rch["status"] != "ACTIVE":
                                sender_ready, ready_note = False, "Recipient 2-of-2 account is not open."
                            elif (int(rch["station_nah"]) - self.db.inbound_reserved_nah(rcur, recip_ch_id)) < amount_nah:
                                sender_ready, ready_note = False, "Not enough free receiving room on recipient 2-of-2 account."
                            else:
                                rch_pub = rch["user_pubkey"]
                    elif recip_addr:
                        rch_pub = decode_p2tr_address(recip_addr).hex()

                    if not req_invoice and rch_pub and amount_nah > 0:
                        _verify_quote_invoice(
                            (recip_ch_id if rail_u == "POCKET_TO_HTLC_CHANNEL" else ""),
                            rch_pub,
                        )

            # 3. 2-of-2 Account Instant & Local Locked-Payment Rails
            elif rail_u in ("CHANNEL_TO_POCKET", "HTLC_CHANNEL_TO_CHANNEL", "HTLC_CHANNEL_TO_POCKET"):
                eff_ppm = effective_channel_fee_ppm(ch_row, self.cfg)
                op_fee_nah = compute_operator_fee_nah(amount_nah, eff_ppm)
                min_req_fl = min_channel_htlc_floor(self.cfg) if rail_u in _HTLC_QUOTE_RAILS else int(self.cfg.min_transfer_nah)
                if amount_nah < min_req_fl:
                    sender_ready, ready_note = False, f"Minimum transfer amount is {min_req_fl:,} nah."
                elif ch_row is None or ch_row["status"] != "ACTIVE":
                    sender_ready, ready_note = False, "Select an open 2-of-2 account to send from."
                elif int(ch_row["htlc_amount_nah"]) > 0:
                    sender_ready, ready_note = False, "Finish or cancel the pending locked payment on your 2-of-2 account first."
                elif int(ch_row["user_nah"]) < (amount_nah + op_fee_nah):
                    sender_ready, ready_note = False, "Not enough nah in your 2-of-2 account to cover amount plus fee."

                if sender_ready and rail_u in ("CHANNEL_TO_POCKET", "HTLC_CHANNEL_TO_POCKET") and amount_nah > free_vault_nah:
                    sender_ready = False
                    ready_note = (
                        f"Station Vault free nah ({free_vault_nah:,} nah) is temporarily below "
                        f"{amount_nah:,} nah — try a smaller amount or wait for settlements."
                    )

                if rail_u in ("CHANNEL_TO_POCKET", "HTLC_CHANNEL_TO_POCKET") and recip_addr:
                    if rail_u == "HTLC_CHANNEL_TO_POCKET" and sender_addr and sender_addr == recip_addr:
                        sender_ready, ready_note = False, "Sender and recipient must be different wallet addresses."
                    else:
                        _check_quote_recipient_pocket(recip_addr, amount_nah)

                if rail_u in ("HTLC_CHANNEL_TO_CHANNEL", "HTLC_CHANNEL_TO_POCKET"):
                    req_invoice = not bool(ph_hex and safe_nonneg_int(inv_exp) and inv_sig)
                    if btc_tip >= RUNE_BLOCK:
                        rec_cltv = btc_tip + OUTBOUND_HTLC_CLTV_DELTA
                    rch_pub = ""
                    if rail_u == "HTLC_CHANNEL_TO_CHANNEL":
                        if not recip_ch_id:
                            sender_ready, ready_note = False, "Recipient 2-of-2 account ID is required."
                        elif ch_row is not None and recip_ch_id == ch_row["channel_id"]:
                            sender_ready, ready_note = False, "Sender and recipient 2-of-2 accounts must be different."
                        else:
                            rch = rcur.execute("SELECT user_pubkey, status, station_nah FROM channels WHERE channel_id = ?", (recip_ch_id,)).fetchone()
                            if rch is None or rch["status"] != "ACTIVE":
                                sender_ready, ready_note = False, "Recipient 2-of-2 account is not open."
                            elif (int(rch["station_nah"]) - self.db.inbound_reserved_nah(rcur, recip_ch_id)) < amount_nah:
                                sender_ready, ready_note = False, "Not enough free receiving room on recipient 2-of-2 account."
                            else:
                                rch_pub = rch["user_pubkey"]
                    elif recip_addr:
                        rch_pub = decode_p2tr_address(recip_addr).hex()

                    if not req_invoice and rch_pub and amount_nah > 0:
                        _verify_quote_invoice(
                            (recip_ch_id if rail_u == "HTLC_CHANNEL_TO_CHANNEL" else ""),
                            rch_pub,
                        )

            # 4. Standard User-Paid Bitcoin Withdrawal (carrier-accretion-aware vsize)
            elif rail_u == "POCKET_WITHDRAW":
                v_list = self._select_withdraw_vault_packets(rcur, max(1, amount_nah), now_ts)
                v_cnt = max(1, len(v_list))
                st_fee_sats = resolve_effective_pocket_exit_sats(
                    self.cfg.l1_exit_fee_sats,
                    (p_row["locked_exit_fee_sats"] if p_row is not None else self.cfg.l1_exit_fee_sats),
                    p_bal,
                    grandfathered_nah=(p_row["grandfathered_nah"] if p_row is not None else 0),
                    withdraw_amount_nah=amount_nah,
                )
                peel_min = self._carrier_peel_threshold_sats(rcur, now_ts)
                peel_out = will_ceremony_peel_sats(
                    "POCKET_WITHDRAW", v_list, target_nah=amount_nah,
                    station_fee_sats=st_fee_sats, peel_threshold_sats=peel_min,
                )
                est = estimate_l1_ceremony_fee_quote(
                    "POCKET_WITHDRAW", half_hr_rate, vault_input_count=v_cnt,
                    user_input_count=u_in_cnt, min_relay_feerate=relay_fl,
                    peel_sat_output=peel_out,
                )
                est_vsize = int(est["estimated_vsize"])
                miner_sats = int(est["recommended_fee_sats"])
                if amount_nah < int(self.cfg.min_l1_withdraw_nah):
                    sender_ready, ready_note = False, f"Minimum Bitcoin withdrawal is {self.cfg.min_l1_withdraw_nah:,} nah."
                elif sender_addr and w_cd_rem > 0:
                    sender_ready, ready_note = False, f"Account cooldown active ({w_cd_rem}s remaining) — wait a moment and try again."
                elif sender_addr and has_inflight_w:
                    sender_ready, ready_note = False, "A Bitcoin withdrawal is already in progress for your Pocket — finish or cancel it first."
                elif not v_list or sum(int(v["nah_amount"]) for v in v_list) < amount_nah:
                    sender_ready, ready_note = False, "Station Vault coins are busy in the current Bitcoin block — try again shortly."
                elif sender_addr:
                    bounds = self.db.compute_pocket_spendable_bounds(
                        rcur, sender_addr, p_row, 0, self.cfg
                    )
                    rem_p = p_bal - amount_nah
                    if rem_p < 0 or (0 < rem_p < int(self.cfg.min_pocket_balance_nah)) or (rem_p == 0 and bounds["sub_floor_inbound_htlc_hold"]):
                        sender_ready = False
                        ready_note = _format_pocket_balance_gap_note(
                            p_bal, amount_nah, int(self.cfg.min_pocket_balance_nah), bounds
                        )

            # 5. 1-Round Zero-BTC Withdrawal (exact unsigned fee & public-bond-safe)
            elif rail_u == "SPONSORED_WITHDRAW":
                base_ksat = self._sponsored_base_ksat()
                v_list = self._select_withdraw_vault_packets(rcur, max(1, amount_nah), now_ts)
                free_sats = self._query_free_sponsored_sats(rcur, now_ts)
                usable_sats = sum(int(s["sats_value"]) for s in free_sats)
                tot_bond_sats = self.db.confirmed_vault_bond_sats(rcur) if self.cfg.public_url else None
                min_bond_sats = int(self.cfg.min_peer_bond_sats) if self.cfg.public_url else 0
                prot_floor = self._protected_sat_floor()
                sat_pick = select_sponsored_sat_inputs(
                    free_sats, v_list, half_hr_rate,
                    min_relay_feerate=relay_fl, protected_sat_floor=prot_floor,
                    total_vault_bond_sats=tot_bond_sats, min_peer_bond_sats=min_bond_sats,
                )
                has_v_cov = bool(v_list and amount_nah > 0 and sum(int(v["nah_amount"]) for v in v_list) >= amount_nah)
                exact_fit_ok = True
                exact_est = (
                    estimate_exact_sponsored_withdraw_fee_sats(
                        v_list, sat_pick, self.vault_pubkey32, amount_nah, half_hr_rate,
                        usable_sats=usable_sats, protected_sat_floor=prot_floor,
                        total_vault_bond_sats=tot_bond_sats, min_peer_bond_sats=min_bond_sats,
                        min_relay_feerate=relay_fl,
                    )
                    if (has_v_cov and sat_pick) else None
                )
                if exact_est is not None:
                    est_vsize = int(exact_est["estimated_vsize"])
                    rec_miner_fee = int(exact_est["recommended_fee_sats"])
                else:
                    if has_v_cov and sat_pick:
                        exact_fit_ok = False
                    est = estimate_l1_ceremony_fee_quote(
                        "SPONSORED_WITHDRAW", half_hr_rate,
                        vault_input_count=max(1, len(v_list)),
                        user_input_count=max(1, len(sat_pick)),
                        min_relay_feerate=relay_fl,
                    )
                    est_vsize = int(est["estimated_vsize"])
                    rec_miner_fee = int(est["recommended_fee_sats"])

                eff_exit = resolve_effective_pocket_exit_sats(
                    self.cfg.l1_exit_fee_sats,
                    (p_row["locked_exit_fee_sats"] if p_row is not None else self.cfg.l1_exit_fee_sats),
                    p_bal,
                    grandfathered_nah=(p_row["grandfathered_nah"] if p_row is not None else 0),
                    withdraw_amount_nah=amount_nah,
                )
                surge_bps = self.db.get_decayed_surge_bps(rcur, now_ts)
                picked_sats = sum(int(s["sats_value"]) for s in sat_pick) if sat_pick else 0
                sp_q = compute_sponsored_exit_quote(
                    rec_miner_fee, eff_exit, base_ksat,
                    usable_sats, prot_floor,
                    surge_bps=surge_bps, picked_sats=(picked_sats if sat_pick else 0),
                    total_vault_bond_sats=tot_bond_sats, min_peer_bond_sats=min_bond_sats,
                )
                op_fee_nah = int(sp_q["sponsored_fee_nah"])
                cov_sats = int(sp_q["sponsored_sats_total"])

                bounds = self.db.compute_pocket_spendable_bounds(
                    rcur, sender_addr, p_row, self.cfg.send_fee_ppm, self.cfg
                )
                if sender_addr and not bounds["sub_floor_inbound_htlc_hold"]:
                    rem_after = p_bal - (amount_nah + op_fee_nah)
                    if 0 < rem_after <= 2:
                        op_fee_nah = p_bal - amount_nah

                if base_ksat <= 0:
                    sender_ready, ready_note = False, "Zero-BTC withdrawals are turned off on this Station."
                elif float(half_hr_rate) > float(self.cfg.sponsored_max_feerate):
                    sender_ready, ready_note = False, "Bitcoin network fees are temporarily above this Station's zero-BTC withdrawal limit."
                elif amount_nah < int(self.cfg.min_l1_withdraw_nah):
                    sender_ready, ready_note = False, f"Minimum Bitcoin withdrawal is {self.cfg.min_l1_withdraw_nah:,} nah."
                elif sender_addr and w_cd_rem > 0:
                    sender_ready, ready_note = False, f"Account cooldown active ({w_cd_rem}s remaining) — wait a moment and try again."
                elif sender_addr and has_inflight_w:
                    sender_ready, ready_note = False, "A Bitcoin withdrawal is already in progress for your Pocket — finish or cancel it first."
                elif not sp_q["available"] or not sat_pick or not exact_fit_ok:
                    sender_ready, ready_note = False, "Not enough spare BTC fee sats for a zero-BTC withdrawal right now."
                elif not v_list or sum(int(v["nah_amount"]) for v in v_list) < amount_nah:
                    sender_ready, ready_note = False, "Station Vault coins are busy in the current Bitcoin block — try again shortly."
                elif sender_addr:
                    rem_p = p_bal - (amount_nah + op_fee_nah)
                    if rem_p < 0 or (0 < rem_p < int(self.cfg.min_pocket_balance_nah)) or (rem_p == 0 and bounds["sub_floor_inbound_htlc_hold"]):
                        sender_ready = False
                        ready_note = _format_pocket_balance_gap_note(
                            p_bal, amount_nah + op_fee_nah, int(self.cfg.min_pocket_balance_nah), bounds
                        )

            # 6. Receiving-Room Open, Single Open, Deposit, Mutual Close & Refund Ceremonies
            elif rail_u == "DUAL_OPEN":
                eff_grant = grant_nah if has_explicit_grant else int(self.cfg.min_inbound_grant_nahs)
                probe_grant = max(1, min(eff_grant, int(self.cfg.max_inbound_grant_nahs)))
                v_list = self._select_dual_open_vault_packets(rcur, eff_grant, now_ts)
                st_fee_sats = int(self.cfg.dual_open_fee_sats)
                peel_min = self._carrier_peel_threshold_sats(rcur, now_ts)
                peel_out = will_ceremony_peel_sats(
                    "DUAL_OPEN", v_list, target_nah=probe_grant,
                    station_fee_sats=st_fee_sats, peel_threshold_sats=peel_min,
                )
                est = estimate_l1_ceremony_fee_quote(
                    "DUAL_OPEN", half_hr_rate, vault_input_count=max(1, len(v_list)),
                    user_input_count=u_in_cnt, min_relay_feerate=relay_fl,
                    peel_sat_output=peel_out,
                )
                est_vsize = int(est["estimated_vsize"])
                miner_sats = int(est["recommended_fee_sats"])
                inflow_hold = self.db.unclaimed_inflow_hold_nah(rcur, now_ts)
                v_cnt = max(1, self.db.count_effective_vault_packets_ro(rcur))
                hr = compute_por_lease_headroom_nah(
                    max(0, eff_v - inflow_hold), tot_l, self.cfg.min_por_reserve_bps, v_cnt
                )
                user_dep_nah = amount_nah if has_explicit_amt else 0
                ch_cnt, ch_sum = (
                    self.db.address_channel_usage(rcur, sender_addr, now_ts, dual_lock_sec=lock_sec)
                    if sender_addr else (0, 0)
                )
                if self.db.is_restore_hold_active(rcur, now_ts):
                    sender_ready, ready_note = False, "Opening accounts with upfront receiving room is paused during the 24-hour post-restore safety check."
                elif eff_grant < int(self.cfg.min_inbound_grant_nahs):
                    sender_ready, ready_note = False, f"Minimum upfront receiving room is {self.cfg.min_inbound_grant_nahs:,} nah."
                elif eff_grant > int(self.cfg.max_inbound_grant_nahs):
                    sender_ready, ready_note = False, f"Maximum upfront receiving room per account is {self.cfg.max_inbound_grant_nahs:,} nah."
                elif (user_dep_nah + eff_grant + ch_sum) > int(self.cfg.max_channel_nahs):
                    sender_ready, ready_note = False, f"2-of-2 account total exceeds this Station's account limit ({self.cfg.max_channel_nahs:,} nah)."
                elif sender_addr and ch_cnt >= int(self.cfg.max_active_user_channels):
                    sender_ready, ready_note = False, f"Maximum active 2-of-2 accounts ({self.cfg.max_active_user_channels}) reached for this wallet."
                elif sender_addr and w_cd_rem > 0:
                    sender_ready, ready_note = False, f"Account cooldown active ({w_cd_rem}s remaining) — wait a moment and try again."
                elif self.cfg.public_url and (eff_v - eff_grant) < int(self.cfg.min_peer_bond_nahs):
                    sender_ready, ready_note = False, "Requested receiving room would dip this public Station below its minimum directory Vault bond."
                elif eff_grant > int(hr["max_single_grant_nahs"]):
                    sender_ready, ready_note = False, "Requested receiving room exceeds current available Vault pool."
                elif not v_list or sum(int(v["nah_amount"]) for v in v_list) < eff_grant:
                    sender_ready, ready_note = False, "Station Vault coins are busy in the current Bitcoin block — try again shortly."

            elif rail_u == "COOP_CLOSE":
                st_nah_here = int(ch_row["station_nah"]) if ch_row is not None else 1
                has_st = bool(st_nah_here > 0)
                st_fee_sats = effective_channel_close_fee_sats(ch_row, self.cfg)
                peel_min = self._carrier_peel_threshold_sats(rcur, now_ts)
                peel_out = will_ceremony_peel_sats(
                    "COOP_CLOSE", target_nah=st_nah_here,
                    station_fee_sats=st_fee_sats, peel_threshold_sats=peel_min,
                )
                est = estimate_l1_ceremony_fee_quote(
                    "COOP_CLOSE", half_hr_rate, has_station_nah=has_st,
                    station_fee_sats=st_fee_sats, min_relay_feerate=relay_fl,
                    peel_sat_output=peel_out,
                )
                est_vsize = int(est["estimated_vsize"])
                miner_sats = int(est["recommended_fee_sats"])
                is_coop_rbf = bool(
                    ch_row is not None
                    and ch_row["status"] in ("CLOSING_MEMPOOL", "CLOSING")
                    and ch_row["closing_holder"] == "COOP"
                )
                if is_coop_rbf and int(ch_row["closing_last_fee_sats"]) > 0:
                    miner_sats = max(miner_sats, int(ch_row["closing_last_fee_sats"]) + BIP125_MIN_RBF_DELTA)

                if ch_row is None and (sender_addr or channel_id):
                    sender_ready, ready_note = False, "No open 2-of-2 account found for this wallet."
                elif ch_row is not None:
                    if ch_row["status"] == "STALE_BACKUP_HOLD":
                        sender_ready, ready_note = False, "This 2-of-2 account is paused after a Station backup restore — withdraw directly on Bitcoin using your saved recovery file."
                    elif ch_row["status"] != "ACTIVE" and not is_coop_rbf:
                        sender_ready, ready_note = False, "Mutual close is only available on open 2-of-2 accounts."
                    elif int(ch_row["htlc_amount_nah"]) > 0:
                        sender_ready, ready_note = False, "Finish or cancel the pending locked payment before closing."
                    else:
                        u_nah_here = int(ch_row["user_nah"])
                        f_sats_here = int(ch_row["funding_sats"])
                        st_nah_sats = INTERNAL_CARRIER_SATS if st_nah_here > 0 else 0
                        eff_st_sats = st_fee_sats if st_fee_sats >= INTERNAL_CARRIER_SATS else 0
                        min_u_sats = EXTERNAL_CARRIER_SATS if (u_nah_here > 0 or st_nah_here == 0) else 0
                        req_total_sats = miner_sats + st_nah_sats + eff_st_sats + min_u_sats
                        if f_sats_here < req_total_sats:
                            sender_ready = False
                            ready_note = (
                                f"Account BTC deposit ({f_sats_here:,} sats) does not cover current close network fee "
                                f"and minimum payout floor ({req_total_sats:,} sats) — wait for lower Bitcoin network fees."
                            )

            else:
                # SINGLE_OPEN, POCKET_DEPOSIT, or REFUND
                est = estimate_l1_ceremony_fee_quote(
                    rail_u, half_hr_rate, user_input_count=u_in_cnt, min_relay_feerate=relay_fl
                )
                est_vsize = int(est["estimated_vsize"])
                miner_sats = int(est["recommended_fee_sats"])
                if rail_u == "SINGLE_OPEN":
                    ch_cnt, ch_sum = (
                        self.db.address_channel_usage(rcur, sender_addr, now_ts, dual_lock_sec=lock_sec)
                        if sender_addr else (0, 0)
                    )
                    if amount_nah < int(self.cfg.min_transfer_nah):
                        sender_ready, ready_note = False, f"Minimum 2-of-2 account deposit is {self.cfg.min_transfer_nah:,} nah."
                    elif sender_addr and ch_cnt >= int(self.cfg.max_active_user_channels):
                        sender_ready, ready_note = False, f"Maximum active 2-of-2 accounts ({self.cfg.max_active_user_channels}) reached for this wallet."
                    elif (amount_nah + ch_sum) > int(self.cfg.max_channel_nahs):
                        sender_ready, ready_note = False, f"2-of-2 account total exceeds this Station's account limit ({self.cfg.max_channel_nahs:,} nah)."
                elif rail_u == "POCKET_DEPOSIT" and amount_nah < 1:
                    sender_ready, ready_note = False, "Minimum Pocket deposit is 1 nah."
                elif rail_u == "REFUND":
                    ref_op = ""
                    ref_f_addr = ""
                    if ch_row is not None:
                        ref_op = f"{str(ch_row['funding_txid']).lower()}:{int(ch_row['funding_vout'])}"
                        ref_f_addr = str(ch_row["funding_address"] or "").strip().lower()
                        if int(ch_row["inbound_grant_nah"]) > 0:
                            sender_ready, ready_note = False, "Accounts opened with Station receiving room cannot use single-deposit refunds."
                        elif ch_row["status"] not in ("PRESIGNED", "CONFIRMING_L1", "INVALID_FUNDING"):
                            sender_ready, ready_note = False, "This 2-of-2 account is already open or closing — use mutual account close instead."
                    else:
                        raw_fop = q.get("funding_outpoint") or q.get("target_id")
                        if raw_fop:
                            rtl, rvi = extract_utxo_txid_vout(raw_fop)
                            if rtl and rvi >= 0:
                                ref_op = f"{rtl}:{rvi}"
                        elif is_hex64(str(q.get("funding_txid") or "")) and safe_nonneg_int(q.get("funding_vout")) is not None:
                            rvi = int(safe_nonneg_int(q.get("funding_vout")))
                            if rvi <= 65535:
                                ref_op = f"{str(q['funding_txid']).strip().lower()}:{rvi}"
                        if sender_addr:
                            agg_q, _, _, _ = musig2_key_agg(decode_p2tr_address(sender_addr), self.channel_pubkey32)
                            ref_f_addr = encode_bech32m_p2tr(agg_q)

                    ex_ref = None
                    if ref_op:
                        if ref_f_addr:
                            ex_ref = rcur.execute(
                                "SELECT txid, parent_meta_json, fee_sats, status FROM vault_txs "
                                "WHERE vtx_id = ? AND tx_kind = 'REFUND'",
                                (compute_refund_vtx_id(ref_f_addr, ref_op),),
                            ).fetchone()
                        else:
                            ex_ref = rcur.execute(
                                "SELECT txid, parent_meta_json, fee_sats, status FROM vault_txs "
                                "WHERE tx_kind = 'REFUND' AND parent_outpoint = ? "
                                "ORDER BY updated_at DESC LIMIT 1",
                                (ref_op,),
                            ).fetchone()
                    if ex_ref is not None:
                        if ex_ref["status"] == "CONFIRMED_L1":
                            sender_ready, ready_note = False, "This 2-of-2 deposit refund is already confirmed on Bitcoin."
                        elif ex_ref["status"] != "REVERTED":
                            prev_fees = [int(ex_ref["fee_sats"])] + [
                                int(c["fee_sats"]) for c in parse_refund_candidates_json(ex_ref["parent_meta_json"])
                            ]
                            max_prev_fee = max(prev_fees) if prev_fees else 0
                            if max_prev_fee > 0:
                                miner_sats = max(miner_sats, max_prev_fee + BIP125_MIN_RBF_DELTA)

        if sender_ready and rail_u in _OFFCHAIN_PAYMENT_CAP_RAILS and amount_nah > int(self.cfg.max_payment_nahs):
            sender_ready = False
            ready_note = (
                f"Amount ({amount_nah:,} nah) exceeds this Station's single-transfer limit "
                f"({self.cfg.max_payment_nahs:,} nah) — use direct Bitcoin self-custody ({self.cfg.cold_wallet_url}) for large transfers."
            )

        if sender_ready:
            lh = self._get_worker_loop_health()
            workers_ok = bool(lh.get("workers_healthy", True))
            if eff_v < tot_l:
                sender_ready = False
                ready_note = "Station Vault reserves are temporarily paused while 1-for-1 Pocket backing reconciles."
            elif not getattr(self, "_startup_vault_synced", True):
                sender_ready = False
                ready_note = "Station is finishing its initial Bitcoin sync — try again in a few seconds."
            elif not self.is_indexer_synced():
                sender_ready = False
                ready_note = "Station is catching up with the latest Bitcoin block — try again in a few seconds."
            elif not self.is_safety_guard_healthy() or not workers_ok:
                sender_ready = False
                ready_note = "Station background Bitcoin safety watcher is refreshing — try again in a few seconds."

        if hash_already_used:
            sender_ready = False
            ready_note = "This payment request was already paid or is currently in progress — ask for a fresh QR code."
        elif sender_ready and req_invoice:
            ready_note = "Balance and route ready — requires a signed payment request from the recipient."

        out = {
            "station_version": STATION_VERSION,
            "server_unix_time": now_ts,
            "rail": rail_u,
            "amount_nah": amount_nah,
            "operator_fee_nah": op_fee_nah,
            "bridge_fee_nah": br_fee_nah,
            "total_nah": amount_nah + op_fee_nah,
            "recommended_fee_sats": miner_sats,
            "station_fee_sats": st_fee_sats,
            "total_sats": miner_sats + st_fee_sats,
            "sponsored_sats_covered": cov_sats,
            "estimated_vsize": est_vsize,
            "feerate_sat_vb": round(float(half_hr_rate), 3),
            "sender_ready": sender_ready,
            "ready_note": ready_note,
            "requires_recipient_invoice": req_invoice,
            "invoice_verified": inv_verified,
            "payment_hash_used": hash_already_used,
            "fee_summary": compute_fee_summary(
                amount_nah, op_fee_nah, miner_sats, st_fee_sats, rail_u,
                sponsored_sats_covered=cov_sats,
            ),
        }
        if rec_cltv > 0:
            out["recommended_cltv_expiry"] = rec_cltv
        if sel_bridge is not None:
            out["selected_bridge"] = sel_bridge
        if uri_info is not None:
            out["decoded_uri"] = {**uri_info, "invoice_verified": inv_verified}
        return out


__all__ = [
    "BRIDGE_ACK_LIMIT_PER_MIN", "BRIDGE_REGISTER_LIMIT_PER_MIN",
    "BridgeAndQuoteMixin", "PEER_ANNOUNCE_LIMIT_PER_MIN",
    "parse_htlc_target_and_ack_fields",
]


if __name__ == "__main__":
    print(f"nah_back_peers.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
