#!/usr/bin/env python3
"""
nah_back_peers.py (v8.0 — Peer Directory, Connectors, Routing & Zero-Probe Quotes)
Peer directory, cross-Station connector registry, deadlock-free locked-payment
route planner, and zero-probe quote engine mixin (StationPeersMixin) inherited
by StationBank:
  1. Capital-weighted peer Station directory (/peers), dual-key Schnorr peer
     announcements (/peers/announce), 4-hop L1 Vault bond + PoR/Vault-bind
     verification, 1-pass insolvency/bond-drain delisting, and HTTPS self-probe
     verification for hands-off L1 NAH1 beacons.
  2. Anti-Sybil cross-Station connector quote registration (/bridges/quote),
     active connector discovery (/bridges), and destination lock-receipt
     acceptance (/bridges/accept).
  3. Deadlock-free outbound HTLC target & CLTV budget planner across local
     Pockets, local 2-of-2 accounts, and cross-Station connectors.
  4. Zero-probe /quote engine for nah: QR URIs, off-chain Pocket/2-of-2/bridge
     transfers, and carrier-accreting or zero-BTC L1 ceremonies.
Requires Files 1..9 (keys, rules, signing, vault, pockets, storage, sync, network, accounts).
"""

import json
import time

from nah_back_keys import (
    BRIDGE_DEST_MIN_FORWARD_BLOCKS, BRIDGE_MIN_CLTV_GAP,
    BRIDGE_OUTBOUND_HTLC_CLTV_DELTA, HTLC_CHANNEL_MIN_CLTV_GAP,
    HTLC_POCKET_MIN_CLTV_GAP, INBOUND_HTLC_CLTV_DELTA,
    LOCK_ACK_MIN_CLTV_LEAD_BLOCKS, MAX_BOND_UTXO_HINTS, MAX_CIRCULATING_NAHS,
    MAX_OUTBOUND_CLTV_DELTA, MAX_VAULT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_MEMPOOL_DEPTH, OUTBOUND_HTLC_CLTV_DELTA, PROTOCOL_TAG_V,
    REORG_DEMOTED_MEMPOOL_DEPTH, STATION_VERSION, decode_p2tr_address,
    encode_bech32m_p2tr, normalize_p2tr_address, parse_strict_hex,
    parse_strict_int,
)
from nah_back_rules import (
    check_rate_limit, compute_fee_summary, compute_operator_fee_nah,
    compute_outbound_channel_htlc_min_delta, compute_pocket_send_fee_nah,
    compute_por_lease_headroom_nah, compute_sponsored_exit_quote,
    decode_nah_payment_uri, effective_channel_close_fee_sats,
    effective_channel_fee_ppm, effective_pocket_exit_fee_sats,
    enforce_channel_nah_cap, enforce_payment_nah_cap,
    evaluate_bridge_quote_window, normalize_bond_utxo_hints,
    normalize_peer_station_url, normalize_rate_limit_ip, pack_vault_input_meta,
    parse_opt_bool_flag, parse_peers_filter_amount_nah,
    parse_peers_page_params, resolve_pocket_send_fees, safe_nonneg_int,
    sanitize_log_str, sign_peer_announcement, validate_lock_ack_cltv_lead,
    validate_outbound_htlc_cltv, validate_peer_info_payload,
    verify_bridge_quote, verify_htlc_lock_ack, verify_peer_announcement,
    verify_recipient_htlc_invoice_payload, verify_user_auth_address,
)
from nah_back_signing import (
    estimate_exact_sponsored_withdraw_fee_sats,
    estimate_l1_ceremony_fee_quote, select_sponsored_sat_inputs,
    will_ceremony_peel_sats,
)
from nah_back_pockets import NOT_CONFIRMING_V_DEPOSIT_SQL
from nah_back_network import PeerHttpError
from nah_back_accounts import MAX_DUAL_OPEN_VAULT_INPUTS

PEER_ANNOUNCE_RATE_LIMIT_PER_MIN = 12


class StationPeersMixin:
    """Peer directory, cross-Station connectors, HTLC route planner & /quote engine."""

    # === 1. SELF-CANDIDATE, LIVE PEER VERIFICATION & DIRECTORY ENDPOINTS ===
    def _peer_rate_buckets(self):
        return getattr(self, "_peer_buckets", self._addr_buckets)

    def _guard_and_workers_healthy(self):
        guard = getattr(self, "guard", None)
        worker = getattr(self, "worker", None)
        guard_ok = bool(guard.is_healthy()) if (guard is not None and hasattr(guard, "is_healthy")) else True
        workers_ok = bool(worker.is_healthy()) if (worker is not None and hasattr(worker, "is_healthy")) else True
        return guard_ok, workers_ok

    def build_self_peer_candidate_ro(self, rcur, now_ts):
        """Builds this Station's capital-weighted directory entry when STATION_PUBLIC_URL is set."""
        cfg = self.cfg
        pub_u = str(cfg.public_url or "").strip()
        if not pub_u:
            return None

        eff_v = self.db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds)
        tot_l = self.db.total_pocket_liabilities(rcur)
        trusted_n = self.db.trusted_vault_nah_ro(rcur)
        bond_s = self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=True)
        free_n = max(0, min(eff_v, trusted_n) - tot_l)
        guard_ok, workers_ok = self._guard_and_workers_healthy()

        return {
            "station_url": pub_u,
            "channel_pubkey_hex": self.channel_pubkey32.hex(),
            "channel_station_address": encode_bech32m_p2tr(self.channel_pubkey32),
            "vault_address": self.vault_address,
            "send_fee_ppm": int(cfg.send_fee_ppm),
            "dual_open_fee_sats": int(cfg.effective_dual_open_fee_sats()),
            "l1_exit_fee_sats": int(effective_pocket_exit_fee_sats(cfg)),
            "free_unallocated_nahs": free_n,
            "confirmed_bond_nahs": trusted_n,
            "confirmed_bond_sats": bond_s,
            "proof_of_reserves_solvent": bool(eff_v >= tot_l),
            "indexer_synced": bool(self.node.is_indexer_synced()),
            "safety_guard_healthy": guard_ok,
            "workers_healthy": workers_ok,
            "latency_ms": 1.0,
            "fail_count": 0,
            "verified_at": int(now_ts),
        }

    def build_signed_self_announcement(self, now_ts=None):
        """Signs a dual-key peer gossip announcement when public, synced, solvent & bonded."""
        cfg = self.cfg
        pub_u = str(cfg.public_url or "").strip()
        if not pub_u or not self.node.is_indexer_synced():
            return None
        guard_ok, workers_ok = self._guard_and_workers_healthy()
        if not (guard_ok and workers_ok):
            return None

        ts = int(time.time()) if now_ts is None else int(now_ts)
        with self.db.read_cursor() as rcur:
            eff_v = self.db.effective_vault_nah(rcur, ts, cfg.prep_lock_seconds)
            tot_l = self.db.total_pocket_liabilities(rcur)
            trusted_n = self.db.trusted_vault_nah_ro(rcur)
            bond_s = self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=True)
            if (
                eff_v < tot_l
                or trusted_n < max(int(cfg.min_peer_bond_nahs), tot_l)
                or bond_s < int(cfg.min_peer_bond_sats)
            ):
                return None
            free_n = max(0, min(eff_v, trusted_n) - tot_l)
            u_sats = self.db.usable_vault_sats(rcur, ts)
            hints = self.db.query_bond_utxo_hints(rcur)

        return sign_peer_announcement(
            pub_u, self._channel_priv32, self._vault_priv32,
            int(cfg.send_fee_ppm), int(effective_pocket_exit_fee_sats(cfg)),
            free_n, usable_sats=u_sats,
            dual_open_fee_sats=int(cfg.effective_dual_open_fee_sats()),
            timestamp=ts, bond_utxo_hints=hints,
            allow_loopback_http=cfg.allow_loopback_peers,
        )

    def verify_self_public_info_reachable(self):
        """Self-verifies STATION_PUBLIC_URL/station/v1/info over HTTPS before broadcasting an L1 NAH1 beacon."""
        cfg = self.cfg
        pub_u = str(cfg.public_url or "").strip()
        if not pub_u:
            return False, "STATION_PUBLIC_URL is empty"
        try:
            norm_u = normalize_peer_station_url(pub_u, allow_loopback_http=cfg.allow_loopback_peers)
            info, _ = self.node.fetch_peer_json(norm_u, "/station/v1/info")
        except (ValueError, PeerHttpError) as exc:
            return False, sanitize_log_str(exc, 120)

        if not isinstance(info, dict):
            return False, "Public /station/v1/info did not return a JSON object"
        if str(info.get("channel_station_pubkey") or "").strip().lower() != self.channel_pubkey32.hex():
            return False, "Public URL /station/v1/info account key does not match this Station"
        if str(info.get("vault_address") or "").strip().lower() != self.vault_address:
            return False, "Public URL /station/v1/info Vault address does not match this Station"
        if not bool(info.get("proof_of_reserves_solvent", False)):
            return False, "Public URL reports Vault reserve deficit"
        return True, ""

    def probe_and_verify_peer_url(
        self, station_url, *, bond_utxo_hints=(), is_signed_announce=False,
        announce_fields=None, raise_on_error=False,
    ):
        """Probes a peer Station's /info, audits its 4-hop L1 Vault bond & updates peer_stations."""
        cfg = self.cfg
        norm_u = normalize_peer_station_url(
            station_url, allow_loopback_http=cfg.allow_loopback_peers
        )
        if cfg.public_url and norm_u == cfg.public_url:
            if raise_on_error:
                raise ValueError("Station cannot register itself as a remote peer")
            return {"verified": False, "station_url": norm_u, "error": "self"}

        now_ts = int(time.time())
        info = None
        obs_bond_n = None
        obs_bond_s = None
        mark_insolvent = False

        try:
            info, latency_ms = self.node.fetch_peer_json(norm_u, "/station/v1/info")
            if not isinstance(info, dict):
                raise ValueError("Peer Station /info returned invalid payload")
            if info.get("proof_of_reserves_solvent") is False:
                mark_insolvent = True

            raw_v_addr = str(info.get("vault_address") or "").strip()
            v_addr = normalize_p2tr_address(raw_v_addr, "Peer Vault address")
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
            if isinstance(announce_fields, dict):
                if (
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
        except (PeerHttpError, ValueError) as exc:
            with self.db.write_tx() as cur:
                self.db.record_peer_probe_failure_db(
                    cur, norm_u, int(time.time()),
                    mark_insolvent=mark_insolvent,
                    confirmed_bond_nahs=obs_bond_n,
                    confirmed_bond_sats=obs_bond_s,
                )
            if raise_on_error:
                raise ValueError(sanitize_log_str(exc, 140)) from exc
            return {
                "verified": False,
                "station_url": norm_u,
                "error": sanitize_log_str(exc, 140),
            }

    def list_peers(self, query_params=None):
        cfg = self.cfg
        lim, off = parse_peers_page_params(query_params)
        req_amt = parse_peers_filter_amount_nah(query_params)
        now_ts = int(time.time())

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
        cfg = self.cfg
        now_ts = int(time.time())
        if client_ip:
            check_rate_limit(
                self._peer_rate_buckets(),
                f"peer_ip|{normalize_rate_limit_ip(client_ip)}",
                PEER_ANNOUNCE_RATE_LIMIT_PER_MIN,
            )

        ann = verify_peer_announcement(
            body, now_ts=now_ts, allow_loopback_http=cfg.allow_loopback_peers
        )
        if cfg.public_url and ann["station_url"] == cfg.public_url:
            raise ValueError("Station cannot announce to itself")
        if (
            ann["vault_address"] in self.forbidden_user_addresses()
            or ann["channel_station_address"] in self.forbidden_user_addresses()
        ):
            raise ValueError("Peer announcement keys conflict with this Station's own keys")

        check_rate_limit(
            self._peer_rate_buckets(),
            f"peer_v|{ann['vault_address']}",
            PEER_ANNOUNCE_RATE_LIMIT_PER_MIN,
        )
        with self.db.read_cursor() as rcur:
            self.db.can_accept_peer_announce_ro(rcur, ann, now_ts)

        return self.probe_and_verify_peer_url(
            ann["station_url"],
            bond_utxo_hints=ann["bond_utxo_hints"],
            is_signed_announce=True,
            announce_fields=ann,
            raise_on_error=True,
        )

    # === 2. CROSS-STATION CONNECTOR REGISTRY & LOCK-RECEIPT ACCEPTANCE ===
    def list_bridges(self, query_params=None):
        cfg = self.cfg
        q = query_params if isinstance(query_params, dict) else {}
        lim, _ = parse_peers_page_params(q)
        req_amt = parse_peers_filter_amount_nah(q)

        raw_dst = str(q.get("dest_station_url") or q.get("dest_url") or "").strip()
        dst_u = (
            normalize_peer_station_url(raw_dst, allow_loopback_http=cfg.allow_loopback_peers)
            if raw_dst else ""
        )
        raw_src = str(q.get("source_station_url") or q.get("source_url") or "").strip()
        src_u = (
            normalize_peer_station_url(raw_src, allow_loopback_http=cfg.allow_loopback_peers)
            if raw_src else str(cfg.public_url or "")
        )
        raw_b = str(q.get("bridge_address") or "").strip()
        b_addr = normalize_p2tr_address(raw_b, "Connector address") if raw_b else ""

        now_ts = int(time.time())
        with self.db.read_cursor() as rcur:
            items = self.db.list_active_bridges_ro(
                rcur, now_ts,
                source_url=src_u, dest_url=dst_u,
                amount_nah=req_amt, cfg=cfg,
                bridge_address=b_addr, limit=lim,
            )
        return {"bridges": items, "count": len(items)}

    def register_bridge_quote(self, body):
        """Registers a connector's Schnorr-signed cross-Station liquidity quote."""
        cfg = self.cfg
        pub_u = str(cfg.public_url or "").strip()
        if not pub_u:
            raise ValueError("This Station does not have a public URL configured for cross-Station connectors")

        now_ts = int(time.time())
        q_info = verify_bridge_quote(
            body, now_ts=now_ts, allow_loopback_http=cfg.allow_loopback_peers
        )
        if q_info["source_station_url"] != pub_u:
            raise ValueError("Connector quote source_station_url does not match this Station's public URL")
        b_addr = self._validate_user_recipient_address(q_info["bridge_address"])
        check_rate_limit(self._addr_buckets, b_addr, cfg.wallet_tx_limit_per_min)

        min_ch_fl = max(int(cfg.min_transfer_nah), int(cfg.min_channel_htlc_nah))
        with self.db.write_tx() as cur:
            self.db.reject_vault_2of2_destination(cur, b_addr)
            peer = self.db.get_verified_peer_ro(cur, q_info["dest_station_url"], cfg, now_ts)
            if peer is None:
                raise ValueError("Destination Station is not a verified healthy peer in this Station's directory")

            rm = self.db.compute_bridge_account_room_ro(cur, b_addr, cfg, now_ts)
            if not rm["has_skin_in_game"]:
                raise ValueError(
                    "Connector wallet must hold an active Pocket balance or 2-of-2 account on this Station before publishing quotes"
                )
            win = evaluate_bridge_quote_window(
                q_info["min_amount_nah"], q_info["max_amount_nah"],
                cfg.max_payment_nahs, q_info["fee_ppm"], rm,
                min_channel_htlc_nah=min_ch_fl,
            )
            if not win["eligible"]:
                raise ValueError(
                    "Connector account does not currently have enough receiving room to cover quote minimum amount"
                )

            bid = self.db.upsert_bridge_quote_db(
                cur, q_info, int(win["max_deliver_nah"]), now_ts,
                max_per_address=cfg.max_bridges_per_address,
                max_per_dest=cfg.max_bridges_per_dest,
                max_tracked=cfg.max_tracked_bridges,
            )

        return {
            "bridge_id": bid,
            "bridge_address": b_addr,
            "source_station_url": pub_u,
            "dest_station_url": q_info["dest_station_url"],
            "fee_ppm": int(q_info["fee_ppm"]),
            "available_nah": int(win["max_deliver_nah"]),
            "expires_at": int(q_info["expires_at"]),
        }

    def accept_bridge_htlc(self, body):
        """Records a destination Station's signed lock_ack submitted by the assigned connector."""
        if not isinstance(body, dict):
            raise ValueError("Request body must be a JSON object")
        cfg = self.cfg
        btc_tip = self.node.require_synced_tip()

        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        raw_down = body.get("downstream_cltv")
        down_req = (
            parse_strict_int(raw_down, "Connector timeout block", 0, 10_000_000)
            if raw_down not in (None, "") else 0
        )
        raw_addr = body.get("bridge_address") or body.get("user_address")
        clean_b, _, now_ts = verify_user_auth_address(
            raw_addr, self.forbidden_user_addresses(), body,
            lambda addr, ts: f"nah_bridge_accept_{PROTOCOL_TAG_V}|{addr}|{ph_hex}|{down_req}|{ts}",
            self.channel_pubkey32,
            field_name="Connector address",
        )
        check_rate_limit(self._addr_buckets, clean_b, cfg.wallet_tx_limit_per_min)

        ack_raw = body.get("lock_ack")
        if not isinstance(ack_raw, dict):
            raise ValueError("Destination lock_ack object is required")
        validate_lock_ack_cltv_lead(ack_raw.get("cltv_expiry"), btc_tip)

        with self.db.read_cursor() as rcur:
            rt_ro = rcur.execute(
                "SELECT dest_station_url FROM htlc_routes WHERE payment_hash_hex = ?",
                (ph_hex,),
            ).fetchone()
            if rt_ro is None or not rt_ro["dest_station_url"]:
                raise ValueError("No matching cross-Station locked payment found for this payment lock ID")
            dest_u = rt_ro["dest_station_url"]
            peer = self.db.get_verified_peer_ro(rcur, dest_u, cfg, now_ts)
            if peer is None:
                # Permit solvent known peer if a transient probe hiccupped after route creation
                fallback_p = rcur.execute(
                    "SELECT channel_pubkey_hex FROM peer_stations "
                    "WHERE station_url = ? AND por_solvent = 1 AND verified_at > 0",
                    (dest_u,),
                ).fetchone()
                if fallback_p is None:
                    raise ValueError("Destination Station is not verified or is currently insolvent")
                dest_pk32 = bytes.fromhex(fallback_p["channel_pubkey_hex"])
            else:
                dest_pk32 = bytes.fromhex(peer["channel_pubkey_hex"])

        ack_info = verify_htlc_lock_ack(
            ack_raw, dest_pk32, now_ts=now_ts,
            allow_loopback_http=cfg.allow_loopback_peers,
        )

        with self.db.write_tx() as cur:
            updated_rt, idempotent = self.db.accept_bridge_htlc_db(
                cur, ph_hex, clean_b, ack_info, down_req, now_ts
            )

        return {
            "route_id": updated_rt["route_id"],
            "payment_hash_hex": ph_hex,
            "bridge_address": clean_b,
            "dest_station_url": updated_rt["dest_station_url"],
            "downstream_cltv": int(updated_rt["downstream_cltv"]),
            "route_status": updated_rt["route_status"],
            "already_accepted": bool(idempotent),
        }

    # === 3. DEADLOCK-FREE OUTBOUND HTLC ROUTE & CLTV PLANNER ===
    def resolve_outbound_htlc_target(
        self, body, sender_address, deliver_nah, btc_tip, now_ts,
        *, source_type="POCKET", base_fee_ppm=None, exclude_cid="",
        pocket_balance_nah=None, signed_fee_nah=None, require_cltv=True,
    ):
        """Resolves local Pocket, local 2-of-2, or cross-Station connector HTLC target, fees & CLTV windows."""
        if not isinstance(body, dict):
            raise ValueError("Payment details must be a JSON object")
        cfg = self.cfg
        src_u = str(source_type or "POCKET").strip().upper()
        clean_s = normalize_p2tr_address(sender_address, "Sender address") if sender_address else ""
        final_recip_addr = self._validate_user_recipient_address(body.get("recipient_address"))

        raw_rcid = str(body.get("recipient_channel_id") or "").strip()
        final_recip_cid = (
            parse_strict_hex(raw_rcid, 16, "Recipient 2-of-2 account ID").hex()
            if raw_rcid else ""
        )
        raw_dest = str(body.get("dest_station_url") or body.get("station_url") or "").strip()
        dest_url = (
            normalize_peer_station_url(raw_dest, allow_loopback_http=cfg.allow_loopback_peers)
            if raw_dest else ""
        )
        if dest_url and cfg.public_url and dest_url == cfg.public_url:
            dest_url = ""

        emit_ack = parse_opt_bool_flag(body.get("emit_lock_ack", False), "emit_lock_ack")
        eff_ppm = int(cfg.send_fee_ppm) if base_fee_ppm is None else int(base_fee_ppm)

        has_inv_fields = bool(body.get("invoice_sig_hex") or body.get("invoice_expiry"))
        need_inv = has_inv_fields or bool(
            require_cltv and final_recip_cid and not dest_url and clean_s != final_recip_addr
        )
        if need_inv:
            ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
            verify_recipient_htlc_invoice_payload(
                body, final_recip_cid, deliver_nah, ph_hex,
                decode_p2tr_address(final_recip_addr).hex(),
                now_ts=now_ts, station_url=dest_url,
                local_station_url=cfg.public_url,
                allow_loopback_http=cfg.allow_loopback_peers,
            )

        # --- A. Local Station Route ---
        if not dest_url:
            if src_u == "POCKET" and pocket_balance_nah is not None and signed_fee_nah is not None:
                loc_fee, br_fee, _ = resolve_pocket_send_fees(
                    deliver_nah, signed_fee_nah, pocket_balance_nah, eff_ppm, 0
                )
            else:
                loc_fee, br_fee, _ = compute_pocket_send_fee_nah(deliver_nah, eff_ppm, 0)

            route_amt = int(deliver_nah)
            tot_debit = route_amt + int(loc_fee)
            up_gap = HTLC_CHANNEL_MIN_CLTV_GAP if src_u == "CHANNEL" else HTLC_POCKET_MIN_CLTV_GAP
            if src_u == "CHANNEL":
                min_delta = compute_outbound_channel_htlc_min_delta(up_gap, emit_lock_ack=emit_ack)
            else:
                min_delta = max(OUTBOUND_HTLC_CLTV_DELTA, up_gap + INBOUND_HTLC_CLTV_DELTA)
                if emit_ack:
                    min_delta = max(min_delta, up_gap + LOCK_ACK_MIN_CLTV_LEAD_BLOCKS)

            if require_cltv or body.get("cltv_expiry") not in (None, "", 0):
                up_cltv = validate_outbound_htlc_cltv(
                    body.get("cltv_expiry"), btc_tip,
                    min_delta_blocks=min_delta,
                    max_delta_blocks=MAX_OUTBOUND_CLTV_DELTA,
                    emit_lock_ack=emit_ack,
                )
            else:
                up_cltv = int(btc_tip) + int(min_delta)
            down_cltv = up_cltv - up_gap

            with self.db.read_cursor() as rcur:
                if final_recip_cid:
                    if exclude_cid and final_recip_cid == exclude_cid:
                        raise ValueError("Cannot route a locked payment back into the same 2-of-2 account")
                    rch = rcur.execute(
                        "SELECT * FROM channels WHERE channel_id = ?", (final_recip_cid,)
                    ).fetchone()
                    if rch is None or rch["status"] != "ACTIVE":
                        raise ValueError("Recipient 2-of-2 account is not active")
                    if rch["user_address"] != final_recip_addr:
                        raise ValueError("Recipient 2-of-2 account does not belong to recipient address")
                    if int(rch["htlc_amount_nah"]) > 0:
                        raise ValueError("Recipient 2-of-2 account already has an active locked payment in progress")
                    min_ch_fl = max(int(cfg.min_transfer_nah), int(cfg.min_channel_htlc_nah))
                    if route_amt < min_ch_fl:
                        raise ValueError(f"2-of-2 locked payment must be at least {min_ch_fl:,} nah")
                    if self.db.available_channel_inbound_nah_ro(rcur, rch) < route_amt:
                        raise ValueError("Recipient 2-of-2 account does not have enough free receiving room")
                    target_ch_id = final_recip_cid
                else:
                    self.db.assert_recipient_pocket_can_receive_ro(rcur, final_recip_addr, route_amt, cfg)
                    if src_u == "CHANNEL":
                        free_v = (
                            self.db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds)
                            - self.db.total_pocket_liabilities(rcur)
                        )
                        if free_v < route_amt:
                            raise ValueError(
                                "Station Vault does not have enough free liquid nah to lock a Pocket payout right now"
                            )
                    target_ch_id = ""

            return {
                "dest_station_url": "",
                "target_channel_id": target_ch_id,
                "target_address": final_recip_addr,
                "final_recipient_address": final_recip_addr,
                "final_recipient_channel_id": final_recip_cid,
                "route_amount_nah": route_amt,
                "local_fee_nah": int(loc_fee),
                "bridge_fee_nah": 0,
                "bridge_fee_ppm": 0,
                "bridge_id": "",
                "total_debit_nah": tot_debit,
                "upstream_cltv": up_cltv,
                "downstream_cltv": down_cltv,
                "recommended_min_cltv": int(btc_tip) + int(min_delta),
                "forward_envelope_json": "",
                "emit_lock_ack": emit_ack,
            }

        # --- B. Cross-Station Connector Route ---
        pub_u = str(cfg.public_url or "").strip()
        if not pub_u:
            raise ValueError("Cross-Station routing requires STATION_PUBLIC_URL to be configured on this Station")

        req_bid = (
            parse_strict_hex(body["bridge_id"], 16, "Connector quote ID").hex()
            if body.get("bridge_id") else ""
        )
        req_baddr = (
            normalize_p2tr_address(body["bridge_address"], "Connector address")
            if body.get("bridge_address") else ""
        )

        with self.db.read_cursor() as rcur:
            dest_peer = self.db.get_verified_peer_ro(rcur, dest_url, cfg, now_ts)
            if dest_peer is None:
                raise ValueError("Destination Station is not a verified healthy peer in this Station's directory")

            candidates = self.db.list_active_bridges_ro(
                rcur, now_ts,
                source_url=pub_u, dest_url=dest_url,
                amount_nah=deliver_nah, cfg=cfg,
                bridge_address=req_baddr,
                exclude_cid=exclude_cid,
                require_free_vault=False,
            )
            if req_bid:
                candidates = [c for c in candidates if c["bridge_id"] == req_bid]
            elif not req_baddr and clean_s:
                non_self = [c for c in candidates if c["bridge_address"] != clean_s]
                if non_self:
                    candidates = non_self
            if not candidates:
                raise ValueError(
                    "No active cross-Station connector currently has enough receiving room for this destination and amount"
                )

            chosen = None
            target_ch_id = ""
            free_v = (
                self.db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds)
                - self.db.total_pocket_liabilities(rcur)
            )
            min_ch_fl = max(int(cfg.min_transfer_nah), int(cfg.min_channel_htlc_nah))

            for bq in candidates:
                b_addr = bq["bridge_address"]
                br_ppm = int(bq["fee_ppm"])
                if src_u == "POCKET" and pocket_balance_nah is not None and signed_fee_nah is not None:
                    loc_fee, br_fee, _ = resolve_pocket_send_fees(
                        deliver_nah, signed_fee_nah, pocket_balance_nah, eff_ppm, br_ppm
                    )
                else:
                    loc_fee, br_fee, _ = compute_pocket_send_fee_nah(deliver_nah, eff_ppm, br_ppm)
                r_amt = int(deliver_nah) + int(br_fee)

                pocket_ok = False
                if src_u == "POCKET" or free_v >= r_amt:
                    try:
                        self.db.assert_recipient_pocket_can_receive_ro(rcur, b_addr, r_amt, cfg)
                        pocket_ok = True
                    except ValueError:
                        pocket_ok = False

                if pocket_ok:
                    chosen = (bq, int(loc_fee), int(br_fee), r_amt)
                    target_ch_id = ""
                    break

                if r_amt >= min_ch_fl:
                    ch_rows = rcur.execute(
                        "SELECT * FROM channels WHERE user_address = ? AND channel_id != ? "
                        "AND status = 'ACTIVE' AND htlc_amount_nah = 0 ORDER BY station_nah DESC",
                        (b_addr, str(exclude_cid or "")),
                    ).fetchall()
                    for bch in ch_rows:
                        if self.db.available_channel_inbound_nah_ro(rcur, bch) >= r_amt:
                            chosen = (bq, int(loc_fee), int(br_fee), r_amt)
                            target_ch_id = bch["channel_id"]
                            break
                    if chosen is not None:
                        break

            if chosen is None:
                raise ValueError(
                    "Cross-Station connector receiving room is temporarily busy — try again in a few seconds"
                )

        bq, loc_fee, br_fee, route_amt = chosen
        tot_debit = int(deliver_nah) + loc_fee + br_fee
        up_gap = (
            HTLC_CHANNEL_MIN_CLTV_GAP
            if (src_u == "CHANNEL" or bool(target_ch_id))
            else HTLC_POCKET_MIN_CLTV_GAP
        )
        min_bridge_delta = max(
            BRIDGE_OUTBOUND_HTLC_CLTV_DELTA,
            up_gap + BRIDGE_MIN_CLTV_GAP + BRIDGE_DEST_MIN_FORWARD_BLOCKS,
        )
        if require_cltv or body.get("cltv_expiry") not in (None, "", 0):
            up_cltv = validate_outbound_htlc_cltv(
                body.get("cltv_expiry"), btc_tip,
                min_delta_blocks=min_bridge_delta,
                max_delta_blocks=MAX_OUTBOUND_CLTV_DELTA,
                emit_lock_ack=False,
            )
        else:
            up_cltv = int(btc_tip) + int(min_bridge_delta)

        down_cltv = up_cltv - up_gap
        max_dest_cltv = down_cltv - BRIDGE_MIN_CLTV_GAP
        fwd_env = {
            "dest_station_url": dest_url,
            "dest_station_pubkey_hex": dest_peer["channel_pubkey_hex"],
            "bridge_id": bq["bridge_id"],
            "bridge_address": bq["bridge_address"],
            "final_recipient_address": final_recip_addr,
            "final_recipient_channel_id": final_recip_cid,
            "final_deliver_nah": int(deliver_nah),
            "bridge_fee_nah": int(br_fee),
            "max_downstream_cltv": int(max_dest_cltv),
        }

        return {
            "dest_station_url": dest_url,
            "target_channel_id": target_ch_id,
            "target_address": bq["bridge_address"],
            "final_recipient_address": final_recip_addr,
            "final_recipient_channel_id": final_recip_cid,
            "route_amount_nah": route_amt,
            "local_fee_nah": loc_fee,
            "bridge_fee_nah": br_fee,
            "bridge_fee_ppm": int(bq["fee_ppm"]),
            "bridge_id": bq["bridge_id"],
            "total_debit_nah": tot_debit,
            "upstream_cltv": up_cltv,
            "downstream_cltv": down_cltv,
            "max_downstream_cltv": max_dest_cltv,
            "recommended_min_cltv": int(btc_tip) + int(min_bridge_delta),
            "forward_envelope_json": json.dumps(fwd_env, separators=(",", ":")),
            "emit_lock_ack": False,
        }

    # === 4. ZERO-PROBE PAYMENT & BITCOIN CEREMONY /QUOTE ENGINE ===
    def _preview_vault_packets_ro(self, rcur, required_nah, now_ts, max_inputs, confirmed_only=False):
        req = max(1, int(required_nah))
        busy = self.db.collect_busy_vault_outpoints(rcur, include_channel_boosts=True)
        if confirmed_only:
            cond_sql = (
                f"v.confirmed_l1 = 1 AND v.mempool_depth < {REORG_DEMOTED_MEMPOOL_DEPTH} "
                f"AND {NOT_CONFIRMING_V_DEPOSIT_SQL}"
            )
        else:
            cond_sql = (
                f"(v.confirmed_l1 = 1 OR (v.trusted_internal = 1 AND v.mempool_depth <= {MAX_VAULT_MEMPOOL_DEPTH})) "
                f"AND v.mempool_depth < {REORG_DEMOTED_MEMPOOL_DEPTH} AND {NOT_CONFIRMING_V_DEPOSIT_SQL}"
            )
        rows = [
            dict(r) for r in rcur.execute(
                f"SELECT v.* FROM vault_utxos v WHERE v.locked_until <= ? AND {cond_sql}",
                (int(now_ts),),
            ).fetchall()
            if r["outpoint"] not in busy
        ]
        if not rows:
            return []
        singles = [r for r in rows if int(r["nah_amount"]) >= req]
        if singles:
            singles.sort(key=lambda r: (-int(r["confirmed_l1"]), int(r["nah_amount"]), -int(r["sats_value"])))
            return [pack_vault_input_meta(singles[0])]
        rows.sort(key=lambda r: (int(r["confirmed_l1"]), int(r["nah_amount"]), int(r["sats_value"])), reverse=True)
        picked, acc = [], 0
        for r in rows:
            picked.append(pack_vault_input_meta(r))
            acc += int(r["nah_amount"])
            if acc >= req or len(picked) >= max(1, int(max_inputs)):
                break
        return picked if acc >= req else []

    def quote_operation(self, params=None):
        """Zero-probe quote engine for nah: QR URIs, instant/HTLC payments & Bitcoin L1 ceremonies."""
        p = dict(params) if isinstance(params, dict) else {}
        cfg = self.cfg
        now_ts = int(time.time())

        decoded_uri = None
        raw_uri = p.get("uri") or p.get("nah_uri")
        if raw_uri:
            decoded_uri = decode_nah_payment_uri(
                raw_uri,
                forbidden_addrs=self.forbidden_user_addresses(),
                verify_sig=True, now_ts=now_ts,
                allow_loopback_http=cfg.allow_loopback_peers,
                local_station_url=cfg.public_url,
            )
            for src_k, dst_k in (
                ("recipient_address", "recipient_address"),
                ("recipient_channel_id", "recipient_channel_id"),
                ("station_url", "dest_station_url"),
                ("payment_hash_hex", "payment_hash_hex"),
                ("invoice_sig_hex", "invoice_sig_hex"),
            ):
                if decoded_uri.get(src_k) and not p.get(dst_k):
                    p[dst_k] = decoded_uri[src_k]
            if int(decoded_uri.get("amount_nah", 0)) > 0 and not p.get("amount_nah"):
                p["amount_nah"] = int(decoded_uri["amount_nah"])
            if int(decoded_uri.get("invoice_expiry", 0)) > 0 and not p.get("invoice_expiry"):
                p["invoice_expiry"] = int(decoded_uri["invoice_expiry"])
            if decoded_uri.get("preferred_rail") and not p.get("rail"):
                p["rail"] = decoded_uri["preferred_rail"]

        rail = str(p.get("rail") or p.get("action") or "AUTO").strip().upper()
        if rail in ("DUAL_OPEN", "SINGLE_OPEN", "COOP_CLOSE", "REFUND", "WITHDRAW", "POCKET_WITHDRAW", "SPONSORED_WITHDRAW"):
            res = self._quote_l1_ceremony(rail, p, now_ts)
            if decoded_uri is not None:
                res["decoded_uri"] = decoded_uri
            return res

        res = self._quote_offchain_transfer(rail, p, now_ts)
        if decoded_uri is not None:
            res["decoded_uri"] = decoded_uri
        return res

    def _quote_l1_ceremony(self, rail, p, now_ts):
        cfg = self.cfg
        fees = self.node.get_fee_estimates()
        half_rate = float(fees["half_hour_sat_vb"])
        relay_fl = cfg.relay_feerate_floor()
        u_ins = parse_strict_int(p.get("user_input_count", 1), "User coin count", 1, 12)

        with self.db.read_cursor() as rcur:
            peel_min = self._resolve_carrier_peel_min_ro(rcur, now_ts, cfg)

            if rail in ("WITHDRAW", "POCKET_WITHDRAW", "SPONSORED_WITHDRAW"):
                amt = parse_strict_int(
                    p.get("amount_nah", cfg.min_l1_withdraw_nah),
                    "Withdrawal amount", cfg.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS,
                )
                v_list = self._preview_vault_packets_ro(
                    rcur, amt, now_ts, MAX_VAULT_INPUTS_PER_WITHDRAW, confirmed_only=False
                )
                v_cnt = max(1, len(v_list))
                exit_fee = effective_pocket_exit_fee_sats(cfg)
                peels = will_ceremony_peel_sats(
                    "POCKET_WITHDRAW", v_list, target_nah=amt,
                    station_fee_sats=exit_fee, peel_threshold_sats=peel_min,
                )
                std_est = estimate_l1_ceremony_fee_quote(
                    "POCKET_WITHDRAW", half_rate,
                    vault_input_count=v_cnt, user_input_count=min(4, u_ins),
                    station_fee_sats=exit_fee, min_relay_feerate=relay_fl,
                    peel_sat_output=peels,
                )

                free_sats = self.db.query_unlocked_confirmed_sats_ro(rcur, now_ts)
                u_tot_sats = sum(int(s["sats_value"]) for s in free_sats)
                bond_sats = (
                    self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=False)
                    if cfg.public_url else None
                )
                min_bond_s = int(cfg.min_peer_bond_sats) if cfg.public_url else 0
                surge_bps = self.db.get_decayed_surge_bps(rcur, now_ts)

                spons_rate = min(half_rate, float(cfg.sponsored_max_feerate))
                sat_pick = (
                    select_sponsored_sat_inputs(
                        free_sats, v_list, spons_rate,
                        min_relay_feerate=relay_fl,
                        protected_sat_floor=cfg.protected_vault_sat_floor(),
                        total_vault_bond_sats=bond_sats,
                        min_peer_bond_sats=min_bond_s,
                    )
                    if (int(cfg.sponsored_nah_per_ksat) > 0 and half_rate <= float(cfg.sponsored_max_feerate) and v_list)
                    else []
                )
                exact_spons = (
                    estimate_exact_sponsored_withdraw_fee_sats(
                        v_list, sat_pick, self.vault_pubkey32, amt, half_rate,
                        usable_sats=u_tot_sats,
                        protected_sat_floor=cfg.protected_vault_sat_floor(),
                        total_vault_bond_sats=bond_sats,
                        min_peer_bond_sats=min_bond_s,
                        min_relay_feerate=relay_fl,
                    )
                    if sat_pick else None
                )
                spons_rec_fee = (
                    int(exact_spons["recommended_fee_sats"])
                    if exact_spons is not None
                    else int(estimate_l1_ceremony_fee_quote(
                        "SPONSORED_WITHDRAW", half_rate,
                        vault_input_count=v_cnt, user_input_count=1,
                        min_relay_feerate=relay_fl,
                    )["recommended_fee_sats"])
                )
                spons_q = compute_sponsored_exit_quote(
                    spons_rec_fee, exit_fee,
                    (cfg.sponsored_nah_per_ksat if (sat_pick and exact_spons is not None) else 0),
                    u_tot_sats, cfg.protected_vault_sat_floor(),
                    surge_bps=surge_bps,
                    picked_sats=sum(int(s["sats_value"]) for s in sat_pick),
                    total_vault_bond_sats=bond_sats,
                    min_peer_bond_sats=min_bond_s,
                )

                return {
                    "rail": ("SPONSORED_WITHDRAW" if (rail == "SPONSORED_WITHDRAW" and spons_q["available"]) else "POCKET_WITHDRAW"),
                    "amount_nah": amt,
                    "vault_packets_available": bool(v_list),
                    "standard_withdraw": {
                        **std_est,
                        "station_fee_sats": exit_fee,
                        "fee_summary": compute_fee_summary(
                            amt, 0, std_est["recommended_fee_sats"], exit_fee, "POCKET_WITHDRAW"
                        ),
                    },
                    "sponsored_withdraw": {
                        **spons_q,
                        "recommended_fee_sats": spons_rec_fee,
                        "fee_summary": compute_fee_summary(
                            amt, spons_q["sponsored_fee_nah"], 0, 0,
                            "SPONSORED_WITHDRAW",
                            sponsored_sats_covered=spons_q["sponsored_sats_total"],
                        ),
                    },
                }

            if rail in ("DUAL_OPEN", "SINGLE_OPEN"):
                u_nah = parse_strict_int(p.get("user_nah", 0), "Your nah deposit", 0, MAX_CIRCULATING_NAHS)
                g_nah = (
                    parse_strict_int(
                        p.get("inbound_grant_nah", cfg.min_inbound_grant_nahs),
                        "Requested receiving room", 1, MAX_CIRCULATING_NAHS,
                    )
                    if rail == "DUAL_OPEN" else 0
                )
                enforce_channel_nah_cap(u_nah + g_nah, cfg.max_channel_nahs, cfg.cold_wallet_url)
                eff_v = self.db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds)
                tot_l = self.db.total_pocket_liabilities(rcur)
                pkt_cnt = self.db.count_effective_vault_packets_ro(rcur)
                hr = compute_por_lease_headroom_nah(eff_v, tot_l, cfg.min_por_reserve_bps, max(1, pkt_cnt))

                if rail == "DUAL_OPEN":
                    v_list = self._preview_vault_packets_ro(
                        rcur, g_nah, now_ts, MAX_DUAL_OPEN_VAULT_INPUTS, confirmed_only=True
                    )
                    st_fee = cfg.effective_dual_open_fee_sats()
                    peels = will_ceremony_peel_sats(
                        "DUAL_OPEN", v_list, target_nah=g_nah,
                        station_fee_sats=st_fee, peel_threshold_sats=peel_min,
                    )
                    est = estimate_l1_ceremony_fee_quote(
                        "DUAL_OPEN", half_rate,
                        vault_input_count=max(1, len(v_list)),
                        user_input_count=u_ins,
                        station_fee_sats=st_fee,
                        min_relay_feerate=relay_fl,
                        peel_sat_output=peels,
                    )
                    grant_ok = bool(
                        int(cfg.min_inbound_grant_nahs) <= g_nah <= int(cfg.max_inbound_grant_nahs)
                        and g_nah <= int(hr["max_single_grant_nahs"])
                        and bool(v_list)
                    )
                else:
                    st_fee = 0
                    est = estimate_l1_ceremony_fee_quote(
                        "SINGLE_OPEN", half_rate,
                        user_input_count=u_ins, min_relay_feerate=relay_fl,
                    )
                    grant_ok = True

                return {
                    "rail": rail,
                    "user_nah": u_nah,
                    "inbound_grant_nah": g_nah,
                    "grant_available": grant_ok,
                    "por_lease_headroom": hr,
                    **est,
                    "station_fee_sats": st_fee,
                    "fee_summary": compute_fee_summary(
                        u_nah, 0, est["recommended_fee_sats"], st_fee, rail
                    ),
                }

            # COOP_CLOSE or REFUND
            cid = str(p.get("channel_id") or "").strip()
            ch_row = (
                rcur.execute(
                    "SELECT * FROM channels WHERE channel_id = ?",
                    (parse_strict_hex(cid, 16, "2-of-2 account ID").hex(),),
                ).fetchone()
                if cid else None
            )
            st_nah = int(ch_row["station_nah"]) if ch_row is not None else 0
            u_nah = int(ch_row["user_nah"]) if ch_row is not None else safe_nonneg_int(p.get("amount_nah")) or 0
            st_fee = (
                0 if rail == "REFUND"
                else (effective_channel_close_fee_sats(ch_row, cfg) if ch_row is not None else effective_pocket_exit_fee_sats(cfg))
            )
            peels = (
                will_ceremony_peel_sats(
                    "COOP_CLOSE", target_nah=st_nah,
                    station_fee_sats=st_fee, peel_threshold_sats=peel_min,
                )
                if rail == "COOP_CLOSE" else False
            )
            est = estimate_l1_ceremony_fee_quote(
                rail, half_rate,
                has_station_nah=bool(st_nah > 0),
                station_fee_sats=st_fee,
                min_relay_feerate=relay_fl,
                peel_sat_output=peels,
            )
            return {
                "rail": rail,
                **est,
                "station_fee_sats": st_fee,
                "fee_summary": compute_fee_summary(
                    u_nah, 0, est["recommended_fee_sats"], st_fee, rail
                ),
            }

    def _quote_offchain_transfer(self, rail, p, now_ts):
        cfg = self.cfg
        amt = parse_strict_int(
            p.get("amount_nah", cfg.min_transfer_nah),
            "Payment amount", cfg.min_transfer_nah, MAX_CIRCULATING_NAHS,
        )
        enforce_payment_nah_cap(amt, cfg.max_payment_nahs, cfg.cold_wallet_url, label="Payment")

        raw_sender = str(p.get("sender_address") or "").strip()
        clean_s = normalize_p2tr_address(raw_sender, "Sender address") if raw_sender else ""
        raw_scid = str(p.get("sender_channel_id") or p.get("channel_id") or "").strip()
        sender_cid = parse_strict_hex(raw_scid, 16, "Sender 2-of-2 account ID").hex() if raw_scid else ""

        raw_recip = str(p.get("recipient_address") or "").strip()
        clean_r = self._validate_user_recipient_address(raw_recip) if raw_recip else ""
        raw_rcid = str(p.get("recipient_channel_id") or "").strip()
        recip_cid = parse_strict_hex(raw_rcid, 16, "Recipient 2-of-2 account ID").hex() if raw_rcid else ""

        raw_dest = str(p.get("dest_station_url") or p.get("station_url") or "").strip()
        dest_url = (
            normalize_peer_station_url(raw_dest, allow_loopback_http=cfg.allow_loopback_peers)
            if raw_dest else ""
        )
        if dest_url and cfg.public_url and dest_url == cfg.public_url:
            dest_url = ""

        st_sync = self.node.get_sync_state()
        eff_tip = int(st_sync["effective_tip"] or st_sync["btc_tip"] or 950_000)

        with self.db.read_cursor() as rcur:
            p_row = rcur.execute("SELECT * FROM pockets WHERE address = ?", (clean_s,)).fetchone() if clean_s else None
            ch_row = None
            if sender_cid:
                ch_row = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (sender_cid,)).fetchone()
            elif clean_s:
                ch_row = rcur.execute(
                    "SELECT * FROM channels WHERE user_address = ? AND status = 'ACTIVE' "
                    "AND htlc_amount_nah = 0 ORDER BY user_nah DESC LIMIT 1",
                    (clean_s,),
                ).fetchone()

            ch_ppm = effective_channel_fee_ppm(ch_row, cfg) if ch_row is not None else int(cfg.send_fee_ppm)
            pk_ppm = int(cfg.send_fee_ppm)
            free_v = (
                self.db.effective_vault_nah(rcur, now_ts, cfg.prep_lock_seconds)
                - self.db.total_pocket_liabilities(rcur)
            )

            # 0-fee self Pocket -> 2-of-2 refill quote
            if (
                not dest_url and recip_cid and clean_s and clean_r
                and clean_s == clean_r and rail in ("AUTO", "POCKET_TO_CHANNEL", "REFILL")
            ):
                rch = rcur.execute("SELECT * FROM channels WHERE channel_id = ?", (recip_cid,)).fetchone()
                if rch is not None and rch["status"] == "ACTIVE" and int(rch["htlc_amount_nah"]) == 0:
                    room = self.db.available_channel_inbound_nah_ro(rcur, rch)
                    if room >= amt:
                        return {
                            "recommended_rail": "POCKET_TO_CHANNEL",
                            "amount_nah": amt,
                            "operator_fee_nah": 0,
                            "bridge_fee_nah": 0,
                            "total_debit_nah": amt,
                            "channel_receiving_room_nah": room,
                            "fee_summary": compute_fee_summary(amt, 0, 0, 0, "POCKET_TO_CHANNEL"),
                        }

            # Local instant Pocket or 2-of-2 -> Pocket quote (when not cross-Station and no target 2-of-2 channel)
            needs_htlc = bool(
                dest_url or recip_cid or p.get("payment_hash_hex")
                or rail in ("HTLC", "POCKET_HTLC", "CHANNEL_HTLC", "BRIDGE")
            )
            if not needs_htlc:
                recip_pocket_ok = True
                recip_err = ""
                if clean_r:
                    try:
                        self.db.assert_recipient_pocket_can_receive_ro(rcur, clean_r, amt, cfg)
                    except ValueError as exc:
                        recip_pocket_ok = False
                        recip_err = str(exc)

                bounds = self.db.compute_pocket_spendable_bounds(
                    rcur, clean_s, p_row, pk_ppm, cfg, bridge_fee_ppm=0
                )
                loc_f, _, tot_f = compute_pocket_send_fee_nah(amt, pk_ppm, 0)
                if p_row is not None and amt == int(bounds["full_sweep_send_nah"]):
                    tot_f = int(bounds["full_sweep_fee_nah"])
                    loc_f = tot_f

                ch_f = compute_operator_fee_nah(amt, ch_ppm)
                pk_funded = bool(p_row is None or int(bounds["max_spendable_send_nah"]) >= amt)
                ch_funded = bool(
                    ch_row is not None
                    and ch_row["status"] == "ACTIVE"
                    and int(ch_row["htlc_amount_nah"]) == 0
                    and int(ch_row["user_nah"]) >= (amt + ch_f)
                    and free_v >= amt
                )

                use_ch = (
                    rail == "CHANNEL_TO_POCKET"
                    or (rail == "AUTO" and not (p_row is not None and pk_funded) and ch_funded)
                )
                chosen_rail = "CHANNEL_TO_POCKET" if use_ch else "POCKET_TO_POCKET"
                chosen_fee = ch_f if use_ch else tot_f

                out = {
                    "recommended_rail": chosen_rail,
                    "recipient_eligible": recip_pocket_ok,
                    "amount_nah": amt,
                    "operator_fee_nah": chosen_fee,
                    "bridge_fee_nah": 0,
                    "total_debit_nah": amt + chosen_fee,
                    "pocket_bounds": bounds,
                    "fee_summary": compute_fee_summary(amt, chosen_fee, 0, 0, chosen_rail),
                }
                if recip_err:
                    out["recipient_note"] = recip_err
                return out

        # Locked-payment (HTLC / Cross-Station Bridge) quote via deadlock-free planner
        prefer_ch = bool(
            rail == "CHANNEL_HTLC"
            or (
                rail in ("AUTO", "HTLC", "BRIDGE")
                and ch_row is not None
                and (p_row is None or int(p_row["nah_balance"]) < amt)
            )
        )
        src_mode = "CHANNEL" if prefer_ch else "POCKET"
        quote_body = {
            **p,
            "recipient_address": (clean_r or clean_s or self.vault_address),
            "recipient_channel_id": recip_cid,
            "dest_station_url": dest_url,
        }
        if not clean_r:
            # Preview fee/bridge terms without failing on missing recipient address
            br_ppm = 0
            b_id = ""
            if dest_url and cfg.public_url:
                with self.db.read_cursor() as rcur:
                    b_list = self.db.list_active_bridges_ro(
                        rcur, now_ts, source_url=cfg.public_url,
                        dest_url=dest_url, amount_nah=amt, cfg=cfg, limit=1,
                    )
                if not b_list:
                    raise ValueError("No active cross-Station connector is available for this destination and amount")
                br_ppm = int(b_list[0]["fee_ppm"])
                b_id = b_list[0]["bridge_id"]
            eff_ppm = ch_ppm if src_mode == "CHANNEL" else pk_ppm
            loc_f, br_f, tot_f = compute_pocket_send_fee_nah(amt, eff_ppm, br_ppm)
            r_label = (
                f"BRIDGE_{src_mode}_HTLC" if dest_url else f"{src_mode}_HTLC"
            )
            return {
                "recommended_rail": r_label,
                "dest_station_url": dest_url,
                "bridge_id": b_id,
                "amount_nah": amt,
                "operator_fee_nah": loc_f,
                "bridge_fee_nah": br_f,
                "total_fee_nah": tot_f,
                "total_debit_nah": amt + tot_f,
                "fee_summary": compute_fee_summary(amt, tot_f, 0, 0, r_label),
            }

        plan = self.resolve_outbound_htlc_target(
            quote_body, (clean_s or clean_r), amt, eff_tip, now_ts,
            source_type=src_mode,
            base_fee_ppm=(ch_ppm if src_mode == "CHANNEL" else pk_ppm),
            exclude_cid=(ch_row["channel_id"] if (src_mode == "CHANNEL" and ch_row is not None) else ""),
            require_cltv=False,
        )
        tot_fee = int(plan["total_debit_nah"]) - amt
        r_label = f"BRIDGE_{src_mode}_HTLC" if plan["dest_station_url"] else f"{src_mode}_HTLC"

        with self.db.read_cursor() as rcur:
            bounds = self.db.compute_pocket_spendable_bounds(
                rcur, clean_s, p_row, pk_ppm, cfg,
                bridge_fee_ppm=int(plan["bridge_fee_ppm"]),
            )

        if src_mode == "POCKET" and p_row is not None and amt == int(bounds["full_sweep_send_nah"]):
            tot_fee = int(bounds["full_sweep_fee_nah"])

        return {
            "recommended_rail": r_label,
            "dest_station_url": plan["dest_station_url"],
            "bridge_id": plan["bridge_id"],
            "target_address": plan["target_address"],
            "target_channel_id": plan["target_channel_id"],
            "amount_nah": amt,
            "operator_fee_nah": tot_fee - int(plan["bridge_fee_nah"]),
            "bridge_fee_nah": int(plan["bridge_fee_nah"]),
            "total_fee_nah": tot_fee,
            "total_debit_nah": amt + tot_fee,
            "recommended_cltv_expiry": int(plan["recommended_min_cltv"]),
            "downstream_cltv": int(plan["downstream_cltv"]),
            "pocket_bounds": bounds,
            "fee_summary": compute_fee_summary(amt, tot_fee, 0, 0, r_label),
        }


__all__ = [
    "PEER_ANNOUNCE_RATE_LIMIT_PER_MIN", "StationPeersMixin",
]


if __name__ == "__main__":
    print(f"nah_back_peers.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
