#!/usr/bin/env python3
"""nah_back_pocket.py (v8.0 — Pockets, L1 Deposits/Exits, HTLC Routing, Bridges, Peers & Quotes)
StationPocketMixin: 1-for-1 backed Pockets, write-ahead L1 exits, HTLC/bridge routing, gossip & views."""

import contextlib
import secrets

from nah_back_keys import (
    BEACON_ADDRESS, BRIDGE_DEST_MIN_FORWARD_BLOCKS, BRIDGE_MIN_CLTV_GAP,
    BRIDGE_OUTBOUND_HTLC_CLTV_DELTA, BRIDGE_POCKET_ACK_SAFETY_BLOCKS,
    DEFAULT_COLD_ADDRESS, EXTERNAL_CARRIER_SATS, HTLC_CHANNEL_MIN_CLTV_GAP,
    INBOUND_HTLC_CLTV_DELTA, LOCK_ACK_MIN_CLTV_LEAD_BLOCKS,
    MAX_CHANNEL_FUNDING_SATS, MAX_CIRCULATING_NAHS,
    MAX_DUAL_OPEN_VAULT_INPUTS, MAX_OUTBOUND_CLTV_DELTA, MAX_SAFE_FEE_SATS,
    MAX_USER_DUAL_OPEN_INPUTS, MAX_USER_SAT_INPUTS_PER_WITHDRAW,
    MAX_VAULT_INPUTS_PER_WITHDRAW, MIN_CHANNEL_SATS, MIN_L1_CONFIRMATIONS,
    MIN_WITHDRAW_FEE_SATS, OUTBOUND_HTLC_CLTV_DELTA, PROTOCOL_TAG_V,
    RUNE_BLOCK, SPONSORED_WITHDRAW_COOLDOWN_SECONDS, STATION_VERSION,
    compact_json, decode_p2tr_address, format_transfer_record, json_loads_or,
    parse_opt_hex, parse_opt_p2tr, parse_raw_segwit_tx, parse_strict_hex,
    parse_strict_int, project_channel_fields, project_row, require_json_dict,
    sha256, unix_ts, validate_distinct_user_p2tr, verify_htlc_preimage,
    verify_htlc_target_auth, verify_user_auth_address,
)
from nah_back_rules import (
    CANCEL_WITHDRAW_COOLDOWN_SECONDS, MAX_GOSSIP_PROBES_PER_CYCLE,
    PEER_MAX_CONSEC_FAILS, append_unique_urls, cfg_or_default,
    check_rate_limit, compute_fee_summary, compute_full_sweep_send_terms,
    compute_operator_fee_nah, compute_outbound_channel_htlc_min_delta,
    compute_pocket_send_fee_nah, decode_nah_payment_uri,
    effective_channel_close_fee_sats, effective_channel_fee_ppm,
    effective_min_channel_htlc_nah, enforce_channel_nah_cap,
    enforce_payment_nah_cap, evaluate_bridge_quote_window,
    evaluate_outbound_htlc_cancel_readiness, filter_crawled_peer_items,
    format_station_info_payload, format_wallet_htlc_route,
    is_pocket_htlc_refund_ready, meets_peer_directory_bond,
    normalize_bond_utxo_hints, normalize_optional_peer_url,
    normalize_peer_station_url, normalize_rate_limit_ip, pack_sat_input_meta,
    pack_vault_input_meta, parse_opt_bool_flag, parse_opt_quoted_fee_nah,
    parse_peers_filter_amount_nah, parse_peers_page_params,
    parse_pocket_auth_nonce, parse_sat_hints_query, parse_user_outpoint_list,
    plan_gossip_probe_queue, resolve_carrier_peel_threshold_sats,
    resolve_pocket_send_fees, resolve_utxo_confs, route_upstream_cltv_gap,
    sanitize_log_str, sign_peer_announcement, validate_lock_ack_cltv_lead,
    validate_outbound_htlc_cltv, validate_peer_info_payload,
    validate_stateless_pocket_fee_range, verify_bridge_quote,
    verify_htlc_lock_ack, verify_peer_announcement,
    verify_recipient_htlc_invoice_payload,
)
from nah_back_vault import (
    assert_ceremony_fee_meets_network, build_sponsored_withdraw_tx,
    build_vault_withdraw_tx, find_verified_deposit_owner_input,
    pack_ceremony_io, price_sponsored_vault_exit, quote_peeled_ceremony,
    select_vault_packets, verify_and_assemble_signed_withdrawal,
    verify_and_extract_l1_deposit_tx,
)
from nah_back_node import PEER_ANNOUNCE_RATE_LIMIT_PER_MIN, PeerHttpError

# ==============================================================================
# CANONICAL WALLET SCHNORR AUTH MESSAGE BUILDERS (v8.0)
# ==============================================================================
_PUBLIC_DEPOSIT_STR_KEYS = ("deposit_id", "outpoint", "txid", "depositor_address", "status")
_PUBLIC_DEPOSIT_INT_KEYS = ("vout", "amount_nah", "sats_value", "created_at", "updated_at")
_PUBLIC_WITHDRAW_STR_KEYS = ("withdrawal_id", "user_address", "txid", "status")
_PUBLIC_WITHDRAW_INT_KEYS = (
    "amount_nah", "operator_fee_nah", "fee_sats", "station_fee_sats",
    "is_sponsored", "expires_at", "created_at",
)


def _opt_fee_part(signed_fee_nah):
    return f"|{int(signed_fee_nah)}" if signed_fee_nah is not None else ""


def build_pocket_send_auth_msg(
    sender_addr, recipient_addr, amount_nah, auth_nonce, timestamp, signed_fee_nah=None
):
    return (
        f"nah_pocket_send_{PROTOCOL_TAG_V}|{sender_addr}|{recipient_addr}|"
        f"{int(amount_nah)}{_opt_fee_part(signed_fee_nah)}|{int(auth_nonce)}|{int(timestamp)}"
    )


def build_withdraw_prepare_auth_msg(user_addr, amount_nah, fee_sats, sat_outpoints, timestamp):
    ops_csv = ",".join(str(op).strip().lower() for op in (sat_outpoints or ()))
    return (
        f"nah_withdraw_prepare_{PROTOCOL_TAG_V}|{user_addr}|"
        f"{int(amount_nah)}|{int(fee_sats)}|{ops_csv}|{int(timestamp)}"
    )


def build_withdraw_confirm_auth_msg(user_addr, withdrawal_id, auth_nonce, timestamp):
    return (
        f"nah_withdraw_confirm_{PROTOCOL_TAG_V}|{user_addr}|"
        f"{str(withdrawal_id).lower()}|{int(auth_nonce)}|{int(timestamp)}"
    )


def build_withdraw_cancel_auth_msg(user_addr, withdrawal_id, timestamp):
    return (
        f"nah_withdraw_cancel_{PROTOCOL_TAG_V}|{user_addr}|"
        f"{str(withdrawal_id).lower()}|{int(timestamp)}"
    )


def build_sponsored_withdraw_auth_msg(
    user_addr, amount_nah, auth_nonce, timestamp, signed_fee_nah=None
):
    return (
        f"nah_sponsored_withdraw_{PROTOCOL_TAG_V}|{user_addr}|"
        f"{int(amount_nah)}{_opt_fee_part(signed_fee_nah)}|{int(auth_nonce)}|{int(timestamp)}"
    )


def build_pocket_htlc_lock_auth_msg(
    sender_addr, target_id, amount_nah, payment_hash_hex, cltv_expiry,
    auth_nonce, timestamp, signed_fee_nah=None,
):
    return (
        f"nah_pocket_htlc_lock_{PROTOCOL_TAG_V}|{sender_addr}|{target_id}|"
        f"{int(amount_nah)}{_opt_fee_part(signed_fee_nah)}|"
        f"{str(payment_hash_hex).lower()}|{int(cltv_expiry)}|{int(auth_nonce)}|{int(timestamp)}"
    )


def build_pocket_htlc_cancel_auth_msg(sender_addr, payment_hash_hex, timestamp):
    return (
        f"nah_pocket_htlc_cancel_{PROTOCOL_TAG_V}|{sender_addr}|"
        f"{str(payment_hash_hex).lower()}|{int(timestamp)}"
    )


def build_bridge_lock_ack_auth_msg(bridge_addr, payment_hash_hex, lock_ack_sig_hex, timestamp):
    return (
        f"nah_bridge_lock_ack_{PROTOCOL_TAG_V}|{bridge_addr}|"
        f"{str(payment_hash_hex).lower()}|{str(lock_ack_sig_hex).lower()}|{int(timestamp)}"
    )


def _format_deposit_view(row, **extra):
    return project_row(row, _PUBLIC_DEPOSIT_STR_KEYS, _PUBLIC_DEPOSIT_INT_KEYS, **extra)


def _format_withdrawal_view(row):
    out = project_row(row, _PUBLIC_WITHDRAW_STR_KEYS, _PUBLIC_WITHDRAW_INT_KEYS)
    out["is_sponsored"] = bool(out["is_sponsored"])
    return out


# ==============================================================================
# POCKET, ROUTING, CONNECTOR, PEER DIRECTORY & WALLET VIEW MIXIN
# ==============================================================================
class StationPocketMixin:
    """Service layer for Pockets, write-ahead L1 exits, HTLC/bridge routing, gossip & wallet views."""

    def current_cfg(self):
        lock = getattr(self, "_cfg_lock", None)
        if lock is not None:
            with lock:
                return cfg_or_default(getattr(self, "cfg", None))
        return cfg_or_default(getattr(self, "cfg", None))

    def get_runtime_health(self, now_ts=None):
        _ = now_ts
        return True, {"workers_healthy": True}

    def forbidden_user_addresses(self, cfg=None):
        c = self.current_cfg() if cfg is None else cfg_or_default(cfg)
        return (
            BEACON_ADDRESS,
            DEFAULT_COLD_ADDRESS,
            self.vault_address,
            self.channel_station_address,
            c.cold_address,
        )

    def _check_wallet_tx_rate(self, clean_addr, amount_nah=None, cfg=None):
        c = self.current_cfg() if cfg is None else cfg_or_default(cfg)
        w_buckets = getattr(self, "wallet_rate_buckets", None)
        if w_buckets is not None:
            check_rate_limit(w_buckets, f"w:{clean_addr}", c.wallet_tx_limit_per_min)
        m_buckets = getattr(self, "micro_rate_buckets", None)
        if (
            m_buckets is not None
            and amount_nah is not None
            and int(amount_nah) < int(c.pocket_micro_tx_threshold_nah)
        ):
            check_rate_limit(m_buckets, f"m:{clean_addr}", c.pocket_micro_tx_limit_per_min)

    def _peel_threshold_ro(self, cur, now_ts, cfg):
        return resolve_carrier_peel_threshold_sats(
            usable_sats=self.db.usable_vault_sats(cur, now_ts),
            protected_sat_floor=cfg.protected_vault_sat_floor(),
            sat_utxo_count=self.db.count_confirmed_sat_utxos_ro(cur),
            target_sat_utxos=cfg.target_sat_utxos,
        )

    # === 1. PUBLIC /INFO, POR PROOFS, COINS, WALLET STATE, URI & QUOTES ===
    def get_public_info(self, now_ts=None):
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        sync_st = self.node.get_sync_state()
        fee_snap = self.node.get_fee_estimates()
        guard_ok, loop_health = self.get_runtime_health(ts)

        with self.db.read_cursor() as rcur:
            stats = self.db.query_dashboard_stats(rcur, ts, cfg=c, vault_address=self.vault_address)
            por_root = self.db.get_por_snapshot_for_cursor(
                rcur, self.rev_seed32, self.channel_priv32, self.vault_address,
                expected_total_nah=stats["pocket_liabilities_nahs"],
                now_ts=ts, vault_priv32=self.vault_priv32,
            )

        payload = format_station_info_payload(
            c, ts, self.channel_pubkey32, self.vault_address, c.cold_address,
            sync_st["synced"], guard_ok, stats,
            fee_snap=fee_snap, loop_health=loop_health, por_tree=por_root,
        )
        payload["sync_mode"] = sync_st["sync_mode"]
        payload["btc_tip"] = int(sync_st["btc_tip"])
        payload["nah_tip"] = int(sync_st["nah_tip"])
        return payload

    def get_por_proof(self, raw_address, now_ts=None):
        c = self.current_cfg()
        clean_addr = validate_distinct_user_p2tr(
            raw_address, self.forbidden_user_addresses(c), field_name="Wallet address"
        )
        ts = unix_ts(now_ts)
        with self.db.read_cursor() as rcur:
            breakdown = self.db.query_por_account_breakdown(rcur, clean_addr)
            proof = self.db.get_por_account_proof(
                rcur, clean_addr, self.rev_seed32, self.channel_priv32, self.vault_address,
                now_ts=ts, expected_account_nah=breakdown["por_account_liability_nah"],
                vault_priv32=self.vault_priv32,
            )
        return {**proof, "breakdown": breakdown}

    def list_wallet_coins(self, raw_address, query_params=None, now_ts=None):
        c = self.current_cfg()
        clean_addr = validate_distinct_user_p2tr(
            raw_address, self.forbidden_user_addresses(c), field_name="Wallet address"
        )
        ts = unix_ts(now_ts)
        q = query_params if isinstance(query_params, dict) else {}
        sat_hints = parse_sat_hints_query(q.get("sat_hints", ""))
        coins = self.node.list_verified_wallet_coins(clean_addr, sat_hints=sat_hints)
        with self.db.read_cursor() as rcur:
            nah_avail = self.db.filter_available_user_utxos_ro(
                rcur, coins["nah_coins"], ts, caller_addr=clean_addr
            )
            btc_avail = self.db.filter_available_user_utxos_ro(
                rcur, coins["btc_fee_coins"], ts, caller_addr=clean_addr
            )
        return {**coins, "nah_coins": nah_avail, "btc_fee_coins": btc_avail}

    def get_wallet_state(self, raw_address, now_ts=None, transfer_limit=50):
        c = self.current_cfg()
        clean_addr = validate_distinct_user_p2tr(
            raw_address, self.forbidden_user_addresses(c), field_name="Wallet address"
        )
        ts = unix_ts(now_ts)
        lim = parse_strict_int(transfer_limit, "History limit", 1, 200)
        eff_tip = self.node.get_consensus_tip()
        st_pk_hex = self.channel_pubkey32.hex()

        with self.db.read_cursor() as rcur:
            p_row = self.db.get_pocket_ro(rcur, clean_addr)
            bal = int(p_row["nah_balance"]) if p_row is not None else 0
            next_nonce = int(p_row["next_nonce"]) if p_row is not None else 1
            cd_rem = max(0, int(p_row["cooldown_until"]) - ts) if p_row is not None else 0
            w_cd_rem = max(cd_rem, int(p_row["withdraw_cooldown_until"]) - ts) if p_row is not None else 0

            breakdown = self.db.query_por_account_breakdown(rcur, clean_addr)
            por_proof = self.db.get_por_account_proof(
                rcur, clean_addr, self.rev_seed32, self.channel_priv32, self.vault_address,
                now_ts=ts, expected_account_nah=breakdown["por_account_liability_nah"],
                vault_priv32=self.vault_priv32,
            )

            deposits = [
                _format_deposit_view(r)
                for r in rcur.execute(
                    "SELECT * FROM l1_deposits WHERE depositor_address = ? AND status = 'CONFIRMING_L1' "
                    "ORDER BY created_at DESC",
                    (clean_addr,),
                ).fetchall()
            ]
            withdrawals = [
                _format_withdrawal_view(r)
                for r in rcur.execute(
                    "SELECT * FROM pending_withdrawals WHERE user_address = ? "
                    "AND status IN ('PREPARED', 'BROADCASTING', 'COMPLETED') ORDER BY created_at DESC",
                    (clean_addr,),
                ).fetchall()
            ]

            channels = []
            for ch in rcur.execute(
                "SELECT * FROM channels WHERE user_address = ? "
                "AND status NOT IN ('PRESIGNED', 'PRESIGNED_DUAL') ORDER BY updated_at DESC",
                (clean_addr,),
            ).fetchall():
                channels.append({
                    **project_channel_fields(ch),
                    "effective_fee_ppm": effective_channel_fee_ppm(ch, c),
                    "effective_close_fee_sats": effective_channel_close_fee_sats(ch, c),
                    "available_inbound_nah": self.db.available_channel_inbound_nah_ro(rcur, ch),
                })

            outbound_htlcs = [
                {
                    **format_wallet_htlc_route(r, inbound=False),
                    "source_type": str(r["source_type"]),
                    "refund_ready": is_pocket_htlc_refund_ready(r, eff_tip, ts),
                }
                for r in rcur.execute(
                    "SELECT * FROM htlc_routes WHERE sender_address = ? "
                    "AND route_status NOT IN ('SETTLED', 'CANCELLED') ORDER BY created_at DESC",
                    (clean_addr,),
                ).fetchall()
            ]
            inbound_htlcs = [
                format_wallet_htlc_route(r, inbound=True)
                for r in rcur.execute(
                    "SELECT * FROM htlc_routes WHERE recipient_address = ? "
                    "AND route_status IN ('UPSTREAM_LOCKED', 'DOWNSTREAM_LOCKED') "
                    "AND preimage_hex = '' ORDER BY created_at DESC",
                    (clean_addr,),
                ).fetchall()
            ]
            transfers = [
                format_transfer_record(r, station_pubkey_hex=st_pk_hex)
                for r in rcur.execute(
                    "SELECT * FROM transfers WHERE sender = ? OR recipient = ? ORDER BY seq DESC LIMIT ?",
                    (clean_addr, clean_addr, lim),
                ).fetchall()
            ]

        return {
            "address": clean_addr,
            "server_unix_time": ts,
            "synced_tip": eff_tip,
            "pocket_nahs": bal,
            "next_auth_nonce": next_nonce,
            "cooldown_remaining_sec": cd_rem,
            "withdraw_cooldown_remaining_sec": w_cd_rem,
            "full_sweep_terms": compute_full_sweep_send_terms(
                bal, c.send_fee_ppm, 0, c.min_transfer_nah, c.max_payment_nahs
            ),
            "por_breakdown": breakdown,
            "por_proof": por_proof,
            "confirming_deposits": deposits,
            "pending_withdrawals": withdrawals,
            "channels": channels,
            "outbound_htlcs": outbound_htlcs,
            "inbound_htlcs": inbound_htlcs,
            "recent_transfers": transfers,
        }

    def decode_payment_uri(self, raw_uri, now_ts=None):
        c = self.current_cfg()
        return decode_nah_payment_uri(
            raw_uri,
            forbidden_addrs=self.forbidden_user_addresses(c),
            verify_sig=True,
            now_ts=unix_ts(now_ts),
            allow_loopback_http=c.allow_loopback_peers,
            local_station_url=c.public_url,
        )

    def quote_operation(self, body, now_ts=None):
        require_json_dict(body, "Quote request")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        rail = str(body.get("rail") or "POCKET_SEND").strip().upper()
        fees = self.node.get_fee_estimates()
        half_rate = float(fees["half_hour_sat_vb"])
        relay_fl = c.relay_feerate_floor()
        eff_tip = self.node.get_consensus_tip()

        if rail in ("POCKET_WITHDRAW", "SPONSORED_WITHDRAW", "WITHDRAW"):
            amt = parse_strict_int(
                body.get("amount_nah"), "Withdrawal amount", c.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS
            )
            u_ins = parse_strict_int(
                body.get("user_input_count", 1), "BTC fee-coin count", 1, MAX_USER_SAT_INPUTS_PER_WITHDRAW
            )
            with self.db.read_cursor() as rcur:
                avail_v = self.db.query_unlocked_vault_nah_ro(rcur, ts)
                v_list = select_vault_packets(
                    avail_v, amt, max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW, raise_on_shortfall=False
                )
                peel_min = self._peel_threshold_ro(rcur, ts, c)
                st_fee = c.effective_pocket_exit_fee_sats()
                user_q = quote_peeled_ceremony(
                    "POCKET_WITHDRAW", half_rate, relay_fl, peel_min, amt,
                    v_list=v_list, target_nah=amt, st_fee=st_fee, u_ins=u_ins,
                )
                free_sats = self.db.query_unlocked_confirmed_sats_ro(rcur, ts)
                surge_bps = self.db.get_decayed_surge_bps(rcur, ts)
                bond_sats = self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=False) if c.public_url else None
                _, _, _, spons_q = price_sponsored_vault_exit(
                    free_sats, v_list, self.vault_pubkey32, amt, half_rate, c,
                    surge_bps=surge_bps, total_vault_bond_sats=bond_sats, strict_errors=False,
                )

            spons_summary = compute_fee_summary(
                amt, spons_q["sponsored_fee_nah"], 0, 0, "SPONSORED_WITHDRAW",
                sponsored_sats_covered=spons_q["sponsored_sats_total"],
            )
            return {
                "rail": "WITHDRAW",
                "amount_nah": amt,
                "vault_liquidity_available": bool(v_list),
                "user_funded": user_q,
                "sponsored": {
                    **spons_q,
                    "sponsored_surge_bps": surge_bps,
                    "fee_summary": spons_summary,
                },
            }

        if rail == "DUAL_OPEN":
            u_nah = parse_strict_int(body.get("user_nah", 0), "Your nah deposit", 0, MAX_CIRCULATING_NAHS)
            g_nah = parse_strict_int(
                body.get("inbound_grant_nah"), "Requested receiving room",
                c.min_inbound_grant_nahs, c.max_inbound_grant_nahs,
            )
            enforce_channel_nah_cap(u_nah + g_nah, c.max_channel_nahs, c.cold_wallet_url)
            parse_strict_int(
                body.get("funding_sats", MIN_CHANNEL_SATS),
                "Account BTC deposit", MIN_CHANNEL_SATS, MAX_CHANNEL_FUNDING_SATS,
            )
            u_ins = parse_strict_int(
                body.get("user_input_count", 1), "Funding coin count", 1, MAX_USER_DUAL_OPEN_INPUTS
            )
            with self.db.read_cursor() as rcur:
                headroom = self.db.query_por_lease_headroom_ro(rcur, ts, c)
                avail_v = self.db.query_unlocked_vault_nah_ro(rcur, ts)
                v_list = (
                    select_vault_packets(
                        avail_v, g_nah, max_inputs=MAX_DUAL_OPEN_VAULT_INPUTS, raise_on_shortfall=False
                    )
                    if g_nah <= int(headroom["max_single_grant_nahs"]) else []
                )
                peel_min = self._peel_threshold_ro(rcur, ts, c)
                q = quote_peeled_ceremony(
                    "DUAL_OPEN", half_rate, relay_fl, peel_min, u_nah + g_nah,
                    v_list=v_list, target_nah=g_nah,
                    st_fee=c.effective_dual_open_fee_sats(), u_ins=u_ins,
                )
            return {
                "rail": "DUAL_OPEN",
                "grant_available": bool(v_list),
                "por_lease_headroom": headroom,
                **q,
            }

        if rail == "COOP_CLOSE":
            cid = parse_strict_hex(body.get("channel_id"), 16, "Account ID").hex()
            with self.db.read_cursor() as rcur:
                ch = self.db.get_channel_ro(rcur, cid)
                if ch is None:
                    raise ValueError("2-of-2 account was not found")
                peel_min = self._peel_threshold_ro(rcur, ts, c)
                st_fee = effective_channel_close_fee_sats(ch, c)
                st_nah = int(ch["station_nah"])
                q = quote_peeled_ceremony(
                    "COOP_CLOSE", half_rate, relay_fl, peel_min, int(ch["user_nah"]),
                    target_nah=st_nah, st_fee=st_fee, has_station_nah=(st_nah > 0),
                )
            return {"rail": "COOP_CLOSE", "channel_id": cid, **q}

        amt = parse_strict_int(body.get("amount_nah"), "Payment amount", c.min_transfer_nah, MAX_CIRCULATING_NAHS)
        enforce_payment_nah_cap(amt, c.max_payment_nahs, c.cold_wallet_url)
        raw_dest = normalize_optional_peer_url(
            body.get("dest_station_url", ""), allow_loopback_http=c.allow_loopback_peers
        )
        dest_url = "" if raw_dest == c.public_url else raw_dest
        cid = parse_opt_hex(body.get("channel_id"), 16, "Account ID")
        sender_addr = parse_opt_p2tr(body.get("sender_address"), "Sender address")

        with self.db.read_cursor() as rcur:
            ch = self.db.get_channel_ro(rcur, cid) if cid else None
            cur_ppm = effective_channel_fee_ppm(ch, c) if ch is not None else int(c.send_fee_ppm)
            bridge_q = None
            if dest_url:
                bridges = self.db.list_active_bridges_ro(
                    rcur, ts, source_url=c.public_url, dest_url=dest_url,
                    amount_nah=amt, cfg=c, limit=4, exclude_cid=cid,
                    require_free_vault=bool(cid),
                )
                bridge_q = next((b for b in bridges if b["bridge_address"] != sender_addr), None)
                if bridge_q is None:
                    raise ValueError("No active cross-Station connector is available for this destination and amount")
            br_ppm = int(bridge_q["fee_ppm"]) if bridge_q is not None else 0
            loc_fee, br_fee, tot_fee = compute_pocket_send_fee_nah(amt, cur_ppm, br_ppm)

            bal = self.db.pocket_balance_ro(rcur, sender_addr) if (sender_addr and not cid) else 0
            sweep_terms = (
                compute_full_sweep_send_terms(bal, cur_ppm, br_ppm, c.min_transfer_nah, c.max_payment_nahs)
                if bal > 0 else {"full_sweep_send_nah": 0, "full_sweep_fee_nah": 0}
            )
            eff_fee = (
                sweep_terms["full_sweep_fee_nah"]
                if (bal > 0 and amt == sweep_terms["full_sweep_send_nah"])
                else tot_fee
            )

        rec_delta = BRIDGE_OUTBOUND_HTLC_CLTV_DELTA if dest_url else OUTBOUND_HTLC_CLTV_DELTA
        eff_rail = "BRIDGE_HTLC" if dest_url else rail
        return {
            "rail": eff_rail,
            "amount_nah": amt,
            "local_fee_nah": loc_fee,
            "bridge_fee_nah": br_fee,
            "signed_fee_nah": eff_fee,
            "recommended_cltv_expiry": (eff_tip + rec_delta) if eff_tip >= RUNE_BLOCK else 0,
            "selected_bridge": bridge_q,
            "full_sweep_terms": sweep_terms,
            "fee_summary": compute_fee_summary(amt, eff_fee, 0, 0, eff_rail),
        }

    # === 2. L1 VAULT DEPOSIT REGISTRATION & INSTANT POCKET PAYMENTS ===
    def register_pocket_deposit(self, body, now_ts=None):
        require_json_dict(body, "Deposit request")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        clean_dep = validate_distinct_user_p2tr(
            body.get("depositor_address"), self.forbidden_user_addresses(c),
            field_name="Depositor address",
        )
        self._check_wallet_tx_rate(clean_dep, cfg=c)
        pk_dep32 = decode_p2tr_address(clean_dep)
        eff_tip = self.node.require_synced_tip()

        raw_hex = str(body.get("raw_tx_hex") or "").strip().lower()
        parsed_tx = parse_raw_segwit_tx(raw_hex, consensus_permissive=False)
        dep_info = verify_and_extract_l1_deposit_tx(
            raw_hex, body.get("vout"), body.get("amount_nah"), self.vault_pubkey32,
            current_height=eff_tip, current_time=ts, parsed_tx=parsed_tx,
        )
        prevouts = self.node.resolve_tx_input_prevouts(parsed_tx)
        _, owner_tx, owner_vo = find_verified_deposit_owner_input(
            raw_hex, pk_dep32, prevouts, parsed_tx=parsed_tx
        )
        dep_info["owner_input_txid"] = owner_tx
        dep_info["owner_input_vout"] = owner_vo

        dep_tx, dep_vo, amt = dep_info["txid"], int(dep_info["vout"]), int(dep_info["amount_nah"])
        should_bcast = parse_opt_bool_flag(
            body.get("broadcast", True), "Broadcast flag"
        )
        live = self.node.get_live_outpoint(dep_tx, dep_vo, include_mempool=True)
        if live is None:
            raise ValueError("Bitcoin node is temporarily unreachable — try again in a few seconds")

        confirmed_active, coin_unspent_on_l1 = False, True
        if not live.get("unspent"):
            sp = self.node.get_outpoint_spend(dep_tx, dep_vo)
            if sp is None:
                raise ValueError("Bitcoin node is temporarily unreachable — try again in a few seconds")
            if not sp.get("spent") and not sp.get("parent_seen"):
                if not should_bcast:
                    raise ValueError("Deposit transaction has not been broadcast to the Bitcoin network yet")
                self.node.broadcast_or_raise(raw_hex, label="Deposit transaction")
                live = self.node.get_live_outpoint(dep_tx, dep_vo, include_mempool=True) or {"unspent": True}
            else:
                ver = self.node.verify_spent_deposit_confirmed(
                    dep_tx, dep_vo, amt, eff_tip, expected_sats=dep_info["sats_value"]
                )
                if ver == "MISMATCH":
                    raise ValueError("Confirmed deposit output nah amount does not match")
                if ver != "VERIFIED":
                    raise ValueError("Deposit coin is already spent or not yet confirmed on Bitcoin")
                confirmed_active, coin_unspent_on_l1 = True, False

        if coin_unspent_on_l1 and live.get("unspent") and live.get("confirmed"):
            bh, confs = resolve_utxo_confs(live, eff_tip)
            if confs >= MIN_L1_CONFIRMATIONS:
                n_amt, n_known = self.node.resolve_confirmed_outpoint_nah(
                    dep_tx, dep_vo, block_height=bh, parsed_tx=parsed_tx
                )
                if n_known:
                    if int(n_amt) != amt:
                        raise ValueError(
                            f"Confirmed deposit output carries {int(n_amt):,} nah, expected {amt:,} nah"
                        )
                    confirmed_active = True

        dep_id = sha256(f"dep|{dep_tx}:{dep_vo}".encode("ascii")).hex()[:32]
        self.db.sweep_expired_locks_committed(ts, dual_lock_sec=c.prep_lock_seconds, cfg=c)

        with self.db.write_tx() as cur:
            dep_row, idempotent = self.db.register_l1_deposit_db(
                cur, dep_id, dep_info, clean_dep, raw_hex, c, ts,
                station_priv32=self.channel_priv32,
                coin_unspent_on_l1=coin_unspent_on_l1,
                confirmed_active=confirmed_active,
                dual_lock_sec=c.prep_lock_seconds,
            )
            sync_st = self.db.read_pocket_sync_state(cur, clean_dep)
            receipt = (
                self.db.get_transfer_ro(cur, dep_row["deposit_id"], station_pubkey_hex=self.channel_pubkey32.hex())
                if dep_row["status"] == "CREDITED" else None
            )

        return _format_deposit_view(dep_row, idempotent=idempotent, **sync_st, receipt=receipt)

    def pocket_send(self, body, now_ts=None):
        require_json_dict(body, "Payment request")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        forbidden = self.forbidden_user_addresses(c)

        clean_recip = validate_distinct_user_p2tr(
            body.get("recipient_address"), forbidden, field_name="Recipient address"
        )
        amt = parse_strict_int(
            body.get("amount_nah"), "Payment amount", c.min_transfer_nah, MAX_CIRCULATING_NAHS
        )
        enforce_payment_nah_cap(amt, c.max_payment_nahs, c.cold_wallet_url, label="Pocket payment")
        auth_nonce = parse_pocket_auth_nonce(body)
        quoted_fee = parse_opt_quoted_fee_nah(body)

        clean_sender, _, cur_ts = verify_user_auth_address(
            body.get("sender_address"), forbidden, body,
            lambda s_addr, t: build_pocket_send_auth_msg(
                s_addr, clean_recip, amt, auth_nonce, t, signed_fee_nah=quoted_fee
            ),
            self.channel_pubkey32, now_ts=ts, field_name="Sender address",
        )
        if clean_sender == clean_recip:
            raise ValueError("Sender and recipient addresses must be different")
        self._check_wallet_tx_rate(clean_sender, amount_nah=amt, cfg=c)

        if quoted_fee is not None:
            validate_stateless_pocket_fee_range(amt, quoted_fee, c.send_fee_ppm, 0)

        with self.db.write_tx() as cur:
            self.db.sweep_expired_locks(cur, cur_ts, dual_lock_sec=c.prep_lock_seconds, cfg=c)
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, clean_sender, amt, cur_ts, auth_nonce=auth_nonce
            )
            bal = int(p_row["nah_balance"])
            if quoted_fee is not None:
                loc_fee, _, tot_fee = resolve_pocket_send_fees(amt, quoted_fee, bal, c.send_fee_ppm, 0)
            else:
                loc_fee, _, tot_fee = compute_pocket_send_fee_nah(amt, c.send_fee_ppm, 0)
                rem = bal - (amt + tot_fee)
                if 0 < rem <= 2 and rem < int(c.min_pocket_balance_nah):
                    loc_fee += rem
                    tot_fee += rem

            self.db.assert_recipient_pocket_can_receive_ro(cur, clean_recip, amt, c)
            self.db.debit_pocket_balance_db(cur, clean_sender, amt + tot_fee, c, cur_ts, bump_nonce=True)
            self.db.credit_pocket_balance_db(
                cur, clean_recip, amt, c, cur_ts, enforce_floor=True, allow_over_cap=False
            )
            self.db.assert_vault_por_solvent_ro(cur, cur_ts, cfg=c)

            tid = sha256(f"psend|{clean_sender}|{auth_nonce}".encode("ascii")).hex()[:32]
            receipt = self.db.record_signed_transfer(
                cur, tid, clean_sender, clean_recip, amt, loc_fee,
                "POCKET_TO_POCKET", self.channel_priv32, cur_ts,
            )
            receipt["station_pubkey_hex"] = self.channel_pubkey32.hex()
            sync_st = self.db.read_pocket_sync_state(cur, clean_sender)

        return {
            **sync_st,
            "fee_summary": compute_fee_summary(amt, loc_fee, 0, 0, "POCKET_TO_POCKET"),
            "receipt": receipt,
        }

    # === 3. WRITE-AHEAD L1 WITHDRAWALS (USER-FUNDED & ZERO-BTC SPONSORED) ===
    def _rollback_rejected_withdrawal(self, pw_snap, raw_err, cfg=None):
        c = self.current_cfg() if cfg is None else cfg_or_default(cfg)
        tx_l = str(pw_snap["txid"]).lower()
        v_metas = json_loads_or(pw_snap["vault_inputs_meta_json"], ())
        s_metas = json_loads_or(pw_snap["vault_sat_inputs_meta_json"], ())
        u_ops = json_loads_or(pw_snap["user_sat_outpoints_json"], ())

        unspent_v, _ = self.node.inspect_evicted_inputs(v_metas, target_txid=tx_l, keep_raw_items=True)
        unspent_s, _ = self.node.inspect_evicted_inputs(s_metas, target_txid=tx_l, keep_raw_items=True)
        unspent_u, u_conflict = self.node.inspect_evicted_inputs(u_ops, target_txid=tx_l, keep_raw_items=False)
        if unspent_v is None or unspent_s is None or unspent_u is None:
            return

        with self.db.write_tx() as cur:
            self.db.revert_evicted_withdrawal_db(
                cur, pw_snap, unspent_v, u_conflict, unix_ts(),
                unspent_vault_sat_meta=unspent_s, cfg=c, unspent_user_sat_ops=unspent_u,
            )
        raise ValueError(
            f"Withdrawal transaction was rejected by the Bitcoin network: {sanitize_log_str(raw_err, 120)}"
        )

    def _finalize_withdrawal_broadcast(self, wid, raw_hex, pw_snap, cfg):
        bcast = self.node.broadcast_raw_tx(raw_hex)
        if bcast["accepted"]:
            with self.db.write_tx() as cur:
                self.db.promote_withdrawal_completed_db(cur, wid)
            return "COMPLETED"
        if not bcast["transient"]:
            self._rollback_rejected_withdrawal(pw_snap, bcast["error"], cfg=cfg)
        return "BROADCASTING"

    def prepare_pocket_withdraw(self, body, now_ts=None):
        require_json_dict(body, "Withdrawal request")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        amt = parse_strict_int(
            body.get("amount_nah"), "Withdrawal amount", c.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS
        )
        fee_sats = parse_strict_int(
            body.get("fee_sats"), "Bitcoin network fee", MIN_WITHDRAW_FEE_SATS, MAX_SAFE_FEE_SATS
        )
        sat_pairs = parse_user_outpoint_list(
            body.get("user_sat_outpoints"),
            max_inputs=MAX_USER_SAT_INPUTS_PER_WITHDRAW,
            item_label="BTC fee coin",
        )
        sat_ops = [f"{tl}:{vi}" for tl, vi in sat_pairs]

        clean_user, pk_user32, cur_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(c), body,
            lambda u_addr, t: build_withdraw_prepare_auth_msg(u_addr, amt, fee_sats, sat_ops, t),
            self.channel_pubkey32, now_ts=ts,
        )
        self._check_wallet_tx_rate(clean_user, cfg=c)

        verified_u_sats = self.node.verify_user_pure_btc_inputs(clean_user, sat_ops)
        fees = self.node.get_fee_estimates()
        self.db.sweep_expired_locks_committed(cur_ts, dual_lock_sec=c.prep_lock_seconds, cfg=c)

        with self.db.write_tx() as cur:
            self.db.sweep_expired_locks(cur, cur_ts, dual_lock_sec=c.prep_lock_seconds, cfg=c)
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, clean_user, amt, cur_ts,
                check_withdraw_cooldown=True, check_inflight_withdrawal=True,
            )
            cur_bal = int(p_row["nah_balance"])
            self.db.enforce_pocket_balance_rules(
                cur, clean_user, cur_bal, cur_bal - amt, c, allow_over_cap=True
            )
            for u in verified_u_sats:
                self.db.assert_user_outpoint_available(cur, u["outpoint"], cur_ts, caller_addr=clean_user)

            avail_v = self.db.query_unlocked_vault_nah_ro(cur, cur_ts)
            v_list = select_vault_packets(avail_v, amt, max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW)
            peel_min = self._peel_threshold_ro(cur, cur_ts, c)
            st_fee = c.effective_pocket_exit_fee_sats()

            plan = build_vault_withdraw_tx(
                v_list, verified_u_sats, pk_user32, self.vault_pubkey32,
                amt, fee_sats, station_fee_sats=st_fee,
                min_relay_feerate=c.relay_feerate_floor(),
                peel_threshold_sats=peel_min,
            )
            assert_ceremony_fee_meets_network(
                plan["user_paid_fee_sats"], plan["vsize"], fees["half_hour_sat_vb"],
                min_mempool_rate=fees["minimum_sat_vb"],
                min_relay_feerate=c.relay_feerate_floor(),
                floor_sats=MIN_WITHDRAW_FEE_SATS,
                action_label="withdrawal",
            )

            wid = secrets.token_hex(16)
            exp_ts = cur_ts + int(c.prep_lock_seconds)
            v_ops = [v["outpoint"] for v in v_list]
            for v_op in v_ops:
                cur.execute("UPDATE vault_utxos SET locked_until = ? WHERE outpoint = ?", (exp_ts, v_op))
            self.db.lock_user_outpoints_db(
                cur, clean_user, sat_ops, exp_ts,
                withdrawal_id=wid, verified_owner=1, now_ts=cur_ts,
            )

            next_depth = max((0 if int(v["confirmed_l1"]) else int(v["mempool_depth"])) for v in v_list) + 1
            v_chg_nah = sum(int(x["nah_amount"]) for x in plan["vault_nah_change_outputs"])
            ins_j, outs_j = pack_ceremony_io(plan)
            v_metas = [pack_vault_input_meta(v) for v in v_list]
            sat_rec_j = (
                compact_json(plan["vault_sat_recycle_output"])
                if plan["vault_sat_recycle_output"] is not None else ""
            )

            cur.execute(
                "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, "
                "operator_fee_nah, vault_change_nah, fee_sats, station_fee_sats, is_sponsored, "
                "user_sat_outpoints_json, vault_sat_outpoints_json, vault_sat_inputs_meta_json, "
                "vault_outpoints_json, vault_inputs_meta_json, vault_nah_changes_json, "
                "vault_sat_recycle_json, vault_next_depth, txid, inputs_json, outputs_json, "
                "sighashes_vault_json, sighashes_user_json, raw_tx_hex, status, expires_at, created_at) "
                "VALUES (?, ?, ?, 0, ?, ?, ?, 0, ?, '[]', '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 'PREPARED', ?, ?)",
                (
                    wid, clean_user, amt, v_chg_nah, int(plan["user_paid_fee_sats"]), st_fee,
                    compact_json(sat_ops), compact_json(v_ops), compact_json(v_metas),
                    compact_json(plan["vault_nah_change_outputs"]), sat_rec_j, next_depth,
                    plan["txid"], compact_json(ins_j), compact_json(outs_j),
                    compact_json(plan["sighashes_vault"]), compact_json(plan["sighashes_user"]),
                    exp_ts, cur_ts,
                ),
            )

        return {
            "withdrawal_id": wid,
            "txid": plan["txid"],
            "unsigned_hex": plan["unsigned_hex"],
            "vsize": int(plan["vsize"]),
            "sighashes_user": list(plan["sighashes_user"]),
            "user_paid_fee_sats": int(plan["user_paid_fee_sats"]),
            "station_fee_sats": st_fee,
            "expires_at": exp_ts,
            "fee_summary": compute_fee_summary(
                amt, 0, plan["user_paid_fee_sats"], st_fee, "POCKET_WITHDRAW"
            ),
        }

    def confirm_pocket_withdraw(self, body, now_ts=None):
        require_json_dict(body, "Withdrawal confirmation")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()
        auth_nonce = parse_pocket_auth_nonce(body)

        clean_user, _, cur_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(c), body,
            lambda u_addr, t: build_withdraw_confirm_auth_msg(u_addr, wid, auth_nonce, t),
            self.channel_pubkey32, now_ts=ts,
        )
        st_pk_hex = self.channel_pubkey32.hex()

        with self.db.write_tx() as cur:
            pw = self.db.get_pending_withdrawal_ro(cur, wid)
            if pw is None or pw["user_address"] != clean_user:
                raise ValueError("Prepared withdrawal was not found")
            if pw["status"] in ("BROADCASTING", "COMPLETED", "CONFIRMED_L1"):
                return {
                    "withdrawal_id": wid,
                    "txid": pw["txid"],
                    "status": pw["status"],
                    "idempotent": True,
                    **self.db.read_pocket_sync_state(cur, clean_user),
                    "receipt": self.db.get_transfer_ro(cur, wid, station_pubkey_hex=st_pk_hex),
                }
            if pw["status"] != "PREPARED" or int(pw["expires_at"]) <= cur_ts:
                raise ValueError("Prepared withdrawal expired — prepare a fresh withdrawal")

            txid, raw_hex = verify_and_assemble_signed_withdrawal(
                pw, body, self.vault_priv32, self.vault_pubkey32
            )
            amt, st_fee = int(pw["amount_nah"]), int(pw["station_fee_sats"])
            self.db.assert_pocket_ready_for_spend(
                cur, clean_user, amt, cur_ts, auth_nonce=auth_nonce,
                check_withdraw_cooldown=False, check_inflight_withdrawal=False,
            )
            self.db.debit_pocket_balance_db(cur, clean_user, amt, c, cur_ts, bump_nonce=True)

            self.db.spend_and_recycle_vault_coins_db(
                cur, txid, cur_ts,
                vault_ops=json_loads_or(pw["vault_outpoints_json"], ()),
                user_ops=json_loads_or(pw["user_sat_outpoints_json"], ()),
                nah_changes=json_loads_or(pw["vault_nah_changes_json"], ()),
                sat_recycle=json_loads_or(pw["vault_sat_recycle_json"], None),
                next_depth=int(pw["vault_next_depth"]),
                trusted_internal=0, confirmed_l1=0, origin_id=wid,
            )
            cur.execute(
                "UPDATE pending_withdrawals SET status = 'BROADCASTING', raw_tx_hex = ? "
                "WHERE withdrawal_id = ? AND status = 'PREPARED'",
                (raw_hex, wid),
            )
            if cur.rowcount != 1:
                raise ValueError("Prepared withdrawal state changed at the same time — refresh your wallet")

            receipt = self.db.record_signed_transfer(
                cur, wid, clean_user, clean_user, amt, 0,
                "POCKET_WITHDRAW", self.channel_priv32, cur_ts, station_fee_sats=st_fee,
            )
            receipt["station_pubkey_hex"] = st_pk_hex
            self.db.assert_vault_por_solvent_ro(cur, cur_ts, cfg=c)
            sync_st = self.db.read_pocket_sync_state(cur, clean_user)
            pw_snap = dict(self.db.get_pending_withdrawal_ro(cur, wid))

        final_st = self._finalize_withdrawal_broadcast(wid, raw_hex, pw_snap, c)
        return {
            "withdrawal_id": wid,
            "txid": txid,
            "status": final_st,
            "idempotent": False,
            **sync_st,
            "receipt": receipt,
        }

    def cancel_pocket_withdraw(self, body, now_ts=None):
        require_json_dict(body, "Withdrawal cancel request")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        wid = parse_strict_hex(body.get("withdrawal_id"), 16, "Withdrawal ID").hex()

        clean_user, _, cur_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(c), body,
            lambda u_addr, t: build_withdraw_cancel_auth_msg(u_addr, wid, t),
            self.channel_pubkey32, now_ts=ts,
        )

        with self.db.write_tx() as cur:
            pw = self.db.get_pending_withdrawal_ro(cur, wid)
            if pw is None or pw["user_address"] != clean_user:
                raise ValueError("Prepared withdrawal was not found")
            if pw["status"] != "PREPARED":
                raise ValueError("Withdrawal has already been broadcast and can no longer be cancelled")
            self.db.abort_prepared_withdrawal_db(cur, pw)
            self.db.apply_pocket_cooldown_db(
                cur, clean_user, cur_ts + CANCEL_WITHDRAW_COOLDOWN_SECONDS,
                cur_ts, full_cooldown=False, cfg=c,
            )

        return {
            "cancelled": True,
            "withdrawal_id": wid,
            "withdraw_cooldown_seconds": CANCEL_WITHDRAW_COOLDOWN_SECONDS,
        }

    def pocket_sponsored_withdraw(self, body, now_ts=None):
        require_json_dict(body, "Zero-BTC withdrawal request")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        if int(c.sponsored_nah_per_ksat) <= 0:
            raise ValueError(
                "Zero-BTC sponsored withdrawals are disabled on this Station — attach a BTC fee coin instead"
            )

        amt = parse_strict_int(
            body.get("amount_nah"), "Withdrawal amount", c.min_l1_withdraw_nah, MAX_CIRCULATING_NAHS
        )
        auth_nonce = parse_pocket_auth_nonce(body)
        quoted_fee = parse_opt_quoted_fee_nah(body)

        clean_user, pk_user32, cur_ts = verify_user_auth_address(
            body.get("user_address"), self.forbidden_user_addresses(c), body,
            lambda u_addr, t: build_sponsored_withdraw_auth_msg(
                u_addr, amt, auth_nonce, t, signed_fee_nah=quoted_fee
            ),
            self.channel_pubkey32, now_ts=ts,
        )
        self._check_wallet_tx_rate(clean_user, cfg=c)

        self.node.require_synced_tip()
        half_rate = float(self.node.get_fee_estimates()["half_hour_sat_vb"])
        if half_rate > float(c.sponsored_max_feerate):
            raise ValueError(
                f"Bitcoin network feerate ({half_rate:.2f} sat/vB) is above the zero-BTC withdrawal cap "
                f"({c.sponsored_max_feerate:.2f} sat/vB) — attach a BTC fee coin or retry when fees drop"
            )

        with self.db.write_tx() as cur:
            self.db.sweep_expired_locks(cur, cur_ts, dual_lock_sec=c.prep_lock_seconds, cfg=c)
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, clean_user, amt + 1, cur_ts, auth_nonce=auth_nonce,
                check_withdraw_cooldown=True, check_inflight_withdrawal=True,
            )
            avail_v = self.db.query_unlocked_vault_nah_ro(cur, cur_ts)
            v_list = select_vault_packets(avail_v, amt, max_inputs=MAX_VAULT_INPUTS_PER_WITHDRAW)
            free_sats = self.db.query_unlocked_confirmed_sats_ro(cur, cur_ts)
            cur_surge = self.db.get_decayed_surge_bps(cur, cur_ts)
            bond_sats = self.db.vault_bond_sats_ro(cur, include_trusted_mempool=False) if c.public_url else None

            sat_pick, exact_est, _, spons_q = price_sponsored_vault_exit(
                free_sats, v_list, self.vault_pubkey32, amt, half_rate, c,
                surge_bps=cur_surge, total_vault_bond_sats=bond_sats, strict_errors=True,
            )
            spons_fee_nah = int(spons_q["sponsored_fee_nah"])
            bal = int(p_row["nah_balance"])

            if quoted_fee is not None:
                max_sig = max(spons_fee_nah * 2, spons_fee_nah + 10_000)
                if quoted_fee < spons_fee_nah or quoted_fee > max_sig:
                    raise ValueError(
                        f"Zero-BTC withdrawal fee changed while you were reviewing "
                        f"(quoted {quoted_fee:,} nah, current {spons_fee_nah:,} nah) — "
                        f"refresh your quote and confirm again"
                    )
                eff_op_fee = int(quoted_fee)
            else:
                rem = bal - (amt + spons_fee_nah)
                eff_op_fee = (
                    (spons_fee_nah + rem)
                    if (0 < rem <= 2 and rem < int(c.min_pocket_balance_nah))
                    else spons_fee_nah
                )

            self.db.debit_pocket_balance_db(cur, clean_user, amt + eff_op_fee, c, cur_ts, bump_nonce=True)
            plan = build_sponsored_withdraw_tx(
                v_list, sat_pick, pk_user32, self.vault_pubkey32, amt, half_rate,
                self.vault_priv32,
                min_vault_sat_change=int(exact_est["min_vault_sat_change"]),
                min_relay_feerate=c.relay_feerate_floor(),
            )

            wid = sha256(f"swd|{clean_user}|{auth_nonce}".encode("ascii")).hex()[:32]
            next_depth = max((0 if int(v["confirmed_l1"]) else int(v["mempool_depth"])) for v in v_list) + 1
            v_chg_nah = sum(int(x["nah_amount"]) for x in plan["vault_nah_change_outputs"])
            v_metas = [pack_vault_input_meta(v) for v in v_list]
            s_metas = [pack_sat_input_meta(s) for s in sat_pick]
            sat_chg_j = (
                compact_json(plan["vault_sat_change_output"])
                if plan["vault_sat_change_output"] is not None else ""
            )

            self.db.spend_and_recycle_vault_coins_db(
                cur, plan["txid"], cur_ts,
                vault_ops=plan["spent_nah_outpoints"],
                sat_ops=plan["spent_sat_outpoints"],
                nah_changes=plan["vault_nah_change_outputs"],
                sat_recycle=plan["vault_sat_change_output"],
                next_depth=next_depth,
                trusted_internal=1, confirmed_l1=0, origin_id=wid,
            )
            cur.execute(
                "INSERT INTO pending_withdrawals (withdrawal_id, user_address, amount_nah, "
                "operator_fee_nah, vault_change_nah, fee_sats, station_fee_sats, is_sponsored, "
                "user_sat_outpoints_json, vault_sat_outpoints_json, vault_sat_inputs_meta_json, "
                "vault_outpoints_json, vault_inputs_meta_json, vault_nah_changes_json, "
                "vault_sat_recycle_json, vault_next_depth, txid, inputs_json, outputs_json, "
                "sighashes_vault_json, sighashes_user_json, raw_tx_hex, status, expires_at, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 0, 1, '[]', ?, ?, ?, ?, ?, ?, ?, ?, '[]', '[]', '[]', '[]', ?, 'BROADCASTING', 0, ?)",
                (
                    wid, clean_user, amt, eff_op_fee, v_chg_nah, int(plan["effective_fee_sats"]),
                    compact_json(plan["spent_sat_outpoints"]), compact_json(s_metas),
                    compact_json(plan["spent_nah_outpoints"]), compact_json(v_metas),
                    compact_json(plan["vault_nah_change_outputs"]), sat_chg_j, next_depth,
                    plan["txid"], plan["raw_hex"], cur_ts,
                ),
            )
            self.db.adjust_vault_miner_fees_sats_db(
                cur, EXTERNAL_CARRIER_SATS + int(plan["effective_fee_sats"])
            )
            next_surge = self.db.ratchet_surge_bps_db(cur, cur_ts)
            self.db.apply_pocket_cooldown_db(
                cur, clean_user, cur_ts + SPONSORED_WITHDRAW_COOLDOWN_SECONDS,
                cur_ts, full_cooldown=False, cfg=c,
            )
            receipt = self.db.record_signed_transfer(
                cur, wid, clean_user, clean_user, amt, eff_op_fee,
                "SPONSORED_WITHDRAW", self.channel_priv32, cur_ts,
            )
            receipt["station_pubkey_hex"] = self.channel_pubkey32.hex()
            self.db.assert_vault_por_solvent_ro(cur, cur_ts, cfg=c)
            sync_st = self.db.read_pocket_sync_state(cur, clean_user)
            pw_snap = dict(self.db.get_pending_withdrawal_ro(cur, wid))

        final_st = self._finalize_withdrawal_broadcast(wid, plan["raw_hex"], pw_snap, c)
        return {
            "withdrawal_id": wid,
            "txid": plan["txid"],
            "status": final_st,
            "sponsored_surge_bps": next_surge,
            "fee_summary": compute_fee_summary(
                amt, eff_op_fee, 0, 0, "SPONSORED_WITHDRAW",
                sponsored_sats_covered=spons_q["sponsored_sats_total"],
            ),
            **sync_st,
            "receipt": receipt,
        }

    # === 4. SHARED OUTBOUND HTLC ROUTE PLANNER & POCKET HTLC OPERATIONS ===
    def parse_outbound_htlc_destination(self, body, cfg=None):
        c = self.current_cfg() if cfg is None else cfg_or_default(cfg)
        final_recip_addr = validate_distinct_user_p2tr(
            body.get("recipient_address"), self.forbidden_user_addresses(c),
            field_name="Recipient address",
        )
        final_recip_cid = parse_opt_hex(body.get("recipient_channel_id"), 16, "Recipient account ID")
        raw_dest = normalize_optional_peer_url(
            body.get("dest_station_url", ""), allow_loopback_http=c.allow_loopback_peers
        )
        dest_url = "" if raw_dest == c.public_url else raw_dest
        return final_recip_addr, final_recip_cid, dest_url

    def plan_outbound_htlc_route_ro(
        self, cur, source_type, sender_addr, body, deliver_amt, pay_hash_hex,
        cltv_expiry, eff_tip, cur_ts, cfg, *, upstream_cid="",
    ):
        """Plans local Pocket, local 2-of-2 account, or cross-Station connector HTLC routing."""
        src_u = str(source_type).strip().upper()
        final_recip_addr, final_recip_cid, dest_url = self.parse_outbound_htlc_destination(body, cfg)
        emit_ack = parse_opt_bool_flag(body.get("emit_lock_ack", False), "Lock receipt flag")
        self.db.assert_hash_available_ro(cur, pay_hash_hex)

        if not dest_url:
            if final_recip_addr == sender_addr and not final_recip_cid:
                raise ValueError("Sender and recipient addresses must be different")
            target_addr, target_ch_id = final_recip_addr, final_recip_cid
            up_gap = route_upstream_cltv_gap(src_u, has_channel_target=bool(target_ch_id))

            if target_ch_id:
                rch = self.db.assert_channel_can_receive_htlc_ro(
                    cur, target_ch_id, deliver_amt,
                    expected_user_addr=final_recip_addr,
                    min_channel_htlc_nah=effective_min_channel_htlc_nah(cfg),
                    exclude_cid=upstream_cid,
                )
                verify_recipient_htlc_invoice_payload(
                    body, target_ch_id, deliver_amt, pay_hash_hex, rch["user_pubkey"],
                    now_ts=cur_ts, station_url="", local_station_url=cfg.public_url,
                    allow_loopback_http=cfg.allow_loopback_peers,
                )
                min_d = compute_outbound_channel_htlc_min_delta(up_gap, emit_lock_ack=emit_ack)
                cltv_i = validate_outbound_htlc_cltv(
                    cltv_expiry, eff_tip, min_delta_blocks=min_d, emit_lock_ack=emit_ack
                )
                down_cltv = cltv_i - up_gap
            else:
                if body.get("invoice_sig_hex"):
                    verify_recipient_htlc_invoice_payload(
                        body, "", deliver_amt, pay_hash_hex, decode_p2tr_address(final_recip_addr),
                        now_ts=cur_ts, station_url="", local_station_url=cfg.public_url,
                        allow_loopback_http=cfg.allow_loopback_peers,
                    )
                self.db.assert_recipient_pocket_can_receive_ro(cur, target_addr, deliver_amt, cfg)
                if src_u == "CHANNEL" and self.db.free_vault_nah_ro(cur, cur_ts, cfg) < int(deliver_amt):
                    raise ValueError(
                        "Station Vault does not have enough free nah to back an incoming Pocket payment from this account right now"
                    )
                min_d = (
                    max(OUTBOUND_HTLC_CLTV_DELTA, up_gap + LOCK_ACK_MIN_CLTV_LEAD_BLOCKS)
                    if src_u == "CHANNEL" else INBOUND_HTLC_CLTV_DELTA
                )
                cltv_i = validate_outbound_htlc_cltv(
                    cltv_expiry, eff_tip, min_delta_blocks=min_d, emit_lock_ack=bool(cfg.public_url)
                )
                down_cltv = (cltv_i - up_gap) if src_u == "CHANNEL" else cltv_i

            return {
                "final_recip_addr": final_recip_addr,
                "final_recip_cid": final_recip_cid,
                "dest_url": "",
                "target_addr": target_addr,
                "target_ch_id": target_ch_id,
                "bridge_ppm": 0,
                "bridge_fee_nah": 0,
                "route_amt": int(deliver_amt),
                "cltv_expiry": cltv_i,
                "down_cltv": down_cltv,
                "emit_ack": emit_ack,
                "fwd_env_json": "",
            }

        if self.db.get_verified_peer_ro(cur, dest_url, cfg, cur_ts) is None:
            raise ValueError("Destination Station is not in the verified peer directory")

        has_inv_sig = bool(body.get("invoice_sig_hex"))
        if final_recip_cid or has_inv_sig:
            verify_recipient_htlc_invoice_payload(
                body, final_recip_cid, deliver_amt, pay_hash_hex,
                decode_p2tr_address(final_recip_addr),
                now_ts=cur_ts, station_url=dest_url, local_station_url=cfg.public_url,
                allow_loopback_http=cfg.allow_loopback_peers,
            )

        req_bridge_addr = parse_opt_p2tr(body.get("bridge_address"), "Connector address")
        bridges = self.db.list_active_bridges_ro(
            cur, cur_ts, source_url=cfg.public_url, dest_url=dest_url,
            amount_nah=deliver_amt, cfg=cfg, bridge_address=req_bridge_addr,
            limit=8, exclude_cid=upstream_cid, require_free_vault=(src_u == "CHANNEL"),
        )
        bq = next((b for b in bridges if b["bridge_address"] != sender_addr), None)
        if bq is None:
            raise ValueError(
                "No active cross-Station connector has enough liquidity for this destination right now"
            )

        br_ppm = int(bq["fee_ppm"])
        br_fee = compute_operator_fee_nah(deliver_amt, br_ppm)
        route_amt = int(deliver_amt) + br_fee
        target_addr = bq["bridge_address"]

        pinned_b_cid = parse_opt_hex(body.get("bridge_channel_id"), 16, "Connector account ID")
        cand_b_cid = pinned_b_cid or str(bq.get("best_bridge_channel_id") or "")
        target_ch_id = ""
        if cand_b_cid:
            try:
                self.db.assert_channel_can_receive_htlc_ro(
                    cur, cand_b_cid, route_amt,
                    expected_user_addr=target_addr,
                    min_channel_htlc_nah=effective_min_channel_htlc_nah(cfg),
                    exclude_cid=upstream_cid,
                )
                target_ch_id = cand_b_cid
            except ValueError:
                if pinned_b_cid:
                    raise
                target_ch_id = ""

        if not target_ch_id:
            self.db.assert_recipient_pocket_can_receive_ro(cur, target_addr, route_amt, cfg)
            if src_u == "CHANNEL" and self.db.free_vault_nah_ro(cur, cur_ts, cfg) < route_amt:
                raise ValueError(
                    "Station Vault does not have enough free nah to back connector Pocket settlement right now"
                )

        up_gap = (
            HTLC_CHANNEL_MIN_CLTV_GAP
            if (src_u == "CHANNEL" or bool(target_ch_id))
            else BRIDGE_POCKET_ACK_SAFETY_BLOCKS
        )
        min_d = max(
            BRIDGE_OUTBOUND_HTLC_CLTV_DELTA,
            up_gap + BRIDGE_MIN_CLTV_GAP + BRIDGE_DEST_MIN_FORWARD_BLOCKS,
        )
        cltv_i = validate_outbound_htlc_cltv(
            cltv_expiry, eff_tip,
            min_delta_blocks=min_d, max_delta_blocks=MAX_OUTBOUND_CLTV_DELTA,
            emit_lock_ack=False,
        )
        down_cltv = cltv_i - up_gap
        fwd_env = {
            "dest_station_url": dest_url,
            "final_recipient_address": final_recip_addr,
            "final_recipient_channel_id": final_recip_cid,
            "final_deliver_nah": int(deliver_amt),
            "bridge_fee_nah": br_fee,
            "max_downstream_cltv": down_cltv - BRIDGE_MIN_CLTV_GAP,
        }
        if has_inv_sig:
            fwd_env["invoice_expiry"] = int(body["invoice_expiry"])
            fwd_env["invoice_sig_hex"] = str(body["invoice_sig_hex"]).strip().lower()

        return {
            "final_recip_addr": final_recip_addr,
            "final_recip_cid": final_recip_cid,
            "dest_url": dest_url,
            "target_addr": target_addr,
            "target_ch_id": target_ch_id,
            "bridge_ppm": br_ppm,
            "bridge_fee_nah": br_fee,
            "route_amt": route_amt,
            "cltv_expiry": cltv_i,
            "down_cltv": down_cltv,
            "emit_ack": False,
            "fwd_env_json": compact_json(fwd_env),
        }

    def pocket_htlc_lock(self, body, now_ts=None):
        require_json_dict(body, "Locked-payment request")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        forbidden = self.forbidden_user_addresses(c)

        clean_sender = validate_distinct_user_p2tr(
            body.get("sender_address"), forbidden, field_name="Sender address"
        )
        pk_sender32 = decode_p2tr_address(clean_sender)
        amt = parse_strict_int(
            body.get("amount_nah"), "Payment amount", c.min_transfer_nah, MAX_CIRCULATING_NAHS
        )
        enforce_payment_nah_cap(amt, c.max_payment_nahs, c.cold_wallet_url, label="Locked payment")
        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        cltv_req = parse_strict_int(body.get("cltv_expiry"), "Locked-payment timeout block", RUNE_BLOCK, 10_000_000)
        auth_nonce = parse_pocket_auth_nonce(body)
        quoted_fee = parse_opt_quoted_fee_nah(body)
        final_recip_addr, final_recip_cid, dest_url = self.parse_outbound_htlc_destination(body, c)

        cur_ts = verify_htlc_target_auth(
            pk_sender32, body, final_recip_cid, final_recip_addr, dest_url,
            lambda target_id, t: build_pocket_htlc_lock_auth_msg(
                clean_sender, target_id, amt, ph_hex, cltv_req,
                auth_nonce, t, signed_fee_nah=quoted_fee,
            ),
            self.channel_pubkey32,
        )
        self._check_wallet_tx_rate(clean_sender, amount_nah=amt, cfg=c)
        eff_tip = self.node.require_synced_tip()

        with self.db.write_tx() as cur:
            self.db.sweep_expired_locks(cur, cur_ts, dual_lock_sec=c.prep_lock_seconds, cfg=c)
            p_row = self.db.assert_pocket_ready_for_spend(
                cur, clean_sender, amt, cur_ts, auth_nonce=auth_nonce
            )
            plan = self.plan_outbound_htlc_route_ro(
                cur, "POCKET", clean_sender, body, amt, ph_hex,
                cltv_req, eff_tip, cur_ts, c,
            )
            bal = int(p_row["nah_balance"])
            if quoted_fee is not None:
                loc_fee, br_fee, tot_fee = resolve_pocket_send_fees(
                    amt, quoted_fee, bal, c.send_fee_ppm, plan["bridge_ppm"]
                )
            else:
                loc_fee, br_fee, tot_fee = compute_pocket_send_fee_nah(
                    amt, c.send_fee_ppm, plan["bridge_ppm"]
                )
                rem = bal - (amt + tot_fee)
                if 0 < rem <= 2 and rem < int(c.min_pocket_balance_nah):
                    loc_fee += rem
                    tot_fee += rem

            self.db.debit_pocket_balance_db(cur, clean_sender, amt + tot_fee, c, cur_ts, bump_nonce=True)
            route_id = sha256(f"phtlc|{clean_sender}|{auth_nonce}|{ph_hex}".encode("ascii")).hex()[:32]
            local_ack, route_st = self.db.insert_outbound_htlc_route_db(
                cur, route_id, "POCKET", clean_sender, "",
                ph_hex, plan["target_ch_id"], plan["target_addr"], plan["final_recip_addr"],
                plan["dest_url"], amt, plan["route_amt"], loc_fee, br_fee,
                plan["cltv_expiry"], plan["down_cltv"], plan["fwd_env_json"],
                plan["emit_ack"], self.channel_priv32, c, cur_ts,
            )
            self.db.assert_vault_por_solvent_ro(cur, cur_ts, cfg=c)
            sync_st = self.db.read_pocket_sync_state(cur, clean_sender)
            rt_row = dict(self.db.get_htlc_route_ro(cur, ph_hex))

        rail_lbl = "BRIDGE_HTLC" if plan["dest_url"] else "POCKET_HTLC"
        return {
            **format_wallet_htlc_route(rt_row, inbound=False),
            "route_status": route_st,
            "lock_ack": local_ack,
            **sync_st,
            "fee_summary": compute_fee_summary(amt, tot_fee, 0, 0, rail_lbl),
        }

    def pocket_htlc_claim(self, body, now_ts=None):
        require_json_dict(body, "Locked-payment claim")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        clean_recip = validate_distinct_user_p2tr(
            body.get("recipient_address"), self.forbidden_user_addresses(c),
            field_name="Recipient address",
        )
        ph_hex, pre_b = verify_htlc_preimage(body.get("payment_hash_hex"), body.get("preimage_hex"))
        eff_tip = self.node.require_synced_tip()

        with self.db.write_tx() as cur:
            res = self.db.claim_pocket_htlc_db(
                cur, ph_hex, clean_recip, pre_b, self.channel_priv32,
                ts, cfg=c, btc_tip=eff_tip, preimage_verified=True,
            )
            res["station_pubkey_hex"] = self.channel_pubkey32.hex()
            self.db.assert_vault_por_solvent_ro(cur, ts, cfg=c)
            sync_st = self.db.read_pocket_sync_state(cur, clean_recip)

        return {**sync_st, "payment_hash_hex": ph_hex, "receipt": res}

    def pocket_htlc_cancel(self, body, now_ts=None):
        require_json_dict(body, "Locked-payment refund request")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()

        clean_sender, _, cur_ts = verify_user_auth_address(
            body.get("sender_address"), self.forbidden_user_addresses(c), body,
            lambda s_addr, t: build_pocket_htlc_cancel_auth_msg(s_addr, ph_hex, t),
            self.channel_pubkey32, now_ts=ts, field_name="Sender address",
        )
        eff_tip = self.node.get_consensus_tip()

        with self.db.write_tx() as cur:
            rt = self.db.get_htlc_route_ro(cur, ph_hex)
            if rt is None or rt["source_type"] != "POCKET" or rt["sender_address"] != clean_sender:
                raise ValueError("No matching outgoing Pocket locked payment found")
            if rt["route_status"] == "CANCELLED":
                return {
                    "cancelled": True,
                    "idempotent": True,
                    "payment_hash_hex": ph_hex,
                    **self.db.read_pocket_sync_state(cur, clean_sender),
                }
            has_down = self.db.has_active_downstream_channel_htlc_ro(cur, ph_hex)
            ready, reason, _ = evaluate_outbound_htlc_cancel_readiness(
                rt, eff_tip, cur_ts, has_active_downstream_htlc=has_down
            )
            if not ready:
                raise ValueError(reason)
            terms = {}
            self.db.refund_pocket_route_db(cur, rt, cur_ts, cfg=c, out_terms=terms)
            self.db.assert_vault_por_solvent_ro(cur, cur_ts, cfg=c)
            sync_st = self.db.read_pocket_sync_state(cur, clean_sender)

        return {
            "cancelled": True,
            "idempotent": False,
            "payment_hash_hex": ph_hex,
            "settlement": terms,
            **sync_st,
        }

    # === 5. CROSS-STATION CONNECTOR QUOTES, LOCK-ACKS & PEER DIRECTORY GOSSIP ===
    def list_bridges(self, query_params=None, now_ts=None):
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        q = query_params if isinstance(query_params, dict) else {}
        dest_u = normalize_optional_peer_url(
            q.get("dest_station_url", ""), allow_loopback_http=c.allow_loopback_peers
        )
        b_addr = parse_opt_p2tr(q.get("bridge_address"), "Connector address")
        amt = parse_peers_filter_amount_nah(q)
        lim, _ = parse_peers_page_params(q)

        with self.db.read_cursor() as rcur:
            items = self.db.list_active_bridges_ro(
                rcur, ts, source_url=c.public_url, dest_url=dest_u,
                amount_nah=amt, cfg=c, bridge_address=b_addr, limit=lim,
            )
        return {"bridges": items, "count": len(items)}

    def publish_bridge_quote(self, body, now_ts=None):
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        if not c.public_url:
            raise ValueError("This Station does not have a public URL configured for cross-Station connectors")

        q_info = verify_bridge_quote(body, now_ts=ts, allow_loopback_http=c.allow_loopback_peers)
        validate_distinct_user_p2tr(
            q_info["bridge_address"], self.forbidden_user_addresses(c),
            field_name="Connector address",
        )
        if q_info["source_station_url"] != c.public_url:
            raise ValueError("Connector quote source Station URL does not match this Station")
        self._check_wallet_tx_rate(q_info["bridge_address"], cfg=c)

        with self.db.write_tx() as cur:
            if self.db.get_verified_peer_ro(cur, q_info["dest_station_url"], c, ts) is None:
                raise ValueError("Destination Station is not in this Station's verified peer directory")
            room = self.db.compute_bridge_account_room_ro(cur, q_info["bridge_address"], c, ts)
            if not room["has_skin_in_game"]:
                raise ValueError(
                    "Connector wallet must hold an active Pocket balance or 2-of-2 account on this Station"
                )
            win = evaluate_bridge_quote_window(
                q_info["min_amount_nah"], q_info["max_amount_nah"], q_info["max_amount_nah"],
                q_info["fee_ppm"], room, min_channel_htlc_nah=effective_min_channel_htlc_nah(c),
            )
            if not win["eligible"]:
                raise ValueError("Connector account does not have enough free receiving room for this quote")

            bid = self.db.upsert_bridge_quote_db(
                cur, q_info, win["max_deliver_nah"], ts,
                max_per_address=c.max_bridges_per_address,
                max_per_dest=c.max_bridges_per_dest,
                max_tracked=c.max_tracked_bridges,
            )

        return {
            "bridge_id": bid,
            **q_info,
            "available_nah": int(win["max_deliver_nah"]),
        }

    def submit_bridge_lock_ack(self, body, now_ts=None):
        require_json_dict(body, "Connector lock receipt submission")
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        ph_hex = parse_strict_hex(body.get("payment_hash_hex"), 32, "Payment lock ID").hex()
        ack_raw = require_json_dict(body.get("lock_ack"), "Destination payment lock receipt")
        ack_sig_hex = parse_strict_hex(
            ack_raw.get("lock_ack_sig_hex"), 64, "Destination lock receipt signature"
        ).hex()
        down_req = (
            parse_strict_int(body.get("downstream_cltv"), "Connector timeout block", RUNE_BLOCK, 10_000_000)
            if body.get("downstream_cltv") not in (None, 0, "") else 0
        )

        clean_bridge, _, cur_ts = verify_user_auth_address(
            body.get("bridge_address"), self.forbidden_user_addresses(c), body,
            lambda b_addr, t: build_bridge_lock_ack_auth_msg(b_addr, ph_hex, ack_sig_hex, t),
            self.channel_pubkey32, now_ts=ts, field_name="Connector address",
        )
        eff_tip = self.node.require_synced_tip()

        with self.db.write_tx() as cur:
            rt = self.db.get_htlc_route_ro(cur, ph_hex)
            if rt is None or not rt["dest_station_url"]:
                raise ValueError("No matching cross-Station locked payment found for this payment lock ID")
            peer = self.db.get_verified_peer_ro(
                cur, rt["dest_station_url"], c, cur_ts, allow_solvent_fallback=True
            )
            if peer is None:
                raise ValueError("Destination Station is not verified in the peer directory")
            ack_info = verify_htlc_lock_ack(
                ack_raw, bytes.fromhex(peer["channel_pubkey_hex"]),
                now_ts=cur_ts, allow_loopback_http=c.allow_loopback_peers,
            )
            validate_lock_ack_cltv_lead(ack_info["cltv_expiry"], eff_tip)
            updated_rt, idempotent = self.db.accept_bridge_htlc_db(
                cur, ph_hex, clean_bridge, ack_info, down_req, cur_ts
            )

        return {
            "accepted": True,
            "idempotent": idempotent,
            **format_wallet_htlc_route(updated_rt, inbound=False),
        }

    def list_peers(self, query_params=None, now_ts=None):
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        q = query_params if isinstance(query_params, dict) else {}
        lim, off = parse_peers_page_params(q)
        req_amt = parse_peers_filter_amount_nah(q)
        sync_ok = self.node.is_indexer_synced()
        guard_ok, loop_health = self.get_runtime_health(ts)
        workers_ok = bool((loop_health or {}).get("workers_healthy", True))

        with self.db.read_cursor() as rcur:
            self_cand = None
            if c.public_url:
                eff_v, tot_l = self.db.vault_backing_totals_ro(rcur, ts, c)
                conf_v_nah = sum(
                    int(v["nah_amount"])
                    for v in self.db.query_unlocked_vault_nah_ro(rcur, 0, confirmed_only=True, busy=set())
                )
                bond_sats = self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=False)
                self_cand = {
                    "station_url": c.public_url,
                    "channel_pubkey_hex": self.channel_pubkey32.hex(),
                    "channel_station_address": self.channel_station_address,
                    "vault_address": self.vault_address,
                    "send_fee_ppm": int(c.send_fee_ppm),
                    "dual_open_fee_sats": int(c.effective_dual_open_fee_sats()),
                    "l1_exit_fee_sats": int(c.effective_pocket_exit_fee_sats()),
                    "free_unallocated_nahs": max(0, eff_v - tot_l),
                    "confirmed_bond_nahs": conf_v_nah,
                    "confirmed_bond_sats": bond_sats,
                    "proof_of_reserves_solvent": bool(eff_v >= tot_l),
                    "indexer_synced": sync_ok,
                    "safety_guard_healthy": guard_ok,
                    "workers_healthy": workers_ok,
                    "latency_ms": 1.0,
                    "fail_count": 0,
                    "verified_at": ts,
                }
            items, total = self.db.query_peers_page_ro(
                rcur, c, ts, self_candidate=self_cand,
                limit=lim, offset=off, required_amount_nah=req_amt,
            )

        return {"peers": items, "total": total, "limit": lim, "offset": off}

    def probe_and_verify_peer(
        self, station_url, now_ts=None, ann_fields=None, is_signed_announce=False
    ):
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        norm_u = normalize_peer_station_url(station_url, allow_loopback_http=c.allow_loopback_peers)
        if c.public_url and norm_u == c.public_url:
            raise ValueError("Cannot register this Station's own public URL as a remote peer")

        info, latency_ms = self.node.fetch_peer_json(norm_u, "/station/v1/info")
        if ann_fields is not None:
            if (
                str(info.get("channel_station_pubkey") or "").strip().lower() != ann_fields["channel_pubkey_hex"]
                or str(info.get("vault_address") or "").strip().lower() != ann_fields["vault_address"]
            ):
                raise ValueError("Peer Station /info keys do not match signed announcement")

        hints = normalize_bond_utxo_hints(
            (ann_fields or {}).get("bond_utxo_hints") or info.get("bond_utxo_hints") or ()
        )
        bond = self.node.verify_peer_vault_bond(info.get("vault_address"), bond_utxo_hints=hints)
        peer_rec = validate_peer_info_payload(
            info, bond["confirmed_bond_nahs"], bond["confirmed_bond_sats"],
            min_bond_nahs=c.min_peer_bond_nahs,
            min_bond_sats=c.min_peer_bond_sats,
            forbidden_addrs=self.forbidden_user_addresses(c),
            now_ts=ts, expected_station_url=norm_u,
            allow_loopback_http=c.allow_loopback_peers,
        )
        peer_rec["station_url"] = norm_u
        peer_rec["timestamp"] = int((ann_fields or {}).get("timestamp", ts))

        with self.db.write_tx() as cur:
            if is_signed_announce:
                self.db.can_accept_peer_announce_ro(cur, peer_rec, ts)
            saved = self.db.upsert_verified_peer_db(
                cur, peer_rec, bond["confirmed_bond_nahs"], True, latency_ms, ts,
                confirmed_bond_sats=bond["confirmed_bond_sats"],
                is_signed_announce=is_signed_announce, cfg=c,
            )

        return {**peer_rec, **bond, "latency_ms": latency_ms, "verified": bool(saved)}

    def accept_peer_announcement(self, body, client_ip="anon", now_ts=None):
        c = self.current_cfg()
        ts = unix_ts(now_ts)
        pa_buckets = getattr(self, "peer_announce_buckets", None)
        if pa_buckets is not None:
            check_rate_limit(
                pa_buckets, f"pa:{normalize_rate_limit_ip(client_ip)}",
                PEER_ANNOUNCE_RATE_LIMIT_PER_MIN,
            )

        ann = verify_peer_announcement(body, now_ts=ts, allow_loopback_http=c.allow_loopback_peers)
        if c.public_url and ann["station_url"] == c.public_url:
            raise ValueError("Cannot announce this Station's own public URL to itself")

        with self.db.read_cursor() as rcur:
            self.db.can_accept_peer_announce_ro(rcur, ann, ts)
        return self.probe_and_verify_peer(
            ann["station_url"], now_ts=ts, ann_fields=ann, is_signed_announce=True
        )

    def _build_self_peer_announcement(self, cfg, now_ts):
        if not cfg.public_url or not self.node.is_indexer_synced():
            return None, []
        with self.db.read_cursor() as rcur:
            eff_v, tot_l = self.db.vault_backing_totals_ro(rcur, now_ts, cfg)
            if eff_v < tot_l:
                return None, []
            conf_v_nah = sum(
                int(v["nah_amount"])
                for v in self.db.query_unlocked_vault_nah_ro(rcur, 0, confirmed_only=True, busy=set())
            )
            bond_sats = self.db.vault_bond_sats_ro(rcur, include_trusted_mempool=False)
            if not meets_peer_directory_bond(
                conf_v_nah, bond_sats, tot_l, cfg.min_peer_bond_nahs, cfg.min_peer_bond_sats
            ):
                return None, []
            u_sats = self.db.usable_vault_sats(rcur, now_ts)
            hints = self.db.query_bond_utxo_hints(rcur)
            targets = self.db.list_seed_and_sticky_peer_urls_ro(rcur, cfg)

        ann = sign_peer_announcement(
            cfg.public_url, self.channel_priv32, self.vault_priv32,
            cfg.send_fee_ppm, cfg.effective_pocket_exit_fee_sats(),
            max(0, eff_v - tot_l), usable_sats=u_sats,
            dual_open_fee_sats=cfg.effective_dual_open_fee_sats(),
            timestamp=now_ts, bond_utxo_hints=hints,
            allow_loopback_http=cfg.allow_loopback_peers,
        )
        return ann, targets

    def run_peer_gossip_cycle(self, now_ts=None):
        g_lock = getattr(self, "_gossip_lock", None)
        if g_lock is not None and not g_lock.acquire(blocking=False):
            return {"skipped": True}
        try:
            c = self.current_cfg()
            if not self.node.is_indexer_synced():
                return {"skipped": True}
            ts = unix_ts(now_ts)
            pub_u = c.public_url
            forbidden = self.forbidden_user_addresses(c)

            self_ann, push_targets = self._build_self_peer_announcement(c, ts)
            if self_ann is not None:
                for p_url in push_targets[:6]:
                    with contextlib.suppress(PeerHttpError, ValueError):
                        self.node.post_peer_json(p_url, "/station/v1/peers/announce", self_ann)

            with self.db.read_cursor() as rcur:
                tracked_urls = {
                    r[0] for r in rcur.execute("SELECT station_url FROM peer_stations").fetchall()
                }
                refresh_urls = [
                    r[0] for r in rcur.execute(
                        "SELECT station_url FROM peer_stations WHERE last_seen_at <= ? "
                        "ORDER BY is_sticky DESC, last_seen_at ASC LIMIT ?",
                        (ts - max(30, int(c.peer_gossip_interval_sec)), MAX_GOSSIP_PROBES_PER_CYCLE),
                    ).fetchall()
                ]
                crawl_sources = self.db.list_seed_and_sticky_peer_urls_ro(rcur, c)

            discovered = []
            beacon_scan = self.node.scan_l1_directory_beacons(max_txs=64)
            append_unique_urls(
                discovered, beacon_scan["urls"], exclude_url=pub_u,
                predicate=lambda u: u not in tracked_urls,
            )
            for src_u in crawl_sources[:2]:
                with contextlib.suppress(PeerHttpError, ValueError):
                    page, _ = self.node.fetch_peer_json(src_u, "/station/v1/peers?limit=50")
                    for cand_u, _, _ in filter_crawled_peer_items(
                        page.get("peers") if isinstance(page, dict) else (),
                        c, pub_u, forbidden, limit=50,
                    ):
                        if cand_u not in tracked_urls and cand_u not in discovered:
                            discovered.append(cand_u)

            unbootstrapped_seeds = [u for u in c.seed_peers if u != pub_u and u not in tracked_urls]
            failed_map = getattr(self, "_failed_peer_discovery_until", None)
            if failed_map is None:
                failed_map = {}

            queue = plan_gossip_probe_queue(
                failed_map, ts, MAX_GOSSIP_PROBES_PER_CYCLE, pub_u,
                refresh_urls, unbootstrapped_seeds, discovered, len(tracked_urls),
            )

            probed_ok = probed_fail = 0
            for cand_u in queue:
                try:
                    self.probe_and_verify_peer(cand_u, now_ts=ts)
                    failed_map.pop(cand_u, None)
                    probed_ok += 1
                except (PeerHttpError, ValueError) as exc:
                    probed_fail += 1
                    if cand_u in tracked_urls:
                        insolvent = "below 1-for-1" in str(exc) or "Vault bond is below" in str(exc)
                        with self.db.write_tx() as cur:
                            self.db.record_peer_probe_failure_db(
                                cur, cand_u, ts, mark_insolvent=insolvent
                            )
                    else:
                        failed_map[cand_u] = ts + 1_800
            return {"probed_ok": probed_ok, "probed_fail": probed_fail, "queued": len(queue)}
        finally:
            if g_lock is not None:
                g_lock.release()


if __name__ == "__main__":
    print(f"nah_back_pocket.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
