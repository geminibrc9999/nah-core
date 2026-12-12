#!/usr/bin/env python3
"""
nah_back_network.py (v8.0 — Timechain Coin Verifier, 4-Hop Bonds & Peer RPC)
High-level Bitcoin timechain coin verification and peer Station transport
coordinator (BitcoinNahNode, inheriting NodeSyncMixin): unifies
api.nahkahmotors.com, archival mempool.space and blockstream.info failover, and
optional air-gapped pruned Bitcoin Core RPC across 3-confirmation Vault and
wallet coin discovery (with fail-closed L1 Runestone protection on plain-BTC
fee coins and read-only 0-to-2-confirmation wallet coin progress reporting),
RBF-capable deposit refund inspection, 0-conf-hardened deposit and 2-of-2
funding verification, 64-input deposit ownership checks, operator Cold-funding
recognition, 3-confirmation spent external-input nah lookups, topological
order-independent 4-hop peer Vault bond verification, newest-first Bitcoin
directory discovery, and cached-TLS DNS-pinned SSRF-immune peer Station HTTPS
calls.
Requires Files 1, 2, and 8 (nah_back_keys, nah_back_rules, nah_back_sync).
"""

import collections
import contextlib
import http.client
import json
import socket
import ssl
import threading
import time
import urllib.parse

from nah_back_keys import (
    BEACON_ADDRESS, BEACON_SPK, DEFAULT_PEERS_PAGE_LIMIT,
    EXTERNAL_CARRIER_SATS, INTERNAL_CARRIER_SATS, MAX_BOND_UTXO_HINTS,
    MAX_PEERS_PAGE_LIMIT, MAX_VAULT_MEMPOOL_DEPTH, MIN_L1_CONFIRMATIONS,
    MIN_USER_SAT_UTXO, P2A_SPK, PEER_BOND_FEE_CUSHION_SATS,
    QUORUM_MAX_TIP_DELTA_BLOCKS, RUNE_BLOCK, STATION_VERSION,
    allocate_runestone_nah_outputs, confirmed_depth, decode_p2tr_address,
    is_hex64, normalize_p2tr_address, parse_raw_segwit_tx, parse_strict_hex,
    parse_strict_int, validate_standard_l1_funding_envelope,
    verify_funding_runestone_safe,
)
from nah_back_rules import (
    extract_l1_beacon_station_url, extract_utxo_txid_vout,
    is_restricted_ip_address, normalize_bond_utxo_hints,
    normalize_nah_core_address, normalize_peer_station_url, parse_ip_literal,
    parse_strict_json, safe_nonneg_int, safe_pos_float, sanitize_log_str,
)
from nah_back_sync import NodeSyncMixin, UpstreamHealthTracker

# ==============================================================================
# IMMUTABLE & PEER TRANSPORT CONSTANTS
# ==============================================================================
PEER_HTTP_TIMEOUT_SEC = 6.0
MAX_PEER_JSON_BYTES = 524_288
BEACON_MAX_TX_PAGES = 4
JIT_PROBE_MAX_CONCURRENT = 4
JIT_PROBE_FAIL_COOLDOWN_SEC = 120.0
JIT_CACHE_MAX_URLS = 4_096
MAX_PENDING_BOND_TXS = 16
USER_RUNESTONE_RAW_FETCH_CAP = 12

_PEER_SSL_LOCK = threading.Lock()
_PEER_SSL_CTX = None


# === 1. CACHED-TLS DNS-PINNED SSRF-SAFE PEER STATION HTTP/HTTPS CLIENT ===
def _get_peer_ssl_context():
    global _PEER_SSL_CTX
    with _PEER_SSL_LOCK:
        if _PEER_SSL_CTX is None:
            ctx = ssl.create_default_context()
            if hasattr(ssl, "TLSVersion") and hasattr(ctx, "minimum_version"):
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            _PEER_SSL_CTX = ctx
        return _PEER_SSL_CTX


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, pre_sock, host, port, timeout):
        super().__init__(host, port=port, timeout=timeout)
        self.sock = pre_sock

    def connect(self):
        return


def _resolve_pinned_peer_addrs(host, port, allow_loopback_http=False):
    clean_h = str(host or "").strip().strip("[]")
    try:
        infos = socket.getaddrinfo(clean_h, int(port), type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError(f"Could not resolve peer Station hostname ({sanitize_log_str(clean_h, 64)})")
    if not infos:
        raise ValueError("Peer Station hostname returned no network addresses")

    pinned = []
    for af, socktype, proto, _, sockaddr in infos:
        ip_obj = parse_ip_literal(sockaddr[0])
        if ip_obj is None:
            raise ValueError("Peer Station hostname resolved to an invalid network address")
        if ip_obj.is_loopback and not allow_loopback_http:
            raise ValueError(
                "Peer Station URL points to localhost while local peer testing (ALLOW_LOOPBACK_PEERS=true) is turned off"
            )
        if is_restricted_ip_address(ip_obj, allow_private=False, allow_loopback=allow_loopback_http):
            raise ValueError("Peer Station URL points to a private or non-public network address")
        entry = (af, socktype, proto, sockaddr)
        if entry not in pinned:
            pinned.append(entry)
    return pinned


def _peer_http_json(
    peer_url, rel_path, method="GET", body_dict=None,
    timeout=PEER_HTTP_TIMEOUT_SEC, allow_loopback_http=False,
):
    """Executes a redirect-free, cached-TLS, DNS-pinned JSON call to a peer Station."""
    norm_u = normalize_peer_station_url(peer_url, allow_loopback_http=allow_loopback_http)
    parts = urllib.parse.urlsplit(norm_u)
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    def_port = 443 if scheme == "https" else 80
    port = int(parts.port or def_port)
    base_p = (parts.path or "").rstrip("/")
    rel_s = "/" + str(rel_path or "").lstrip("/")
    target_path = base_p + rel_s

    eff_to = max(1.0, float(timeout))
    addrs = _resolve_pinned_peer_addrs(host, port, allow_loopback_http=allow_loopback_http)
    tls_ctx = _get_peer_ssl_context() if scheme == "https" else None

    raw_sock = None
    last_err = None
    for af, socktype, proto, sockaddr in addrs[:3]:
        s = None
        try:
            s = socket.socket(af, socktype, proto)
            try:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            s.settimeout(eff_to)
            s.connect(sockaddr)
            if tls_ctx is not None:
                s = tls_ctx.wrap_socket(s, server_hostname=host)
                s.settimeout(eff_to)
            raw_sock = s
            break
        except Exception as exc:
            last_err = exc
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
    if raw_sock is None:
        raise ValueError(f"Peer Station connection failed: {sanitize_log_str(last_err or 'unreachable', 96)}")

    host_fmt = f"[{host}]" if ":" in host else host
    host_hdr = host_fmt if port == def_port else f"{host_fmt}:{port}"
    body_b = json.dumps(body_dict, separators=(",", ":")).encode("utf-8") if body_dict is not None else None
    headers = {
        "Host": host_hdr,
        "User-Agent": f"nah-station/{STATION_VERSION}",
        "Accept": "application/json",
        "Connection": "close",
    }
    if body_b is not None:
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(body_b))

    conn = _PinnedHTTPConnection(raw_sock, host, port, eff_to)
    try:
        conn.request(str(method or "GET").upper(), target_path, body=body_b, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_PEER_JSON_BYTES + 1)
        if len(raw) > MAX_PEER_JSON_BYTES:
            raise ValueError("Peer Station response exceeded the 512 KB safety limit")
        if resp.status in (301, 302, 303, 307, 308):
            raise ValueError("Peer Station HTTP redirects are not allowed")
        if resp.status != 200:
            raise ValueError(f"Peer Station returned HTTP {resp.status}")
        return parse_strict_json(raw)
    finally:
        try:
            conn.close()
        except Exception:
            pass


# === 2. OUTPUT PARSERS & UNIFIED BITCOIN / NAH NODE COORDINATOR ===
def _parse_vout_sats_and_spk(vout_obj):
    """Extracts (sats_int, spk_bytes) across Esplora, Bitcoin Core RPC, and compact nah-core JSON."""
    if not isinstance(vout_obj, dict):
        return -1, b""

    sats_i = -1
    for k in ("sats_value", "sats"):
        if vout_obj.get(k) is not None:
            v = safe_nonneg_int(vout_obj[k])
            if v is not None:
                sats_i = int(v)
                break
    if sats_i < 0 and vout_obj.get("value") is not None:
        raw_v = vout_obj["value"]
        if isinstance(raw_v, float):
            f = safe_pos_float(raw_v, 0.0)
            sats_i = int(round(f * 100_000_000)) if raw_v > 0 else 0
        else:
            v = safe_nonneg_int(raw_v)
            if v is not None:
                sats_i = int(v)

    spk_b = b""
    spk_sub = vout_obj.get("scriptPubKey") if isinstance(vout_obj.get("scriptPubKey"), dict) else {}
    raw_hex = vout_obj.get("scriptpubkey") or vout_obj.get("spk_hex") or spk_sub.get("hex") or ""
    if isinstance(raw_hex, str) and len(raw_hex.strip()) >= 2 and (len(raw_hex.strip()) % 2) == 0:
        try:
            spk_b = bytes.fromhex(raw_hex.strip())
        except ValueError:
            spk_b = b""

    if not spk_b:
        addr_s = (
            vout_obj.get("scriptpubkey_address")
            or vout_obj.get("address")
            or spk_sub.get("address")
            or ""
        )
        pk32 = decode_p2tr_address(addr_s) if isinstance(addr_s, str) else None
        if pk32 is not None:
            spk_b = b"\x51\x20" + pk32

    return sats_i, spk_b


def _extract_tx_block_height(tx_obj, btc_tip=0):
    if not isinstance(tx_obj, dict):
        return 0
    st_sub = tx_obj.get("status") if isinstance(tx_obj.get("status"), dict) else {}
    bh = safe_nonneg_int(
        tx_obj.get("_resolved_bh") if tx_obj.get("_resolved_bh") is not None
        else (
            st_sub.get("block_height") if st_sub.get("block_height") is not None
            else (tx_obj.get("block_height") if tx_obj.get("block_height") is not None else tx_obj.get("height"))
        )
    )
    if bh is not None and bh > 0:
        return int(bh)
    confs = safe_nonneg_int(tx_obj.get("confirmations"))
    if confs is not None and confs > 0 and int(btc_tip) >= RUNE_BLOCK:
        return max(1, int(btc_tip) - int(confs) + 1)
    return 0


def _match_vout_entry(outs_list, vo_i):
    """Finds output vo_i by explicit index field ('vout'/'n'/'output_index') before positional fallback."""
    if not isinstance(outs_list, list):
        return None
    want = int(vo_i)
    any_explicit = False
    for o in outs_list:
        if not isinstance(o, dict):
            continue
        raw_idx = (
            o.get("vout") if o.get("vout") is not None
            else (o.get("n") if o.get("n") is not None else o.get("output_index"))
        )
        idx_i = safe_nonneg_int(raw_idx)
        if idx_i is not None:
            any_explicit = True
            if int(idx_i) == want:
                return o
    if any_explicit:
        return None
    return outs_list[want] if (0 <= want < len(outs_list)) else None


class BitcoinNahNode(NodeSyncMixin):
    """Unified Bitcoin/sat/nah verifier & peer Station network client."""

    def __init__(self, cfg, **mocks):
        self._init_sync_state(cfg, mocks)
        self._peer_health = UpstreamHealthTracker(trip_threshold=3, base_cooldown_sec=30.0, max_cooldown_sec=180.0)
        self._forbidden_addrs = frozenset((BEACON_ADDRESS,))
        self._jit_sem = threading.BoundedSemaphore(JIT_PROBE_MAX_CONCURRENT)
        self._jit_lock = threading.Lock()
        self._jit_inflight = set()
        self._jit_fail_until = collections.OrderedDict()

    def close(self):
        self._close_sync_resources()

    def set_station_forbidden_addrs(self, addrs):
        clean = {BEACON_ADDRESS}
        for a in (addrs or ()):
            if isinstance(a, str) and a.strip():
                clean.add(a.strip().lower())
        self._forbidden_addrs = frozenset(clean)

    # === 3. PREFLIGHT DIAGNOSTICS & UNIFIED LOW-LEVEL OUTPUT / UTXO PRIMITIVES ===
    def probe_upstreams_preflight(self):
        nah_tip, btc_tip = self.live_tips(force=True)
        delta = abs(btc_tip - nah_tip) if (nah_tip >= RUNE_BLOCK and btc_tip >= RUNE_BLOCK) else -1
        synced = bool(nah_tip >= RUNE_BLOCK and btc_tip >= RUNE_BLOCK and delta <= QUORUM_MAX_TIP_DELTA_BLOCKS)
        nah_src = ", ".join(self._indexer_bases)
        btc_src = self._btc_rpc.rpc_url if self._btc_rpc is not None else ", ".join(self._btc_http_bases)
        return {
            "synced": synced,
            "nah_tip_height": nah_tip,
            "btc_tip_height": btc_tip,
            "tip_delta_blocks": delta,
            "nah_source": nah_src,
            "btc_source": btc_src,
            "feerates_sat_vb": self.feerates_snapshot(),
        }

    def _fetch_tx_json_any(self, tx_low):
        if self._btc_rpc is not None:
            obj = self._btc_rpc.get_verbose_tx_pruned_safe(tx_low)
            if isinstance(obj, dict):
                return obj
        if self._mocks or not self._btc_http_bases:
            return None
        try:
            return self._btc_get_json((f"/tx/{tx_low}", f"/api/v1/tx/{tx_low}"), timeout=5.0, allow_404=True)
        except ValueError:
            return None

    def _get_tx_output_detail(self, tx_low, vo_i, btc_tip=0, allow_spent=False):
        """Returns {exists, spent, sats_value, spk, block_height, raw_hex} across pruned RPC and HTTP explorers."""
        if self._btc_rpc is not None:
            try:
                utxo = self._btc_rpc.get_txout(tx_low, vo_i, include_mempool=True)
                if isinstance(utxo, dict):
                    sats_i, spk_b = _parse_vout_sats_and_spk(utxo)
                    confs = safe_nonneg_int(utxo.get("confirmations")) or 0
                    bh = (max(1, int(btc_tip) - int(confs) + 1) if (confs > 0 and int(btc_tip) >= RUNE_BLOCK) else 0)
                    raw_h = self.fetch_raw_tx_safe(tx_low, block_height=bh) if confs == 0 else ""
                    return {
                        "exists": True, "spent": False, "sats_value": sats_i,
                        "spk": spk_b, "block_height": bh, "raw_hex": raw_h,
                    }
                utxo_conf = self._btc_rpc.get_txout(tx_low, vo_i, include_mempool=False)
                if isinstance(utxo_conf, dict):
                    sats_i, spk_b = _parse_vout_sats_and_spk(utxo_conf)
                    confs = safe_nonneg_int(utxo_conf.get("confirmations")) or 0
                    bh = (max(1, int(btc_tip) - int(confs) + 1) if (confs > 0 and int(btc_tip) >= RUNE_BLOCK) else 0)
                    return {
                        "exists": True, "spent": True, "sats_value": sats_i,
                        "spk": spk_b, "block_height": bh, "raw_hex": "",
                    }
            except Exception:
                pass

        sp_st, _, _ = self.check_outspend(tx_low, vo_i)
        if sp_st == "TX_MISSING" and not allow_spent:
            raw_try = self.fetch_raw_tx_safe(tx_low)
            if not raw_try:
                return {"exists": False, "spent": False, "sats_value": -1, "spk": b"", "block_height": 0, "raw_hex": ""}
        is_spent = sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED")
        if is_spent and not allow_spent:
            raw_h = self.fetch_raw_tx_safe(tx_low)
            if raw_h:
                ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
                if vo_i >= len(ptx["outputs"]):
                    return {"exists": False, "spent": True, "sats_value": -1, "spk": b"", "block_height": 0, "raw_hex": raw_h}
                s_v, spk_b = ptx["outputs"][vo_i]
                return {"exists": True, "spent": True, "sats_value": int(s_v), "spk": bytes(spk_b), "block_height": 0, "raw_hex": raw_h}
            tx_obj = self._fetch_tx_json_any(tx_low)
            if isinstance(tx_obj, dict):
                outs = tx_obj.get("vout") if isinstance(tx_obj.get("vout"), list) else tx_obj.get("outputs")
                if isinstance(outs, list):
                    target_o = _match_vout_entry(outs, vo_i)
                    if target_o is not None:
                        s_v, spk_b = _parse_vout_sats_and_spk(target_o)
                        bh = _extract_tx_block_height(tx_obj, btc_tip=btc_tip)
                        if s_v >= 0 and spk_b:
                            return {"exists": True, "spent": True, "sats_value": s_v, "spk": spk_b, "block_height": bh, "raw_hex": ""}
            return {"exists": True, "spent": True, "sats_value": -1, "spk": b"", "block_height": 0, "raw_hex": ""}

        tx_obj = self._fetch_tx_json_any(tx_low)
        bh = _extract_tx_block_height(tx_obj, btc_tip=btc_tip) if isinstance(tx_obj, dict) else 0
        raw_h = self.fetch_raw_tx_safe(tx_low, block_height=bh) if (not isinstance(tx_obj, dict) or bh == 0) else ""

        if isinstance(tx_obj, dict):
            outs = tx_obj.get("vout") if isinstance(tx_obj.get("vout"), list) else tx_obj.get("outputs")
            if isinstance(outs, list):
                target_o = _match_vout_entry(outs, vo_i)
                if target_o is not None:
                    s_v, spk_b = _parse_vout_sats_and_spk(target_o)
                    if s_v >= 0 and spk_b:
                        return {"exists": True, "spent": is_spent, "sats_value": s_v, "spk": spk_b, "block_height": bh, "raw_hex": raw_h}

        if not raw_h:
            raw_h = self.fetch_raw_tx_safe(tx_low, block_height=bh)
        if raw_h:
            ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            if vo_i >= len(ptx["outputs"]):
                return {"exists": False, "spent": is_spent, "sats_value": -1, "spk": b"", "block_height": bh, "raw_hex": raw_h}
            s_v, spk_b = ptx["outputs"][vo_i]
            return {"exists": True, "spent": is_spent, "sats_value": int(s_v), "spk": bytes(spk_b), "block_height": bh, "raw_hex": raw_h}

        return {"exists": False, "spent": is_spent, "sats_value": -1, "spk": b"", "block_height": 0, "raw_hex": ""}

    def _list_address_btc_utxos(self, clean_addr, btc_tip, known_ops=(), need_full_scan=True):
        """Lists unspent Bitcoin outputs strictly from full-Bitcoin RPC or Esplora UTXO endpoints."""
        exp_spk = b"\x51\x20" + decode_p2tr_address(clean_addr)

        if self._btc_rpc is not None:
            if need_full_scan:
                scanned = self._btc_rpc.scan_address_utxos_chainstate(clean_addr)
                if scanned is not None:
                    return scanned, True
            else:
                found = []
                rpc_ok = True
                for op in (known_ops or ()):
                    tl, vi = extract_utxo_txid_vout(op)
                    if not tl or vi < 0:
                        continue
                    try:
                        utxo = self._btc_rpc.get_txout(tl, vi, include_mempool=False)
                    except Exception:
                        rpc_ok = False
                        break
                    if isinstance(utxo, dict):
                        s_v, spk_b = _parse_vout_sats_and_spk(utxo)
                        confs = safe_nonneg_int(utxo.get("confirmations")) or 0
                        if spk_b == exp_spk and s_v > 0 and confs > 0:
                            bh = max(1, int(btc_tip) - int(confs) + 1)
                            found.append({"txid": tl, "vout": vi, "sats_value": s_v, "block_height": bh})
                if rpc_ok:
                    return found, False

        if self._mocks or not self._btc_http_bases:
            return None, False

        # Never accept generic nah-only /api/v1/address/<addr> dicts as a complete Bitcoin UTXO scan
        paths = (
            f"/address/{clean_addr}/utxo",
            f"/address/{clean_addr}/utxos",
            f"/api/v1/address/{clean_addr}/btc_utxos",
        )
        raw_list = None
        for base in self._ordered_btc_bases():
            for rel_p in paths:
                st, obj = self._http_fetch_base("btc", base, rel_p, timeout=6.0, expect_json=True)
                if st == "ERROR":
                    break
                if st != "OK" or obj is None:
                    continue
                if isinstance(obj, list):
                    raw_list = obj
                    break
                if isinstance(obj, dict):
                    raw_echo = (
                        obj.get("address") if obj.get("address") is not None else obj.get("script_address")
                    )
                    if raw_echo is not None:
                        if not isinstance(raw_echo, str) or normalize_nah_core_address(raw_echo) != clean_addr:
                            continue
                    if isinstance(obj.get("btc_utxos"), list):
                        raw_list = obj["btc_utxos"]
                        break
                    if obj.get("complete_btc_utxos") is True and isinstance(obj.get("utxos"), list):
                        raw_list = obj["utxos"]
                        break
            if raw_list is not None:
                break

        if raw_list is None:
            return None, False

        out = []
        seen = set()
        for item in raw_list:
            if not isinstance(item, dict) or item.get("spent") is True or item.get("is_spent") is True:
                continue
            tl, vi = extract_utxo_txid_vout(item)
            if not tl or vi < 0 or f"{tl}:{vi}" in seen:
                continue
            s_v, spk_b = _parse_vout_sats_and_spk(item)
            if spk_b and spk_b != exp_spk:
                continue
            if s_v <= 0:
                continue
            st_sub = item.get("status") if isinstance(item.get("status"), dict) else {}
            is_conf = st_sub.get("confirmed") if "confirmed" in st_sub else item.get("confirmed")
            bh = safe_nonneg_int(
                st_sub.get("block_height") if st_sub.get("block_height") is not None
                else (
                    item.get("block_height") if item.get("block_height") is not None
                    else (item.get("created_height") if item.get("created_height") is not None else item.get("height"))
                )
            ) or 0
            if is_conf is False:
                bh = 0
            elif is_conf is True and bh == 0 and int(btc_tip) >= RUNE_BLOCK:
                bh = int(btc_tip) - MIN_L1_CONFIRMATIONS + 1
            seen.add(f"{tl}:{vi}")
            out.append({"txid": tl, "vout": vi, "sats_value": s_v, "block_height": int(bh)})
        return out, True

    def _is_l1_runestone_nah_locked(
        self, tx_low, vo_i, block_height=0, nah_map=None,
        strict_vault=False, allow_uncached_fetch=True,
    ):
        """Fail-closed L1 Runestone guard barring 946855:118-targeted outputs from entering sat_utxos."""
        tl = str(tx_low or "").strip().lower()
        want_vo = int(vo_i)
        with self._raw_tx_lock:
            raw_h = self._raw_tx_cache.get(tl, "")
            if raw_h:
                self._raw_tx_cache.move_to_end(tl)
        if not raw_h and allow_uncached_fetch:
            raw_h = self.fetch_raw_tx_safe(tl, block_height=block_height)
        if not raw_h:
            if strict_vault and not self._mocks and (not allow_uncached_fetch or bool(self._btc_http_bases)):
                return True
            return False

        try:
            ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
        except ValueError:
            return bool(strict_vault)

        rs = allocate_runestone_nah_outputs(ptx["outputs"], input_nah=None)
        if rs["status"] != "OK":
            return False
        if int(rs["alloc"].get(want_vo, 0)) > 0:
            return True
        if want_vo in rs["open_vouts"]:
            other_alloc = any(int(k) != want_vo and int(v) > 0 for k, v in rs["alloc"].items())
            if not other_alloc:
                return True
            if isinstance(nah_map, dict) and any(
                ent.get("txid") == tl and int(ent.get("vout", -1)) != want_vo
                for ent in nah_map.values()
            ):
                return False
            for sib_vo, sib_amt in rs["alloc"].items():
                if int(sib_vo) != want_vo and int(sib_amt) > 0:
                    q_sib = self._query_indexer_quorum_tx_nah(tl, int(sib_vo))
                    if q_sib is not None and int(q_sib[0]) > 0:
                        q_self = self._query_indexer_quorum_tx_nah(tl, want_vo)
                        if q_self is not None and int(q_self[0]) == 0:
                            return False
            return True
        return False

    def _estimate_confirming_output_nah(self, tx_low, vo_i, block_height=0, allow_uncached_fetch=False):
        """Estimates explicit-edict nah on a 0-to-2-confirmation wallet output for read-only progress display."""
        tl = str(tx_low or "").strip().lower()
        want_vo = int(vo_i)
        with self._raw_tx_lock:
            raw_h = self._raw_tx_cache.get(tl, "")
            if raw_h:
                self._raw_tx_cache.move_to_end(tl)
        if not raw_h and allow_uncached_fetch:
            raw_h = self.fetch_raw_tx_safe(tl, block_height=block_height)
        if not raw_h:
            return 0
        try:
            ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
        except ValueError:
            return 0
        rs = allocate_runestone_nah_outputs(ptx["outputs"], input_nah=None)
        if rs["status"] != "OK":
            return 0
        return max(0, int(rs["alloc"].get(want_vo, 0)))

    def _is_verified_zero_nah_output(self, tx_low, vo_i, block_height, clean_addr=""):
        q_res = self._query_indexer_quorum_tx_nah(
            tx_low, vo_i, clean_addr=clean_addr, unspent_verified=True
        )
        if q_res is None:
            return False
        nah_amt, idx_tip = q_res
        if int(block_height) > 0 and confirmed_depth(block_height, idx_tip) < MIN_L1_CONFIRMATIONS:
            return False
        return int(nah_amt) == 0

    def query_confirmed_spent_input_nah(self, txid, vout):
        """Resolves 3-conf nah balance on a spent external input for post-restore DUAL_OPEN walks."""
        tx_low = str(txid or "").strip().lower()
        try:
            vo_i = int(vout)
        except (TypeError, ValueError):
            return None
        if not is_hex64(tx_low) or vo_i < 0:
            return None
        if "query_tx_nah_fn" in self._mocks:
            res = self._mocks["query_tx_nah_fn"](tx_low, vo_i)
            if res is None:
                return None
            nah_amt, idx_tip = int(res[0]), int(res[1])
            return nah_amt if idx_tip >= RUNE_BLOCK else None
        if self._mocks:
            return None

        nah_tip, btc_tip = self.live_tips()
        if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            return None
        eff_tip = min(nah_tip, btc_tip)
        try:
            det = self._get_tx_output_detail(tx_low, vo_i, btc_tip=btc_tip, allow_spent=True)
        except ValueError:
            return None
        if not det["exists"] or confirmed_depth(det["block_height"], eff_tip) < MIN_L1_CONFIRMATIONS:
            return None
        q_res = self.query_tx_output_nah(tx_low, vo_i)
        if q_res is None or confirmed_depth(det["block_height"], q_res[1]) < MIN_L1_CONFIRMATIONS:
            return None
        return int(q_res[0])

    # === 4. CONFIRMED COIN INSPECTION, FUNDING, DEPOSITS & WALLET UTXOS ===
    def inspect_confirmed_utxo(self, expected_address, txid, vout, allow_mempool_candidates=()):
        clean_addr = normalize_p2tr_address(expected_address, "Wallet address")
        tx_low = parse_strict_hex(txid, 32, "Coin transaction ID").hex()
        vo_i = parse_strict_int(vout, "Coin output number", 0, 65535)
        cand_set = {
            str(c).strip().lower()
            for c in (allow_mempool_candidates or ())
            if is_hex64(c)
        }
        if "inspect_utxo_fn" in self._mocks:
            fn = self._mocks["inspect_utxo_fn"]
            if cand_set:
                try:
                    s_v, n_v = fn(clean_addr, tx_low, vo_i, tuple(cand_set))
                    return int(s_v), int(n_v)
                except TypeError:
                    pass
            s_v, n_v = fn(clean_addr, tx_low, vo_i)
            return int(s_v), int(n_v)

        nah_tip, btc_tip = self.live_tips()
        if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            raise ValueError("Station is catching up with Bitcoin — try again in a few seconds")
        dual_tip = min(nah_tip, btc_tip)

        allow_mempool_rbf = False
        if cand_set:
            sp_st, sp_tx, _ = self.check_outspend(tx_low, vo_i, candidate_txids=tuple(cand_set))
            if sp_st == "SPENT_CONFIRMED":
                raise ValueError(f"Coin {tx_low}:{vo_i} was already confirmed spent on Bitcoin")
            if sp_st == "SPENT_MEMPOOL":
                if not sp_tx or sp_tx not in cand_set:
                    raise ValueError(f"Coin {tx_low}:{vo_i} was already spent on Bitcoin")
                allow_mempool_rbf = True

        det = self._get_tx_output_detail(tx_low, vo_i, btc_tip=btc_tip, allow_spent=allow_mempool_rbf)
        if not det["exists"]:
            raise ValueError(f"Coin {tx_low}:{vo_i} was not found on Bitcoin")
        if det["spent"] and not allow_mempool_rbf:
            raise ValueError(f"Coin {tx_low}:{vo_i} was already spent on Bitcoin")
        exp_spk = b"\x51\x20" + decode_p2tr_address(clean_addr)
        if det["spk"] != exp_spk:
            raise ValueError(f"Coin {tx_low}:{vo_i} does not belong to {clean_addr}")
        if confirmed_depth(det["block_height"], dual_tip) < MIN_L1_CONFIRMATIONS:
            raise ValueError(f"Coin {tx_low}:{vo_i} needs at least {MIN_L1_CONFIRMATIONS} Bitcoin confirmations")

        q_res = self._query_indexer_quorum_tx_nah(
            tx_low, vo_i, clean_addr=clean_addr, unspent_verified=(not det["spent"])
        )
        if q_res is None and allow_mempool_rbf:
            # Confirmed-block UTXO indexers retain 0-conf mempool-spent coins as unspent at idx_tip
            q_res = self._query_indexer_quorum_tx_nah(
                tx_low, vo_i, clean_addr=clean_addr, unspent_verified=True
            )
        if q_res is None or confirmed_depth(det["block_height"], q_res[1]) < MIN_L1_CONFIRMATIONS:
            raise ValueError("Balance explorer is catching up with the latest Bitcoin block — try again in a few seconds")
        nah_amt = int(q_res[0])
        if nah_amt == 0 and self._is_l1_runestone_nah_locked(
            tx_low, vo_i, block_height=det["block_height"], strict_vault=True, allow_uncached_fetch=True
        ):
            raise ValueError("Balance explorer is still syncing nah on this coin — try again in a few seconds")
        return int(det["sats_value"]), nah_amt

    def _verify_expected_confirmed_utxo(
        self, txid, vout, expected_address, expected_sats, expected_nah,
        is_deposit=False, allow_spent=False,
    ):
        """0-conf-hardened funding/deposit verifier blocking mempool squatting & spent-deposit replays."""
        tx_low = parse_strict_hex(txid, 32, "Transaction ID").hex()
        vo_i = parse_strict_int(vout, "Output number", 0, 65535)
        clean_addr = normalize_p2tr_address(expected_address, "Expected address")
        exp_sats = int(expected_sats)
        exp_nah = int(expected_nah)
        exp_spk = b"\x51\x20" + decode_p2tr_address(clean_addr)

        nah_tip, btc_tip = self.live_tips()
        if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            return ("CONFIRMING_L1", "Station is catching up with Bitcoin")
        dual_tip = min(nah_tip, btc_tip)

        try:
            det = self._get_tx_output_detail(tx_low, vo_i, btc_tip=btc_tip, allow_spent=True)
        except ValueError as exc:
            return ("CONFIRMING_L1", str(exc))

        if not det["exists"]:
            return ("CONFIRMING_L1", "Transaction not yet visible on Bitcoin")

        if det["spk"] and det["spk"] != exp_spk:
            return ("INVALID_FUNDING", "Transaction output does not pay the expected address")
        if det["sats_value"] >= 0 and det["sats_value"] != exp_sats:
            return (
                "INVALID_FUNDING",
                f"Transaction output BTC balance ({det['sats_value']} sats) does not match expected {exp_sats} sats",
            )
        if det["raw_hex"] and exp_nah > 0:
            try:
                ptx = parse_raw_segwit_tx(det["raw_hex"], consensus_permissive=True)
                verify_funding_runestone_safe(ptx["outputs"], vo_i, exp_nah)
            except ValueError as exc:
                return ("INVALID_FUNDING", str(exc))

        if det["spent"]:
            if is_deposit:
                if not allow_spent:
                    return ("INVALID_FUNDING", "Deposit coin was already spent on Bitcoin")
            else:
                return ("CONFIRMING_L1", "Account funding coin is already spent — awaiting background safety check")

        if not det["spk"] or det["sats_value"] < 0:
            return ("CONFIRMING_L1", "Waiting for full Bitcoin output details")
        if confirmed_depth(det["block_height"], dual_tip) < MIN_L1_CONFIRMATIONS:
            return ("CONFIRMING_L1", f"Waiting for {MIN_L1_CONFIRMATIONS} Bitcoin confirmations")

        q_res = self._query_indexer_quorum_tx_nah(
            tx_low, vo_i, clean_addr=clean_addr, unspent_verified=(not det["spent"])
        )
        if q_res is None:
            return ("CONFIRMING_L1", "Waiting for nah explorer sync")
        actual_nah, idx_tip = q_res
        if confirmed_depth(det["block_height"], idx_tip) < MIN_L1_CONFIRMATIONS:
            return ("CONFIRMING_L1", "Waiting for nah explorer confirmations")
        if int(actual_nah) != exp_nah:
            return (
                "INVALID_FUNDING",
                f"Confirmed output holds {int(actual_nah):,} nah, expected {exp_nah:,} nah",
            )
        return ("ACTIVE", "Verified at 3+ confirmations")

    def verify_funding_utxo(self, txid, vout, funding_address, expected_sats, expected_nah):
        tx_low = parse_strict_hex(txid, 32, "Account funding transaction ID").hex()
        vo_i = parse_strict_int(vout, "Account funding output number", 0, 65535)
        clean_fa = normalize_p2tr_address(funding_address, "2-of-2 account address")
        if "verify_funding_fn" in self._mocks:
            return self._mocks["verify_funding_fn"](tx_low, vo_i, clean_fa, int(expected_sats), int(expected_nah))
        return self._verify_expected_confirmed_utxo(
            tx_low, vo_i, clean_fa, expected_sats, expected_nah, is_deposit=False, allow_spent=False
        )

    def verify_l1_deposit_utxo(
        self, txid, vout, vault_address, expected_sats, expected_nah, allow_spent=False
    ):
        tx_low = parse_strict_hex(txid, 32, "Deposit transaction ID").hex()
        vo_i = parse_strict_int(vout, "Deposit output number", 0, 65535)
        clean_va = normalize_p2tr_address(vault_address, "Vault address")
        if "verify_l1_deposit_fn" in self._mocks:
            if not allow_spent and "outspend_fn" in self._mocks:
                sp_st, _, _ = self.check_outspend(tx_low, vo_i)
                if sp_st in ("SPENT_MEMPOOL", "SPENT_CONFIRMED"):
                    return ("INVALID_FUNDING", "Deposit coin was already spent on Bitcoin")
            return self._mocks["verify_l1_deposit_fn"](tx_low, vo_i, clean_va, int(expected_sats), int(expected_nah))
        return self._verify_expected_confirmed_utxo(
            tx_low, vo_i, clean_va, expected_sats, expected_nah,
            is_deposit=True, allow_spent=bool(allow_spent),
        )

    def _fetch_tx_prevout_value_and_spk(self, tx_low, vo_i, cache):
        key = f"{tx_low}:{int(vo_i)}"
        if key in cache:
            return cache[key]

        raw_h = self.fetch_raw_tx_safe(tx_low)
        if raw_h:
            ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            if not (0 <= int(vo_i) < len(ptx["outputs"])):
                raise ValueError(f"Deposit input coin {key} output number is out of range")
            s_v, spk_b = ptx["outputs"][int(vo_i)]
            res = (int(s_v), bytes(spk_b))
            cache[key] = res
            return res

        tx_obj = self._fetch_tx_json_any(tx_low)
        if isinstance(tx_obj, dict):
            outs = tx_obj.get("vout") if isinstance(tx_obj.get("vout"), list) else tx_obj.get("outputs")
            if isinstance(outs, list):
                target_o = _match_vout_entry(outs, vo_i)
                if target_o is None:
                    raise ValueError(f"Deposit input coin {key} output number is out of range")
                s_v, spk_b = _parse_vout_sats_and_spk(target_o)
                if s_v >= 0 and spk_b:
                    res = (s_v, spk_b)
                    cache[key] = res
                    return res

        raise ValueError(f"Could not fetch deposit input coin {key} — Bitcoin explorer is temporarily unavailable")

    def verify_deposit_input_ownership(
        self, raw_tx_hex, depositor_address, return_input=False,
        forbidden_addrs=(), parsed_tx=None, current_height=0, current_time=0,
    ):
        clean_dep = normalize_p2tr_address(depositor_address, "Depositor address")
        if "verify_deposit_ownership_fn" in self._mocks:
            idx, in_tx, in_vo = self._mocks["verify_deposit_ownership_fn"](raw_tx_hex, clean_dep)
            return (int(idx), str(in_tx).lower(), int(in_vo)) if return_input else int(idx)

        from nah_back_signing import find_verified_deposit_owner_input

        parsed = parsed_tx if parsed_tx is not None else parse_raw_segwit_tx(raw_tx_hex, consensus_permissive=False)
        validate_standard_l1_funding_envelope(
            parsed, current_height=current_height, current_time=current_time,
            label="Deposit transaction",
        )
        pk_dep32 = decode_p2tr_address(clean_dep)

        forbidden_spks = {BEACON_SPK, P2A_SPK}
        for fa in (*self._forbidden_addrs, *(forbidden_addrs or ())):
            pk_f = decode_p2tr_address(fa) if isinstance(fa, str) else None
            if pk_f is not None:
                forbidden_spks.add(b"\x51\x20" + pk_f)

        prev_cache = {}
        prevouts = []
        for in_tx, in_vo, _ in parsed["inputs"]:
            s_v, spk_b = self._fetch_tx_prevout_value_and_spk(in_tx, int(in_vo), prev_cache)
            if spk_b in forbidden_spks:
                raise ValueError(
                    f"Deposit input {in_tx}:{int(in_vo)} belongs to the Station Vault or account key"
                )
            prevouts.append((s_v, spk_b))

        idx, hit_tx, hit_vo = find_verified_deposit_owner_input(
            raw_tx_hex, pk_dep32, prevouts, parsed_tx=parsed
        )
        return (idx, hit_tx, hit_vo) if return_input else idx

    def is_tx_funded_by_address(self, txid, expected_address):
        """Returns True if txid spends at least one input belonging to expected_address (e.g. Cold Wallet funding)."""
        tx_low = str(txid or "").strip().lower()
        pk32 = decode_p2tr_address(expected_address) if isinstance(expected_address, str) else None
        if not is_hex64(tx_low) or pk32 is None:
            return False
        if "is_tx_funded_by_fn" in self._mocks:
            return bool(self._mocks["is_tx_funded_by_fn"](tx_low, expected_address.strip().lower()))

        exp_spk = b"\x51\x20" + pk32
        tx_obj = self._fetch_tx_json_any(tx_low)
        in_pairs = []
        if isinstance(tx_obj, dict) and isinstance(tx_obj.get("vin"), list):
            for vin in tx_obj["vin"][:16]:
                if not isinstance(vin, dict):
                    continue
                prev = vin.get("prevout")
                if isinstance(prev, dict):
                    _, spk_b = _parse_vout_sats_and_spk(prev)
                    if spk_b == exp_spk:
                        return True
                in_t, in_v = extract_utxo_txid_vout(vin)
                if in_t and in_v >= 0:
                    in_pairs.append((in_t, in_v))

        if not in_pairs:
            raw_h = self.fetch_raw_tx_safe(tx_low)
            if not raw_h:
                return False
            try:
                ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            except ValueError:
                return False
            in_pairs = [(it, int(iv)) for it, iv, _ in ptx["inputs"][:8]]

        prev_cache = {}
        for in_t, in_v in in_pairs[:8]:
            try:
                _, spk_b = self._fetch_tx_prevout_value_and_spk(in_t, in_v, prev_cache)
            except ValueError:
                continue
            if spk_b == exp_spk:
                return True
        return False

    def fetch_vault_l1_utxos(self, vault_address, known_sat_ops=(), need_sat_scan=True):
        """Fetches 3-conf Vault nah & plain-BTC coins with fail-closed Runestone protection on sat_utxos."""
        clean_va = normalize_p2tr_address(vault_address, "Vault address")
        if "fetch_vault_fn" in self._mocks:
            return self._mocks["fetch_vault_fn"](clean_va, list(known_sat_ops or ()), bool(need_sat_scan))

        nah_tip, btc_tip = self.live_tips()
        if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            return None, None
        dual_tip = min(nah_tip, btc_tip)

        idx_res = self._fetch_indexer_address_utxos(clean_va)
        if idx_res is None:
            return None, None
        idx_tip, nah_map, nah_complete = idx_res
        if abs(btc_tip - idx_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            return None, None
        eff_tip = min(dual_tip, idx_tip)

        v_spk = b"\x51\x20" + decode_p2tr_address(clean_va)
        known_hints = []
        for raw_op in (known_sat_ops or ()):
            tl, vi = extract_utxo_txid_vout(raw_op)
            if tl and vi >= 0:
                op_s = f"{tl}:{vi}"
                if op_s not in known_hints:
                    known_hints.append(op_s)

        btc_utxos, scan_ok = self._list_address_btc_utxos(
            clean_va, btc_tip, known_ops=known_hints, need_full_scan=bool(need_sat_scan)
        )
        if btc_utxos is None:
            return None, None
        btc_by_op = {f"{u['txid']}:{u['vout']}": u for u in btc_utxos}

        for kop in known_hints:
            if kop not in btc_by_op:
                tl, vi = extract_utxo_txid_vout(kop)
                if tl and vi >= 0:
                    try:
                        det = self._get_tx_output_detail(tl, vi, btc_tip=btc_tip, allow_spent=False)
                    except ValueError:
                        continue
                    if det["exists"] and not det["spent"] and det["spk"] == v_spk and det["sats_value"] >= INTERNAL_CARRIER_SATS:
                        btc_by_op[kop] = {
                            "txid": tl, "vout": vi,
                            "sats_value": int(det["sats_value"]),
                            "block_height": int(det["block_height"]),
                        }

        confirmed_nah = []
        for op, n_ent in nah_map.items():
            b_ent = btc_by_op.get(op)
            if b_ent is not None:
                bh = int(b_ent["block_height"]) or int(n_ent["block_height"])
                s_val = int(b_ent["sats_value"])
            elif not scan_ok:
                try:
                    det = self._get_tx_output_detail(n_ent["txid"], n_ent["vout"], btc_tip=btc_tip, allow_spent=False)
                except ValueError:
                    continue
                if not det["exists"] or det["spent"] or det["spk"] != v_spk:
                    continue
                bh = int(det["block_height"]) or int(n_ent["block_height"])
                s_val = int(det["sats_value"])
            else:
                continue

            if s_val >= INTERNAL_CARRIER_SATS and confirmed_depth(bh, eff_tip) >= MIN_L1_CONFIRMATIONS:
                confirmed_nah.append((op, n_ent["txid"], int(n_ent["vout"]), int(n_ent["nah_amount"]), s_val))

        if need_sat_scan and not scan_ok:
            return confirmed_nah, None

        confirmed_sats = []
        for op, b_ent in btc_by_op.items():
            if op in nah_map:
                continue
            s_val = int(b_ent["sats_value"])
            bh = int(b_ent["block_height"])
            if s_val < INTERNAL_CARRIER_SATS or confirmed_depth(bh, eff_tip) < MIN_L1_CONFIRMATIONS:
                continue
            if self._is_l1_runestone_nah_locked(
                b_ent["txid"], b_ent["vout"], block_height=bh,
                nah_map=nah_map, strict_vault=True, allow_uncached_fetch=True,
            ):
                continue
            if nah_complete or self._is_verified_zero_nah_output(b_ent["txid"], b_ent["vout"], bh, clean_addr=clean_va):
                confirmed_sats.append((op, b_ent["txid"], int(b_ent["vout"]), s_val))

        return confirmed_nah, confirmed_sats

    def fetch_user_l1_utxos(self, user_address, sat_hints=()):
        """Lists 3-conf wallet nah & Runestone-guarded plain-BTC coins plus read-only 0-to-2-conf confirming_utxos."""
        clean_u = normalize_p2tr_address(user_address, "Wallet address")
        if "fetch_user_utxos_fn" in self._mocks:
            res = dict(self._mocks["fetch_user_utxos_fn"](clean_u, list(sat_hints or ())))
            if "confirming_utxos" not in res:
                res["confirming_utxos"] = []
            return res

        nah_tip, btc_tip = self.live_tips()
        if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            raise ValueError("Station is catching up with Bitcoin — try again in a few seconds")
        dual_tip = min(nah_tip, btc_tip)

        idx_res = self._fetch_indexer_address_utxos(clean_u)
        if idx_res is None:
            raise ValueError("Balance explorer is temporarily unavailable — try again in a moment")
        idx_tip, nah_map, nah_complete = idx_res
        if abs(btc_tip - idx_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            raise ValueError("Balance explorer is catching up with the latest Bitcoin block — try again in a few seconds")
        eff_tip = min(dual_tip, idx_tip)

        u_spk = b"\x51\x20" + decode_p2tr_address(clean_u)
        hints = normalize_bond_utxo_hints(sat_hints, max_hints=32) if sat_hints else []
        btc_utxos, scan_ok = self._list_address_btc_utxos(
            clean_u, btc_tip, known_ops=hints, need_full_scan=(not bool(hints) or self._btc_rpc is None)
        )
        if btc_utxos is None:
            raise ValueError("Bitcoin coin lookup is temporarily unavailable — try again in a moment")

        btc_by_op = {f"{u['txid']}:{u['vout']}": u for u in btc_utxos}
        for hop in hints:
            if hop not in btc_by_op:
                tl, vi = extract_utxo_txid_vout(hop)
                if tl and vi >= 0:
                    det = self._get_tx_output_detail(tl, vi, btc_tip=btc_tip, allow_spent=False)
                    if det["exists"] and not det["spent"] and det["spk"] == u_spk:
                        btc_by_op[hop] = {
                            "txid": tl, "vout": vi,
                            "sats_value": int(det["sats_value"]),
                            "block_height": int(det["block_height"]),
                        }

        nah_out, sat_out, confirming_out = [], [], []
        seen_confirming = set()
        for op, n_ent in nah_map.items():
            b_ent = btc_by_op.get(op)
            if b_ent is None and not scan_ok:
                det = self._get_tx_output_detail(n_ent["txid"], n_ent["vout"], btc_tip=btc_tip, allow_spent=False)
                if det["exists"] and not det["spent"] and det["spk"] == u_spk:
                    b_ent = {
                        "txid": n_ent["txid"], "vout": n_ent["vout"],
                        "sats_value": int(det["sats_value"]),
                        "block_height": int(det["block_height"]) or int(n_ent["block_height"]),
                    }
            if b_ent is None:
                continue
            bh = int(b_ent["block_height"]) or int(n_ent["block_height"])
            confs = confirmed_depth(bh, eff_tip)
            s_val = int(b_ent["sats_value"])
            if s_val < EXTERNAL_CARRIER_SATS:
                continue
            if confs >= MIN_L1_CONFIRMATIONS:
                nah_out.append({
                    "outpoint": op, "txid": n_ent["txid"], "vout": int(n_ent["vout"]),
                    "sats_value": s_val,
                    "nah_amount": int(n_ent["nah_amount"]),
                    "confirmations": confs,
                })
            else:
                seen_confirming.add(op)
                confirming_out.append({
                    "outpoint": op, "txid": n_ent["txid"], "vout": int(n_ent["vout"]),
                    "sats_value": s_val,
                    "nah_amount": int(n_ent["nah_amount"]),
                    "confirmations": max(0, int(confs)),
                    "confirmations_required": MIN_L1_CONFIRMATIONS,
                })

        hint_set = set(hints)
        uncached_probes = 0
        # Prioritize 3+-confirmation coins before 0-to-2-confirmation coins on uncached raw-tx fetches
        ordered_btc = sorted(
            btc_by_op.items(),
            key=lambda kv: (
                0 if kv[0] in hint_set else 1,
                0 if confirmed_depth(int(kv[1]["block_height"]), eff_tip) >= MIN_L1_CONFIRMATIONS else 1,
                -int(kv[1]["sats_value"]),
                kv[0],
            ),
        )
        for op, b_ent in ordered_btc:
            if op in nah_map or op in seen_confirming:
                continue
            bh = int(b_ent["block_height"])
            confs = confirmed_depth(bh, eff_tip)
            s_val = int(b_ent["sats_value"])
            if s_val < EXTERNAL_CARRIER_SATS:
                continue
            with self._raw_tx_lock:
                is_cached = (b_ent["txid"] in self._raw_tx_cache)
            allow_fetch = True
            if not is_cached and op not in hint_set:
                if uncached_probes < USER_RUNESTONE_RAW_FETCH_CAP:
                    uncached_probes += 1
                else:
                    allow_fetch = False

            if confs < MIN_L1_CONFIRMATIONS:
                seen_confirming.add(op)
                est_nah = self._estimate_confirming_output_nah(
                    b_ent["txid"], b_ent["vout"], block_height=bh,
                    allow_uncached_fetch=allow_fetch,
                )
                confirming_out.append({
                    "outpoint": op, "txid": b_ent["txid"], "vout": int(b_ent["vout"]),
                    "sats_value": s_val, "nah_amount": est_nah,
                    "confirmations": max(0, int(confs)),
                    "confirmations_required": MIN_L1_CONFIRMATIONS,
                })
                continue

            if self._is_l1_runestone_nah_locked(
                b_ent["txid"], b_ent["vout"], block_height=bh,
                nah_map=nah_map, strict_vault=True, allow_uncached_fetch=allow_fetch,
            ):
                continue
            if nah_complete or self._is_verified_zero_nah_output(b_ent["txid"], b_ent["vout"], bh, clean_addr=clean_u):
                sat_out.append({
                    "outpoint": op, "txid": b_ent["txid"], "vout": int(b_ent["vout"]),
                    "sats_value": s_val, "nah_amount": 0, "confirmations": confs,
                })

        nah_out.sort(key=lambda x: (-int(x["nah_amount"]), x["outpoint"]))
        sat_out.sort(key=lambda x: (-int(x["sats_value"]), x["outpoint"]))
        confirming_out.sort(
            key=lambda x: (-int(x["confirmations"]), -int(x["nah_amount"]), -int(x["sats_value"]), x["outpoint"])
        )
        return {
            "synced_tip_height": eff_tip,
            "nah_utxos": nah_out,
            "sat_utxos": sat_out,
            "confirming_utxos": confirming_out,
        }

    def verify_confirmed_user_inputs_batch(self, user_address, outpoint_pairs):
        clean_u = normalize_p2tr_address(user_address, "Wallet address")
        pairs = [
            (parse_strict_hex(t, 32, "Coin transaction ID").hex(), parse_strict_int(v, "Coin output", 0, 65535))
            for t, v in (outpoint_pairs or ())
        ]
        if not pairs:
            raise ValueError("Select at least 1 confirmed wallet coin")

        if "inspect_utxo_fn" in self._mocks:
            out = []
            for tl, vi in pairs:
                s_v, n_v = self.inspect_confirmed_utxo(clean_u, tl, vi)
                if s_v < EXTERNAL_CARRIER_SATS:
                    raise ValueError(
                        f"Wallet coin {tl}:{vi} holds less than the {EXTERNAL_CARRIER_SATS}-sat Bitcoin minimum"
                    )
                out.append({"outpoint": f"{tl}:{vi}", "txid": tl, "vout": vi, "sats_value": s_v, "nah_amount": n_v})
            return out

        view = self.fetch_user_l1_utxos(clean_u, sat_hints=[f"{t}:{v}" for t, v in pairs])
        by_op = {u["outpoint"]: u for u in (*view["nah_utxos"], *view["sat_utxos"])}
        out = []
        for tl, vi in pairs:
            op = f"{tl}:{vi}"
            hit = by_op.get(op)
            if hit is None:
                s_v, n_v = self.inspect_confirmed_utxo(clean_u, tl, vi)
                if s_v < EXTERNAL_CARRIER_SATS:
                    raise ValueError(
                        f"Wallet coin {op} holds less than the {EXTERNAL_CARRIER_SATS}-sat Bitcoin minimum"
                    )
                out.append({"outpoint": op, "txid": tl, "vout": vi, "sats_value": s_v, "nah_amount": n_v})
            else:
                out.append({
                    "outpoint": op, "txid": tl, "vout": vi,
                    "sats_value": int(hit["sats_value"]),
                    "nah_amount": int(hit["nah_amount"]),
                })
        return out

    def verify_confirmed_user_sat_utxos_batch(
        self, user_address, outpoint_pairs,
        min_each_sats=EXTERNAL_CARRIER_SATS, min_total_sats=MIN_USER_SAT_UTXO,
    ):
        if "verify_user_sats_fn" in self._mocks:
            return self._mocks["verify_user_sats_fn"](
                user_address, list(outpoint_pairs), int(min_each_sats), int(min_total_sats)
            )
        verified = self.verify_confirmed_user_inputs_batch(user_address, outpoint_pairs)
        tot_sats = 0
        for u in verified:
            if int(u["nah_amount"]) > 0 or (
                not self._mocks
                and self._is_l1_runestone_nah_locked(
                    u["txid"], u["vout"], strict_vault=True, allow_uncached_fetch=True
                )
            ):
                raise ValueError(
                    f"Coin {u['outpoint']} holds nah — select a plain BTC fee coin with 0 nah"
                )
            if int(u["sats_value"]) < int(min_each_sats):
                raise ValueError(
                    f"BTC fee coin {u['outpoint']} ({int(u['sats_value'])} sats) must be at least {int(min_each_sats)} sats"
                )
            tot_sats += int(u["sats_value"])
        if tot_sats < int(min_total_sats):
            raise ValueError(
                f"Selected BTC fee coins total {tot_sats:,} sats, need at least {int(min_total_sats):,} sats"
            )
        return verified

    # === 5. 4-HOP MEMPOOL-CHAIN PEER VAULT BOND VERIFIER, DIRECTORY & PEER RPC ===
    def verify_peer_vault_bond(self, vault_address, bond_utxo_hints=()):
        """Verifies a peer Station's 3-conf Vault nah & BTC sats across up to 4 0-to-2-conf churn/1P1C hops (topological & order-independent)."""
        clean_va = normalize_p2tr_address(vault_address, "Peer Vault address")
        hints = normalize_bond_utxo_hints(bond_utxo_hints, max_hints=MAX_BOND_UTXO_HINTS)
        if "verify_peer_bond_fn" in self._mocks:
            return self._mocks["verify_peer_bond_fn"](clean_va, hints)

        nah_tip, btc_tip = self.live_tips()
        if nah_tip < RUNE_BLOCK or btc_tip < RUNE_BLOCK or abs(btc_tip - nah_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            return None
        dual_tip = min(nah_tip, btc_tip)

        idx_res = self._fetch_indexer_address_utxos(clean_va)
        if idx_res is None:
            return None
        idx_tip, nah_map, nah_complete = idx_res
        if abs(btc_tip - idx_tip) > QUORUM_MAX_TIP_DELTA_BLOCKS:
            return None
        eff_tip = min(dual_tip, idx_tip)

        btc_utxos, _ = self._list_address_btc_utxos(
            clean_va, btc_tip, known_ops=hints, need_full_scan=True
        )
        if btc_utxos is None:
            return None

        pk_v32 = decode_p2tr_address(clean_va)
        v_spk = b"\x51\x20" + pk_v32
        unspent_by_op = {f"{u['txid']}:{u['vout']}": u for u in btc_utxos}
        for hop in hints:
            if hop not in unspent_by_op:
                tl, vi = extract_utxo_txid_vout(hop)
                if tl and vi >= 0:
                    try:
                        det = self._get_tx_output_detail(tl, vi, btc_tip=btc_tip, allow_spent=False)
                    except ValueError:
                        continue
                    if det["exists"] and not det["spent"] and det["spk"] == v_spk and det["sats_value"] > 0:
                        unspent_by_op[hop] = {
                            "txid": tl, "vout": vi,
                            "sats_value": int(det["sats_value"]),
                            "block_height": int(det["block_height"]),
                        }

        conf_nah, conf_sats = 0, 0
        pending_unspent_ops = []
        pending_txids = []
        pending_tx_bh = {}
        for op, u in unspent_by_op.items():
            bh = int(u["block_height"])
            s_val = int(u["sats_value"])
            if s_val < INTERNAL_CARRIER_SATS:
                continue
            if confirmed_depth(bh, eff_tip) >= MIN_L1_CONFIRMATIONS:
                conf_sats += s_val
                n_ent = nah_map.get(op)
                if n_ent is not None:
                    conf_nah += int(n_ent["nah_amount"])
            else:
                pending_unspent_ops.append((u["txid"], int(u["vout"])))
                pending_tx_bh[u["txid"]] = max(bh, int(pending_tx_bh.get(u["txid"], 0)))
                if u["txid"] not in pending_txids:
                    pending_txids.append(u["txid"])

        if not pending_unspent_ops:
            return conf_nah, conf_sats

        out_detail_cache = {}

        def _cached_spent_detail(tx_l, vo_i):
            k = (tx_l, int(vo_i))
            if k in out_detail_cache:
                return out_detail_cache[k]
            try:
                det_p = self._get_tx_output_detail(tx_l, int(vo_i), btc_tip=btc_tip, allow_spent=True)
            except ValueError:
                det_p = None
            out_detail_cache[k] = det_p
            return det_p

        # Step 1: BFS discovery from unspent pending outputs (shallowest hops first, <= MAX_PENDING_BOND_TXS)
        seed_txids = pending_txids[:MAX_PENDING_BOND_TXS]
        bfs_q = collections.deque((txid, 1) for txid in seed_txids)
        min_dist = {txid: 1 for txid in seed_txids}
        parsed_pending = {}

        while bfs_q and len(parsed_pending) < MAX_PENDING_BOND_TXS:
            cur_tx, dist = bfs_q.popleft()
            if cur_tx in parsed_pending:
                continue
            eff_bh = int(pending_tx_bh.get(cur_tx, 0))
            raw_h = self.fetch_raw_tx_safe(cur_tx, block_height=eff_bh)
            if not raw_h:
                continue
            try:
                ptx = parse_raw_segwit_tx(raw_h, consensus_permissive=True)
            except ValueError:
                continue
            parsed_pending[cur_tx] = ptx

            if dist < MAX_VAULT_MEMPOOL_DEPTH:
                for in_tx, in_vo, _ in ptx["inputs"]:
                    vo_i = int(in_vo)
                    iop = f"{in_tx}:{vo_i}"
                    if iop in unspent_by_op:
                        continue
                    det_p = _cached_spent_detail(in_tx, vo_i)
                    if det_p is None or not det_p["exists"]:
                        continue
                    if (
                        confirmed_depth(det_p["block_height"], eff_tip) < MIN_L1_CONFIRMATIONS
                        and det_p["spk"] == v_spk
                        and det_p["sats_value"] >= INTERNAL_CARRIER_SATS
                    ):
                        pending_tx_bh[in_tx] = max(
                            int(det_p["block_height"]), int(pending_tx_bh.get(in_tx, 0))
                        )
                        if in_tx not in min_dist and len(min_dist) < (MAX_PENDING_BOND_TXS * 2):
                            min_dist[in_tx] = dist + 1
                            bfs_q.append((in_tx, dist + 1))

        # Step 2: Bottom-up topological evaluation from 3-confirmation L1 roots (parents before children)
        nah_map_txids = {ent.get("txid") for ent in nah_map.values() if isinstance(ent, dict)}
        memo_tx = {}
        visiting = set()
        claimed_conf_ops = set()
        claimed_pending_ops = set()
        root_conf_vault_sats = [0]
        ext_noncarrier_drain_sats = [0]

        def _eval_pending_tx(p_txid):
            if p_txid in memo_tx:
                return memo_tx[p_txid]
            empty_res = {"nah": {}, "sats": {}, "all_vault": False, "chain_depth": 0}
            ptx = parsed_pending.get(p_txid)
            if ptx is None or p_txid in visiting:
                return empty_res

            visiting.add(p_txid)
            eff_p_bh = int(pending_tx_bh.get(p_txid, 0))
            in_v_sats, in_v_nah, in_tot_conf_nah = 0, 0, 0
            all_ins_known = True
            all_inputs_vault_backed = True
            had_pruned_vault_parent = False
            max_parent_chain_depth = 0

            for in_tx, in_vo, _ in ptx["inputs"]:
                vo_i = int(in_vo)
                iop = f"{in_tx}:{vo_i}"
                if iop in unspent_by_op:
                    all_ins_known = False
                    all_inputs_vault_backed = False
                    continue
                det_p = _cached_spent_detail(in_tx, vo_i)
                if det_p is None or not det_p["exists"]:
                    all_ins_known = False
                    all_inputs_vault_backed = False
                    continue

                if confirmed_depth(det_p["block_height"], eff_tip) >= MIN_L1_CONFIRMATIONS:
                    if iop in claimed_conf_ops:
                        all_ins_known = False
                        all_inputs_vault_backed = False
                        continue
                    if det_p["spk"] == v_spk and det_p["sats_value"] >= INTERNAL_CARRIER_SATS:
                        claimed_conf_ops.add(iop)
                        s_in = int(det_p["sats_value"])
                        in_v_sats += s_in
                        root_conf_vault_sats[0] += s_in

                        # Fast-path 0-conf parent lookup from nah_map (0 HTTP /tx/ calls)
                        if iop in nah_map and confirmed_depth(det_p["block_height"], idx_tip) >= MIN_L1_CONFIRMATIONS:
                            n_in = int(nah_map[iop]["nah_amount"])
                            in_v_nah += n_in
                            in_tot_conf_nah += n_in
                        else:
                            q_p = self._query_indexer_quorum_tx_nah(in_tx, vo_i)
                            if q_p is not None and confirmed_depth(det_p["block_height"], q_p[1]) >= MIN_L1_CONFIRMATIONS:
                                n_in = int(q_p[0])
                                in_v_nah += n_in
                                in_tot_conf_nah += n_in
                            elif (
                                nah_complete
                                and eff_p_bh == 0
                                and p_txid not in nah_map_txids
                                and not self._is_l1_runestone_nah_locked(
                                    in_tx, vo_i, block_height=det_p["block_height"],
                                    nah_map=nah_map, strict_vault=False, allow_uncached_fetch=True,
                                )
                            ):
                                # Unmined 0-conf spender: 3-conf plain-BTC Vault coin is still unspent at idx_tip with 0 nah
                                pass
                            else:
                                all_ins_known = False
                                had_pruned_vault_parent = True
                    else:
                        all_inputs_vault_backed = False
                        q_ext = self._query_indexer_quorum_tx_nah(in_tx, vo_i)
                        if q_ext is not None and confirmed_depth(det_p["block_height"], q_ext[1]) >= MIN_L1_CONFIRMATIONS:
                            claimed_conf_ops.add(iop)
                            in_tot_conf_nah += int(q_ext[0])
                        else:
                            all_ins_known = False
                elif (
                    det_p["spk"] == v_spk
                    and det_p["sats_value"] >= INTERNAL_CARRIER_SATS
                    and in_tx in parsed_pending
                    and iop not in claimed_pending_ops
                ):
                    p_res = _eval_pending_tx(in_tx)
                    p_depth = int(p_res.get("chain_depth", 0))
                    if 0 < p_depth < MAX_VAULT_MEMPOOL_DEPTH:
                        b_s = int(p_res["sats"].get(vo_i, 0))
                        b_n = int(p_res["nah"].get(vo_i, 0))
                        if not p_res.get("all_vault", False):
                            all_inputs_vault_backed = False
                        if b_s > 0 or b_n > 0:
                            claimed_pending_ops.add(iop)
                            in_v_sats += b_s
                            in_v_nah += b_n
                            in_tot_conf_nah += b_n
                            max_parent_chain_depth = max(max_parent_chain_depth, p_depth)
                        if b_s < int(det_p["sats_value"]):
                            all_ins_known = False
                    else:
                        all_ins_known = False
                        all_inputs_vault_backed = False
                else:
                    all_ins_known = False
                    all_inputs_vault_backed = False

            visiting.discard(p_txid)
            chain_depth = max_parent_chain_depth + 1
            if in_v_sats <= 0 or chain_depth > MAX_VAULT_MEMPOOL_DEPTH:
                memo_tx[p_txid] = empty_res
                return empty_res

            # 1-to-2-conf all-Vault-input conservation recovery on pruned UTXO indexers:
            # 946855:118 has 0% minting, so a tx spending 100% 3-conf-Vault-backed inputs
            # cannot create nah from outside the Vault.
            use_indexed_1to2conf = bool(
                had_pruned_vault_parent
                and all_inputs_vault_backed
                and RUNE_BLOCK <= eff_p_bh <= idx_tip
            )

            rs_known = allocate_runestone_nah_outputs(ptx["outputs"], input_nah=in_tot_conf_nah)
            rs_open = (
                {"open_vouts": set()}
                if all_ins_known
                else allocate_runestone_nah_outputs(ptx["outputs"], input_nah=None)
            )
            multi_open = len(rs_open["open_vouts"]) > 1

            nah_by_vo, sats_by_vo = {}, {}
            rem_n_cap, rem_s_cap = in_v_nah, in_v_sats
            tx_ext_drain = 0
            for idx, (sats_v, spk_b) in enumerate(ptx["outputs"]):
                s_i = int(sats_v)
                spk_bytes = bytes(spk_b)
                if spk_bytes != v_spk:
                    if all_inputs_vault_backed and not spk_bytes.startswith(b"\x6a") and spk_bytes != P2A_SPK:
                        if spk_bytes == BEACON_SPK:
                            tx_ext_drain += max(0, s_i - EXTERNAL_CARRIER_SATS)
                        else:
                            out_nah = (
                                int(rs_known["alloc"].get(idx, 0))
                                if (rs_known["status"] != "CENOTAPH" and idx not in rs_known["non_nah_vouts"])
                                else 0
                            )
                            if out_nah > 0:
                                tx_ext_drain += max(0, s_i - EXTERNAL_CARRIER_SATS)
                            else:
                                tx_ext_drain += s_i
                    continue
                if s_i < INTERNAL_CARRIER_SATS:
                    continue
                give_s = min(rem_s_cap, s_i)
                if give_s > 0:
                    sats_by_vo[idx] = give_s
                    rem_s_cap -= give_s

                if use_indexed_1to2conf:
                    op_out = f"{p_txid}:{idx}"
                    if op_out in nah_map:
                        nah_by_vo[idx] = int(nah_map[op_out]["nah_amount"])
                    else:
                        q_out = self._query_indexer_quorum_tx_nah(p_txid, idx)
                        if q_out is not None and int(q_out[0]) > 0 and int(q_out[1]) >= eff_p_bh:
                            nah_by_vo[idx] = int(q_out[0])
                elif rs_known["status"] != "CENOTAPH" and idx not in rs_known["non_nah_vouts"]:
                    raw_n = (
                        0 if (not all_ins_known and multi_open and idx in rs_open["open_vouts"])
                        else int(rs_known["alloc"].get(idx, 0))
                    )
                    give_n = min(rem_n_cap, raw_n)
                    if give_n > 0:
                        nah_by_vo[idx] = give_n
                        rem_n_cap -= give_n

            if all_inputs_vault_backed:
                ext_noncarrier_drain_sats[0] += tx_ext_drain
            elif rem_s_cap > 0:
                ext_noncarrier_drain_sats[0] += rem_s_cap

            res = {
                "nah": nah_by_vo,
                "sats": sats_by_vo,
                "all_vault": all_inputs_vault_backed,
                "chain_depth": chain_depth,
            }
            memo_tx[p_txid] = res
            return res

        for p_txid in parsed_pending:
            _eval_pending_tx(p_txid)

        unspent_pending_sats = 0
        for p_txid, vo_i in pending_unspent_ops:
            res = memo_tx.get(p_txid)
            if res is not None:
                conf_nah += int(res["nah"].get(vo_i, 0))
                unspent_pending_sats += int(res["sats"].get(vo_i, 0))

        if root_conf_vault_sats[0] > 0:
            conf_sats += unspent_pending_sats
            eligible_fee_loss = max(
                0, root_conf_vault_sats[0] - unspent_pending_sats - ext_noncarrier_drain_sats[0]
            )
            if eligible_fee_loss > 0:
                conf_sats += min(PEER_BOND_FEE_CUSHION_SATS, eligible_fee_loss)

        return conf_nah, conf_sats

    def fetch_l1_beacon_station_urls(self):
        """Walks up to 4 historical pages on BEACON_ADDRESS (+ newest-first unspent fallback) for NAH1 directory URLs."""
        if "fetch_beacons_fn" in self._mocks:
            return list(self._mocks["fetch_beacons_fn"]())

        allow_loop = bool(getattr(self.cfg, "allow_loopback_peers", False))
        urls = []

        def _scan_tx_outputs(outs_list):
            has_marker = False
            found_u = []
            for o in outs_list:
                if isinstance(o, tuple):
                    s_v, spk_b = int(o[0]), bytes(o[1])
                else:
                    s_v, spk_b = _parse_vout_sats_and_spk(o)
                if spk_b == BEACON_SPK and s_v >= EXTERNAL_CARRIER_SATS:
                    has_marker = True
                elif spk_b.startswith(b"\x6a"):
                    u = extract_l1_beacon_station_url(spk_b, allow_loopback_http=allow_loop)
                    if u:
                        found_u.append(u)
            if has_marker:
                for u in found_u:
                    if u not in urls:
                        urls.append(u)

        if self._btc_http_bases:
            last_txid = ""
            for page_i in range(BEACON_MAX_TX_PAGES):
                rel_p = (
                    f"/address/{BEACON_ADDRESS}/txs"
                    if page_i == 0 else f"/address/{BEACON_ADDRESS}/txs/chain/{last_txid}"
                )
                try:
                    arr = self._btc_get_json(rel_p, timeout=6.0, allow_404=True)
                except ValueError:
                    break
                if not isinstance(arr, list) or not arr:
                    break
                for tx_obj in arr:
                    if not isinstance(tx_obj, dict):
                        continue
                    st_sub = tx_obj.get("status") if isinstance(tx_obj.get("status"), dict) else {}
                    if st_sub and not st_sub.get("confirmed", True):
                        continue
                    outs = tx_obj.get("vout") if isinstance(tx_obj.get("vout"), list) else tx_obj.get("outputs")
                    if isinstance(outs, list):
                        _scan_tx_outputs(outs)
                tail_tx = str(arr[-1].get("txid") or "").strip().lower() if isinstance(arr[-1], dict) else ""
                if not is_hex64(tail_tx) or tail_tx == last_txid or len(arr) < 20:
                    break
                last_txid = tail_tx

        if not urls:
            _, btc_tip = self.live_tips()
            if btc_tip >= RUNE_BLOCK:
                utxos, _ = self._list_address_btc_utxos(BEACON_ADDRESS, btc_tip, need_full_scan=True)
                conf_beacons = sorted(
                    [u for u in (utxos or ()) if int(u["block_height"]) > 0],
                    key=lambda u: (-int(u["block_height"]), str(u["txid"])),
                )
                for u in conf_beacons[:32]:
                    raw_h = self.fetch_raw_tx_safe(u["txid"], block_height=u["block_height"])
                    if raw_h:
                        try:
                            _scan_tx_outputs(parse_raw_segwit_tx(raw_h, consensus_permissive=True)["outputs"])
                        except ValueError:
                            pass
        return urls

    @contextlib.contextmanager
    def jit_probe_guard(self, peer_url):
        norm_u = normalize_peer_station_url(
            peer_url, allow_loopback_http=bool(getattr(self.cfg, "allow_loopback_peers", False))
        )
        now_m = time.monotonic()
        with self._jit_lock:
            exp_m = self._jit_fail_until.get(norm_u, 0.0)
            if exp_m > now_m or norm_u in self._jit_inflight:
                yield False
                return
            if not self._jit_sem.acquire(blocking=False):
                yield False
                return
            self._jit_inflight.add(norm_u)

        try:
            yield True
        finally:
            with self._jit_lock:
                self._jit_inflight.discard(norm_u)
                self._jit_sem.release()

    def mark_jit_probe_result(self, peer_url, ok):
        try:
            norm_u = normalize_peer_station_url(
                peer_url, allow_loopback_http=bool(getattr(self.cfg, "allow_loopback_peers", False))
            )
        except ValueError:
            return
        with self._jit_lock:
            if ok:
                self._jit_fail_until.pop(norm_u, None)
            else:
                self._jit_fail_until[norm_u] = time.monotonic() + JIT_PROBE_FAIL_COOLDOWN_SEC
                self._jit_fail_until.move_to_end(norm_u)
                while len(self._jit_fail_until) > JIT_CACHE_MAX_URLS:
                    self._jit_fail_until.popitem(last=False)

    def probe_peer_station_info(self, peer_url):
        allow_loop = bool(getattr(self.cfg, "allow_loopback_peers", False))
        norm_u = normalize_peer_station_url(peer_url, allow_loopback_http=allow_loop)
        if "probe_peer_info_fn" in self._mocks:
            return self._mocks["probe_peer_info_fn"](norm_u)

        t0 = time.monotonic()
        try:
            info = _peer_http_json(
                norm_u, "/station/v1/info", method="GET",
                timeout=PEER_HTTP_TIMEOUT_SEC, allow_loopback_http=allow_loop,
            )
            lat_ms = round((time.monotonic() - t0) * 1000.0, 2)
            self._peer_health.record_success("peer", norm_u, lat_ms)
            return info, lat_ms
        except Exception as exc:
            self._peer_health.record_failure("peer", norm_u, str(exc))
            raise

    def fetch_peer_directory(self, peer_url, limit=DEFAULT_PEERS_PAGE_LIMIT, offset=0):
        allow_loop = bool(getattr(self.cfg, "allow_loopback_peers", False))
        norm_u = normalize_peer_station_url(peer_url, allow_loopback_http=allow_loop)
        lim = max(1, min(MAX_PEERS_PAGE_LIMIT, int(limit)))
        off = max(0, int(offset))
        if "fetch_peer_dir_fn" in self._mocks:
            return list(self._mocks["fetch_peer_dir_fn"](norm_u, lim, off))

        obj = _peer_http_json(
            norm_u, f"/station/v1/peers?limit={lim}&offset={off}", method="GET",
            timeout=PEER_HTTP_TIMEOUT_SEC, allow_loopback_http=allow_loop,
        )
        peers = obj.get("peers") if isinstance(obj, dict) else None
        return peers if isinstance(peers, list) else []

    def announce_to_peer_station(self, peer_url, ann_payload):
        allow_loop = bool(getattr(self.cfg, "allow_loopback_peers", False))
        norm_u = normalize_peer_station_url(peer_url, allow_loopback_http=allow_loop)
        if "announce_peer_fn" in self._mocks:
            return self._mocks["announce_peer_fn"](norm_u, ann_payload)

        return _peer_http_json(
            norm_u, "/station/v1/peers/announce", method="POST",
            body_dict=ann_payload, timeout=PEER_HTTP_TIMEOUT_SEC,
            allow_loopback_http=allow_loop,
        )

    def peer_stations_rpc_health(self):
        return self._peer_health.snapshot(role="peer")


__all__ = [
    "BEACON_MAX_TX_PAGES", "BitcoinNahNode", "JIT_PROBE_FAIL_COOLDOWN_SEC",
    "JIT_PROBE_MAX_CONCURRENT", "MAX_PEER_JSON_BYTES", "MAX_PENDING_BOND_TXS",
    "PEER_HTTP_TIMEOUT_SEC", "USER_RUNESTONE_RAW_FETCH_CAP", "_peer_http_json",
]


if __name__ == "__main__":
    print(f"nah_back_network.py v{STATION_VERSION} loaded cleanly. Run `python3 nah_back_test.py` to verify all stages.")
